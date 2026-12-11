# SPDX-License-Identifier: AGPL-3.0-only
"""Host catalog save and concurrency checks using temporary files."""

import fcntl
import json
import re
import stat
from dataclasses import replace
from urllib.parse import urlencode

import pytest

from provmanager import CatalogError, Config, HostCatalogConflict, Identity, _host_catalog_revision, _parse_catalog_document, _prepare_host_update, _save_host_catalog, dispatch


def test_host_catalog_save_preserves_mode_and_rejects_stale_revision(tmp_path):
    target = tmp_path / "hosts.yaml"
    original = b"schema_version: 1\nrecords: []\n"
    updated = b"schema_version: 1\nrecords: [{id: new}]\n"
    target.write_bytes(original)
    target.chmod(0o640)
    config = replace(Config(), hosts_file=str(target), lock_dir=str(tmp_path))
    expected = _host_catalog_revision(original)
    assert _save_host_catalog(config, expected, lambda payload: updated) == _host_catalog_revision(updated)
    assert target.read_bytes() == updated
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    with pytest.raises(HostCatalogConflict, match="Reload"):
        _save_host_catalog(config, expected, lambda payload: pytest.fail("must not prepare a stale edit"))
    assert target.read_bytes() == updated


def test_host_catalog_lock_timeout_and_replace_failure_leave_original(tmp_path, monkeypatch):
    target = tmp_path / "hosts.yaml"
    payload = b"schema_version: 1\nrecords: []\n"
    target.write_bytes(payload)
    config = replace(Config(), hosts_file=str(target), lock_dir=str(tmp_path))
    expected = _host_catalog_revision(payload)
    with (tmp_path / "hosts.yaml.lock").open("wb") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with pytest.raises(HostCatalogConflict, match="busy"):
            _save_host_catalog(config, expected, lambda current: pytest.fail("must not prepare a locked edit"), lock_timeout=0)

    def reject_replace(source, destination):
        assert target.read_bytes() == payload
        raise OSError("simulated replacement failure")

    monkeypatch.setattr("provmanager.os.replace", reject_replace)
    with pytest.raises(OSError, match="simulated"):
        _save_host_catalog(config, expected, lambda current: current + b"# edit\n")
    assert target.read_bytes() == payload
    assert not list(tmp_path.glob(".provmanager-hosts-*"))


def test_validated_update_preserves_metadata_and_rejects_conflicts(tmp_path):
    target = tmp_path / "hosts.yaml"
    payload = (
        b"schema_version: 1\ncustom: preserved\nrecords:\n"
        b"  - {id: a, hostname: a.example, mac_addresses: ['02:00:00:00:00:01'], created_by: original}\n"
        b"  - {id: b, hostname: b.example, mac_addresses: ['02:00:00:00:00:02']}\n"
    )
    target.write_bytes(payload)
    paths = {}
    for field in ("installers_file", "roles_file", "templates_file"):
        path = tmp_path / field
        path.write_text("schema_version: 1\nrecords: []\n", encoding="utf-8")
        paths[field] = str(path)
    config = replace(Config(), hosts_file=str(target), lock_dir=str(tmp_path), **paths)
    revision = _host_catalog_revision(payload)
    with pytest.raises(CatalogError, match="another host"):
        _save_host_catalog(config, revision, lambda current: _prepare_host_update(config, current, "a", {"hostname": "b.example"}, "editor"))
    assert target.read_bytes() == payload
    _save_host_catalog(config, revision, lambda current: _prepare_host_update(config, current, "a", {"description": "Updated"}, "editor"))
    document = _parse_catalog_document(target.read_bytes())
    assert document["custom"] == "preserved"
    record = document["records"][0]
    assert (record["created_by"], record["updated_by"], record["description"]) == ("original", "editor", "Updated")


def test_host_editor_authorizes_verifies_audits_and_saves(tmp_path):
    hosts = tmp_path / "hosts.yaml"
    original = (
        b"schema_version: 1\nrecords:\n"
        b"  - id: h\n    hostname: old.example\n    provisioning_interface: eno1\n    kickstart_template_id: ks\n"
        b"    variables: {api_token: private-value, structured: [one]}\n"
        b"    network_interfaces: {provisioning: eno1}\n    interfaces:\n"
        b"      eno1: {mac_address: '02:00:00:00:00:01'}\n"
        b"      eno2: {mac_address: '02:00:00:00:00:02'}\n"
    )
    hosts.write_bytes(original)
    dependencies = {}
    for field in ("installers_file", "roles_file", "templates_file"):
        path = tmp_path / field
        path.write_text("schema_version: 1\nrecords: []\n", encoding="utf-8")
        dependencies[field] = str(path)
    audit = tmp_path / "audit.jsonl"
    source_root = tmp_path / "template-sources"
    source_root.mkdir()
    tftp_root = tmp_path / "tftp"
    tftp_root.mkdir()
    config = replace(Config(), hosts_file=str(hosts), lock_dir=str(tmp_path), audit_log_file=str(audit),
                     tftp_root=str(tftp_root), templates_root=str(source_root), ansible_root=str(tmp_path),
                     enable_dhcp_apply=True, **dependencies)
    (tmp_path / "roles_file").write_text(
        "schema_version: 1\nrecords:\n"
        f"  - {{id: base, name: Base, role_path: '{tmp_path}'}}\n"
        f"  - {{id: updates, name: Updates, role_path: '{tmp_path}'}}\n"
        f"  - {{id: disabled-role, name: Disabled, role_path: '{tmp_path}', enabled: false}}\n",
        encoding="utf-8",
    )
    for filename in ("vmlinuz", "initrd.img", "boot.efi"):
        (tftp_root / filename).touch()
    (tmp_path / "installers_file").write_text(
        "schema_version: 1\nrecords:\n"
        "  - {id: image, name: Image, source_type: network, source_path: 'https://install.example/os/', "
        "architecture: x86_64, boot_modes: [uefi], kernel_path: vmlinuz, initrd_path: initrd.img, efi_path: boot.efi}\n"
        "  - {id: disabled, name: Disabled, enabled: false}\n",
        encoding="utf-8",
    )
    source = source_root / "source.txt"
    source.write_text("# {{ notes }}\n", encoding="utf-8")
    boot_source = source_root / "boot.txt"
    boot_source.write_text("# boot template\n", encoding="utf-8")
    (tmp_path / "templates_file").write_text(
        "schema_version: 1\nrecords:\n"
        f"  - {{id: ks, name: Setup, template_type: kickstart, content_path: '{source}', "
        "optional_variables: [notes, networks, interfaces.eno1.ipv4_address, "
        "installer_kernel_path, role_ids, extra], required_variables: [site_name, mirror_count, hostname], "
        "variable_defaults: {mirror_count: 0}}\n"
        f"  - {{id: boot, name: Boot, template_type: boot, content_path: '{boot_source}'}}\n",
        encoding="utf-8",
    )
    editor = Identity("editor", "Editor", frozenset({"provisioning_user"}), frozenset({"hosts_read", "hosts_write"}))

    def request(action, method="GET", body=b"", identity=editor, record_id="h", **params):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "id": record_id, **params}), "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret-only" * 3},
            body, config, lambda username, active: identity,
        )

    form = request("host_edit")
    assert form.status == "200 OK"
    assert b"private-value" not in form.body
    variable_field = form.body.split(b'name="variables"', 1)[1].split(b"</textarea>", 1)[0]
    assert b'site_name=&quot;&lt;REPLACE WITH A VALUE&gt;&quot;' in variable_field
    assert b"mirror_count" not in variable_field and b"hostname" not in variable_field
    assert b'notes=&quot;&lt;REPLACE WITH A VALUE&gt;&quot;' in variable_field
    assert b"extra" not in variable_field
    assert b'<option value="image">Image</option>' in form.body
    assert b'<option value="disabled"' not in form.body
    assert b'name="template_id"' not in form.body
    assert b'<option value="eno1" selected>eno1 (provisioning)</option>' in form.body
    assert b'name="nic.eno1.network_names" value="provisioning"' in form.body
    assert b'name="network_interfaces"' not in form.body
    assert b'name="nic.eno2.mac_address" value="02:00:00:00:00:02"' in form.body
    assert b'<summary>Add interface</summary>' in form.body
    assert b'Interface key <small>(used in mappings and templates, defaults to device name)</small></label>' in form.body
    assert b'Device name <small>(required)</small></label>' in form.body
    assert b'name="nic.eno2.device_name" value="eno2"' in form.body
    assert b'MAC address <small>(required)</small></label>' in form.body
    assert b'Enabled for provisioning <small>(Affects future DHCP and Ansible inventory previews)</small></label>' in form.body
    assert b"Enter an interface name and MAC address to add a NIC." not in form.body
    assert b'name="remove_nic" value="eno2"' in form.body
    detail = request("host_view").body
    assert b'Provisioning Interface</th><td>eno1 (provisioning)</td>' in detail
    assert (
        b'<thead><tr><th scope="col">Interface key</th><th scope="col">Network keys</th>'
        b'<th scope="col">Interface Name</th><th scope="col">MAC Address</th></tr></thead><tbody>'
        b'<tr><th scope="row">eno1</th><td>provisioning</td><td>eno1</td><td>02:00:00:00:00:01</td></tr>'
        b'<tr><th scope="row">eno2</th><td>\xe2\x80\x94</td><td>eno2</td><td>02:00:00:00:00:02</td></tr></tbody>'
    ) in detail
    assert b"Network Interfaces</th>" not in detail
    assert (
        b'<thead><tr><th scope="col">Key</th><th scope="col">Value</th></tr></thead><tbody>'
        b'<tr><th scope="row">api_token</th><td>[redacted]</td></tr>'
        b'<tr><th scope="row">structured</th><td>one</td></tr></tbody>'
    ) in detail
    hosts.write_bytes(original.replace(b"provisioning: eno1}", b"provisioning: eno1, storage: eno9}"))
    assert b'</table><p style="overflow-wrap:anywhere">Unused network names: storage</p>' in request("host_view").body
    hosts.write_bytes(original)
    assert b'<option value="eno2">eno2</option>' in form.body
    assert b"<code>base</code>" in form.body and b"<code>disabled-role</code>" not in form.body
    boot_options = form.body.split(b'<select id="boot_template_id"', 1)[1].split(b"</select>", 1)[0]
    assert b'value="boot"' in boot_options and b'value="ks"' not in boot_options
    token = re.search(rb'name="csrf" value="([0-9a-f]+)"', form.body)[1].decode()
    fields = {"revision": _host_catalog_revision(original), "csrf": token, "hostname": "new.example",
              "description": "Updated", "tags": " lab \r\n\r\nstorage", "installer_id": "image", "enabled": "false",
              "kickstart_template_id": "ks", "boot_template_id": "boot", "role_ids": ["updates", "base"],
              "provisioning_interface": "eno2", "provisioning_state": "ready",
              "nic.eno1.network_names": "provisioning, management", "nic.eno2.network_names": "storage",
              "variables": 'site_name=lab\nnotes=test',
              "nic.eno2.ipv4_address": "192.0.2.20", "nic.eno2.ipv4_netmask": "255.255.255.0"}
    body = urlencode(fields, doseq=True).encode()
    assert request("host_update").status.startswith("405")
    assert request("host_update", "POST", body, replace(editor, capabilities=frozenset({"hosts_read"}))).status.startswith("403")
    assert request("host_update", "POST", urlencode({**fields, "csrf": "bad"}).encode()).status.startswith("403")
    assert request("host_update", "POST", body).status.startswith("500")
    assert hosts.read_bytes() == original
    audit.touch()
    placeholder = request("host_update", "POST", urlencode(
        {**fields, "variables": 'site_name=<REPLACE WITH A VALUE>'}, doseq=True,
    ).encode())
    assert b"Replace the template variable placeholders before saving." in placeholder.body
    assert hosts.read_bytes() == original and audit.read_bytes() == b""
    missing = request("host_update", "POST", urlencode({**fields, "variables": ""}, doseq=True).encode())
    assert b"Missing required template variables: notes, site_name." in missing.body
    assert b"Value required: notes, site_name</li>" in missing.body
    assert b"Has a default: mirror_count</li>" in missing.body
    assert b"Optional: extra</li>" in missing.body
    assert b"&lt;REPLACE WITH A VALUE&gt;" in missing.body
    unavailable = urlencode({**fields, "installer_id": "disabled"}).encode()
    assert request("host_update", "POST", unavailable).status.startswith("400")
    assert request("host_update", "POST", urlencode({**fields, "provisioning_state": "staged"}, doseq=True).encode()).status.startswith("400")
    incomplete = request("host_update", "POST", urlencode({**fields, "installer_id": ""}, doseq=True).encode())
    assert b"A ready or staged host must select its installer." in incomplete.body
    bad_nic = urlencode({**fields, "provisioning_interface": "missing"}, doseq=True).encode()
    assert request("host_update", "POST", bad_nic).status.startswith("400")
    invalid_ip = urlencode({**fields, "nic.eno2.ipv4_address": "invalid"}, doseq=True).encode()
    assert b"Interface eno2 has an invalid ipv4_address." in request("host_update", "POST", invalid_ip).body
    unknown_nic = urlencode({**fields, "nic.eno3.connection_name": "Test"}, doseq=True).encode()
    assert b"Only existing interfaces can be edited." in request("host_update", "POST", unknown_nic).body
    bad_alias = urlencode({**fields, "nic.eno2.network_names": "provisioning"}, doseq=True).encode()
    assert b"Network name provisioning is listed more than once." in request("host_update", "POST", bad_alias).body
    assert request("host_update", "POST", urlencode({**fields, "role_ids": "disabled-role"}).encode()).status.startswith("400")
    assert request("host_update", "POST", urlencode({**fields, "role_ids": ["base", "base"]}, doseq=True).encode()).status.startswith("400")
    assert request("host_update", "POST", urlencode({**fields, "boot_template_id": "ks"}, doseq=True).encode()).status.startswith("400")
    assert request("host_update", "POST", urlencode({**fields, "template_id": "ks"}).encode()).status.startswith("400")
    invalid = urlencode({**fields, "hostname": "invalid host"}).encode()
    assert request("host_update", "POST", invalid).status.startswith("400")
    assert hosts.read_bytes() == original
    response = request("host_update", "POST", body)
    assert response.status == "303 See Other"
    assert ("Location", "?action=host_view&id=h") in response.headers
    assert _parse_catalog_document(hosts.read_bytes())["records"][0]["hostname"] == "new.example"
    assert _parse_catalog_document(hosts.read_bytes())["records"][0]["tags"] == ["lab", "storage"]
    assert _parse_catalog_document(hosts.read_bytes())["records"][0]["installer_id"] == "image"
    saved_host = _parse_catalog_document(hosts.read_bytes())["records"][0]
    assert saved_host["role_ids"] == ["updates", "base"]
    assert saved_host["enabled"] is False
    assert saved_host["provisioning_state"] == "ready"
    assert saved_host["variables"] == {"site_name": "lab", "notes": "test", "api_token": "private-value", "structured": ["one"]}
    assert saved_host["provisioning_interface"] == "eno2"
    assert b'Provisioning Interface</th><td>eno2 (storage)</td>' in request("host_view").body
    assert saved_host["network_interfaces"] == {"provisioning": "eno1", "management": "eno1", "storage": "eno2"}
    assert saved_host["interfaces"]["eno2"]["ipv4_address"] == "192.0.2.20"
    assert saved_host["interfaces"]["eno2"]["ipv4_netmask"] == "255.255.255.0"
    assert (saved_host["kickstart_template_id"], saved_host["boot_template_id"]) == ("ks", "boot")
    saved_form = request("host_edit").body
    assert b'<option value="false" selected>No</option>' in saved_form
    assert b'<option value="image" selected>Image</option>' in saved_form
    assert b"lab\nstorage</textarea>" in saved_form
    assert saved_form.index(b'name="role_ids" value="updates" checked') < saved_form.index(b'name="role_ids" value="base" checked')
    role_row = saved_form.split(b'name="role_ids" value="updates" checked', 1)[1].split(b"</li>", 1)[0]
    assert role_row.index("↑".encode()) < role_row.index("↓".encode()) < role_row.index(b"Updates <small>(<code>")
    assert b'aria-label="Move updates up"' in role_row and b'aria-label="Move updates down"' in role_row
    events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [event["outcome"] for event in events] == ["prepared", "saved"]
    assert events[0]["event_id"] == events[1]["event_id"]
    assert request("host_update", "POST", body).status.startswith("409")
    cleared = {**fields, "revision": _host_catalog_revision(hosts.read_bytes()),
               "csrf": re.search(rb'name="csrf" value="([0-9a-f]+)"', saved_form)[1].decode(), "role_ids": []}
    assert request("host_update", "POST", urlencode(cleared, doseq=True).encode()).status.startswith("303")
    assert _parse_catalog_document(hosts.read_bytes())["records"][0]["role_ids"] == []
    before_nic_edit = hosts.read_bytes()
    nic_form = request("host_edit").body
    nic_fields = {
        **cleared, "revision": _host_catalog_revision(before_nic_edit),
        "csrf": re.search(rb'name="csrf" value="([0-9a-f]+)"', nic_form)[1].decode(),
        "remove_nic": "eno2",
    }
    blocked = request("host_update", "POST", urlencode(nic_fields, doseq=True).encode())
    assert b"Choose another provisioning interface" in blocked.body
    assert hosts.read_bytes() == before_nic_edit
    nic_fields.update({"new_nic.device_name": "eno3", "new_nic.mac_address": "02:00:00:00:00:03", "new_nic.provisioning": "yes"})
    blocked = request("host_update", "POST", urlencode(nic_fields, doseq=True).encode())
    assert b"Reassign or remove network aliases" in blocked.body
    assert hosts.read_bytes() == before_nic_edit
    nic_fields["nic.eno2.network_names"] = ""
    nic_fields["new_nic.network_names"] = "storage"
    nic_fields.update({"new_nic.connection_name": "Storage connection", "new_nic.ipv4_address": "192.0.2.30",
                       "new_nic.ipv4_netmask": "255.255.255.0", "new_nic.ipv4_gateway": "192.0.2.1"})
    assert request("host_update", "POST", urlencode(nic_fields, doseq=True).encode()).status.startswith("303")
    saved = _parse_catalog_document(hosts.read_bytes())["records"][0]
    assert set(saved["interfaces"]) == {"eno1", "eno3"}
    assert saved["provisioning_interface"] == saved["network_interfaces"]["storage"] == "eno3"
    create_form = request("host_create")
    assert b'<select class="network-name-picker">' not in create_form.body
    assert create_form.status == "200 OK"
    hosts_list = request("hosts").body
    assert b'</table><div class="list-summary"><a href="?action=host_create">Add host</a><form class="pagination"' in hosts_list
    assert b'id="add-nic-row"' in create_form.body
    assert b'class="remove-nic-row" hidden>Remove interface</button>' in create_form.body
    new_id = re.search(rb'action=host_create_submit&amp;id=([0-9a-f-]+)', create_form.body)[1].decode()
    create_token = re.search(rb'name="csrf" value="([0-9a-f]+)"', create_form.body)[1].decode()
    create_fields = {
        "revision": _host_catalog_revision(hosts.read_bytes()), "csrf": create_token,
        "hostname": "new-host.example", "description": "", "tags": "", "installer_id": "", "enabled": "true", "variables": "",
        "kickstart_template_id": "", "boot_template_id": "", "provisioning_interface": "", "provisioning_state": "",
        "new_nic.network_names": "provisioning, backup, monitoring", "new_nic.device_name": "eno1",
        "new_nic.mac_address": "02:00:00:00:00:04",
        "new_nic.1.device_name": "eno2", "new_nic.1.mac_address": "02:00:00:00:00:05",
        "new_nic.1.provisioning": "yes",
    }
    no_interfaces = {key: value for key, value in create_fields.items() if not key.startswith("new_nic.")}
    rejected = request("host_create_submit", "POST", urlencode(no_interfaces).encode(), record_id=new_id)
    assert rejected.status.startswith("400")
    assert b"Add at least one interface" in rejected.body
    create_body = urlencode(create_fields).encode()
    assert request("host_update", "POST", create_body, record_id=new_id).status.startswith("403")
    result = request("host_create_submit", "POST", create_body, record_id=new_id)
    assert result.status == "303 See Other"
    assert ("Location", f"?action=host_view&id={new_id}") in result.headers
    added = _parse_catalog_document(hosts.read_bytes())["records"][-1]
    assert added["id"] == new_id and added["created_by"] == "editor"
    assert added["enabled"] is True
    assert added["provisioning_state"] == "unconfigured" and added["provisioning_interface"] == "eno2"
    assert list(added["interfaces"]) == ["eno1", "eno2"]
    assert added["network_interfaces"] == {"provisioning": "eno1", "backup": "eno1", "monitoring": "eno1"}
    create_events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()][-2:]
    assert [event["action"] for event in create_events] == ["host_create_submit", "host_create_submit"]

    before_clone = _parse_catalog_document(hosts.read_bytes())["records"]
    clone_form = request("host_clone")
    assert clone_form.status == "200 OK"
    assert b'<select class="network-name-picker">' not in clone_form.body
    assert b'action=host_clone_submit&amp;id=h' in clone_form.body
    assert b'name="hostname" value=""' in clone_form.body
    assert b'name="new_nic.interface_key" value="eno1"' in clone_form.body
    assert b'name="new_nic.device_name" value="eno1" required' in clone_form.body
    assert b'name="new_nic.1.interface_key" value="eno3"' in clone_form.body
    assert b'name="new_nic.1.mac_address" value=""' in clone_form.body
    assert b'name="new_nic.1.ipv4_address" value=""' in clone_form.body
    assert b'name="new_nic.1.ipv4_netmask" value="255.255.255.0"' in clone_form.body
    assert b'name="new_nic.1.ipv4_gateway" value="192.0.2.1"' in clone_form.body
    assert b'name="new_nic.1.connection_name" value="Storage connection"' in clone_form.body
    assert b'name="new_nic.1.network_names" value="storage"' in clone_form.body
    assert b'name="new_nic.1.provisioning" value="yes" checked' in clone_form.body
    assert b"192.0.2.30" not in clone_form.body
    assert b'02:00:00:00:00:01' not in clone_form.body and b"private-value" not in clone_form.body
    assert b'<option value="ks" selected>Setup</option>' in clone_form.body
    assert b'site_name=&quot;lab&quot;' in clone_form.body
    assert request("host_clone", record_id="missing").status.startswith("404")
    assert request("host_clone_submit").status.startswith("405")
    assert request("host_clone", identity=replace(editor, capabilities=frozenset({"hosts_read"}))).status.startswith("403")
    clone_fields = {
        **create_fields,
        "revision": _host_catalog_revision(hosts.read_bytes()),
        "csrf": re.search(rb'name="csrf" value="([0-9a-f]+)"', clone_form.body)[1].decode(),
        "hostname": "clone.example",
        "kickstart_template_id": "ks",
        "variables": 'site_name=lab\nnotes=test',
        "new_nic.mac_address": "02:00:00:00:00:01",
        "new_nic.1.mac_address": "02:00:00:00:00:07",
        "new_nic.network_names": "provisioning, management",
        "new_nic.device_name": "eno1", "new_nic.1.interface_key": "eno3",
        "new_nic.1.device_name": "eno3", "new_nic.1.network_names": "storage",
        "new_nic.1.connection_name": "Storage connection", "new_nic.1.ipv4_address": "192.0.2.31",
        "new_nic.1.ipv4_netmask": "255.255.255.0", "new_nic.1.ipv4_gateway": "192.0.2.1",
    }
    rejected = request("host_clone_submit", "POST", urlencode(clone_fields).encode())
    assert b"MAC addresses different from the source host" in rejected.body
    clone_fields["new_nic.mac_address"] = "02:00:00:00:00:06"
    result = request("host_clone_submit", "POST", urlencode(clone_fields).encode())
    assert result.status == "303 See Other"
    records = _parse_catalog_document(hosts.read_bytes())["records"]
    assert records[:-1] == before_clone
    clone = records[-1]
    assert clone["id"] not in {"h", new_id}
    assert ("Location", f"?action=host_view&id={clone['id']}") in result.headers
    assert clone["hostname"] == "clone.example" and clone["provisioning_state"] == "unconfigured"
    assert set(clone["interfaces"]) == {"eno1", "eno3"} and clone["provisioning_interface"] == "eno3"
    assert clone["interfaces"]["eno3"]["ipv4_address"] == "192.0.2.31"
    assert clone["network_interfaces"]["storage"] == "eno3"
    assert clone["created_by"] == "editor" and clone["variables"] == {"site_name": "lab", "notes": "test"}
    clone_events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()][-2:]
    assert [(event["action"], event["outcome"], event["target_ids"]) for event in clone_events] == [
        ("host_clone_submit", "prepared", [clone["id"]]),
        ("host_clone_submit", "saved", [clone["id"]]),
    ]
    assert all(event["clone"] == {
        "source": {"id": "h", "name": records[0]["hostname"]},
        "created": {"id": clone["id"], "name": "clone.example"},
    } for event in clone_events)
    admin = replace(editor, capabilities=editor.capabilities | {"apply", "preview"})
    edit = request("host_edit", identity=admin).body
    ready_fields = {
        **cleared,
        "revision": _host_catalog_revision(hosts.read_bytes()),
        "csrf": re.search(rb'name="csrf" value="([0-9a-f]+)"', edit)[1].decode(),
        "enabled": "true", "provisioning_interface": "eno3",
        "nic.eno3.ipv4_address": "192.0.2.21", "nic.eno3.ipv4_netmask": "255.255.255.0",
        "nic.eno3.network_names": "storage",
    }
    for field in ("nic.eno2.ipv4_address", "nic.eno2.ipv4_netmask", "nic.eno2.network_names"):
        del ready_fields[field]
    result = request("host_update", "POST", urlencode(ready_fields, doseq=True).encode(), identity=admin)
    assert ("Location", "?action=host_view&id=h&result=dhcp_update") in result.headers
    notice = request("host_view", identity=admin, result="dhcp_update").body
    assert b"The host was saved" in notice
    assert b'<p><a href="?action=host_view&amp;id=h">View host details</a> \xc2\xb7 <a href="?action=apply&amp;return_host=h">Review DHCP reservations</a></p>' in notice
    restricted_notice = request("host_view", identity=replace(editor, capabilities=editor.capabilities | {"preview"}),
                                result="dhcp_update").body
    assert b'<p><a href="?action=host_view&amp;id=h">View host details</a></p>' in restricted_notice
    assert b'href="?action=apply"' not in restricted_notice


def test_host_retirement_and_restoration(tmp_path):
    hosts = tmp_path / "hosts.yaml"
    audit = tmp_path / "audit.jsonl"
    audit.touch()
    payload = (
        b"schema_version: 1\nrecords:\n"
        b"  - {id: h, hostname: example.test, enabled: true, provisioning_state: ready, created_by: original}\n"
    )
    active = payload.replace(b"ready", b"provisioning")
    hosts.write_bytes(active)
    config = replace(Config(), hosts_file=str(hosts), lock_dir=str(tmp_path), audit_log_file=str(audit))
    editor = Identity("editor", "Editor", frozenset(), frozenset({"hosts_read", "hosts_write"}))

    def request(action, method="GET", body=b"", identity=editor):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "id": "h"}), "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret-only" * 3},
            body, config, lambda username, active_config: identity,
        )

    def confirmation(action):
        response = request(action)
        assert response.status == "200 OK" and b"example.test" in response.body
        return urlencode({
            name: re.search(fr'name="{name}" value="([0-9a-f]+)"'.encode(), response.body)[1].decode()
            for name in ("csrf", "revision")
        }).encode()

    viewer = replace(editor, capabilities=frozenset({"hosts_read"}))
    assert request("host_retire", identity=viewer).status.startswith("403")
    stale = confirmation("host_retire")
    assert b"currently provisioning" in request("host_retire", "POST", stale).body
    assert hosts.read_bytes() == active and not audit.read_bytes()
    hosts.write_bytes(payload)
    assert request("host_retire", "POST", stale).status.startswith("409")
    retire = confirmation("host_retire")
    assert hosts.read_bytes() == payload and not audit.read_bytes()
    assert request("host_restore", "POST", retire).status.startswith("403")
    result = request("host_retire", "POST", retire)
    assert ("Location", "?action=host_view&id=h&result=retired") in result.headers
    retired = _parse_catalog_document(hosts.read_bytes())["records"][0]
    assert retired["provisioning_state"] == "retired" and retired["enabled"] is False
    assert retired["created_by"] == "original" and retired["updated_by"] == "editor"
    with pytest.raises(CatalogError, match="Restore the host"):
        _prepare_host_update(config, hosts.read_bytes(), "h", {"enabled": True}, "editor")
    restore = confirmation("host_restore")
    result = request("host_restore", "POST", restore)
    assert ("Location", "?action=host_view&id=h&result=restored") in result.headers
    restored = _parse_catalog_document(hosts.read_bytes())["records"][0]
    assert restored["provisioning_state"] == "unconfigured" and restored["enabled"] is False
    assert restored["id"] == retired["id"] and restored["created_by"] == retired["created_by"]
    events = [json.loads(line) for line in audit.read_text(encoding="utf-8").splitlines()]
    assert [(event["action"], event["outcome"]) for event in events] == [
        ("host_retire", "prepared"), ("host_retire", "saved"),
        ("host_restore", "prepared"), ("host_restore", "saved"),
    ]
