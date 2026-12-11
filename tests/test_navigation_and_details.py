# SPDX-License-Identifier: AGPL-3.0-only
"""Role-aware navigation and read-only record detail tests."""

import json
import re
from errno import EACCES
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlencode

import pytest

import provmanager
from provmanager import Config, Finding, Identity, ROLE_CAPABILITIES, dispatch, load_catalog, load_config


def _config(tmp_path: Path) -> Config:
    paths = {}
    for field in ("hosts_file", "installers_file", "roles_file", "templates_file"):
        path = tmp_path / (field + ".yaml")
        path.write_text("schema_version: 1\nrecords: []\n", encoding="utf-8")
        paths[field] = str(path)
    templates_root = tmp_path / "template-sources"
    templates_root.mkdir(exist_ok=True)
    return replace(Config(), templates_root=str(templates_root), **paths)


def _dispatch(action: str, identity: Identity, config: Config):
    return dispatch(
        {"QUERY_STRING": action, "REMOTE_USER": identity.username},
        config=config,
        identity_resolver=lambda username, active: identity,
    )


def test_default_page_prefers_operations_when_authorized(tmp_path: Path) -> None:
    config = _config(tmp_path)
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])
    default = _dispatch("", admin, config)
    assert default.status == "200 OK" and b"<h1>Operations</h1>" in default.body
    assert b'<nav><a href="?action=operations">Operations</a> | <a href="?action=hosts">Hosts</a>' in default.body
    assert b"<h1>Hosts</h1>" in _dispatch("", viewer, config).body
    assert b"<h1>Hosts</h1>" in _dispatch("action=hosts", admin, config).body


def test_viewer_navigation_excludes_privileged_destinations(tmp_path: Path) -> None:
    config = _config(tmp_path)
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    response = _dispatch("action=hosts", viewer, config)
    assert b">Hosts</a>" in response.body
    assert b">Installers</a>" in response.body
    assert b">Inventory preview</a>" not in response.body
    assert b">Settings</a>" not in response.body
    assert b">Audit Log</a>" not in response.body


def test_settings_shows_effective_values_and_limits_sensitive_details(tmp_path: Path) -> None:
    conf = tmp_path / "site.conf"
    conf.write_text(
        "LIST_PAGE_SIZE=50\nMAX_TEMPLATE_BYTES=bad\nDHCP_VALIDATOR_FILE=/test/dhcpd\n"
        "AUTH_FORM_ACTION=/internal-<login>\nHOSTS_FILE=/test/hosts.yaml\n",
        encoding="utf-8",
    )
    overrides = set()
    config, _ = load_config(str(conf), overridden=overrides)

    def request(role, method="GET"):
        identity = Identity("test", "Test", frozenset({role}), ROLE_CAPABILITIES[role])
        return dispatch({"QUERY_STRING": "action=settings", "REMOTE_USER": "test", "REQUEST_METHOD": method},
                        config=config, identity_resolver=lambda username, active: identity,
                        config_overrides=frozenset(overrides))

    admin = request("application_admin")
    assert admin.status == "200 OK"
    assert b"LIST_PAGE_SIZE</code></th><td><code>50</code></td><td>Site configuration</td>" in admin.body
    assert b"MAX_TEMPLATE_BYTES</code></th><td><code>1048576</code></td><td>Default</td>" in admin.body
    assert b"/test/dhcpd" in admin.body and b"/internal-&lt;login&gt;" in admin.body
    for role in ("application_auditor", "provisioning_admin"):
        response = request(role)
        assert b"/test/hosts.yaml" in response.body
        assert b"/test/dhcpd" not in response.body and b"/internal-" not in response.body
    user = request("provisioning_user")
    assert b"LIST_PAGE_SIZE" in user.body and b"HOSTS_FILE" not in user.body
    assert request("provisioning_viewer").status == "403 Forbidden"
    assert request("application_admin", "POST").status == "405 Method Not Allowed"


def test_settings_edit_only_updates_allowlisted_values(tmp_path: Path) -> None:
    site = tmp_path / "active.conf"
    original = b"# Site settings\nLIST_PAGE_SIZE = 25 # keep this\nUNRECOGNIZED=keep\nENABLE_BOOT_PUBLISH=true\n"
    site.write_bytes(original)
    site.chmod(0o640)
    audit = tmp_path / "audit.log"
    audit.touch()
    backups = tmp_path / "backups"
    backups.mkdir()
    config = replace(_config(tmp_path), audit_log_file=str(audit), lock_dir=str(tmp_path), backup_dir=str(backups))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["application_admin"])

    def request(action, method="GET", data=None, identity=admin):
        return dispatch(
            {"QUERY_STRING": f"action={action}", "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            urlencode(data or {}).encode(), config, lambda username, active: identity, site_config_path=str(site),
        )

    auditor = replace(admin, capabilities=ROLE_CAPABILITIES["application_auditor"])
    assert request("settings_edit", identity=auditor).status == "403 Forbidden"
    assert request("settings_update").status == "405 Method Not Allowed"
    assert b"Edit settings</a>" in request("settings").body
    edit = request("settings_edit")
    assert b'name="LIST_PAGE_SIZE" value="25"' in edit.body
    assert b'name="MAX_BACKUPS" value="10"' in edit.body
    assert b"ENABLE_BOOT_PUBLISH" not in edit.body
    fields = {
        name: re.search(fr'name="{name}" value="([0-9a-f]+)"'.encode(), edit.body)[1].decode()
        for name in ("revision", "csrf")
    }
    fields.update({"LIST_PAGE_SIZE": "30", "MAX_DESCRIPTION_CHARS": "65536",
                   "MAX_TEMPLATE_BYTES": "1048576", "MAX_BACKUPS": "3", "PUBLISH_VERBOSE": "true"})
    assert request("settings_update", "POST", {**fields, "ENABLE_BOOT_PUBLISH": "false"}).status.startswith("400")
    assert request("settings_update", "POST", {**fields, "LIST_PAGE_SIZE": "0"}).status.startswith("400")
    assert request("settings_update", "POST", {**fields, "MAX_BACKUPS": "0"}).status.startswith("400")
    assert request("settings_update", "POST", {**fields, "csrf": "0" * 64}).status.startswith("403")
    assert site.read_bytes() == original and not audit.read_bytes()
    saved = request("settings_update", "POST", fields)
    assert ("Location", "?action=settings&result=saved") in saved.headers
    assert site.read_bytes() == original.replace(b"= 25", b"= 30") + b"MAX_BACKUPS=3\nPUBLISH_VERBOSE=true\n"
    active, _ = load_config(str(site))
    assert active.list_page_size == 30 and active.publish_verbose and active.enable_boot_publish
    assert active.max_backups == 3
    assert site.stat().st_mode & 0o777 == 0o640
    backup, = backups.glob("settings-*")
    assert (backup / "previous.conf").read_bytes() == original
    assert audit.read_bytes().count(b'"action": "settings_update"') == 2
    assert request("settings_update", "POST", fields).status.startswith("409")


def test_audit_log_filters_and_paginates_safe_fields(tmp_path: Path) -> None:
    log = tmp_path / "audit.log"
    events = [
        {"timestamp": "2026-11-30T15:30:00Z", "actor": "admin", "action": "snapshot_apply",
         "target_ids": ["snapshot-host"], "outcome": "rolled_back", "summary": "secret details"},
        {"timestamp": "2026-11-28T12:00:00+00:00", "actor": "old-admin", "action": "host_update",
         "target_ids": ["host-a"], "outcome": "saved", "summary": "ignored"},
        {"timestamp": "2026-11-30T15:30:00Z", "actor": "<editor>", "action": "role_update",
         "target_ids": ["role-a"], "outcome": "saved", "summary": "ignored"},
    ]
    original = ("\n".join(json.dumps(event) for event in events) + "\ninvalid log data\n").encode()
    log.write_bytes(original)
    config = replace(_config(tmp_path), audit_log_file=str(log), list_page_size=1)
    Path(config.roles_file).write_text(
        'schema_version: 1\nrecords: [{id: role-a, name: "Base <Team>"}]\n', encoding="utf-8"
    )
    auditor = Identity("auditor", "Auditor", frozenset(), ROLE_CAPABILITIES["application_auditor"])
    denied = replace(auditor, capabilities=ROLE_CAPABILITIES["provisioning_admin"])
    assert _dispatch("action=audit", denied, config).status == "403 Forbidden"
    result = _dispatch("action=audit", auditor, config)
    assert result.status == "200 OK"
    assert result.body.count(b'<select name="page" aria-label="Page"') == 2
    assert result.body.count(b'<option value="1" selected>1</option>') == 2
    assert result.body.count(b'<option value="3">3</option></select> of 3') == 2
    assert b"&lt;editor&gt;" in result.body
    assert b"Ansible role Base &lt;Team&gt; (role-a)" in result.body
    assert b"Showing 1 to 1 of 1 matches." in _dispatch("action=audit&resource=base", auditor, config).body
    assert b"<td><editor></td>" not in result.body and b"invalid log data" not in result.body
    assert b"1 unreadable or unsupported log entries" in result.body
    assert b'<div class="list-summary"><span>Showing 1 to 1 of 3 matches.</span><form class="pagination"' in result.body
    assert b'</form></div><table>' in result.body
    page_two = _dispatch("action=audit&page=2", auditor, config)
    assert b"Showing 2 to 2 of 3 matches." in page_two.body
    assert b"snapshot-host" in page_two.body and b"secret details" not in page_two.body
    assert page_two.body.count(b'<option value="2" selected>2</option>') == 2
    assert b"Host host-a" in _dispatch("action=audit&page=3", auditor, config).body
    filtered = _dispatch(
        "action=audit&from=2026-11-30&actor=admin&resource=snapshot-host&event=snapshot_apply&outcome=any_failure",
        auditor, config,
    )
    assert b"Showing 1 to 1 of 1 matches." in filtered.body and b"Rolled back" in filtered.body
    assert filtered.body.count(b'<input type="hidden" name="resource" value="snapshot-host">') == 2
    assert _dispatch("action=audit&from=2026-12-01&to=2026-11-30", auditor, config).status.startswith("400")
    assert log.read_bytes() == original


def test_apache_authentication_events_are_visible_only_to_auditors(tmp_path):
    audit = tmp_path / "audit.log"
    audit.touch()
    auth = tmp_path / "auth-audit.log"
    auth.write_bytes(
        b"logon_result 1796904000 302 alice@example.test\n"
        b"logoff 1796904060 307 alice@example.test\n"
        b"logon_denied 1796904001 302 rejected-user\n"
        b"logon 1796904002 302 ambiguous-old-user\n"
        b"logon 1796904002 200 error-page-user\n"
        b"logoff 1796904061 307 -\n"
    )
    config = replace(_config(tmp_path), audit_log_file=str(audit), auth_audit_log_file=str(auth))
    auditor = Identity("auditor", "Auditor", frozenset(), ROLE_CAPABILITIES["application_auditor"])
    viewer = replace(auditor, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])
    assert _dispatch("action=audit", viewer, config).status == "403 Forbidden"
    page = _dispatch("action=audit", auditor, config).body
    assert b"Showing 1 to 3 of 3 matches." in page
    assert b"Account alice@example.test" in page
    assert page.index(b"<td>logoff</td>") < page.index(b"<td>logon</td>")
    assert b"Attempted account rejected-user" in page
    assert b"Sign-in denied" in page
    assert b"error-page-user" not in page and b"ambiguous-old-user" not in page
    denied = _dispatch("action=audit&event=logon_denied&outcome=denied", auditor, config).body
    assert b"Showing 1 to 1 of 1 matches." in denied and b"<td>Denied</td>" in denied
    assert b"Showing 1 to 1 of 1 matches." in _dispatch("action=audit&event=logon", auditor, config).body
    auth.unlink()
    assert b"The authentication audit log could not be read." in _dispatch("action=audit", auditor, config).body


def test_audit_collapses_only_equivalent_prepared_and_saved_records(tmp_path):
    config = _config(tmp_path)
    base = {"timestamp": "2026-11-30T15:30:00Z", "actor": "admin", "action": "host_update",
            "target_ids": ["h"], "summary": "Host update"}
    events = [
        {**base, "event_id": "routine", "outcome": "prepared"},
        {**base, "event_id": "failed", "outcome": "prepared"},
        {**base, "event_id": "distinct", "outcome": "prepared"},
        {**base, "event_id": "routine", "outcome": "saved"},
        {**base, "event_id": "failed", "outcome": "rolled_back"},
        {**base, "event_id": "distinct", "outcome": "saved", "summary": "Additional information"},
    ]
    log = tmp_path / "audit.jsonl"
    original = "".join(json.dumps(item) + "\n" for item in events).encode()
    log.write_bytes(original)
    config = replace(config, audit_log_file=str(log))
    auditor = Identity("auditor", "Auditor", frozenset(), ROLE_CAPABILITIES["application_auditor"])
    all_events = _dispatch("action=audit", auditor, config).body
    assert b"Showing 1 to 5 of 5 matches." in all_events
    assert all_events.count(b"<td>Prepared</td>") == 2
    assert b"<td>Rolled back</td>" in all_events
    prepared = _dispatch("action=audit&outcome=prepared", auditor, config).body
    assert b"Showing 1 to 2 of 2 matches." in prepared
    assert log.read_bytes() == original


def test_installer_editor_validates_audits_and_preserves_identity(tmp_path: Path) -> None:
    tftp = tmp_path / "tftp"
    tftp.mkdir()
    for name in ("vmlinuz", "initrd.img", "boot.efi"):
        (tftp / name).touch()
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(_config(tmp_path), tftp_root=str(tftp), lock_dir=str(tmp_path), audit_log_file=str(audit))
    catalog = Path(config.installers_file)
    original = catalog.read_bytes()
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])

    def request(action, method="GET", record_id="", data=None, identity=admin, active=config):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "id": record_id}), "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            urlencode(data or {}).encode(), active, lambda username, current: identity,
        )

    def confirmation(response):
        assert response.status == "200 OK"
        return {
            field: re.search(fr'name="{field}" value="([0-9a-f]+)"'.encode(), response.body)[1].decode()
            for field in ("revision", "csrf")
        }

    assert (
        b'</table><div class="list-summary"><a href="?action=installer_create">Add installer</a>'
        b'<form class="pagination"'
    ) in request("installers").body
    assert b"Add installer" not in request("installers", identity=viewer).body
    assert request("installer_create", identity=viewer).status.startswith("403")
    create = request("installer_create")
    record_id = re.search(rb'action=installer_create_submit&amp;id=([0-9a-f-]+)', create.body)[1].decode()
    fields = {
        **confirmation(create), "name": "Network installer", "description": "", "os_family": "Rocky",
        "os_version": "9", "source_type": "network", "source_path": "https://example.test/os/",
        "iso_path": "", "kernel_path": "vmlinuz", "initrd_path": "initrd.img", "efi_path": "boot.efi",
        "kickstart_path": "", "stage2_path": "", "enabled": "true",
    }
    assert request("installer_create_submit", record_id=record_id).status.startswith("405")
    assert request("installer_create_submit", "POST", record_id, {**fields, "csrf": "0" * 64}).status.startswith("403")
    missing_audit = replace(config, audit_log_file=str(tmp_path / "missing.log"))
    quiet = request("installer_create_submit", "POST", record_id, fields, active=missing_audit)
    verbose = request("installer_create_submit", "POST", record_id, fields, active=replace(missing_audit, publish_verbose=True))
    assert quiet.status == verbose.status == "500 Internal Server Error"
    assert b"File operation diagnostics" not in quiet.body
    assert b"File operation diagnostics" in verbose.body and b"Open the audit log" in verbose.body
    assert b"No such file or directory" in verbose.body
    invalid = request("installer_create_submit", "POST", record_id, {**fields, "kernel_path": "/vmlinuz"})
    assert invalid.status.startswith("400") and b"kernel path must be relative" in invalid.body
    assert catalog.read_bytes() == original and not audit.read_bytes()
    created = request("installer_create_submit", "POST", record_id, fields)
    assert ("Location", f"?action=installer_view&id={record_id}") in created.headers
    first, = load_catalog(str(catalog))
    assert first["id"] == record_id and first["created_by"] == "admin"
    assert first["boot_modes"] == ["uefi"] and first["architecture"] == "x86_64"
    assert b"Edit installer" in request("installer_view", record_id=record_id).body
    edit = request("installer_edit", record_id=record_id)
    assert b'value="Network installer"' in edit.body
    edit_fields = {**fields, **confirmation(edit), "name": "Renamed installer"}
    assert request("installer_update", "POST", record_id, edit_fields).status.startswith("303")
    updated, = load_catalog(str(catalog))
    assert updated["name"] == "Renamed installer"
    assert updated["id"] == first["id"] and updated["created_at"] == first["created_at"]
    assert request("installer_update", "POST", record_id, edit_fields).status.startswith("409")
    assert audit.read_bytes().count(b'"capability": "catalogs_write"') == 4
    hosts = Path(config.hosts_file)
    hosts.write_text(
        f"schema_version: 1\nrecords: [{{id: h, hostname: build.example, installer_id: {record_id}, provisioning_state: ready}}]\n",
        encoding="utf-8",
    )
    edit = request("installer_edit", record_id=record_id)
    assert b"build.example" in edit.body and b"before disabling it" in edit.body
    disable = {**edit_fields, **confirmation(edit), "enabled": "false"}
    blocked = request("installer_update", "POST", record_id, disable)
    assert blocked.status.startswith("400") and b"Reassign the installer on Ready or Staged hosts" in blocked.body
    assert load_catalog(str(catalog))[0]["enabled"] is True
    assert audit.read_bytes().count(b'"capability": "catalogs_write"') == 4
    hosts.write_text(hosts.read_text(encoding="utf-8").replace("ready", "unconfigured"), encoding="utf-8")
    assert request("installer_update", "POST", record_id, disable).status.startswith("303")
    assert load_catalog(str(catalog))[0]["enabled"] is False
    disabled = request("installer_edit", record_id=record_id)
    assert b'<option value="false" selected>No</option>' in disabled.body
    assert request("installer_update", "POST", record_id, {**edit_fields, **confirmation(disabled)}).status.startswith("303")
    assert load_catalog(str(catalog))[0]["enabled"] is True


def test_role_editor_checks_path_and_dependents(tmp_path: Path) -> None:
    root = tmp_path / "ansible"
    role_path = root / "base"
    role_path.mkdir(parents=True)
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(_config(tmp_path), ansible_root=str(root), lock_dir=str(tmp_path), audit_log_file=str(audit))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])
    target = Path(config.roles_file)

    def request(action, method="GET", record_id="", data=None, identity=admin):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "id": record_id}), "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            urlencode(data or {}).encode(), config, lambda username, current: identity,
        )

    def confirmation(response):
        assert response.status == "200 OK"
        return {
            field: re.search(fr'name="{field}" value="([0-9a-f]+)"'.encode(), response.body)[1].decode()
            for field in ("revision", "csrf")
        }

    assert b'</table><div class="list-summary"><a href="?action=role_create">Add role</a>' in request("roles").body
    assert request("role_create", identity=viewer).status.startswith("403")
    create = request("role_create")
    record_id = re.search(rb'action=role_create_submit&amp;id=([0-9a-f-]+)', create.body)[1].decode()
    fields = {
        **confirmation(create), "name": "Base", "description": "", "role_path": str(role_path), "enabled": "true",
    }
    before = target.read_bytes()
    invalid = request("role_create_submit", "POST", record_id, {**fields, "role_path": str(tmp_path)})
    assert invalid.status.startswith("400") and b"outside the approved Ansible root" in invalid.body
    assert target.read_bytes() == before and not audit.read_bytes()
    created = request("role_create_submit", "POST", record_id, fields)
    assert ("Location", f"?action=role_view&id={record_id}") in created.headers
    assert b"Edit role" in request("role_view", record_id=record_id).body
    Path(config.templates_file).write_text(
        f"schema_version: 1\nrecords: [{{id: ks, name: Setup, template_type: kickstart, role_ids: [{record_id}]}}]\n",
        encoding="utf-8",
    )
    hosts = Path(config.hosts_file)
    hosts.write_text(
        "schema_version: 1\nrecords: [{id: h, hostname: build.example, kickstart_template_id: ks, provisioning_state: staged}]\n",
        encoding="utf-8",
    )
    edit = request("role_edit", record_id=record_id)
    assert b"Setup" in edit.body and b"selected templates before disabling" in edit.body
    changes = {**fields, **confirmation(edit), "enabled": "false", "name": "Renamed"}
    blocked = request("role_update", "POST", record_id, changes)
    assert blocked.status.startswith("400") and b"selected templates before disabling" in blocked.body
    assert load_catalog(str(target))[0]["enabled"] is True
    hosts.write_text(hosts.read_text(encoding="utf-8").replace("staged", "unconfigured"), encoding="utf-8")
    assert request("role_update", "POST", record_id, changes).status.startswith("303")
    updated, = load_catalog(str(target))
    assert updated["id"] == record_id and updated["enabled"] is False and updated["name"] == "Renamed"
    assert audit.read_bytes().count(b'"capability": "catalogs_write"') == 4




@pytest.mark.parametrize("kind", ["installer", "role", "template"])
def test_catalog_retirement_checks_current_and_published_references(tmp_path: Path, kind: str) -> None:
    boot_root = tmp_path / "efi"
    boot_root.mkdir()
    generated = tmp_path / "generated"
    generated.mkdir()
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(_config(tmp_path), lock_dir=str(tmp_path), tftp_root=str(boot_root),
                     generated_output_dir=str(generated), audit_log_file=str(audit))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])
    catalog = kind + "s"
    path = Path(getattr(config, provmanager.CATALOG_ACTIONS[catalog][1]))
    hosts = Path(config.hosts_file)
    templates = Path(config.templates_file)

    def write(path, records):
        path.write_text(provmanager.yaml.safe_dump({"schema_version": 1, "records": records}), encoding="utf-8")

    def request(action, method="GET", data=None, actor=admin):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "id": "resource"}), "REMOTE_USER": actor.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            urlencode(data or {}).encode(), config, lambda username, active: actor,
        )

    def confirmation(response):
        assert response.status == "200 OK"
        return {key: re.search(fr'name="{key}" value="([0-9a-f]+)"'.encode(), response.body)[1].decode()
                for key in ("revision", "csrf")}

    write(path, [{"id": "resource", "name": "Resource", "enabled": True}])
    detail = request(f"{kind}_view").body
    assert re.search(fr'>Retire {kind}</a> · <a href="[^"]+">Validate {kind}</a></p>'.encode(), detail)
    viewer_detail = request(f"{kind}_view", actor=viewer).body
    assert f">Retire {kind}</a>".encode() not in viewer_detail
    assert f">Validate {kind}</a>".encode() in viewer_detail
    assert request(f"{kind}_retire", actor=viewer).status == "403 Forbidden"
    retire = confirmation(request(f"{kind}_retire"))
    assert request(f"{kind}_retire", "POST", {**retire, "csrf": "0" * 64}).status == "403 Forbidden"

    host = {"id": "h", "hostname": "build.example", "enabled": False, "provisioning_state": "unconfigured"}
    host_ref = {"installer": {"installer_id": "resource"}, "role": {"role_ids": ["resource"]},
                "template": {"kickstart_template_id": "resource"}}[kind]
    write(hosts, [{**host, **host_ref}])
    blocked = request(f"{kind}_retire", "POST", retire)
    assert blocked.status == "409 Conflict" and b"Host build.example references" in blocked.body

    write(hosts, [host])
    if kind != "template":
        write(templates, [{"id": "dependent", "name": "Deployment template", "enabled": False, **host_ref}])
        blocked = request(f"{kind}_retire", "POST", retire)
        assert blocked.status == "409 Conflict" and b"Template Deployment template references" in blocked.body
        write(templates, [])

    target = boot_root / "published.cfg"
    target.write_bytes(b"active")
    references = {"installers": [], "roles": [], "templates": []}
    references[catalog].append("resource")
    provmanager._record_publication(config, "boot", "h", admin.username, str(target), None, b"active", references)
    blocked = request(f"{kind}_retire", "POST", retire)
    assert blocked.status == "409 Conflict" and b"published UEFI boot configuration for build.example" in blocked.body
    detail = request(f"{kind}_view").body
    assert b"No records reference this item." in detail
    assert b"<h2>Published references</h2>" in detail
    assert b"published UEFI boot configuration for build.example references this record." in detail
    publication = Path(provmanager._publication_path(config, "boot", "h"))
    old_record = json.loads(publication.read_bytes())
    del old_record["references"]
    publication.write_text(json.dumps(old_record), encoding="utf-8")
    unknown = request(f"{kind}_retire", "POST", retire)
    assert unknown.status == "409 Conflict" and b"has unverified references" in unknown.body
    assert not audit.read_bytes()
    target.unlink()

    retired = request(f"{kind}_retire", "POST", retire)
    assert retired.status == "303 See Other"
    record, = load_catalog(str(path))
    assert record["retired"] is True and record["enabled"] is False
    assert re.search(fr'>Restore {kind}</a> · <a href="[^"]+">Validate {kind}</a></p>'.encode(),
                     request(f"{kind}_view").body)
    assert request(f"{kind}_edit").status == "409 Conflict"
    assert request(f"{kind}_retire", "POST", retire).status == "409 Conflict"

    restore = confirmation(request(f"{kind}_restore"))
    assert request(f"{kind}_restore", "POST", restore, viewer).status == "403 Forbidden"
    assert request(f"{kind}_restore", "POST", restore).status == "303 See Other"
    record, = load_catalog(str(path))
    assert "retired" not in record and record["enabled"] is False
    assert [json.loads(line)["action"] for line in audit.read_bytes().splitlines()] == [
        f"{kind}_retire", f"{kind}_retire", f"{kind}_restore", f"{kind}_restore",
    ]


def test_template_editor_saves_declarations_and_ordered_roles(tmp_path: Path) -> None:
    kickstart = tmp_path / "kickstart"
    kickstart.mkdir()
    ansible = tmp_path / "ansible"
    ansible.mkdir()
    backups = tmp_path / "backups"
    backups.mkdir()
    source = tmp_path / "template-sources" / "source.ks"
    source.parent.mkdir()
    source.write_text("# {{ site }}\n", encoding="utf-8")
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(_config(tmp_path), kickstart_root=str(kickstart), ansible_root=str(ansible),
                     lock_dir=str(tmp_path / "locks"), audit_log_file=str(audit), backup_dir=str(backups))
    Path(config.lock_dir).mkdir()
    roles = Path(config.roles_file)
    roles.write_text(
        f"schema_version: 1\nrecords: [{{id: base, name: Base, role_path: '{ansible}'}}, "
        f"{{id: updates, name: Updates, role_path: '{ansible}'}}]\n", encoding="utf-8",
    )
    target = Path(config.templates_file)
    original = target.read_bytes()
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])

    def request(action, method="GET", record_id="", data=None):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "id": record_id}), "REMOTE_USER": admin.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            urlencode(data or {}, doseq=True).encode(), config, lambda username, active: admin,
        )

    assert b'</table><div class="list-summary"><a href="?action=template_create">Add template</a>' in request("templates").body
    create = request("template_create")
    record_id = re.search(rb'action=template_create_submit&amp;id=([0-9a-f-]+)', create.body)[1].decode()
    fields = {
        field: re.search(fr'name="{field}" value="([0-9a-f]+)"'.encode(), create.body)[1].decode()
        for field in ("revision", "csrf")
    }
    fields.update({
        "name": "Setup", "description": "", "template_type": "kickstart", "content_path": str(source),
        "installer_id": "", "enabled": "true", "optional_variables": "count\nflag\nlabel", "required_variables": "site",
        "variable_defaults": 'count=0\nflag=false\nlabel=test=lab', "role_ids": ["updates", "base"],
    })
    rejected = request("template_create_submit", "POST", record_id, {**fields, "optional_variables": "site\ncount"})
    assert rejected.status.startswith("400") and b"Variables cannot be both optional and required: site." in rejected.body
    assert target.read_bytes() == original and not audit.read_bytes()
    duplicate = request("template_create_submit", "POST", record_id, {**fields, "variable_defaults": "count=0\ncount=1"})
    assert duplicate.status.startswith("400") and b"Duplicate variable on line 2." in duplicate.body
    result = request("template_create_submit", "POST", record_id, fields)
    assert ("Location", f"?action=template_view&id={record_id}") in result.headers
    template, = load_catalog(str(target))
    assert template["role_ids"] == ["updates", "base"]
    assert template["required_variables"] == ["site"] and template["variable_defaults"] == {"count": 0, "flag": False, "label": "test=lab"}
    edit = request("template_edit", record_id=record_id)
    assert b"count=0\nflag=false\nlabel=&quot;test=lab&quot;" in edit.body
    assert edit.body.index(b'value="updates" checked') < edit.body.index(b'value="base" checked')
    assert source.read_text(encoding="utf-8") == "# {{ site }}\n"
    assert audit.read_bytes().count(b'"capability": "catalogs_write"') == 2
    catalog_before_source_edit = target.read_bytes()
    source_form = request("template_source_edit", record_id=record_id)
    assert source_form.status == "200 OK" and b"name=\"source\"" in source_form.body
    source_fields = {
        field: re.search(fr'name="{field}" value="([0-9a-f]+)"'.encode(), source_form.body)[1].decode()
        for field in ("revision", "csrf")
    }
    rejected = request("template_source_update", "POST", record_id, {**source_fields, "source": "{{ unknown }}"})
    assert rejected.status.startswith("400") and b"source line 1" in rejected.body
    assert source.read_text(encoding="utf-8") == "# {{ site }}\n" and not list(backups.iterdir())
    edited = {**source_fields, "source": "# <tag> {{ site }}\n"}
    saved = request("template_source_update", "POST", record_id, edited)
    assert ("Location", f"?action=template_view&id={record_id}&result=source_saved") in saved.headers
    assert source.read_text(encoding="utf-8") == edited["source"]
    assert target.read_bytes() == catalog_before_source_edit
    assert b"&lt;tag&gt; {{ site }}" in request("template_source_edit", record_id=record_id).body
    assert request("template_source_update", "POST", record_id, edited).status.startswith("409")
    backup, = backups.iterdir()
    assert (backup / "previous.cfg").read_bytes() == b"# {{ site }}\n"
    assert b'"template_id"' in (backup / "manifest.json").read_bytes()


def test_operations_dashboard_reports_readiness_and_respects_permissions(tmp_path: Path, monkeypatch) -> None:
    config = _config(tmp_path)
    hosts = [
        {"id": "a", "provisioning_state": "ready"},
        {"id": "b", "provisioning_state": "staged"},
        {"id": "c", "provisioning_state": "ready", "enabled": False},
        {"id": "d", "provisioning_state": "staged"},
        {"id": "e", "provisioning_state": "retired", "enabled": False},
        {"id": "f", "provisioning_state": "failed"},
    ]
    findings = [
        Finding("error", "d", message, catalog="hosts", record_id="d")
        for message in ("Invalid address", "Missing installer")
    ]
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda config: ({"hosts": hosts}, findings))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    user = Identity("user", "User", frozenset(), ROLE_CAPABILITIES["provisioning_user"])
    viewer = Identity("viewer", "Viewer", frozenset(), ROLE_CAPABILITIES["provisioning_viewer"])
    response = _dispatch("action=operations", admin, config)
    assert response.status == "200 OK"
    readiness = response.body.split(b'<table aria-label="Host readiness">')[1].split(b"</table>")[0]
    assert re.findall(rb'<th scope="col">([^<]+)</th>', readiness) == [
        b"Total hosts", b"Unconfigured", b"Ready", b"Disabled", b"Retired", b"Has errors",
    ]
    assert re.findall(rb"<td>([^<]+)</td>", readiness) == [b"6", b"0", b"2", b"1", b"1", b"1"]
    assert b"Outside the current provisioning workflow: Failed (1)." in response.body
    assert b'action=validate&amp;catalog=hosts">Has errors</a>' in response.body
    assert b'action=validate&amp;catalog=templates">Valid</a>' in response.body
    validation = _dispatch("action=validate&catalog=hosts", admin, config)
    assert validation.status == "200 OK" and b"Invalid address" in validation.body
    user_page = _dispatch("action=operations", user, config)
    assert user_page.status == "200 OK" and b"DHCP reservations" in user_page.body
    assert b'id="snapshot-activity"' not in user_page.body
    assert _dispatch("action=operations", viewer, config).status == "403 Forbidden"
    post = dispatch({"QUERY_STRING": "action=operations", "REMOTE_USER": admin.username, "REQUEST_METHOD": "POST"},
                    config=config, identity_resolver=lambda username, active: admin)
    assert post.status == "405 Method Not Allowed"
    findings.append(Finding("error", "Hosts", "Invalid YAML"))
    unavailable = _dispatch("action=operations", admin, config).body
    assert b"Host readiness is unavailable" in unavailable and b"Total hosts" not in unavailable


def test_operations_alerts_when_dhcp_include_is_newer_than_running_service(tmp_path, monkeypatch):
    include = tmp_path / "reservations.conf"
    include.write_text("# published")
    now = 1796904000
    provmanager.os.utime(include, ns=((now + 1) * 10**9,) * 2)
    config = replace(_config(tmp_path), dhcp_hosts_file=str(include), dhcp_systemctl_file="/test/systemctl")
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    started = provmanager.datetime.fromtimestamp(now, provmanager.timezone.utc)
    output = (f"LoadState=loaded\nActiveState=active\nMainPID=123\n"
              f"ExecMainStartTimestamp={started:%a %Y-%m-%d %H:%M:%S}.000000 UTC\n")
    commands = []

    def show(command, **kwargs):
        commands.append(command)
        assert kwargs["timeout"] == 2
        return provmanager.subprocess.CompletedProcess(command, 0, stdout=output)

    monkeypatch.setattr(provmanager.subprocess, "run", show)
    page = _dispatch("action=operations", admin, config).body
    attention = page.split(b'id="needs-attention"', 1)[1].split(b"</table>", 1)[0]
    assert b'href="#dhcp-service-status">DHCP restart needed</a>' in attention
    assert b"Restart DHCP manually." in page
    assert commands == [[
        "/test/systemctl", "--system", "--no-pager", "--timestamp=us+utc", "show",
        "--property=LoadState,ActiveState,MainPID,ExecMainStartTimestamp", "--", "dhcpd.service",
    ]]
    provmanager.os.utime(include, ns=(now * 10**9,) * 2)
    assert b"DHCP restart needed" not in _dispatch("action=operations", admin, config).body
    output = output.replace("ActiveState=active", "ActiveState=inactive")
    stopped = _dispatch("action=operations", admin, config).body
    assert b"The DHCP service is not running." in stopped and b"DHCP restart needed" not in stopped
    count = len(commands)
    _dispatch("action=operations", admin, replace(config, dhcp_systemctl_file=""))
    assert len(commands) == count
    assert include.read_text() == "# published"


def test_dhcp_preview_uses_provisioning_nic_and_leaves_target_untouched(tmp_path: Path, monkeypatch) -> None:
    target = tmp_path / "dhcpd.conf"
    target.write_text("# deployed\n", encoding="utf-8")
    reservations = tmp_path / "reservations.conf"
    config = replace(_config(tmp_path), dhcp_config_file=str(target), dhcp_hosts_file=str(reservations))
    host = {
        "id": "host", "hostname": "host.example", "provisioning_state": "ready",
        "provisioning_interface": "eno2", "interfaces": {
            "eno1": {"mac_address": "02:00:00:00:00:01", "ipv4_address": "198.51.100.10"},
            "eno2": {"mac_address": "02:00:00:00:00:02", "ipv4_address": "192.0.2.10"},
        },
    }
    legacy = {"id": "legacy", "hostname": "legacy.example", "provisioning_state": "staged"}
    records = [host, legacy]
    findings = []
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda config: ({"hosts": records}, findings))
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "preview"}))
    response = _dispatch("action=dhcp_preview", viewer, config)
    assert response.status == "200 OK"
    assert b"host host.example {\n    hardware ethernet 02:00:00:00:00:02;\n    fixed-address 192.0.2.10;\n}" in response.body
    assert b"198.51.100.10" not in response.body
    assert b"1 included, 1 excluded" in response.body
    inclusion = response.body.split(b"<h2>Included hosts</h2>", 1)[1].split(b"<h2>Excluded hosts</h2>", 1)[0]
    assert b'href="?action=host_view&amp;id=host">host.example</a>' in inclusion
    assert b"eno2, 02:00:00:00:00:02, 192.0.2.10" in inclusion
    assert b"legacy.example" not in inclusion
    assert b"The provisioning interface needs an IPV4 address and a MAC address" in response.body
    assert target.read_text(encoding="utf-8") == "# deployed\n"
    assert not reservations.exists()
    assert f'include &quot;{reservations}&quot;;'.encode() in response.body
    same_target = replace(config, dhcp_hosts_file=str(target))
    assert b"must be a separate, absolute reservations file" in _dispatch("action=dhcp_preview", viewer, same_target).body
    assert b">DHCP preview</a>" in _dispatch("action=hosts", viewer, config).body
    assert _dispatch("action=dhcp_preview", replace(viewer, capabilities=frozenset({"preview"})), config).status.startswith("403")
    records.append({**host, "id": "other", "hostname": "HOST.EXAMPLE."})
    findings.append(Finding("error", "Other", "Duplicate", catalog="hosts", record_id="other"))
    conflicting = _dispatch("action=dhcp_preview", viewer, config).body
    assert b"0 included, 3 excluded" in conflicting
    assert b"No hosts included." in conflicting
    assert conflicting.count(b"Conflicting reservation values: hostname, MAC address, IPV4 address") == 2
    assert b'href="?action=validate&amp;host_id=other&amp;severity=error">View validation errors</a>' in conflicting
    assert conflicting.count(b">View validation errors</a>") == 1
    assert b"fixed-address 192.0.2.10" not in conflicting


def test_direct_dhcp_apply_requires_fresh_confirmation_and_backs_up_include(tmp_path: Path, monkeypatch) -> None:
    main = tmp_path / "dhcpd.conf"
    include = tmp_path / "reservations.conf"
    audit = tmp_path / "audit.log"
    main.write_text(f'include "{include}";\n', encoding="utf-8")
    original_main = main.read_bytes()
    include.write_bytes(b"# original\n")
    include.chmod(0o640)
    audit.touch()
    config = replace(_config(tmp_path), dhcp_config_file=str(main), dhcp_hosts_file=str(include),
                     dhcp_validator_file=str(tmp_path / "dhcpd"), audit_log_file=str(audit),
                     lock_dir=str(tmp_path), enable_dhcp_apply=True)
    interface = {"mac_address": "02:00:00:00:00:01", "ipv4_address": "192.0.2.10"}
    host = {"id": "host", "hostname": "example.test", "provisioning_state": "ready",
            "provisioning_interface": "eno1", "interfaces": {"eno1": interface}}
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda active: ({"hosts": [host]}, []))
    reject_candidate = True
    validations = []

    def validate(argv, **options):
        executable, test_flag, config_flag, shadow_file = argv
        assert [executable, test_flag, config_flag] == [config.dhcp_validator_file, "-t", "-cf"]
        assert options["timeout"] == 10 and options["cwd"] == str(tmp_path)
        assert options["env"] == {"LC_ALL": "C"}
        shadow = Path(shadow_file).read_bytes()
        candidate_file = Path(re.fullmatch(rb'include "([^"]+)";\n', shadow)[1].decode())
        assert candidate_file != include and Path(shadow_file) != main
        validations.append(candidate_file.read_bytes())
        if reject_candidate:
            options["stdout"].write(f"{candidate_file} line 2: bad syntax\nprivate configuration excerpt <example>\n".encode())
            options["stdout"].write(b"x" * 8192)
        return SimpleNamespace(returncode=1 if reject_candidate else 0)

    monkeypatch.setattr("provmanager.subprocess.run", validate)
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])

    def request(action, method="GET", body=b"", identity=admin, active_config=config):
        return dispatch({"QUERY_STRING": f"action={action}", "REMOTE_USER": identity.username,
                         "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
                         "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
                        body, active_config, lambda username, active: identity)

    def confirmation():
        response = request("apply")
        assert response.status == "200 OK"
        return urlencode({
            field: re.search(fr'name="{field}" value="([0-9a-f]+)"'.encode(), response.body)[1].decode()
            for field in ("revision", "csrf")
        }).encode()

    assert request("apply_submit", identity=viewer).status.startswith("403")
    assert request("apply_submit").status.startswith("405")
    assert b"<strong>Update required</strong>" in request("operations").body
    stale = confirmation()
    assert include.read_bytes() == b"# original\n"
    interface["ipv4_address"] = "192.0.2.11"
    assert request("apply_submit", "POST", stale).status.startswith("409")
    stale = confirmation()
    include.write_bytes(b"# changed externally\n")
    assert request("apply_submit", "POST", stale).status.startswith("409")
    assert not list(tmp_path.glob("dhcp-reservations-*.bak")) and not audit.read_bytes()
    assert not validations
    blocked = request("apply_submit", "POST", confirmation())
    assert blocked.status == "400 Bad Request"
    assert b"proposed reservations line 2" in blocked.body and b"private configuration excerpt" not in blocked.body
    assert not list(tmp_path.glob("dhcp-validation-*"))
    verbose = request("apply_submit", "POST", confirmation(), active_config=replace(config, publish_verbose=True))
    assert verbose.status == "400 Bad Request"
    assert b"ISC DHCP validator output" in verbose.body
    assert b"private configuration excerpt &lt;example&gt;" in verbose.body
    assert b"[Validator output truncated]" in verbose.body
    retained, = tmp_path.glob("dhcp-validation-*")
    assert retained.stat().st_mode & 0o777 == 0o700
    assert f"-t -cf {retained / 'dhcpd.conf'}".encode() in verbose.body
    assert (retained / "dhcpd.conf").read_bytes() == f'include "{retained / "reservations.conf"}";\n'.encode()
    assert (retained / "reservations.conf").read_bytes() == validations[-1]
    assert include.read_bytes() == b"# changed externally\n"
    assert main.read_bytes() == original_main
    assert not list(tmp_path.glob("dhcp-reservations-*.bak")) and not audit.read_bytes()
    assert list(tmp_path.glob("dhcp-validation-*")) == [retained]

    def deny_execution(*args, **kwargs):
        raise PermissionError(EACCES, "Permission denied")

    with monkeypatch.context() as patch:
        patch.setattr("provmanager.subprocess.run", deny_execution)
        denied = request("apply_submit", "POST", confirmation())
    assert denied.status == "400 Bad Request"
    assert b"could not start" in denied.body and b"Permission denied" in denied.body
    assert include.read_bytes() == b"# changed externally\n"
    assert not list(tmp_path.glob("dhcp-reservations-*.bak")) and not audit.read_bytes()
    reject_candidate = False
    result = request("apply_submit", "POST", confirmation())
    assert ("Location", "?action=apply&result=applied") in result.headers
    saved_page = request("apply&result=applied")
    assert b"The managed DHCP include was successfully saved" in saved_page.body
    confirmation_content = saved_page.body.split(b"</h1>", 1)[1].split(b"</main>", 1)[0]
    assert b"<a " not in confirmation_content
    assert include.read_bytes() == b"host example.test {\n    hardware ethernet 02:00:00:00:00:01;\n    fixed-address 192.0.2.11;\n}\n"
    dashboard = request("operations").body
    assert (b'<strong>Current</strong> <small class="summary-text">(DHCP status reflects the include file on disk. '
            b'Service reload is manual.)</small>') in dashboard
    assert validations == [include.read_bytes()] * 3
    assert list(tmp_path.glob("dhcp-validation-*")) == [retained]
    assert include.stat().st_mode & 0o777 == 0o640
    backup, = tmp_path.glob("dhcp-reservations-*.bak")
    assert backup.read_bytes() == b"# changed externally\n"
    assert main.read_bytes() == original_main
    assert b'"capability": "apply"' in audit.read_bytes()
    unchanged = request("apply")
    assert b"already matches the proposed reservations" in unchanged.body
    assert b'action="?action=apply_submit"' not in unchanged.body
    assert b"fixed-address 192.0.2.11;" in unchanged.body
    assert b'href="?action=apply">Review DHCP reservations</a>' in dashboard
    assert b'href="?action=dhcp_preview">Preview DHCP reservations</a>' not in dashboard
    assert b'href="?action=hosts">Cancel</a>' in request("apply&from=hosts").body
    assert b'href="?action=host_view&amp;id=host&amp;result=dhcp_update">Cancel</a>' in request("apply&return_host=host").body
    assert b'href="?action=operations">Cancel</a>' in request("apply&from=https://example.test").body
    assert list(tmp_path.glob("dhcp-reservations-*.bak")) == [backup]
    interface["ipv4_address"] = "192.0.2.12"
    assert b"<strong>Update required</strong>" in request("operations").body
    changed = request("apply")
    assert b"<li>Added: 0</li><li>Changed: 1 (example.test)</li><li>Removed: 0</li>" in changed.body
    host["hostname"] = "replacement.test"
    renamed = request("apply")
    assert b"<li>Added: 1 (replacement.test)</li><li>Changed: 0</li><li>Removed: 1 (example.test)</li>" in renamed.body
    include.unlink()
    dashboard = request("operations").body
    assert b"<strong>Unable to check</strong>" in dashboard
    assert b"The managed include is missing." in dashboard


def test_publish_kickstart_creates_and_backs_up_reviewed_file(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "kickstart"
    root.mkdir()
    backups = tmp_path / "backups"
    backups.mkdir()
    audit = tmp_path / "audit.log"
    audit.touch()
    source = tmp_path / "template-sources" / "template.ks"
    source.parent.mkdir()
    source.write_text("# {{ hostname }}\n", encoding="utf-8")
    config = replace(_config(tmp_path), kickstart_root=str(root), backup_dir=str(backups),
                     audit_log_file=str(audit), lock_dir=str(tmp_path), enable_kickstart_publish=True)
    host = {"id": "h", "hostname": "build.example", "provisioning_state": "ready",
            "installer_id": "i", "kickstart_template_id": "ks"}
    template = {"id": "ks", "template_type": "kickstart", "content_path": str(source), "optional_variables": ["hostname"]}
    installer = {"id": "i", "kickstart_path": "https://example.test/ks/{{ short_hostname }}.cfg"}
    catalogs = {"hosts": [host], "templates": [template], "installers": [installer]}
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda active: (catalogs, []))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])
    target = root / "build.cfg"

    def request(action, method="GET", body=b"", identity=admin, active=config):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "host_id": "h", "id": "h"}), "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            body, active, lambda username, current: identity,
        )

    def confirmation():
        review = request("kickstart_publish")
        assert review.status == "200 OK"
        assert str(target).encode() in review.body and b"https://example.test/ks/build.cfg" in review.body
        return urlencode({
            field: re.search(fr'name="{field}" value="([^"]+)"'.encode(), review.body)[1].decode()
            for field in ("revision", "csrf")
        }).encode()

    assert request("kickstart_publish", identity=viewer).status.startswith("403")
    assert request("kickstart_publish", active=replace(config, enable_kickstart_publish=False)).status.startswith("501")
    reviewed = confirmation()
    assert not target.exists() and not audit.read_bytes()
    with monkeypatch.context() as patch:
        def deny_write(*args, **kwargs):
            raise PermissionError(EACCES, "Permission denied", str(target))

        patch.setattr("provmanager._replace_managed_file", deny_write)
        quiet = request("kickstart_publish_submit", "POST", reviewed)
        verbose = request("kickstart_publish_submit", "POST", reviewed, active=replace(config, publish_verbose=True))
    assert quiet.status == verbose.status == "500 Internal Server Error"
    assert b"File operation diagnostics" not in quiet.body
    assert b"Lock and read the Kickstart target: Permission denied" in verbose.body
    assert str(target).encode() in verbose.body
    source.write_text("# changed {{ hostname }}\n", encoding="utf-8")
    assert request("kickstart_publish_submit", "POST", reviewed).status.startswith("409")
    assert not target.exists() and not audit.read_bytes()
    first = request("kickstart_publish_submit", "POST", confirmation())
    assert ("Location", "?action=host_view&id=h&result=kickstart_published") in first.headers
    assert target.read_bytes() == b"# changed build.example\n"
    assert target.stat().st_mode & 0o777 == 0o640
    assert b"already matches" in request("kickstart_publish").body
    assert not list(backups.iterdir())
    source.write_text("# replacement\n", encoding="utf-8")
    assert request("kickstart_publish_submit", "POST", confirmation()).status.startswith("303")
    assert target.read_bytes() == b"# replacement\n"
    backup, = backups.iterdir()
    assert (backup / "previous.cfg").read_bytes() == b"# changed build.example\n"
    assert b'"host_id": "h"' in (backup / "manifest.json").read_bytes()
    assert audit.read_bytes().count(b'"action": "kickstart_publish_submit"') == 4
    saved_record, = tmp_path.glob("published-kickstart-*.json")
    assert b'"host_id": "h"' in saved_record.read_bytes()
    current = request("operations").body
    assert b"<td>Current</td>" in current
    assert "<details><summary>1 current · 0 needing attention</summary>".encode() in current
    target.write_bytes(b"# external edit\n")
    changed = request("operations").body
    assert b"Published file changed" in changed
    assert "<details open><summary>0 current · 1 needing attention</summary>".encode() in changed
    target.unlink()
    assert b"Published file missing" in request("operations").body
    target.write_bytes(b"# replacement\n")
    source.write_text("# new candidate\n", encoding="utf-8")
    operations = request("operations").body
    publish_link = b'action=kickstart_publish&amp;host_id=h">Review Kickstart publishing</a>'
    assert b"Needs publishing" in operations and publish_link in operations
    assert publish_link in request("host_view").body
    assert publish_link not in request("host_view", identity=viewer).body
    saved_record.unlink()
    unrecorded = request("operations").body
    assert b"Needs publishing" in unrecorded and publish_link in unrecorded
    assert not saved_record.exists() and target.read_bytes() == b"# replacement\n"
    source.write_text("# replacement\n", encoding="utf-8")
    assert b"<td>Current</td>" in request("operations").body
    review = request("kickstart_publish")
    assert b"The existing file matches this output" in review.body
    inode = target.stat().st_ino
    assert request("kickstart_publish_submit", "POST", confirmation()).status.startswith("303")
    assert target.stat().st_ino == inode
    assert b"<td>Current</td>" in request("operations").body
    assert b"Published host files" not in request(
        "operations", identity=replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_user"])
    ).body
    template["content_path"] = str(target)
    assert b"overlaps a configured input" in request("kickstart_publish").body


@pytest.mark.parametrize("output_subdir", ["", "efi"])
def test_publish_uefi_boot_configuration_uses_provisioning_mac(tmp_path: Path, monkeypatch, output_subdir) -> None:
    root = tmp_path / "efi"
    root.mkdir()
    output = root / output_subdir
    output.mkdir(exist_ok=True)
    backups = tmp_path / "backups"
    backups.mkdir()
    source = tmp_path / "template-sources" / "uefi.template"
    source.parent.mkdir()
    source.write_text("# boot {{ hostname }}\nlinux /{{ installer_kernel_path }}\n", encoding="utf-8")
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(_config(tmp_path), tftp_root=str(root), lock_dir=str(tmp_path), backup_dir=str(backups),
                     dhcp_hosts_file=str(tmp_path / "dhcp-hosts.conf"), inventory_output_file=str(tmp_path / "inventory.yml"),
                     audit_log_file=str(audit), enable_boot_publish=True, boot_output_subdir=output_subdir,
                     boot_retrieval_subdir="client/efi" if output_subdir else "")
    host = {"id": "h", "hostname": "build.example", "provisioning_state": "ready", "installer_id": "i",
            "boot_template_id": "boot", "provisioning_interface": "eno2", "interfaces": {
                "eno1": {"mac_address": "02:00:00:00:00:01"},
                "eno2": {"mac_address": "BC:24:11:60:B4:CC"},
            }}
    template = {"id": "boot", "template_type": "boot", "content_path": str(source), "optional_variables": ["hostname", "installer_kernel_path"]}
    installer = {"id": "i", "kernel_path": "efi/rocky9/vmlinuz"}
    catalogs = {"hosts": [host], "templates": [template], "installers": [installer]}
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda active: (catalogs, []))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    target = output / "grub.cfg-01-bc-24-11-60-b4-cc"

    def request(action, method="GET", body=b""):
        return dispatch(
            {"QUERY_STRING": urlencode({"action": action, "host_id": "h"}), "REMOTE_USER": admin.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            body, config, lambda username, active: admin,
        )

    combined = request("boot_kickstart_preview")
    assert str(target).encode() in combined.body and b"action=boot_publish&amp;host_id=h" in combined.body
    assert not target.exists() and not audit.read_bytes()
    installer["efi_path"] = target.relative_to(root).as_posix()
    assert b"overlaps a configured input" in request("boot_publish").body
    del installer["efi_path"]
    catalogs["hosts"].append({**host, "id": "other"})
    assert b"Another enabled host" in request("boot_publish").body
    catalogs["hosts"].pop()
    review = request("boot_publish")
    assert review.status == "200 OK" and str(target).encode() in review.body
    client_path = f"client/efi/{target.name}" if output_subdir else target.name
    assert f"TFTP client retrieval path <code>{client_path}</code>".encode() in review.body
    assert f"<dd><code>{client_path}</code></dd>".encode() in combined.body
    assert not target.exists()
    def confirm(review):
        form = urlencode({
            field: re.search(fr'name="{field}" value="([^"]+)"'.encode(), review.body)[1].decode()
            for field in ("revision", "csrf")
        }).encode()
        return request("boot_publish_submit", "POST", form)

    result = confirm(review)
    assert ("Location", "?action=host_view&id=h&result=boot_published") in result.headers
    assert target.read_bytes() == b"# boot build.example\nlinux /efi/rocky9/vmlinuz\n"
    assert target.stat().st_mode & 0o777 == 0o644
    assert audit.read_bytes().count(b'"action": "boot_publish_submit"') == 2
    target.chmod(0o640)
    result = confirm(request("boot_publish"))
    assert result.status == "303 See Other"
    assert target.read_bytes() == b"# boot build.example\nlinux /efi/rocky9/vmlinuz\n"
    assert target.stat().st_mode & 0o777 == 0o644
    assert audit.read_bytes().count(b'"action": "boot_publish_submit"') == 4
    assert b"already matches" in request("boot_publish").body
    if output_subdir:
        assert not (root / target.name).exists()
    for invalid in ("../elsewhere", str(tmp_path), "missing"):
        original = config
        config = replace(original, boot_output_subdir=invalid)
        assert request("boot_publish").status.startswith("400")
        config = original
    original = config
    config = replace(original, boot_retrieval_subdir="../other")
    assert b"BOOT_RETRIEVAL_SUBDIR must be a TFTP-relative directory" in request("boot_publish").body
    config = replace(original, boot_retrieval_subdir=".")
    assert f"TFTP client retrieval path <code>{target.name}</code>".encode() in request("boot_publish").body
    config = original
    escape = root / "escape"
    escape.symlink_to(tmp_path, target_is_directory=True)
    config = replace(config, boot_output_subdir="escape")
    assert b"without traversal or symlink redirection" in request("boot_publish").body


def test_host_snapshots_save_clone_apply_and_roll_back(tmp_path: Path, monkeypatch) -> None:
    directories = {name: tmp_path / name for name in ("efi", "kickstart", "ansible", "locks", "backups", "generated", "template-sources")}
    for directory in directories.values():
        directory.mkdir()
    boot = directories["template-sources"] / "boot.template"
    boot.write_text("# {{ hostname }}\n", encoding="utf-8")
    kickstart = directories["template-sources"] / "setup.template"
    kickstart.write_text("# setup\n", encoding="utf-8")
    dhcp = tmp_path / "dhcp-hosts.conf"
    dhcp.write_bytes(b"# previous DHCP\n")
    inventory = directories["ansible"] / "hosts.yml"
    inventory.write_bytes(b"# previous inventory\n")
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(
        _config(tmp_path), tftp_root=str(directories["efi"]), kickstart_root=str(directories["kickstart"]),
        ansible_root=str(directories["ansible"]), generated_output_dir=str(directories["generated"]),
        lock_dir=str(directories["locks"]), backup_dir=str(directories["backups"]), dhcp_hosts_file=str(dhcp),
        inventory_output_file=str(inventory), audit_log_file=str(audit), enable_boot_publish=True,
        enable_kickstart_publish=True, enable_inventory_publish=True, enable_dhcp_apply=True,
    )
    host = {"id": "h", "hostname": "build.example", "provisioning_state": "ready", "installer_id": "i",
            "boot_template_id": "boot", "kickstart_template_id": "ks", "provisioning_interface": "eno1",
            "interfaces": {"eno1": {"mac_address": "02:00:00:00:00:01", "ipv4_address": "192.0.2.10"}}}
    catalogs = {
        "hosts": [host], "roles": [],
        "installers": [{"id": "i", "kickstart_path": "https://example.test/ks/{{ short_hostname }}.cfg"}],
        "templates": [
            {"id": "boot", "template_type": "boot", "content_path": str(boot), "optional_variables": ["hostname"]},
            {"id": "ks", "template_type": "kickstart", "content_path": str(kickstart)},
        ],
    }
    def catalog_snapshot(active, host_payload=None):
        if host_payload is None:
            return catalogs, []
        host_records = provmanager._parse_catalog_document(host_payload)["records"]
        return {**catalogs, "hosts": host_records}, []

    monkeypatch.setattr("provmanager._validated_catalog_snapshot", catalog_snapshot)
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])

    def request(action, method="GET", body=b"", identity=admin):
        return dispatch(
            {"QUERY_STRING": action, "REMOTE_USER": identity.username, "REQUEST_METHOD": method,
             "CONTENT_TYPE": "application/x-www-form-urlencoded", "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            body, config, lambda username, active: identity,
        )

    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])

    def reject_dhcp(active, content):
        raise provmanager.CatalogError("DHCP candidate rejected")

    monkeypatch.setattr(provmanager, "_validate_dhcp_candidate", lambda active, content: None)
    install = provmanager._install_managed_file

    class InterruptedApply(BaseException):
        pass

    boot_target = Path(provmanager._boot_publish_target(host, config))
    expected_boot = b"# build.example\n"
    boot_target.write_bytes(expected_boot)
    boot_target.chmod(0o644)
    kickstart_target = Path(provmanager._kickstart_publish_target(host, config))
    kickstart_target.write_bytes(b"# setup\n")
    Path(config.hosts_file).write_text(provmanager.yaml.safe_dump({"schema_version": 1, "records": [host]}))
    legacy = directories["generated"] / ("deployment-" + "1" * 32)
    legacy.mkdir()
    (legacy / "manifest.json").write_text("{}")
    for action in ("deployment_history", "deployment_review", "deployment_stage", "deployment_apply", "deployment_apply_submit"):
        for method in ("GET", "POST"):
            assert request(f"action={action}&host_id=h&revision={'1' * 32}", method).status == "404 Not Found"
    assert (legacy / "manifest.json").read_bytes() == b"{}"

    host["inventory_groups"] = ["builders"]
    other = {"id": "other", "hostname": "other.example", "provisioning_state": "ready", "provisioning_interface": "eno1",
             "interfaces": {"eno1": {"mac_address": "02:00:00:00:00:02", "ipv4_address": "192.0.2.11"}}}
    catalogs["hosts"].append(other)
    preview_action = "action=host_view&id=h&snapshot_preview=1"
    snapshot_action = "action=snapshot_save&id=h"
    live = {path: path.read_bytes() for path in (boot_target, kickstart_target, dhcp, inventory)}
    protected = {Path(config.hosts_file): Path(config.hosts_file).read_bytes(), **live}
    audit_before = audit.read_bytes()
    preview = request(preview_action)
    assert b"host build.example {" in preview.body and b"builders:" in preview.body
    assert b'<a href="?action=host_view&amp;id=h">Cancel</a>' in preview.body
    assert b">Create snapshot</a>" in request("action=host_view&id=h").body
    assert b"other.example" not in preview.body
    assert re.search('Retire host</a> · <a href="[^"]+">Validate host</a></p>'.encode(), preview.body)
    viewer_preview = request(preview_action, identity=viewer).body
    assert b">Validate host</a>" in viewer_preview
    assert b">Retire host</a>" not in viewer_preview
    assert b"Save snapshot" not in viewer_preview
    assert audit.read_bytes() == audit_before

    def snapshot_form(page, name):
        token = re.search(rb'name="csrf" value="([0-9a-f]+)"', page.body)[1].decode()
        return urlencode({"csrf": token, "name": name, "description": "Known <good> settings"}).encode()

    form = snapshot_form(preview, "Baseline")
    assert request(snapshot_action).status == "405 Method Not Allowed"
    assert request(snapshot_action, "POST", form, viewer).status == "403 Forbidden"
    host["inventory_groups"] = ["changed"]
    assert request(snapshot_action, "POST", form).status == "409 Conflict"
    assert not list(directories["generated"].glob("snapshot-*"))
    host["inventory_groups"] = ["builders"]
    saved = request(snapshot_action, "POST", form)
    assert saved.status == "303 See Other"
    assert all(path.read_bytes() == content for path, content in protected.items())
    snapshot, = directories["generated"].glob("snapshot-*.json")
    assert snapshot.stat().st_mode & 0o777 == 0o600
    assert audit.read_bytes().count(b'"action": "snapshot_save"') == 2

    host["inventory_groups"] = ["changed"]
    destination = dict(saved.headers)["Location"]
    assert destination == "?action=host_view&id=h&result=snapshot_saved#configuration-snapshots"
    host_detail = request(destination[1:].split("#")[0]).body
    assert b"Snapshot saved." in host_detail and b"Snapshot history" in host_detail
    assert b">Baseline</a>" in host_detail and b"Saved host settings" not in host_detail
    revision = json.loads(snapshot.read_bytes())["revision"]
    location = f"action=host_view&id=h&snapshot={revision}"
    reviewed_snapshot = request(location)
    assert b"Known &lt;good&gt; settings" in reviewed_snapshot.body
    assert b"builders:" in reviewed_snapshot.body and b"changed:" not in reviewed_snapshot.body
    assert b"The snapshot is unavailable." in request(location.replace("id=h&", "id=other&")).body
    assert b">Preview restore</a>" in reviewed_snapshot.body
    restore_query = location + "&snapshot_restore=1"
    snapshot_before = snapshot.read_bytes()
    audit_after_save = audit.read_bytes()
    other["inventory_groups"] = ["other_group"]
    def write_hosts():
        Path(config.hosts_file).write_text(provmanager.yaml.safe_dump({"schema_version": 1, "records": catalogs["hosts"]}))

    write_hosts()
    protected[Path(config.hosts_file)] = Path(config.hosts_file).read_bytes()
    restore = request(restore_query)
    assert b"Host settings that would change: inventory_groups." in restore.body
    assert b"Proposed DHCP reservations" in restore.body and b"host other.example {" in restore.body
    assert b"Proposed Ansible inventory" in restore.body and b"other_group:" in restore.body
    assert b"changed:" not in restore.body
    assert b"<h3>Restore preview</h3>" not in request(restore_query, identity=viewer).body

    other["interfaces"]["eno1"].update(ipv4_address="192.0.2.10", mac_address="02:00:00:00:00:01")
    write_hosts()
    protected[Path(config.hosts_file)] = Path(config.hosts_file).read_bytes()
    conflict = request(restore_query).body
    assert b"Restore is blocked." in conflict
    assert b"Provisioning IPV4 address 192.0.2.10 is used by other.example (other)." in conflict
    assert b"Provisioning MAC address 02:00:00:00:00:01 is used by other.example (other)." in conflict
    assert b"Proposed DHCP reservations" not in conflict
    assert snapshot.read_bytes() == snapshot_before
    assert audit.read_bytes() == audit_after_save
    assert all(path.read_bytes() == content for path, content in protected.items())


    other["interfaces"]["eno1"].update(ipv4_address="192.0.2.11", mac_address="02:00:00:00:00:02")
    write_hosts()
    boot_target.write_bytes(b"# newer live boot configuration\n")
    backup_inputs = {path: path.read_bytes() for path in protected}
    boot.write_text("# A newer template\n", encoding="utf-8")
    restore_submit = location.replace("action=host_view", "action=snapshot_apply", 1)

    def restore_form():
        preview = request(restore_query).body
        assert b">Apply snapshot</button>" in preview
        token = re.search(rb'name="csrf" value="([0-9a-f]+)"', preview)[1].decode()
        return urlencode({"csrf": token}).encode()

    form = restore_form()
    assert request(restore_submit).status == "405 Method Not Allowed"
    assert request(restore_submit, "POST", form, identity=viewer).status == "403 Forbidden"
    assert request(restore_submit, "POST", b"csrf=" + b"0" * 64).status == "409 Conflict"
    dhcp.write_bytes(b"# edited after review\n")
    assert request(restore_submit, "POST", form).status == "409 Conflict"
    dhcp.write_bytes(backup_inputs[dhcp])
    with monkeypatch.context() as patch:
        patch.setattr(provmanager, "_validate_dhcp_candidate", reject_dhcp)
        assert request(restore_submit, "POST", restore_form()).status == "400 Bad Request"
    assert all(path.read_bytes() == data for path, data in backup_inputs.items())

    restore_pending = directories["generated"] / provmanager.SNAPSHOT_PENDING
    with monkeypatch.context() as patch:
        def interrupt_host_catalog(target, label, original, content, mode):
            if target == config.hosts_file:
                raise InterruptedApply
            return install(target, label, original, content, mode)

        patch.setattr(provmanager, "_install_managed_file", interrupt_host_catalog)
        with pytest.raises(InterruptedApply):
            request(restore_submit, "POST", restore_form())
    marker = json.loads(restore_pending.read_bytes())
    assert any(item["target"] == config.hosts_file for item in marker["files"])
    assert b"Snapshot restore needs recovery review" in request("action=operations").body
    for path, data in backup_inputs.items():
        path.write_bytes(data)
    restore_pending.unlink()

    with monkeypatch.context() as patch:
        def fail_catalog(target, label, original, content, mode):
            if target == config.hosts_file:
                raise OSError(EACCES, "Permission denied", target)
            return install(target, label, original, content, mode)

        patch.setattr(provmanager, "_install_managed_file", fail_catalog)
        failure = request(restore_submit, "POST", restore_form())
    assert failure.status == "500 Internal Server Error" and b"All attempted file changes were rolled back" in failure.body
    assert all(path.read_bytes() == data for path, data in backup_inputs.items())
    assert not restore_pending.exists()

    result = request(restore_submit, "POST", restore_form())
    assert result.status == "303 See Other"
    applied_location = dict(result.headers)["Location"].split("#")[0][1:]
    assert b"Snapshot applied." in request(applied_location).body
    restored_hosts = provmanager.load_catalog(config.hosts_file)
    assert restored_hosts[0]["inventory_groups"] == ["builders"]
    assert restored_hosts[1] == other
    assert b"other_group:" in inventory.read_bytes() and b"builders:" in inventory.read_bytes()
    assert b"host other.example {" in dhcp.read_bytes()
    assert boot_target.read_bytes() == expected_boot
    assert b"The host and all outputs already match this snapshot." in request(restore_query).body
    operations = request("action=operations").body
    assert b"Needs publishing" in operations and b"Review UEFI boot publishing" in operations

    assert snapshot.read_bytes() == snapshot_before
    assert not restore_pending.exists()
    operations = request("action=operations").body
    assert b"Recent snapshot activity" in operations and b">Baseline</a>" in operations
    assert b"Start a deployment" not in operations
    assert b"Deployment history" not in operations

    write_hosts()
    assert request(restore_submit, "POST", restore_form()).status == "303 See Other"
    assert snapshot.read_bytes() == snapshot_before

    assert b">Clone snapshot</a>" in request(applied_location).body
    revise_link = applied_location + "&snapshot_revise=1"
    editor = request(revise_link).body
    assert b">Preview cloned configuration</button>" in editor
    draft_token = re.search(rb'name="csrf" value="([0-9a-f]+)"', editor)[1].decode()
    original = json.loads(snapshot_before)
    source = original["revision"]
    cancel_query = f"action=host_view&id=h&snapshot={source}"
    cancel_link = f'href="?{cancel_query.replace("&", "&amp;")}#configuration-snapshots">Cancel</a>'.encode()
    assert cancel_link in editor
    revise_submit = snapshot_action + "&source=" + source
    settings = provmanager.yaml.safe_load(original["settings"])
    settings["interfaces"]["eno1"]["ipv4_address"] = "192.0.2.11"
    fields = {"csrf": draft_token, "settings": provmanager.yaml.safe_dump(settings),
              "name": "Alternate address", "description": "", "intent": "preview"}
    before_revise = {path: path.read_bytes() for path in protected}
    denied = request(revise_submit, "POST", urlencode(fields).encode(), identity=viewer)
    assert denied.status == "403 Forbidden"
    conflicting = request(revise_submit, "POST", urlencode(fields).encode()).body
    assert b"Provisioning IPV4 address 192.0.2.11 is used by other.example" in conflicting
    assert b">Save as new snapshot</button>" not in conflicting
    settings["interfaces"]["eno1"]["ipv4_address"] = "192.0.2.12"
    fields["settings"] = provmanager.yaml.safe_dump(settings)
    preview = request(revise_submit, "POST", urlencode(fields).encode()).body
    assert b"fixed-address 192.0.2.12;" in preview
    assert b">Save as new snapshot</button> " + b"<a " + cancel_link in preview
    cancelled = request(cancel_query).body
    assert b">Clone snapshot</a>" in cancelled
    assert b">Preview cloned configuration</button>" not in cancelled
    fields["intent"] = "save"
    fields["csrf"] = re.search(rb'<textarea hidden name="csrf">([0-9a-f]+)</textarea>', preview)[1].decode()
    assert len(list(directories["generated"].glob(provmanager._snapshot_prefix("h") + "*.json"))) == 1
    previous_template = boot.read_bytes()
    boot.write_bytes(b"# Source changed since draft preview\n")
    assert request(revise_submit, "POST", urlencode(fields).encode()).status == "409 Conflict"
    boot.write_bytes(previous_template)
    revised = request(revise_submit, "POST", urlencode(fields).encode())
    assert revised.status == "303 See Other"
    assert dict(revised.headers)["Location"] == destination
    revised_history = request(destination[1:].split("#")[0]).body
    revised_query = re.search(rb'href="\?([^"]+#configuration-snapshots)">Alternate address</a>', revised_history)[1]
    revised_page = request(revised_query.decode().replace("&amp;", "&").split("#")[0]).body
    assert b"Source snapshot" in revised_page and b"fixed-address 192.0.2.12;" in revised_page
    clone_events = [event for line in audit.read_bytes().splitlines()
                    if (event := json.loads(line))["action"] == "snapshot_clone"]
    assert len(clone_events) == 2
    for event in clone_events:
        assert event["clone"]["source"] == {"id": source, "name": "Baseline"}
        created_snapshot = event["clone"]["created"]
        assert created_snapshot["name"] == "Alternate address"
        assert created_snapshot["id"].encode() in revised_query
    auditor = replace(admin, capabilities=ROLE_CAPABILITIES["application_auditor"])
    clone_audit = request("action=audit&event=snapshot_clone&resource=Baseline", identity=auditor).body
    assert b"Showing 1 to 1 of 1 matches." in clone_audit
    assert b"Source snapshot Baseline" in clone_audit and b"Created snapshot Alternate address" in clone_audit
    assert snapshot.read_bytes() == snapshot_before
    assert all(path.read_bytes() == content for path, content in before_revise.items())

    def snapshot_current(active, host_payload=None):
        return catalog_snapshot(active, host_payload if host_payload is not None else Path(config.hosts_file).read_bytes())

    monkeypatch.setattr(provmanager, "_validated_catalog_snapshot", snapshot_current)
    edit = request("action=host_edit&id=h").body
    assert b'for="snapshot-before-name">Snapshot name' in edit
    assert b'name="snapshot_name" maxlength="120" value=""' in edit
    edit_fields = {
        key: re.search(fr'name="{key}" value="([0-9a-f]+)"'.encode(), edit)[1].decode()
        for key in ("revision", "csrf", "snapshot_before")
    }
    edit_fields.update(hostname="build.example", description="After the edit", tags="", variables="",
                       enabled="true", provisioning_state="ready", provisioning_interface="eno1",
                       snapshot_name="Before changing the build",
                       installer_id="i", kickstart_template_id="ks", boot_template_id="boot")
    host_path = Path(config.hosts_file)
    original_host = provmanager.load_catalog(config.hosts_file)[0]
    original_payload = host_path.read_bytes()
    previous_files = set(directories["generated"].glob(provmanager._snapshot_prefix("h") + "*.json"))
    blank_edit = {**edit_fields, "snapshot_name": ""}
    assert request("action=host_update&id=h", "POST", urlencode(blank_edit).encode()).status == "303 See Other"
    assert set(directories["generated"].glob(provmanager._snapshot_prefix("h") + "*.json")) == previous_files
    assert provmanager.load_catalog(config.hosts_file)[0]["description"] == "After the edit"
    host_path.write_bytes(original_payload)
    missing_choice = {key: value for key, value in edit_fields.items() if key != "snapshot_before"}
    assert request("action=host_update&id=h", "POST", urlencode(missing_choice).encode()).status == "400 Bad Request"
    assert host_path.read_bytes() == original_payload
    with monkeypatch.context() as patch:
        def fail_snapshot(target, label, original, content, mode):
            if label == "snapshot":
                raise OSError(EACCES, "Permission denied", target)
            return install(target, label, original, content, mode)
        patch.setattr(provmanager, "_install_managed_file", fail_snapshot)
        failed = request("action=host_update&id=h", "POST", urlencode(edit_fields).encode())
    assert failed.status == "500 Internal Server Error"
    assert host_path.read_bytes() == original_payload
    saved_edit = request("action=host_update&id=h", "POST", urlencode(edit_fields).encode())
    assert saved_edit.status == "303 See Other"
    pre_edit, = set(directories["generated"].glob(provmanager._snapshot_prefix("h") + "*.json")) - previous_files
    saved_before = json.loads(pre_edit.read_bytes())
    assert saved_before["name"] == "Before changing the build"
    assert provmanager.yaml.safe_load(saved_before["settings"]) == original_host
    assert provmanager.load_catalog(config.hosts_file)[0]["description"] == "After the edit"
    assert all(path.read_bytes() == content for path, content in before_revise.items() if path != host_path)
    host_path.write_bytes(original_payload)
    covered_edit = request("action=host_edit&id=h").body
    assert b'name="snapshot_name" maxlength="120" value=""' in covered_edit
    files_after_save = set(directories["generated"].glob(provmanager._snapshot_prefix("h") + "*.json"))
    blank_name = {**missing_choice, "snapshot_name": " "}
    covered_response = request("action=host_update&id=h", "POST", urlencode(blank_name).encode())
    assert covered_response.status == "303 See Other"
    assert set(directories["generated"].glob(provmanager._snapshot_prefix("h") + "*.json")) == files_after_save
    revision = saved_before["revision"]
    rename_query = f"action=snapshot_rename&id=h&snapshot={revision}"
    detail_query = f"action=host_view&id=h&snapshot={revision}"
    restore_query = detail_query + "&snapshot_restore=1"
    assert b">Rename snapshot</a>" in request(detail_query).body
    assert request(rename_query, identity=viewer).status == "403 Forbidden"
    form = request(rename_query)
    assert b'value="Before changing the build"' in form.body
    rename_token = re.search(rb'name="csrf" value="([0-9a-f]+)"', form.body)[1].decode()
    restore_token = re.search(rb'name="csrf" value="([0-9a-f]+)"', request(restore_query).body)[1].decode()
    rename_form = urlencode({"csrf": rename_token, "name": "Known <good> build"}).encode()
    assert request(rename_query, "POST", rename_form, viewer).status == "403 Forbidden"
    before_rename = {path: path.read_bytes() for path in protected}
    renamed = request(rename_query, "POST", rename_form)
    assert renamed.status == "303 See Other"
    assert json.loads(pre_edit.read_bytes()) == {**saved_before, "name": "Known <good> build"}
    assert all(path.read_bytes() == content for path, content in before_rename.items())
    assert b"Known &lt;good&gt; build</a>" in request(detail_query).body
    assert request(rename_query, "POST", rename_form).status == "409 Conflict"
    assert request(f"action=snapshot_apply&id=h&snapshot={revision}", "POST",
                   urlencode({"csrf": restore_token}).encode()).status == "303 See Other"




def test_managed_networks_drive_host_choices_and_rename_references(tmp_path, monkeypatch):
    config = replace(_config(tmp_path), networks_file=str(tmp_path / "networks.yaml"),
                     lock_dir=str(tmp_path / "locks"), backup_dir=str(tmp_path / "backups"),
                     audit_log_file=str(tmp_path / "audit.log"))
    Path(config.lock_dir).mkdir()
    Path(config.backup_dir).mkdir()
    Path(config.audit_log_file).touch()
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])

    def request(query, data=None, identity=admin):
        return dispatch({"QUERY_STRING": query, "REMOTE_USER": identity.username,
                         "REQUEST_METHOD": "POST" if data is not None else "GET",
                         "CONTENT_TYPE": "application/x-www-form-urlencoded",
                         "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
                        urlencode(data or {}, doseq=True).encode(), config, lambda *_: identity)

    def hidden(response, *keys):
        assert response.status == "200 OK", response.body
        return {key: re.search(fr'name="{key}" value="([^"]*)"'.encode(), response.body)[1].decode() for key in keys}

    def preview(query, fields, identity=admin):
        return request(query, {**fields, "intent": "preview"}, identity)

    def confirm(query, response, fields, identity=admin):
        return request(query, {**fields, **hidden(response, "csrf"), "intent": "save"}, identity)

    def add(name, key, connection="", address="", mask="", gateway=""):
        query = "action=network_change"
        fields = hidden(request(query), "csrf", "new_id", "delete")
        fields.update(name=name, key=key, connection_name=connection, ipv4_network=address, ipv4_netmask=mask, ipv4_gateway=gateway, vlan_id="120" if key == "storage" else "",
                      firewall_zone="internal" if key == "storage" else "")
        assert confirm(query, preview(query, fields), fields).status == "303 See Other"
        return fields["new_id"]

    network_id = add("Storage Fabric", "storage", "Storage {{ interface_key }} {{ device_name }}", "192.168.20.0", "/24", "192.168.20.1")
    other_network_id = add("Other Fabric", "other", address="192.168.20.0", mask="255.255.255.128")
    created = load_catalog(config.networks_file)[0]
    assert created["ipv4_netmask"] == "255.255.255.0"
    assert created["updated_by"] == "admin"
    assert provmanager._is_utc_timestamp(created["updated_at"])
    add("Public Fabric", "public_net", address="192.0.2.0", mask="24")
    network_query = "action=network_change"
    overlap = hidden(request(network_query), "csrf", "new_id", "delete")
    overlap.update(name="Overlapping", key="overlapping", connection_name="",
                   ipv4_network="192.0.2.128", ipv4_netmask="/25", ipv4_gateway="", vlan_id="", firewall_zone="")
    assert b"overlaps network" in preview(network_query, overlap).body
    overlap["ipv4_network"] = "192.0.2.129"
    assert b"zero host bits" in preview(network_query, overlap).body
    overlap.update(ipv4_network="192.0.3.0", ipv4_gateway="192.0.4.1")
    assert b"IPv4 gateway must be usable" in preview(network_query, overlap).body
    overlap.update(ipv4_gateway="", firewall_zone="bad zone")
    assert b"Enter a firewall zone" in preview(network_query, overlap).body
    listing = request("action=networks")
    assert b">Storage Fabric</a>" in listing.body
    assert request(f"action=network_view&id={network_id}").status == "200 OK"
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])
    assert request("action=network_change", identity=viewer).status == "403 Forbidden"

    source = Path(config.templates_root) / "installer.ks"
    source.write_text("# {{ networks.storage.interface_key }}\n", encoding="utf-8")
    template = {"id": "ks", "name": "Setup", "template_type": "kickstart", "content_path": str(source),
                "optional_variables": ["networks.storage.interface_key"], "network_ids": [network_id]}
    Path(config.templates_file).write_text(provmanager.yaml.safe_dump({"schema_version": 1, "records": [template]}))
    assert b'network_ids" value="' + network_id.encode() + b'" checked' in request("action=template_edit&id=ks").body
    form = request("action=host_create")
    assert b'<input type="checkbox" name="new_nic.network_keys" value="storage" data-templates="[&quot;ks&quot;]"' in form.body
    assert b'Storage Fabric <small>(192.168.20.0/24)</small>' in form.body
    assert b'name="new_nic.network_names"' not in form.body
    assert b'name="new_nic.device_name"' in form.body
    assert re.search(rb'name="new_nic.vlan_id"[^>]*><label><input type="checkbox" name="new_nic.use_network_vlan"', form.body)
    network_form = request("action=network_change").body
    assert b'name="device_name"' not in network_form
    assert b'Network name <small>(shown in the app)</small>' in network_form
    assert b'Network key <small>(used in template references)</small>' in network_form
    assert b"Other Fabric" not in form.body
    host_id = re.search(rb'action=host_create_submit&amp;id=([0-9a-f-]+)', form.body)[1].decode()
    host_form = {**hidden(form, "csrf", "revision"), "hostname": "build.example", "description": "", "tags": "",
                 "variables": "", "enabled": "true", "provisioning_state": "", "provisioning_interface": "",
                 "installer_id": "", "kickstart_template_id": "ks", "boot_template_id": "",
                 "new_nic.interface_key": "", "new_nic.device_name": "eno2np0.30", "new_nic.mac_address": "02:00:00:00:00:02", "new_nic.network_keys": ["", "other"]}
    submit = f"action=host_create_submit&id={host_id}"
    assert b"Network other is not allowed" in request(submit, host_form).body
    host_form["new_nic.network_keys"] = ["", "storage"]
    assert b"Enter a valid device name" in request(submit, {**host_form, "new_nic.device_name": ""}).body
    host_form["new_nic.device_name"] = "bad device"
    assert b"Enter a valid device name" in request(submit, host_form).body
    host_form["new_nic.device_name"] = "eno2np0.30"
    for invalid_vlan in ("0", "4095", "1.5"):
        host_form["new_nic.vlan_id"] = invalid_vlan
        assert b"VLAN ID from 1 to 4094" in request(submit, host_form).body
    host_form["new_nic.vlan_id"] = "121"
    assert b"must use VLAN ID 120" in request(submit, host_form).body
    host_form["new_nic.vlan_id"] = ""
    host_form["new_nic.use_network_vlan"] = "yes"
    host_form["new_nic.ipv4_netmask"] = "255.255.255.0"
    for invalid_address in ("192.168.21.2", "192.168.20.0", "192.168.20.255"):
        host_form["new_nic.ipv4_address"] = invalid_address
        assert b"is not usable on network storage" in request(submit, host_form).body
    host_form["new_nic.ipv4_address"] = "192.168.20.2"
    host_form["new_nic.ipv4_netmask"] = "255.255.255.128"
    assert b"netmask must match network storage" in request(submit, host_form).body
    host_form["new_nic.ipv4_netmask"] = ""
    assert request(submit, host_form).status == "303 See Other"
    host, = load_catalog(config.hosts_file)
    assert host["interfaces"]["eno2np0.30"]["connection_name"] == "Storage eno2np0.30 eno2np0.30"
    assert host["interfaces"]["eno2np0.30"]["device_name"] == "eno2np0.30"
    assert host["interfaces"]["eno2np0.30"]["vlan_id"] == "120"
    assert host["interfaces"]["eno2np0.30"]["firewall_zone"] == "internal"
    zone_template = {"optional_variables": ["interfaces", "networks", "provisioning_firewall_zone"]}
    zone_source = "{{ interfaces.eno2np0.30.firewall_zone }}:{{ networks.storage.firewall_zone }}:{{ provisioning_firewall_zone }}"
    assert provmanager._render_template_preview(zone_source, host, zone_template, 1024) == "internal:internal:internal"
    no_zone = {**host, "interfaces": {"eno2np0.30": {"device_name": "eno2np0.30"}}}
    assert provmanager._render_template_preview(zone_source, no_zone, zone_template, 1024) == "::"
    vlan_template = {"optional_variables": ["interfaces", "networks", "provisioning_vlan_id"]}
    vlan_source = "{{ interfaces.eno2np0.30.vlan_id }}:{{ networks.storage.vlan_id }}:{{ provisioning_vlan_id }}"
    assert provmanager._render_template_preview(vlan_source, host, vlan_template, 1024) == "120:120:120"
    untagged = {**host, "interfaces": {"eno2np0.30": {"device_name": "eno2np0.30"}}}
    assert provmanager._render_template_preview(vlan_source, untagged, vlan_template, 1024) == "::"
    device_template = {"optional_variables": ["networks", "interfaces", "provisioning_device_name"]}
    device_source = "{{ networks.storage.device_name }} {{ interfaces.eno2np0.30.device_name }} {{ provisioning_device_name }}"
    assert provmanager._render_template_preview(device_source, host, device_template, 1024) == "eno2np0.30 eno2np0.30 eno2np0.30"
    assert provmanager._render_template_preview(
        device_source, {**host, "interfaces": {"eno2np0.30": {"connection_name": "Storage eno2np0.30"}}}, device_template, 1024
    ) == "eno2np0.30 eno2np0.30 eno2np0.30"
    clone = request(f"action=host_clone&id={host_id}")
    assert b'name="new_nic.device_name" value="eno2np0.30"' in clone.body
    assert b'name="new_nic.vlan_id" value="120"' in clone.body
    assert host["interfaces"]["eno2np0.30"]["ipv4_netmask"] == "255.255.255.0"
    assert host["interfaces"]["eno2np0.30"]["ipv4_gateway"] == "192.168.20.1"
    assert form.body.count("Leave blank to use the selected network’s default".encode()) == 4
    for connection, expected in (("{{ interface_name }} on {{ device_name }}", "Storage uplink on install1"), ("", "Storage eno2np0.30 install1")):
        editor_form = request(f"action=host_edit&id={host_id}")
        prefix = rb"nic\.eno2np0\.30\."
        assert re.search(rb'name="' + prefix + rb'vlan_id"[^>]*><label><input type="checkbox" name="' +
                         prefix + rb'use_network_vlan"', editor_form.body)
        edit_fields = {key: value for key, value in host_form.items() if not key.startswith("new_nic.")}
        edit_fields.update(hidden(editor_form, "csrf", "revision"),
                           provisioning_interface="eno2np0.30")
        gateway = "192.168.20.254" if connection else ""
        vlan_id = "120" if connection else ""
        zone = "trusted" if connection else ""
        if connection:
            edit_fields["nic.eno2np0.30.use_network_vlan"] = "yes"
        edit_fields.update({"nic.eno2np0.30.device_name": "install1", "nic.eno2np0.30.interface_name": "Storage uplink", "nic.eno2np0.30.network_keys": ["", "storage"], "nic.eno2np0.30.connection_name": connection,
                            "nic.eno2np0.30.ipv4_netmask": "", "nic.eno2np0.30.ipv4_gateway": gateway, "nic.eno2np0.30.vlan_id": "", "nic.eno2np0.30.firewall_zone": zone})
        assert request(f"action=host_update&id={host_id}", edit_fields).status == "303 See Other"
        interface = load_catalog(config.hosts_file)[0]["interfaces"]["eno2np0.30"]
        assert interface["device_name"] == "install1"
        assert interface["interface_name"] == "Storage uplink"
        label_source = "{{ networks.storage.interface_key }}:{{ networks.storage.interface_name }}:{{ interfaces.eno2np0.30.interface_name }}"
        assert provmanager._render_template_preview(
            label_source, load_catalog(config.hosts_file)[0], device_template, 1024
        ) == "eno2np0.30:Storage uplink:Storage uplink"
        assert load_catalog(config.hosts_file)[0]["network_interfaces"] == {"storage": "eno2np0.30"}
        assert interface["connection_name"] == expected
        assert interface["ipv4_netmask"] == "255.255.255.0"
        assert interface["ipv4_gateway"] == (gateway or "192.168.20.1")
        assert interface.get("vlan_id", "") == vlan_id
        assert interface["firewall_zone"] == (zone or "internal")
    assert host["network_interfaces"] == {"storage": "eno2np0.30"}
    network_details = request(f"action=network_view&id={network_id}").body.split(b"<h2>Referenced by</h2>", 1)[1]
    assert b'>build.example</a>' in network_details
    assert b'>Setup</a>' in network_details

    edit_form = request(f"action=host_edit&id={host_id}")
    clone_form = request(f"action=host_clone&id={host_id}")
    for response, field in ((edit_form, b"nic.eno2np0.30.network_keys"), (clone_form, b"new_nic.network_keys")):
        assert re.search(rb'name="' + re.escape(field) + rb'" value="storage"[^>]* checked>', response.body)
    templates_path = Path(config.templates_file)
    original_template = templates_path.read_bytes()
    template["network_ids"].append(other_network_id)
    templates_path.write_text(provmanager.yaml.safe_dump({"schema_version": 1, "records": [template]}))
    overlap_page = request("action=host_create")
    overlap_id = re.search(rb'action=host_create_submit&amp;id=([0-9a-f-]+)', overlap_page.body)[1].decode()
    overlap_form = {**host_form, **hidden(overlap_page, "csrf", "revision"), "hostname": "overlap.example",
                    "new_nic.mac_address": "02:00:00:00:00:03", "new_nic.ipv4_address": "192.168.20.3",
                    "new_nic.1.device_name": "eno3", "new_nic.1.mac_address": "02:00:00:00:00:04",
                    "new_nic.1.network_keys": ["", "other"]}
    rejected = request(f"action=host_create_submit&id={overlap_id}", overlap_form)
    assert b"have overlapping IPv4 subnets on this host" in rejected.body
    assert re.search(rb'name="new_nic.1.network_keys" value="other"[^>]* checked>', rejected.body)
    templates_path.write_bytes(original_template)

    rename = f"action=network_change&id={network_id}"
    delete = hidden(request(rename + "&delete=1"), "csrf", "new_id", "delete", *provmanager.NETWORK_FORM_FIELDS)
    assert b"A host still uses this network" in preview(rename, delete).body
    editor = replace(admin, username="editor")
    fields = hidden(request(rename, identity=editor), "csrf", "new_id", "delete")
    fields.update(name="Storage Network", key="storage", connection_name="Storage {{ interface_key }} {{ device_name }}",
                  ipv4_network="192.168.21.0", ipv4_netmask="/24", ipv4_gateway="", vlan_id="120", firewall_zone="internal")
    before = Path(config.networks_file).read_bytes()
    assert b"is not usable on network storage" in preview(rename, fields, editor).body
    assert Path(config.networks_file).read_bytes() == before
    fields.update(key="new_storage", ipv4_network="192.168.20.0", ipv4_gateway="192.168.20.1")
    reviewed = preview(rename, fields, editor)
    assert b"Review network change" in reviewed.body and str(source).encode() in reviewed.body
    assert b"networks.storage.interface_key" in source.read_bytes()
    protected = {path: path.read_bytes() for path in (Path(config.networks_file), Path(config.hosts_file),
                                                       Path(config.templates_file), source)}
    install = provmanager._install_managed_file
    with monkeypatch.context() as patch:
        def fail_source(path, label, original, content, mode):
            if path == str(source.resolve()):
                raise PermissionError(EACCES, "Permission denied", path)
            return install(path, label, original, content, mode)
        patch.setattr(provmanager, "_install_managed_file", fail_source)
        assert confirm(rename, reviewed, fields, editor).status == "500 Internal Server Error"
    assert all(path.read_bytes() == old for path, old in protected.items())
    assert confirm(rename, reviewed, fields, editor).status == "303 See Other"
    assert b"networks.new_storage.interface_key" in source.read_bytes()
    assert load_catalog(config.templates_file)[0]["optional_variables"] == ["networks.new_storage.interface_key"]
    assert load_catalog(config.hosts_file)[0]["network_interfaces"] == {"new_storage": "eno2np0.30"}
    edited = load_catalog(config.networks_file)[0]
    assert edited["id"] == network_id
    assert edited["updated_by"] == "editor"
    assert provmanager._is_utc_timestamp(edited["updated_at"])
    assert edited["updated_at"] > created["updated_at"]
    assert load_catalog(config.networks_file)[1]["updated_by"] == "admin"
    settings = provmanager._snapshot_settings(host)
    snapshot = {"settings": settings, "network_keys": {"storage": network_id}}
    remapped = provmanager.yaml.safe_load(provmanager._snapshot_settings_with_current_networks(config, snapshot))
    assert remapped["network_interfaces"] == {"new_storage": "eno2np0.30"}
    assert snapshot["settings"] == settings
    assert b"Storage Network" in request(f"action=network_view&id={network_id}").body
    unused = f"action=network_change&id={other_network_id}"
    delete = hidden(request(unused + "&delete=1"), "csrf", "new_id", "delete", *provmanager.NETWORK_FORM_FIELDS)
    assert confirm(unused, preview(unused, delete), delete).status == "303 See Other"
    assert [record["key"] for record in load_catalog(config.networks_file)] == ["new_storage", "public_net"]



def test_roles_list_offers_inventory_preview_to_authorized_users(tmp_path: Path) -> None:
    config = _config(tmp_path)
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    link = b'<p><a href="?action=preview">Inventory preview</a></p>'
    body = _dispatch("action=roles", viewer, config).body
    assert body.index(link) < body.index(b"<table")
    reader = replace(viewer, capabilities=viewer.capabilities - {"hosts_read"})
    assert link not in _dispatch("action=roles", reader, config).body


def test_publish_inventory_reviews_full_output_and_backs_up_previous_file(tmp_path: Path, monkeypatch) -> None:
    root = tmp_path / "ansible"
    root.mkdir()
    target = root / "hosts.yml"
    backups = tmp_path / "backups"
    backups.mkdir()
    audit = tmp_path / "audit.log"
    audit.touch()
    config = replace(_config(tmp_path), ansible_root=str(root), inventory_output_file=str(target),
                     backup_dir=str(backups), lock_dir=str(tmp_path / "locks"), audit_log_file=str(audit),
                     generated_output_dir=str(tmp_path / "generated"),
                     enable_inventory_publish=True, max_backups=3)
    Path(config.lock_dir).mkdir()
    Path(config.generated_output_dir).mkdir()
    hosts = [
        {"id": "a", "hostname": "alpha.example", "provisioning_state": "ready", "inventory_groups": ["web"]},
        {"id": "b", "hostname": "beta.example", "provisioning_state": "staged", "inventory_groups": ["db"]},
    ]
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda active: (
        {"hosts": hosts, "roles": [], "templates": []}, [],
    ))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])

    def request(action, method="GET", body=b"", identity=admin):
        return dispatch(
            {"QUERY_STRING": f"action={action}&group=web", "REMOTE_USER": identity.username,
             "REQUEST_METHOD": method, "CONTENT_TYPE": "application/x-www-form-urlencoded",
             "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            body, config, lambda username, active: identity,
        )

    def confirmation():
        review = request("inventory_publish")
        assert review.status == "200 OK" and b"alpha.example" in review.body and b"beta.example" in review.body
        return urlencode({
            field: re.search(fr'name="{field}" value="([^"]+)"'.encode(), review.body)[1].decode()
            for field in ("revision", "csrf")
        }).encode()

    assert request("inventory_publish", identity=viewer).status.startswith("403")
    assert request("inventory_publish_submit").status.startswith("405")
    assert b'action=inventory_publish' not in request("preview").body
    roles_review = request("inventory_publish&from=roles").body
    assert b'href="?action=roles">Cancel</a>' in roles_review
    assert b'name="csrf"' in roles_review
    dashboard = request("operations").body
    assert b'href="?action=inventory_publish">Review Ansible inventory</a>' in dashboard
    assert b'href="?action=preview">Preview Ansible inventory</a>' not in dashboard
    assert b"<strong>Unable to check</strong><br><small>The published inventory is missing." in dashboard
    reviewed = confirmation()
    assert not target.exists()
    hosts[0]["inventory_variables"] = {"rack": 2}
    assert request("inventory_publish_submit", "POST", reviewed).status.startswith("409")
    assert not target.exists() and not audit.read_bytes()
    result = request("inventory_publish_submit", "POST", confirmation())
    assert ("Location", "?action=preview&result=inventory_published") in result.headers
    original = target.read_bytes()
    assert b"rack: 2" in original and b"beta.example" in original
    assert b"<td><strong>Current</strong></td>" in request("operations").body
    user = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_user"])
    assert b'aria-label="Shared Configurations"' not in request("operations", identity=user).body
    hosts[0]["inventory_variables"] = {"api_token": "private-test-value"}
    blocked = request("inventory_publish")
    assert blocked.status.startswith("400") and b"private-test-value" not in blocked.body
    dashboard = request("operations").body
    assert b"<strong>Unable to check</strong>" in dashboard
    assert b"private-test-value" not in dashboard
    assert target.read_bytes() == original
    hosts[0]["inventory_variables"] = {"rack": 3}
    assert b"<td><strong>Update required</strong></td>" in request("operations").body
    assert request("inventory_publish_submit", "POST", confirmation()).status.startswith("303")
    assert b"rack: 3" in target.read_bytes()
    backup, = backups.glob("inventory-*")
    assert (backup / "previous.yml").read_bytes() == original
    assert audit.read_bytes().count(b'"action": "inventory_publish_submit"') == 4

    assert b'<details id="backups"><summary>' in request("operations").body
    for _ in range(2):
        provmanager._backup_published_file(config, "inventory", str(target), original,
                                          target.read_bytes(), None, admin.username)
    hosts[0]["inventory_variables"] = {"rack": 4}
    inventory_before = target.read_bytes()
    rejected = request("inventory_publish_submit", "POST", confirmation())
    assert rejected.status == "409 Conflict"
    assert b"backup limit (3)" in rejected.body
    assert str(backup / "previous.yml").encode() in rejected.body
    operations = request("operations").body
    assert b'<details id="backups" open><summary>' in operations
    attention = operations.split(b'id="needs-attention"', 1)[1].split(b"</table>", 1)[0]
    alert = re.search(rb'href="#(backups-inventory-[0-9a-f]+)">Backup limit reached for <code>'
                      + re.escape(str(target).encode()) + rb"</code>", attention)
    assert alert and b'<details id="' + alert[1] + b'" open>' in operations
    assert str(backup / "previous.yml").encode() in operations
    token = re.search(rb'action="\?action=backup_delete".*?name="csrf" value="([0-9a-f]+)"', rejected.body)[1].decode()
    fields = {"kind": "inventory", "target": str(target), "csrf": token, "backup": backup.name}
    assert request("backup_delete", "POST", urlencode(fields).encode(), viewer).status.startswith("403")
    assert request("backup_delete", "POST", urlencode({**fields, "backup": "../hosts.yml"}).encode()).status.startswith("409")
    assert request("backup_delete", "POST", urlencode({**fields, "csrf": "0" * 64}).encode()).status.startswith("409")
    assert backup.is_dir() and target.read_bytes() == inventory_before
    pending = Path(config.generated_output_dir) / provmanager.SNAPSHOT_PENDING
    pending.write_text(json.dumps({"host_id": "a", "snapshot": "1" * 32, "files": [{
        "target": str(target), "backup": str(backup / "previous.yml"), "proposed_sha256": "2" * 64,
    }]}))
    protected = request("backup_delete", "POST", urlencode(fields).encode())
    assert protected.status == "409 Conflict" and b"needed for snapshot recovery" in protected.body
    assert backup.is_dir()
    pending.unlink()
    assert request("backup_delete", "POST", urlencode(fields).encode()).status == "200 OK"
    assert not backup.exists() and len(list(backups.glob("inventory-*"))) == 2
    after_deletion = request("operations").body
    assert b'<details id="backups"><summary>' in after_deletion
    assert b"Backup limit reached" not in after_deletion
    assert target.read_bytes() == inventory_before
    assert b'"action": "backup_delete"' in audit.read_bytes()
    assert request("inventory_publish_submit", "POST", confirmation()).status.startswith("303")
    assert b"rack: 4" in target.read_bytes()



@pytest.mark.parametrize("kind", ["kickstart", "boot"])
def test_republish_template_reviews_one_file_and_updates_all_existing_hosts(tmp_path, monkeypatch, kind):
    config = replace(_config(tmp_path), lock_dir=str(tmp_path / "locks"), backup_dir=str(tmp_path / "backups"),
                     audit_log_file=str(tmp_path / "audit.log"), tftp_root=str(tmp_path / "efi"),
                     enable_boot_publish=True, enable_kickstart_publish=True, kickstart_root=str(tmp_path / "kickstart"))
    for directory in (config.lock_dir, config.backup_dir, config.tftp_root, config.kickstart_root):
        Path(directory).mkdir()
    Path(config.audit_log_file).touch()
    source = Path(config.templates_root) / "shared.txt"
    source.write_text("# updated {{ hostname }}\n")
    template = {"id": "shared", "name": "Common template", "template_type": kind, "content_path": str(source),
                "optional_variables": ["hostname"]}
    hosts = [
        {"id": key, "hostname": f"{key}.example", "provisioning_state": "ready",
         f"{kind}_template_id": "shared", "installer_id": "i", "provisioning_interface": "eth0",
         "interfaces": {"eth0": {"mac_address": f"02:00:00:00:00:0{index}"}}}
        for index, key in enumerate(("alpha", "beta", "new"), 1)
    ]
    catalogs = {"hosts": hosts, "templates": [template], "roles": [], "networks": [],
                "installers": [{"id": "i", "kickstart_path": "https://example.test/ks/{{ short_hostname }}.cfg"}]}
    monkeypatch.setattr(provmanager, "_validated_catalog_snapshot", lambda active: (catalogs, []))
    admin = Identity("admin", "Admin", frozenset(), ROLE_CAPABILITIES["provisioning_admin"])
    viewer = replace(admin, capabilities=ROLE_CAPABILITIES["provisioning_viewer"])

    def request(query, data=None, identity=admin):
        return dispatch({"QUERY_STRING": query, "REMOTE_USER": identity.username,
                         "REQUEST_METHOD": "POST" if data is not None else "GET",
                         "CONTENT_TYPE": "application/x-www-form-urlencoded",
                         "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
                        urlencode(data or {}).encode(), config, lambda *_: identity)

    target_for = provmanager._boot_publish_target if kind == "boot" else provmanager._kickstart_publish_target
    targets = [Path(target_for(host, config)) for host in hosts]
    for path in targets[:2]:
        path.write_bytes(b"# old output\n")
    review = "action=template_republish&id=shared"
    submit = "action=template_republish_submit&id=shared"
    assert request(review, identity=viewer).status == "403 Forbidden"
    assert request(submit).status == "405 Method Not Allowed"
    assert b"Republish host files</a>" in request("action=template_view&id=shared").body
    page = request(review + "&host_id=beta")
    assert b"<pre># updated beta.example\n</pre>" in page.body
    assert b"<pre># updated alpha.example" not in page.body
    assert b"alpha.example</a>" in page.body and b"new.example</a>" not in page.body
    assert b"Republish 2 host files" in page.body
    assert all(path.read_bytes() == b"# old output\n" for path in targets[:2])
    fields = {"csrf": re.search(rb'name="csrf" value="([0-9a-f]+)"', page.body)[1].decode()}
    source.write_text("# changed after review\n")
    assert request(submit, fields).status == "409 Conflict"
    source.write_text("# updated {{ hostname }}\n")
    install = provmanager._install_managed_file
    with monkeypatch.context() as patch:
        def fail_second(target, label, metadata, content, mode):
            if target == str(targets[1]) and content.startswith(b"# updated"):
                raise OSError(EACCES, "Permission denied", target)
            return install(target, label, metadata, content, mode)

        patch.setattr(provmanager, "_install_managed_file", fail_second)
        failed = request(submit, fields)
        assert failed.status == "500 Internal Server Error"
        assert b"All attempted file changes were rolled back" in failed.body
    assert all(path.read_bytes() == b"# old output\n" for path in targets[:2])
    assert not list(Path(config.lock_dir).glob("published-*.json"))
    result = request(submit, fields)
    assert result.status == "200 OK" and b"Republished 2 host files" in result.body
    assert [path.read_bytes() for path in targets[:2]] == [b"# updated alpha.example\n", b"# updated beta.example\n"]
    assert not targets[2].exists()
    assert len(list(Path(config.lock_dir).glob(f"published-{kind}-*.json"))) == 2
    assert b"All published files are current." in request(review).body


def test_inventory_preview_filters_hosts_and_keeps_output_untouched(tmp_path: Path, monkeypatch) -> None:
    config = replace(_config(tmp_path), inventory_output_file=str(tmp_path / "inventory.yml"))
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n"
        "  - {id: b, hostname: beta.example, provisioning_state: staged, inventory_groups: [web]}\n"
        "  - {id: a, hostname: alpha.example, provisioning_state: ready, ipv4_address: 192.0.2.10, inventory_groups: [web, linux], inventory_variables: {site: lab, api_token: hidden-value}, variables: {token: private-value}}\n"
        "  - {id: c, hostname: disabled.example, provisioning_state: ready, enabled: false, inventory_groups: [disabled_group]}\n"
        "  - {id: d, hostname: draft.example}\n"
        "  - {id: e, hostname: invalid.example, provisioning_state: ready}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr("provmanager._validated_catalog_snapshot", lambda config: (
        {"hosts": load_catalog(config.hosts_file)},
        [
            Finding("error", "invalid.example", "Invalid host", catalog="hosts", record_id="e"),
            Finding("warning", "alpha.example", "Installer warning", catalog="hosts", record_id="a"),
        ],
    ))
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "preview"}))
    response = _dispatch("action=preview", viewer, config)
    assert response.status == "200 OK"
    assert b"2 included, 3 excluded" in response.body
    included_hosts = response.body.split(b"<h2>Included hosts</h2>", 1)[1].split(b"<h2>Excluded hosts</h2>", 1)[0]
    assert b'<a href="?action=host_view&amp;id=a">alpha.example</a>' in included_hosts
    assert b"linux, web" in included_hosts
    assert b'href="?action=validate&amp;host_id=a&amp;severity=warning">View validation warnings</a>' in included_hosts
    assert b"disabled.example" not in included_hosts
    inventory = response.body.split(b"<pre>", 1)[1].split(b"</pre>", 1)[0]
    assert inventory == (
        b"all:\n  hosts:\n    alpha.example:\n      ansible_host: 192.0.2.10\n"
        b"      api_token: &#x27;[redacted]&#x27;\n      site: lab\n    beta.example: {}\n"
        b"  children:\n    linux:\n      hosts:\n        alpha.example: {}\n"
        b"    web:\n      hosts:\n        alpha.example: {}\n        beta.example: {}\n"
    )
    assert b"Has validation errors" in response.body
    assert b'href="?action=validate&amp;host_id=e&amp;severity=error">View validation errors</a>' in response.body
    assert response.body.count(b">View validation errors</a>") == 1
    assert b"Provisioning state must be ready or staged" in response.body
    assert b"private-value" not in response.body
    assert b"hidden-value" not in response.body
    assert not Path(config.inventory_output_file).exists()
    filtered = _dispatch("action=preview&group=linux", viewer, config).body
    assert b'<option value="linux" selected>linux</option>' in filtered
    assert b"1 included, 0 excluded" in filtered
    assert b"alpha.example" in filtered and b"beta.example" not in filtered
    disabled = _dispatch("action=preview&group=disabled_group", viewer, config).body
    assert b"0 included, 1 excluded" in disabled
    assert b"disabled.example</a> " in disabled
    assert b"The requested inventory group was not found." in _dispatch("action=preview&group=unknown", viewer, config).body
    assert _dispatch("action=preview", replace(viewer, capabilities=frozenset({"preview"})), config).status.startswith("403")


@pytest.mark.parametrize("query", [
    "action=preview", "action=validate", "action=validate&host_id=only",
    "action=hosts", "action=host_view&id=only",
])
def test_catalog_views_with_validation_read_each_catalog_once(tmp_path: Path, monkeypatch, query: str) -> None:
    config = _config(tmp_path)
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords: [{id: only, hostname: only.example, mac_addresses: ['02:00:00:00:00:01']}]\n",
        encoding="utf-8",
    )
    reads = []

    def track_load(path, locations=None):
        reads.append(path)
        return load_catalog(path, locations)

    monkeypatch.setattr("provmanager.load_catalog", track_load)
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "preview"}))
    response = _dispatch(query, viewer, config)
    assert response.status == "200 OK"
    assert reads == [config.hosts_file, config.installers_file, config.roles_file, config.templates_file]


def test_template_detail_lists_variable_requirements_and_default_availability(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords:\n"
        "  - {id: setup, name: Setup, optional_variables: [flag], "
        "required_variables: [site], variable_defaults: {flag: false}}\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"catalogs_read", "preview"}))
    body = _dispatch("action=template_view&id=setup", viewer, config).body
    assert b"<h2>Template variables</h2>" in body
    assert b"<code>site</code></th><td>Yes</td><td>No</td>" in body
    assert b"<code>flag</code></th><td>No</td><td>Yes</td>" in body


def test_rendered_template_preview_is_allowlisted_escaped_and_authorized(tmp_path: Path) -> None:
    config = _config(tmp_path)
    source = Path(config.templates_root) / "setup.ks"
    source.write_text("{{ site }} {{ count }} {{ api_token }}", encoding="utf-8")
    Path(config.hosts_file).write_text("schema_version: 1\nrecords: [{id: host, template_id: setup, variables: {site: '<lab>', api_token: private-value}}]\n", encoding="utf-8")
    Path(config.templates_file).write_text(
        f"schema_version: 1\nrecords: [{{id: setup, name: Setup, template_type: kickstart, content_path: '{source}', optional_variables: [site, count, api_token], variable_defaults: {{site: default, count: 0}}}}]\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    query = "action=template_preview&host_id=host&template_id=setup"
    detail = _dispatch("action=host_view&id=host", viewer, config).body
    assert b"Create snapshot" in detail
    assert b"action=template_preview" not in detail
    response = _dispatch(query, viewer, config)
    assert response.status == "200 OK"
    assert b"<pre>&lt;lab&gt; 0 [redacted]</pre>" in response.body
    assert b"private-value" not in response.body
    assert _dispatch(query, replace(viewer, capabilities=frozenset({"preview"})), config).status.startswith("403")
    source.write_text("{{ site.upper() }}", encoding="utf-8")
    assert b"Unsupported template syntax" in _dispatch(query, viewer, config).body
    source.write_text("{{ missing }}", encoding="utf-8")
    assert b"is not allowlisted" in _dispatch(query, viewer, config).body
    scoped = "action=validate&catalog=templates&record_id=setup"
    source.write_text("# template\n{{ missing }}", encoding="utf-8")
    finding = b"Template variable missing is not allowlisted (source line 2, column 1)."
    assert finding in _dispatch(scoped, viewer, config).body
    assert finding in _dispatch("action=validate", viewer, config).body
    assert finding in _dispatch("action=template_view&id=setup", viewer, config).body
    source.write_text("# template\n{{ missing }}\n  {% unsupported %}", encoding="utf-8")
    body = _dispatch(scoped, viewer, config).body
    assert finding in body
    assert b"Unsupported template syntax at source line 3, column 3." in body
    assert body.count(b"Unsupported template syntax at") == 1
    source.write_text("{{ site }}", encoding="utf-8")
    assert b"No validation findings match" in _dispatch(scoped, viewer, config).body


@pytest.mark.parametrize("hostname", ["host.example", "host"])
def test_host_can_preview_both_typed_templates(tmp_path: Path, hostname: str) -> None:
    config = replace(_config(tmp_path), kickstart_root=str(tmp_path / "kickstart"), tftp_root=str(tmp_path / "efi"))
    Path(config.hosts_file).write_text(
        f"schema_version: 1\nrecords: [{{id: host, hostname: {hostname}, provisioning_state: ready, "
        "mac_addresses: ['02:00:00:00:00:01', '02:00:00:00:00:02'], ipv4_address: 192.0.2.10, "
        "role_ids: [base, updates], installer_id: image, kickstart_template_id: ks, boot_template_id: boot, "
        "variables: {installer_kernel_path: ignored}}]\n",
        encoding="utf-8",
    )
    ks, boot = (Path(config.templates_root) / name for name in ("setup.ks", "grub.cfg"))
    ks.write_text("# Kickstart preview {{ ipv4_address }} {{ mac_address }} {{ mac_addresses }} {{ role_ids }}", encoding="utf-8")
    boot.write_text(
        "# Boot preview for {{ hostname }} ({{ short_hostname }}): /{{ installer_kernel_path }} /{{ installer_initrd_path }} /{{ installer_efi_path }}\n"
        "inst.ks={{ installer_kickstart_path }} inst.stage2={{ installer_stage2_path }}",
        encoding="utf-8",
    )
    Path(config.installers_file).write_text(
        "schema_version: 1\nrecords: [{id: image, name: Image, kernel_path: os/vmlinuz, initrd_path: os/initrd.img, efi_path: os/boot.efi, "
        "kickstart_path: 'https://install.example/setup.ks', stage2_path: 'https://install.example/rescue/'}]\n",
        encoding="utf-8",
    )
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords:\n"
        f"  - {{id: ks, name: Kickstart, template_type: kickstart, content_path: '{ks}', "
        "optional_variables: [ipv4_address, mac_address, mac_addresses, role_ids]}\n"
        f"  - {{id: boot, name: Boot, template_type: boot, content_path: '{boot}', "
        "optional_variables: [installer_initrd_path, installer_efi_path, installer_kickstart_path, installer_stage2_path], "
        "required_variables: [hostname, short_hostname, installer_kernel_path], variable_defaults: {hostname: fallback.example}}\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    body = _dispatch("action=host_view&id=host", viewer, config).body
    assert body.count(b">Create snapshot</a>") == 1
    assert b"action=template_preview" not in body
    assert b"action=boot_kickstart_preview" not in body
    assert b"must select its template" not in body
    assert b"Missing required template variables" not in body
    for template_id, expected in (
        ("ks", b"# Kickstart preview 192.0.2.10 02:00:00:00:00:01 02:00:00:00:00:01,02:00:00:00:00:02 base,updates"),
        ("boot", f"# Boot preview for {hostname} (host): /os/vmlinuz /os/initrd.img /os/boot.efi\n".encode()
         + b"inst.ks=https://install.example/setup.ks inst.stage2=https://install.example/rescue/"),
    ):
        assert b"<pre>" + expected + b"</pre>" in _dispatch(
            f"action=template_preview&host_id=host&template_id={template_id}", viewer, config,
        ).body
        assert f'<option value="host">{hostname}</option>'.encode() in _dispatch(
            f"action=template_view&id={template_id}", viewer, config,
        ).body
    installer_catalog = Path(config.installers_file)
    original_installer = installer_catalog.read_text(encoding="utf-8")
    installer_catalog.write_text(
        original_installer.replace("https://install.example/setup.ks", "http://provisioning.example/kickstart/{{ short_hostname }}.cfg"),
        encoding="utf-8",
    )
    combined_query = "action=boot_kickstart_preview&host_id=host"
    combined = _dispatch(combined_query, viewer, config)
    target = Path(config.kickstart_root) / "host.cfg"
    assert combined.status == "200 OK"
    assert str(target).encode() in combined.body
    assert b"inst.ks=http://provisioning.example/kickstart/host.cfg" in combined.body
    assert b"<pre># Kickstart preview 192.0.2.10" in combined.body
    assert not target.exists()
    assert _dispatch(combined_query, replace(viewer, capabilities=frozenset({"preview"})), config).status.startswith("403")
    original_hosts = Path(config.hosts_file).read_text(encoding="utf-8")
    Path(config.hosts_file).write_text(
        original_hosts.rstrip()[:-1] + ", {id: other, hostname: host.other.example, kickstart_template_id: ks}]\n",
        encoding="utf-8",
    )
    assert b"Kickstart publish filename conflicts" in _dispatch(combined_query, viewer, config).body
    Path(config.hosts_file).write_text(original_hosts, encoding="utf-8")
    installer_catalog.write_text(original_installer, encoding="utf-8")
    installer_catalog.write_text(installer_catalog.read_text(encoding="utf-8").replace("https://install.example/setup.ks", "/ks/setup.ks"), encoding="utf-8")
    assert b"inst.ks=/ks/setup.ks inst.stage2=https://install.example/rescue/" in _dispatch(
        "action=template_preview&host_id=host&template_id=boot", viewer, config,
    ).body
    installer_catalog.write_text(installer_catalog.read_text(encoding="utf-8").replace("/ks/setup.ks", "ftp://install.example/setup.ks"), encoding="utf-8")
    assert b"kickstart_path must be a local file path or a credential-free HTTP(S) URL" in _dispatch(
        "action=validate&catalog=installers&record_id=image", viewer, config,
    ).body
    installer_catalog.write_text(
        installer_catalog.read_text(encoding="utf-8")
        .replace("ftp://install.example/setup.ks", "/ks/setup.ks")
        .replace("kernel_path: os/vmlinuz, ", ""),
        encoding="utf-8",
    )
    assert b"Missing required template variables: installer_kernel_path." in _dispatch(
        "action=validate&host_id=host", viewer, config,
    ).body
    assert _dispatch("action=template_preview&host_id=host&template_id=boot", viewer, config).status.startswith("400")
    hosts = Path(config.hosts_file)
    hosts.write_text(hosts.read_text(encoding="utf-8").replace("boot_template_id: boot", "boot_template_id: ks"), encoding="utf-8")
    assert b"Referenced boot template must have template_type: boot." in _dispatch(
        "action=validate&host_id=host", viewer, config,
    ).body


@pytest.mark.parametrize("interface_allowlist", ["interfaces", "interfaces.eno2.ipv4_netmask"])
def test_template_preview_resolves_individual_and_provisioning_interface_fields(tmp_path: Path, interface_allowlist: str) -> None:
    config = _config(tmp_path)
    source = Path(config.templates_root) / "setup.ks"
    source.write_text("{{ provisioning_interface_key }} {{ ipv4_address }} {{ interfaces.eno2.ipv4_address }} {{ interfaces.eno2.ipv4_netmask }}", encoding="utf-8")
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n"
        "  - id: host\n    hostname: host.example\n    provisioning_interface: eno1\n    interfaces:\n"
        "      eno1: {mac_address: '02:00:00:00:00:01', ipv4_address: 192.0.2.10, ipv4_netmask: 255.255.255.0}\n"
        "      eno2: {mac_address: '02:00:00:00:00:02', ipv4_address: 198.51.100.10, ipv4_netmask: 255.255.255.0}\n",
        encoding="utf-8",
    )
    Path(config.templates_file).write_text(
        f"schema_version: 1\nrecords: [{{id: ks, name: Setup, template_type: kickstart, content_path: '{source}', "
        f"optional_variables: [provisioning_interface_key, ipv4_address, {interface_allowlist}], "
        "required_variables: [interfaces.eno2.ipv4_address]}]\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    query = "action=template_preview&host_id=host&template_id=ks"
    assert b"<pre>eno1 192.0.2.10 198.51.100.10 255.255.255.0</pre>" in _dispatch(query, viewer, config).body
    assert b"No validation findings" in _dispatch("action=validate&host_id=host", viewer, config).body
    hosts = Path(config.hosts_file)
    original = hosts.read_text(encoding="utf-8")
    hosts.write_text(original.replace("192.0.2.10, ipv4_netmask: 255.255.255.0", "192.0.2.10, ipv4_netmask: 255.255.255.0, ipv4_gateway: 198.51.100.1"), encoding="utf-8")
    assert b"Interface eno1 has an IPV4 gateway outside its subnet." in _dispatch(
        "action=validate&host_id=host", viewer, config,
    ).body
    hosts.write_text(original.replace("198.51.100.10", "invalid"), encoding="utf-8")
    assert b"Interface eno2 has an invalid ipv4_address." in _dispatch("action=validate&host_id=host", viewer, config).body
    assert b"Missing required template variables: interfaces.eno2.ipv4_address." in _dispatch(query, viewer, config).body


def test_template_resolves_network_aliases_per_host(tmp_path: Path) -> None:
    config = replace(_config(tmp_path), kickstart_root=str(tmp_path / "kickstart"), tftp_root=str(tmp_path / "efi"))
    hosts = Path(config.hosts_file)
    host_yaml = (
        "schema_version: 1\nrecords:\n"
        "  - {id: one, hostname: one.example, provisioning_interface: eno1, network_interfaces: {storage: eno1}, "
        "interfaces: {eno1: {connection_name: 'Storage one', mac_address: '02:00:00:00:00:01', ipv4_address: 192.0.2.10, ipv4_netmask: 255.255.255.0}}}\n"
        "  - {id: two, hostname: two.example, provisioning_interface: enp5s0, network_interfaces: {storage: enp5s0}, "
        "interfaces: {enp5s0: {connection_name: 'Storage two', mac_address: '02:00:00:00:00:02', ipv4_address: 192.0.2.11, ipv4_netmask: 255.255.255.0}}}\n"
    )
    hosts.write_text(host_yaml, encoding="utf-8")
    source = Path(config.templates_root) / "network.txt"
    source.write_text("{{ networks.storage.interface_key }} {{ networks.storage.ipv4_address }}{{ networks.storage.ipv4_prefix }} {{ networks.storage.connection_name }}", encoding="utf-8")
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords:\n"
        f"  - {{id: ks, name: Kickstart, template_type: kickstart, content_path: '{source}', optional_variables: [networks]}}\n"
        f"  - {{id: boot, name: Boot, template_type: boot, content_path: '{source}', "
        "optional_variables: [networks.storage.interface_key, networks.storage.ipv4_address, networks.storage.ipv4_prefix, networks.storage.connection_name]}\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    for template in ("ks", "boot"):
        for host, expected in (("one", b"eno1 192.0.2.10/24 Storage one"), ("two", b"enp5s0 192.0.2.11/24 Storage two")):
            preview = _dispatch(f"action=template_preview&host_id={host}&template_id={template}", viewer, config)
            assert b"<pre>" + expected + b"</pre>" in preview.body
    assert b"No validation findings" in _dispatch("action=validate", viewer, config).body
    hosts.write_text(host_yaml.replace("'Storage one'", "' '"), encoding="utf-8")
    assert b"Interface eno1 has an invalid connection_name." in _dispatch("action=validate&host_id=one", viewer, config).body
    hosts.write_text(host_yaml.replace("storage: eno1", "storage: absent"), encoding="utf-8")
    assert b"Network storage must reference an interface defined on this host." in _dispatch(
        "action=validate&host_id=one", viewer, config,
    ).body
    assert b"Template variable networks.storage.interface_key has no value." in _dispatch(
        "action=template_preview&host_id=one&template_id=ks", viewer, config,
    ).body


def test_template_detail_offers_preview_for_associated_hosts(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords: [{id: setup, name: Setup}]\n", encoding="utf-8",
    )
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords: [{id: 'host&one', hostname: '<lab>', template_id: setup}, "
        "{id: unrelated, hostname: other.example}]\n", encoding="utf-8",
    )
    query = "action=template_view&id=setup"
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read", "preview"}))
    body = _dispatch(query, viewer, config).body
    selector = body.split(b'<select id="preview-host"', 1)[1].split(b"</select>", 1)[0]
    assert body.index(b"Validate template") < body.index(b"<h2>Rendered preview</h2>")
    assert body.index(b"Validate template") < body.index(b"<h2>Template source</h2>")
    assert b'<option value="host&amp;one">&lt;lab&gt;</option>' in selector
    assert b"unrelated" not in selector
    assert b'name="template_id" value="setup"' in body
    reader = replace(viewer, capabilities=viewer.capabilities - {"hosts_read"})
    assert b'id="preview-host"' not in _dispatch(query, reader, config).body


def test_template_detail_source_preview_is_bounded_escaped_and_authorized(tmp_path: Path) -> None:
    root = tmp_path / "kickstart"
    root.mkdir()
    source = root / "setup.ks"
    source.write_text("<script>sample</script>", encoding="utf-8")
    config = replace(_config(tmp_path), templates_root=str(root))
    Path(config.templates_file).write_text(
        f"schema_version: 1\nrecords:\n  - {{id: setup, name: Setup, template_type: kickstart, content_path: '{source}'}}\n",
        encoding="utf-8",
    )
    query = "action=template_view&id=setup"
    reader = Identity("reader", "Reader", frozenset(), frozenset({"catalogs_read"}))
    viewer = replace(reader, capabilities=reader.capabilities | {"preview"})
    assert b"Template source" not in _dispatch(query, reader, config).body
    assert b"<pre>&lt;script&gt;sample&lt;/script&gt;</pre>" in _dispatch(query, viewer, config).body
    assert b"Template source is unavailable" in _dispatch(query, viewer, replace(config, max_template_bytes=2)).body
    outside = tmp_path / "outside.ks"
    source.rename(outside)
    source.symlink_to(outside)
    body = _dispatch(query, viewer, config).body
    assert b"Template source is unavailable" in body
    assert b"sample" not in body


def test_host_detail_shows_only_its_findings_to_validation_users(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n"
        "  - {id: first, hostname: shared.example, mac_addresses: ['02:00:00:00:00:01'], provisioning_state: unknown}\n"
        "  - {id: second, hostname: shared.example, mac_addresses: []}\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "preview"}))
    action = "action=host_view&id=first"
    response = _dispatch(action, viewer, config)
    assert b"Validation findings" in response.body
    assert b'action=validate&amp;host_id=first' in response.body
    assert b"Provisioning state must be one of" in response.body
    assert b'<span class="severity severity-error">Error</span> Provisioning state' in response.body
    assert b"Hosts, line 3, column" in response.body
    assert b"At least one MAC address is required" not in response.body
    reader = replace(viewer, capabilities=frozenset({"hosts_read"}))
    assert b"Validation findings" not in _dispatch(action, reader, config).body
    scoped = _dispatch("action=validate&host_id=first&severity=error", viewer, config)
    assert b"Provisioning state must be one of" in scoped.body
    assert b"At least one MAC address is required" not in scoped.body
    assert b'name="host_id" value="first"' in scoped.body
    assert _dispatch("action=validate&host_id=missing", viewer, config).status.startswith("404")
    assert _dispatch("action=validate&host_id=first", reader, config).status.startswith("403")


@pytest.mark.parametrize("action, location", [
    ("installer_view", b"Installers"),
    ("role_view", b"Ansible Roles"),
    ("template_view", b"Templates"),
])
def test_catalog_detail_shows_findings_for_its_catalog(tmp_path: Path, action: str, location: bytes) -> None:
    config = _config(tmp_path)
    for path in (config.installers_file, config.roles_file, config.templates_file):
        Path(path).write_text("schema_version: 1\nrecords:\n  - {id: shared, name: Shared, enabled: 'false'}\n", encoding="utf-8")
    reader = Identity("viewer", "Viewer", frozenset(), frozenset({"catalogs_read"}))
    viewer = replace(reader, capabilities=reader.capabilities | {"preview"})
    query = f"action={action}&id=shared"
    body = _dispatch(query, viewer, config).body
    assert b"Validation findings" in body
    assert body.count(b"Enabled must be true or false.") == 1
    assert b"Enabled must be true or false. (" + location + b", line 3, column" in body
    assert b"Validation findings" not in _dispatch(query, reader, config).body
    catalog = {"installer_view": "installers", "role_view": "roles", "template_view": "templates"}[action]
    scope = f"action=validate&catalog={catalog}&record_id=shared"
    href = scope.replace("&", "&amp;").encode()
    assert href in body
    assert href in _dispatch(f"action={catalog}", viewer, config).body
    scoped = _dispatch(scope + "&severity=error", viewer, config)
    assert scoped.status == "200 OK"
    assert scoped.body.count(b"Enabled must be true or false.") == 1
    assert href in scoped.body
    assert _dispatch(scope, replace(viewer, capabilities=frozenset({"preview"})), config).status.startswith("403")


def test_auditor_navigation_includes_settings_and_audit(tmp_path: Path) -> None:
    config = _config(tmp_path)
    auditor = Identity("auditor", "Auditor", frozenset(), frozenset({"hosts_read", "catalogs_read", "settings_read", "audit_read"}))
    response = _dispatch("action=hosts", auditor, config)
    assert b">Settings</a>" in response.body
    assert b">Audit Log</a>" in response.body
    assert b">Operations</a>" not in response.body


def test_list_name_links_to_stable_record_id(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: host-001, hostname: example.test}\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read"}))
    response = _dispatch("action=hosts", viewer, config)
    assert b"?action=host_view&amp;id=host-001" in response.body


@pytest.mark.parametrize("catalog, kind, name, first_fields, grouped_fields", [
    ("hosts", "host", "hostname", ["ID", "Hostname", "Description", "Enabled"],
     ["Ansible Roles", "Inventory Groups", "Inventory Variables"]),
    ("installers", "installer", "name", ["ID", "Name", "Description", "Enabled", "Source Type"],
     ["Kernel Path", "Initrd Path", "EFI Path"]),
    ("roles", "role", "name", ["ID", "Name", "Description", "Enabled", "Type"],
     ["Optional Variables", "Required Variables", "Variable Defaults"]),
    ("templates", "template", "name", ["ID", "Name", "Description", "Enabled", "Template Type"],
     ["Optional Variables", "Required Variables", "Variable Defaults"]),
])
def test_detail_fields_follow_catalog_order(tmp_path, catalog, kind, name, first_fields, grouped_fields):
    config = _config(tmp_path)
    fields = {"id": "record", name: "demo", "created_by": "admin", "custom_field": "preserved"}
    fields.update({("role_ids" if label == "Ansible Roles" else label.lower().replace(" ", "_")): "value"
                   for label in [*first_fields[4:], *grouped_fields]})
    Path(getattr(config, f"{catalog}_file")).write_text(
        provmanager.yaml.safe_dump({"schema_version": 1, "records": [fields]}), encoding="utf-8"
    )
    reader = Identity("reader", "Reader", frozenset(), frozenset({"hosts_read", "catalogs_read"}))
    response = _dispatch(f"action={kind}_view&id=record", reader, config)
    labels = [label.decode() for label in re.findall(rb'<th scope="row">([^<]+)</th>', response.body)]
    assert labels[:len(first_fields)] == first_fields
    start = labels.index(grouped_fields[0])
    assert labels[start:start + len(grouped_fields)] == grouped_fields
    assert "Custom Field" in labels
    assert labels[-2:] == ["Updated At", "Updated By"]


def test_detail_page_escapes_all_values_and_is_read_only(tmp_path: Path) -> None:
    config = _config(tmp_path)
    path = Path(config.hosts_file)
    path.write_text(
        "schema_version: 1\nrecords:\n  - id: host-001\n    hostname: example.test\n    description: '<img src=x onerror=alert(1)>'\n",
        encoding="utf-8",
    )
    before = path.read_bytes()
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read"}))
    response = _dispatch("action=host_view&id=host-001", viewer, config)
    assert response.status == "200 OK"
    assert b"<img src=x" not in response.body
    assert b"onerror" not in response.body
    assert path.read_bytes() == before


def test_missing_detail_id_is_bad_request(tmp_path: Path) -> None:
    config = _config(tmp_path)
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read"}))
    assert _dispatch("action=host_view", viewer, config).status == "400 Bad Request"


def test_unknown_detail_id_is_not_found(tmp_path: Path) -> None:
    config = _config(tmp_path)
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read"}))
    assert _dispatch("action=host_view&id=missing", viewer, config).status == "404 Not Found"


def test_direct_catalog_detail_requires_catalog_permission(tmp_path: Path) -> None:
    config = _config(tmp_path)
    host_only = Identity("user", "User", frozenset(), frozenset({"hosts_read"}))
    response = _dispatch("action=installer_view&id=installer-1", host_only, config)
    assert response.status == "403 Forbidden"


def test_detail_page_redacts_sensitive_keys(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n  - id: host-001\n    hostname: example.test\n    api_token: do-not-display\n    variables:\n      admin_password: also-hidden\n      locale: en_US\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read"}))
    response = _dispatch("action=host_view&id=host-001", viewer, config)
    assert b"do-not-display" not in response.body
    assert b"also-hidden" not in response.body
    assert response.body.count(b"[redacted]") == 2
    assert b'<tr><th scope="row">locale</th><td>en_US</td></tr>' in response.body


def test_host_detail_links_named_catalog_references_in_role_order(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.installers_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: installer-1, name: Example Linux}\n", encoding="utf-8",
    )
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: template-1, name: Standard Build}\n", encoding="utf-8",
    )
    Path(config.roles_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: role-1, name: Base}\n  - {id: role-2, name: Monitoring}\n", encoding="utf-8",
    )
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n  - id: host-1\n    hostname: host.example\n    installer_id: installer-1\n    template_id: template-1\n    role_ids: [role-2, role-1, missing-role-9]\n",
        encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"hosts_read", "catalogs_read"}))
    response = _dispatch("action=host_view&id=host-1", viewer, config)
    assert b"?action=installer_view&amp;id=installer-1" in response.body
    assert b">Example Linux</a>" in response.body
    assert b"?action=template_view&amp;id=template-1" in response.body
    assert response.body.index(b">Monitoring</a>") < response.body.index(b">Base</a>")
    assert b"Installer</th>" in response.body and b"Ansible Roles</th>" in response.body
    assert b"<strong>Missing Ansible role</strong>" in response.body
    assert b"missing-role-9" not in response.body



def test_catalog_detail_lists_inbound_dependencies(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.installers_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: installer-1, name: Example Linux}\n", encoding="utf-8",
    )
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: host-1, hostname: host.example, installer_id: installer-1}\n", encoding="utf-8",
    )
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords:\n  - {id: template-1, name: Standard Build, installer_id: installer-1}\n", encoding="utf-8",
    )
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"catalogs_read", "hosts_read"}))
    response = _dispatch("action=installer_view&id=installer-1", viewer, config)
    assert b"Referenced by" in response.body
    assert b"?action=host_view&amp;id=host-1" in response.body
    assert b"?action=template_view&amp;id=template-1" in response.body
