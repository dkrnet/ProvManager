# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only record, relationship, and path validation tests."""

from dataclasses import replace
from pathlib import Path

from provmanager import Config, Identity, _snapshot_restore_conflicts, dispatch, validate_catalogs, yaml


def _catalog(path: Path, records: str) -> None:
    path.write_text("schema_version: 1\nrecords:\n" + records, encoding="utf-8")


def _config(tmp_path: Path) -> Config:
    ansible = tmp_path / "ansible"
    kickstart = tmp_path / "kickstart"
    source_root = tmp_path / "template-sources"
    source_root.mkdir()
    tftp = tmp_path / "tftp"
    ansible.mkdir()
    kickstart.mkdir()
    tftp.mkdir()
    hosts = tmp_path / "hosts.yaml"
    installers = tmp_path / "installers.yaml"
    roles = tmp_path / "roles.yaml"
    templates = tmp_path / "templates.yaml"
    for path in (hosts, installers, roles, templates):
        _catalog(path, " []\n")
    return replace(
        Config(), hosts_file=str(hosts), installers_file=str(installers), roles_file=str(roles), templates_file=str(templates),
        ansible_root=str(ansible), kickstart_root=str(kickstart), tftp_root=str(tftp), templates_root=str(source_root),
    )


def test_boot_and_kickstart_sources_must_be_separate_from_published_files(tmp_path: Path) -> None:
    config = _config(tmp_path)
    for template_type, published_root in (("boot", config.tftp_root), ("kickstart", config.kickstart_root)):
        old_source = Path(published_root) / "template.cfg"
        old_source.write_text("# template\n", encoding="utf-8")
        catalog = Path(config.templates_file)

        def set_source(source):
            _catalog(catalog, f"  - {{id: t, name: Template, template_type: {template_type}, content_path: '{source}'}}\n")

        set_source(old_source)
        assert any("outside its approved root" in finding.message for finding in validate_catalogs(config))
        overlapping = replace(config, templates_root=published_root)
        assert any("TEMPLATES_ROOT must be absolute and separate" in finding.message for finding in validate_catalogs(overlapping))
        new_source = Path(config.templates_root) / "template.cfg"
        new_source.write_text("# template\n", encoding="utf-8")
        set_source(new_source)
        assert not any(finding.severity == "error" for finding in validate_catalogs(config))


def test_valid_empty_catalogs_produce_information_only(tmp_path: Path) -> None:
    config = _config(tmp_path)
    findings = validate_catalogs(config)
    assert [(item.severity, item.message) for item in findings] == [("information", "No validation findings were reported.")]


def test_inventory_groups_reject_reserved_and_duplicate_names(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - {id: a, hostname: a.example, mac_addresses: ['02:00:00:00:00:01'], inventory_groups: [all]}\n"
        "  - {id: b, hostname: b.example, mac_addresses: ['02:00:00:00:00:02'], inventory_groups: [web, web]}\n",
    )
    reserved, duplicate = validate_catalogs(config)
    assert "reserved" in reserved.message and reserved.location.startswith("Hosts, line 3, column ")
    assert "duplicate names" in duplicate.message and duplicate.location.startswith("Hosts, line 4, column ")


def test_inventory_variables_reject_reserved_keys_and_nonliteral_values(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - {id: a, hostname: a.example, mac_addresses: ['02:00:00:00:00:01'], inventory_variables: {ansible_host: example}}\n"
        "  - {id: b, hostname: b.example, mac_addresses: ['02:00:00:00:00:02'], inventory_variables: {site: '{{ other }}'}}\n"
        "  - {id: c, hostname: c.example, mac_addresses: ['02:00:00:00:00:03'], inventory_variables: {site: [lab]}}\n",
    )
    reserved, expression, collection = validate_catalogs(config)
    assert "reserved" in reserved.message
    assert "Template expressions are unsupported" in expression.message
    assert "must be text, numbers, or booleans" in collection.message


def test_ready_host_reports_invalid_selected_catalog_records(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(Path(config.installers_file), "  - {id: image, name: Image}\n")
    _catalog(Path(config.templates_file), "  - {id: setup, name: Setup, template_type: invalid}\n")
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n    hostname: host.example\n"
        "    mac_addresses: ['02:00:00:00:00:01']\n"
        "    provisioning_state: ready\n    installer_id: image\n    template_id: setup\n"
        "  - {id: draft, hostname: draft.example, mac_addresses: ['02:00:00:00:00:02'], installer_id: image, template_id: setup}\n",
    )
    findings = [item for item in validate_catalogs(config) if item.message.startswith("The selected") and "validation errors" in item.message]
    assert [(item.resource, item.message, item.location) for item in findings] == [
        ("host.example", "The selected installer has validation errors.", "Hosts, line 7, column 19"),
        ("host.example", "The selected template has validation errors.", "Hosts, line 8, column 18"),
    ]


def test_staged_host_reports_invalid_direct_and_template_roles(tmp_path: Path) -> None:
    config = _config(tmp_path)
    missing_role = Path(config.ansible_root) / "missing"
    content = Path(config.templates_root) / "setup.ks"
    content.touch()
    _catalog(Path(config.roles_file), f"  - {{id: base, name: Base, role_path: '{missing_role}'}}\n")
    _catalog(Path(config.templates_file), f"  - {{id: setup, name: Setup, template_type: kickstart, content_path: '{content}', role_ids: [base]}}\n")
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n    hostname: host.example\n"
        "    mac_addresses: ['02:00:00:00:00:01']\n"
        "    provisioning_state: staged\n    template_id: setup\n    role_ids: [base]\n",
    )
    findings = [(item.message, item.location) for item in validate_catalogs(config) if item.resource == "host.example"]
    assert ("A role selected by this host has validation errors.", "Hosts, line 8, column 15") in findings
    assert ("The selected template references a role with validation errors.", "Hosts, line 7, column 18") in findings


def test_ready_host_checks_required_template_values_with_host_precedence(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(Path(config.templates_file), "  - {id: t, name: Setup, required_variables: [site, count, flag], variable_defaults: {site: lab, flag: false}}\n")
    hosts = Path(config.hosts_file)
    prefix = "  - {id: h, hostname: host.example, mac_addresses: ['02:00:00:00:00:01'], provisioning_state: ready, template_id: t, variables: "
    _catalog(hosts, prefix + "{count: 0}}\n")
    assert not any("Missing required template variables" in item.message for item in validate_catalogs(config))
    _catalog(hosts, prefix + "{site: null}}\n")
    finding, = [item for item in validate_catalogs(config) if item.message.startswith("Missing required template variables")]
    assert finding.message == "Missing required template variables: count, site."
    assert finding.location.startswith("Hosts, line 3, column ")


def test_ready_host_requires_values_for_placeholders_used_in_source(tmp_path: Path) -> None:
    config = _config(tmp_path)
    source = Path(config.templates_root) / "setup.ks"
    source.write_text("# Site: {{ site }}", encoding="utf-8")
    _catalog(Path(config.templates_file), f"  - {{id: t, name: Setup, template_type: kickstart, content_path: '{source}', optional_variables: [site, unused]}}\n")
    host = "  - {id: h, hostname: host.example, mac_addresses: ['02:00:00:00:00:01'], provisioning_state: ready, template_id: t"
    _catalog(Path(config.hosts_file), host + "}\n")
    assert any(item.message == "Missing required template variables: site." for item in validate_catalogs(config))
    _catalog(Path(config.hosts_file), host + ", variables: {site: [lab]}}\n")
    finding, = [item for item in validate_catalogs(config) if item.message == "Template variable site must have a scalar value."]
    assert finding.location.startswith("Hosts, line 3, column ")
    _catalog(Path(config.hosts_file), host + ", variables: {site: lab}}\n")
    assert not any(item.message.startswith("Missing required template variables") for item in validate_catalogs(config))
    assert not any("must have a scalar value" in item.message for item in validate_catalogs(config))


def test_template_reports_non_scalar_defaults_without_a_host(tmp_path: Path) -> None:
    config = _config(tmp_path)
    source = Path(config.templates_root) / "setup.ks"
    source.write_text("{{ site }} {{ count }}", encoding="utf-8")
    _catalog(
        Path(config.templates_file),
        "  - id: setup\n    name: Setup\n    template_type: kickstart\n"
        f"    content_path: '{source}'\n"
        "    optional_variables: [site, count]\n"
        "    variable_defaults: {site: [lab], count: 0}\n",
    )
    finding, = validate_catalogs(config)
    assert finding.message == "Default for template variable site must have a scalar value."
    assert finding.location == "Templates, line 8, column 24"


def test_required_template_variables_must_be_unique_allowlisted_names(tmp_path: Path) -> None:
    config = _config(tmp_path)
    content = Path(config.templates_root) / "setup.ks"
    content.touch()
    fields = f"template_type: kickstart, content_path: '{content}', optional_variables: [site_name]"
    _catalog(
        Path(config.templates_file),
        f"  - {{id: a, name: Valid, {fields}, required_variables: [different]}}\n"
        f"  - {{id: b, name: Invalid, {fields}, required_variables: [site_name, site_name]}}\n"
        f"  - {{id: c, name: Wrong shape, {fields}, required_variables: site_name}}\n",
    )
    duplicate, undeclared, shape = validate_catalogs(config)
    assert "duplicate names" in duplicate.message
    assert "cannot be both optional and required" in undeclared.message
    assert duplicate.location == undeclared.location
    assert undeclared.location.startswith("Templates, line 4, column ")
    assert "must be a list" in shape.message


def test_template_variable_declarations(tmp_path: Path) -> None:
    config = _config(tmp_path)
    content = Path(config.templates_root) / "setup.ks"
    content.touch()
    prefix = f"template_type: kickstart, content_path: '{content}'"
    _catalog(
        Path(config.templates_file),
        f"  - {{id: a, name: Valid, {prefix}, optional_variables: [site_name, disk2]}}\n"
        f"  - {{id: b, name: Duplicate, {prefix}, optional_variables: [site_name, site_name]}}\n"
        f"  - {{id: c, name: Invalid, {prefix}, optional_variables: [site.name, 42]}}\n"
        f"  - {{id: d, name: Omitted, {prefix}}}\n",
    )
    duplicate, invalid = validate_catalogs(config)
    assert duplicate.resource == "Duplicate"
    assert "duplicate names" in duplicate.message
    assert invalid.resource == "Invalid"
    assert invalid.location.startswith("Templates, line 5, column ")


def test_host_variable_declarations(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - {id: a, hostname: a.example, mac_addresses: ['02:00:00:00:00:01'], variables: {site_name: lab}}\n"
        "  - {id: b, hostname: b.example, mac_addresses: ['02:00:00:00:00:02'], variables: [lab]}\n"
        "  - {id: c, hostname: c.example, mac_addresses: ['02:00:00:00:00:03'], variables: {site.name: lab}}\n",
    )
    shape, name = validate_catalogs(config)
    assert shape.resource == "b.example" and "mapping" in shape.message
    assert name.resource == "c.example" and name.location.startswith("Hosts, line 5, column ")


def test_template_variable_defaults_require_an_allowlisted_mapping(tmp_path: Path) -> None:
    config = _config(tmp_path)
    content = Path(config.templates_root) / "setup.ks"
    content.touch()
    common = f"template_type: kickstart, content_path: '{content}', optional_variables: [site_name]"
    _catalog(
        Path(config.templates_file),
        f"  - {{id: a, name: Valid, {common}, variable_defaults: {{site_name: lab}}}}\n"
        f"  - {{id: b, name: Wrong shape, {common}, variable_defaults: [lab]}}\n"
        f"  - {{id: c, name: Undeclared, {common}, variable_defaults: {{other: lab}}}}\n",
    )
    shape, undeclared = validate_catalogs(config)
    assert shape.resource == "Wrong shape" and "mapping" in shape.message
    assert undeclared.resource == "Undeclared" and "optional_variables" in undeclared.message
    assert undeclared.location.startswith("Templates, line 5, column ")


def test_template_size_limit_counts_bytes_and_reports_source_location(tmp_path: Path) -> None:
    config = replace(_config(tmp_path), max_template_bytes=4)
    content = Path(config.templates_root) / "example.ks"
    _catalog(
        Path(config.templates_file),
        "  - id: setup\n    name: Setup\n    template_type: kickstart\n"
        f"    content_path: '{content}'\n",
    )
    content.write_text("éé", encoding="utf-8")
    assert [item.severity for item in validate_catalogs(config)] == ["information"]
    content.write_text("ééé", encoding="utf-8")
    finding, = validate_catalogs(config)
    assert finding.message == "Template content exceeds MAX_TEMPLATE_BYTES (4 bytes)."
    assert finding.location == "Templates, line 6, column 19"


def test_host_state_and_ip_family_findings_point_to_fields(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n"
        "    hostname: host.example\n"
        "    mac_addresses: ['02:00:00:00:00:01']\n"
        "    provisioning_state: [ready]\n"
        "    ipv4_address: '2001:db8::1'\n"
        "    ipv6_address: 192.0.2.1\n",
    )
    state, ipv4, ipv6 = validate_catalogs(config)
    assert state.message.startswith("Provisioning state must be one of")
    assert state.location == "Hosts, line 6, column 25"
    assert ipv4.message == "IPV4 ADDRESS is invalid."
    assert ipv6.message == "IPV6 ADDRESS is invalid."


def test_ready_host_reports_missing_and_disabled_dependencies(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(Path(config.installers_file), "  - {id: image, name: Image, enabled: false}\n")
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n"
        "    hostname: host.example\n"
        "    mac_addresses: ['02:00:00:00:00:01']\n"
        "    provisioning_state: ready\n"
        "    installer_id: image\n",
    )
    assert [(item.message, item.location) for item in validate_catalogs(config) if item.resource == "host.example"] == [
        ("Referenced installer is disabled.", "Hosts, line 7, column 19"),
        ("A ready or staged host must select its template.", "Hosts, line 3, column 5"),
    ]


def test_staged_host_reports_direct_and_template_disabled_roles(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(Path(config.roles_file), "  - {id: base, name: Base, enabled: false}\n")
    _catalog(Path(config.templates_file), "  - {id: setup, name: Setup, role_ids: [base]}\n")
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n"
        "    hostname: host.example\n"
        "    mac_addresses: ['02:00:00:00:00:01']\n"
        "    provisioning_state: staged\n"
        "    template_id: setup\n"
        "    role_ids: [base]\n",
    )
    findings = [(item.message, item.location) for item in validate_catalogs(config) if item.resource == "host.example"]
    assert ("A role selected by this host is disabled.", "Hosts, line 8, column 15") in findings
    assert ("The selected template references a disabled role.", "Hosts, line 7, column 18") in findings


def test_invalid_hosts_yaml_finding_reports_parser_location(tmp_path: Path) -> None:
    config = _config(tmp_path)
    Path(config.hosts_file).write_text(
        "schema_version: 1\nrecords: [private-value}\n", encoding="utf-8"
    )
    finding, = validate_catalogs(config)
    assert finding.resource == "Hosts"
    assert "line 2, column 24" in finding.message
    assert "private-value" not in finding.message


def test_catalog_field_and_missing_field_report_source_locations(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.roles_file),
        "  - id: base\n"
        "    enabled: 'false'\n"
        f"    role_path: '{config.ansible_root}'\n",
    )
    assert [(item.message, item.location) for item in validate_catalogs(config)] == [
        ("A required name is missing.", "Ansible Roles, line 3, column 5"),
        ("Enabled must be true or false.", "Ansible Roles, line 4, column 14"),
    ]


def test_common_catalog_field_validation(tmp_path: Path) -> None:
    config = replace(_config(tmp_path), max_description_chars=5)
    _catalog(
        Path(config.roles_file),
        f"  - {{id: a, name: Invalid, role_path: '{config.ansible_root}', description: [], enabled: 'false'}}\n"
        f"  - {{id: b, name: Long, role_path: '{config.ansible_root}', description: longer, enabled: false}}\n"
        f"  - {{id: c, name: Legacy, role_path: '{config.ansible_root}', description: short}}\n",
    )
    assert [(item.resource, item.message) for item in validate_catalogs(config)] == [
        ("Invalid", "Description must be text."),
        ("Invalid", "Enabled must be true or false."),
        ("Long", "Description exceeds the configured character limit."),
    ]


def test_common_catalog_metadata_validation(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.roles_file),
        f"  - {{id: a, name: Valid, role_path: '{config.ansible_root}', "
        "created_at: 2026-01-01T12:00:00Z, updated_at: '2026-01-01T13:00:00+00:00', created_by: admin}\n"
        f"  - {{id: b, name: Invalid, role_path: '{config.ansible_root}', "
        "created_at: 2026-01-01, updated_at: '2026-01-01T13:00:00+01:00', created_by: ' ', updated_by: []}\n",
    )
    assert [(item.resource, item.message.split()[0]) for item in validate_catalogs(config)] == [
        ("Invalid", field) for field in ("created_at", "updated_at", "created_by", "updated_by")
    ]


def test_host_validation_reports_invalid_fields_and_references(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n    hostname: bad_name\n    mac_addresses: ['not-a-mac']\n    ipv4_address: 999.1.1.1\n    installer_id: missing\n    role_ids: [missing, missing]\n",
    )
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Hostname is not a valid DNS name." in messages
    assert "A MAC address is invalid." in messages
    assert "IPV4 ADDRESS is invalid." in messages
    assert "Referenced installer does not exist." in messages
    assert "Role references must be an ordered list without duplicates." in messages


def test_template_validation_reports_invalid_installer_and_role_references(tmp_path: Path) -> None:
    config = _config(tmp_path)
    content = Path(config.templates_root) / "missing-references.ks"
    content.write_text("# test template\n", encoding="utf-8")
    _catalog(
        Path(config.templates_file),
        "  - id: template-1\n"
        "    name: Missing references\n"
        "    template_type: kickstart\n"
        "    content_path: '" + str(content) + "'\n"
        "    installer_id: missing-installer\n"
        "    role_ids: [missing-role]\n",
    )
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Referenced installer does not exist." in messages
    assert "A referenced role does not exist." in messages


def test_template_validation_reports_duplicate_and_missing_role_references(tmp_path: Path) -> None:
    config = _config(tmp_path)
    content = Path(config.templates_root) / "duplicate-roles.ks"
    content.write_text("# test template\n", encoding="utf-8")
    _catalog(
        Path(config.templates_file),
        "  - id: template-1\n"
        "    name: Duplicate roles\n"
        "    template_type: kickstart\n"
        "    content_path: '" + str(content) + "'\n"
        "    role_ids: [missing-role, missing-role]\n",
    )
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Role references must be an ordered list without duplicates." in messages
    assert "A referenced role does not exist." in messages


def test_role_symlink_escape_is_rejected(tmp_path: Path) -> None:
    config = _config(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = Path(config.ansible_root) / "escaped"
    link.symlink_to(outside, target_is_directory=True)
    _catalog(Path(config.roles_file), "  - {id: role-1, name: escaped, role_path: '" + str(link) + "'}\n")
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Role path is outside the approved Ansible root." in messages


def test_validate_route_is_read_only(tmp_path: Path) -> None:
    config = _config(tmp_path)
    tracked = [Path(config.hosts_file), Path(config.installers_file), Path(config.roles_file), Path(config.templates_file)]
    before = {path: path.read_bytes() for path in tracked}
    viewer = Identity("viewer", "Viewer", frozenset(), frozenset({"preview"}))
    response = dispatch(
        {"QUERY_STRING": "action=validate", "REMOTE_USER": "viewer"},
        config=config,
        identity_resolver=lambda username, active: viewer,
    )
    assert response.status == "200 OK"
    assert b"Read-only validation; no files were changed" in response.body
    assert {path: path.read_bytes() for path in tracked} == before


def test_validate_route_requires_preview_capability(tmp_path: Path) -> None:
    config = _config(tmp_path)
    reader = Identity("reader", "Reader", frozenset(), frozenset({"hosts_read"}))
    response = dispatch(
        {"QUERY_STRING": "action=validate", "REMOTE_USER": "reader"},
        config=config,
        identity_resolver=lambda username, active: reader,
    )
    assert response.status == "403 Forbidden"


def test_malformed_role_reference_type_is_reported_not_raised(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - id: host-1\n    hostname: host.example\n    mac_addresses: ['02:00:00:00:00:01']\n    role_ids: [{bad: value}]\n",
    )
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Role references must be an ordered list without duplicates." in messages


def test_private_ipv4_subnets_are_scoped_by_network_and_cannot_overlap_per_host(tmp_path: Path) -> None:
    config = replace(_config(tmp_path), networks_file=str(tmp_path / "networks.yaml"))
    networks = [
        {"id": "lab-id", "name": "Lab", "key": "lab", "ipv4_network": "192.168.20.0", "ipv4_netmask": "/24"},
        {"id": "storage-id", "name": "Storage", "key": "storage",
         "ipv4_network": "192.168.20.0", "ipv4_netmask": "/25"},
    ]
    Path(config.networks_file).write_text(yaml.safe_dump({"schema_version": 1, "records": networks}))
    source = Path(config.templates_root) / "install.ks"
    source.touch()
    _catalog(Path(config.templates_file),
             f"  - {{id: ks, name: Setup, template_type: kickstart, content_path: '{source}', "
             "network_ids: [lab-id, storage-id]}\n")
    first, second = [
        {"id": key, "hostname": f"{key}.example", "kickstart_template_id": "ks",
         "provisioning_interface": "eth0", "network_interfaces": {key: "eth0"}, "interfaces": {"eth0": {
             "mac_address": f"02:00:00:00:00:0{index}", "ipv4_address": "192.168.20.10", "ipv4_netmask": mask}}}
        for index, (key, mask) in enumerate((("lab", "255.255.255.0"), ("storage", "255.255.255.128")), start=1)
    ]

    def errors():
        Path(config.hosts_file).write_text(yaml.safe_dump({"schema_version": 1, "records": [first, second]}))
        return [finding for finding in validate_catalogs(config) if finding.severity == "error"]

    assert not errors()
    assert not _snapshot_restore_conflicts(config, first, [first, second], networks)
    second["network_interfaces"] = {"lab": "eth0"}
    second["interfaces"]["eth0"]["ipv4_netmask"] = "255.255.255.0"
    duplicate, = errors()
    assert "reuses an IPv4 address" in duplicate.message
    assert _snapshot_restore_conflicts(config, first, [first, second], networks)
    second["interfaces"]["eth0"]["ipv4_address"] = "192.168.20.11"
    second["network_interfaces"]["storage"] = "eth1"
    second["interfaces"]["eth1"] = {"mac_address": "02:00:00:00:00:03"}
    overlap, = errors()
    assert "overlapping IPv4 subnets on this host" in overlap.message


def test_mac_can_be_shared_by_tagged_interfaces_on_the_same_parent_only(tmp_path: Path) -> None:
    config = _config(tmp_path)
    mac = "02:00:00:00:00:30"
    first = {"device_name": "eno2np0.30", "mac_address": mac, "vlan_id": 30}
    second = {"device_name": "eno2np0.40", "mac_address": mac, "vlan_id": 40}
    tagged = {"id": "tagged", "hostname": "tagged.example", "provisioning_interface": "storage",
              "interfaces": {"storage": first, "backup": second}}

    def findings(*hosts):
        Path(config.hosts_file).write_text(yaml.safe_dump({"schema_version": 1, "records": list(hosts)}))
        return [item for item in validate_catalogs(config) if item.severity == "error"]

    assert not findings(tagged)
    second["device_name"] = "eno2np0"
    assert not findings(tagged)
    second["device_name"] = "eno3.40"
    assert "same parent device" in findings(tagged)[0].message
    second["device_name"] = "eno2np0.40"
    del first["vlan_id"]
    assert "must have a VLAN ID" in findings(tagged)[0].message
    first["vlan_id"] = 30
    another = {"id": "other", "hostname": "other.example", "provisioning_interface": "storage",
               "interfaces": {"storage": first}}
    assert "another enabled host" in findings(tagged, another)[0].message


def test_disabled_host_does_not_reserve_network_identifiers(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(
        Path(config.hosts_file),
        "  - {id: old, hostname: old.example, mac_addresses: ['02:00:00:00:00:01'], ipv4_address: 192.0.2.1, enabled: false}\n"
        "  - {id: new, hostname: new.example, mac_addresses: ['02:00:00:00:00:01'], ipv4_address: 192.0.2.1, enabled: true}\n",
    )
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "A MAC address is already used by another enabled host." not in messages
    assert "An IP address is already used by another enabled host." not in messages


def test_ready_host_inherits_nonblocking_installer_warning(tmp_path: Path) -> None:
    config = _config(tmp_path)
    tftp = Path(config.tftp_root)
    for filename in ("kernel", "initrd", "boot.efi"):
        (tftp / filename).touch()
    _catalog(
        Path(config.installers_file),
        f"  - {{id: image, name: Image, source_type: tree, source_path: '{tmp_path}', "
        "architecture: x86_64, boot_modes: [uefi], kernel_path: kernel, initrd_path: initrd, efi_path: boot.efi}\n",
    )
    _catalog(Path(config.hosts_file), "  - {id: h, hostname: host.example, provisioning_state: ready, installer_id: image}\n")
    warnings = [item for item in validate_catalogs(config) if item.severity == "warning"]
    assert [(item.catalog, item.record_id) for item in warnings] == [("installers", "image"), ("hosts", "h")]
    assert warnings[1].message == "The selected installer has validation warnings."


def test_installer_path_inside_configured_root_has_no_allowlist_finding(tmp_path: Path) -> None:
    config = _config(tmp_path)
    root = tmp_path / "installers"
    source = root / "rocky9"
    source.mkdir(parents=True)
    config = replace(config, installer_roots=(str(root),))
    _catalog(Path(config.installers_file), "  - {id: installer-1, name: Rocky 9, source_type: tree, source_path: '" + str(source) + "'}\n")
    messages = [finding.message for finding in validate_catalogs(config)]
    assert not any("installer-root allowlist" in message for message in messages)
    assert "Installer source path is outside the approved installer roots." not in messages


def test_installer_path_outside_configured_root_is_error(tmp_path: Path) -> None:
    config = _config(tmp_path)
    root = tmp_path / "approved"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    config = replace(config, installer_roots=(str(root),))
    _catalog(Path(config.installers_file), "  - {id: installer-1, name: Outside, source_type: tree, source_path: '" + str(outside) + "'}\n")
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Installer source path is outside the approved installer roots." in messages


def test_installer_symlink_cannot_escape_configured_root(tmp_path: Path) -> None:
    config = _config(tmp_path)
    root = tmp_path / "approved"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    link = root / "escaped"
    link.symlink_to(outside, target_is_directory=True)
    config = replace(config, installer_roots=(str(root),))
    _catalog(Path(config.installers_file), "  - {id: installer-1, name: Escaped, source_type: tree, source_path: '" + str(link) + "'}\n")
    messages = [finding.message for finding in validate_catalogs(config)]
    assert "Installer source path is outside the approved installer roots." in messages


def test_selected_templates_must_match_host_installer_when_specified(tmp_path: Path) -> None:
    config = _config(tmp_path)
    _catalog(Path(config.installers_file), "  - {id: rh8, name: RH8}\n  - {id: rh9, name: RH9}\n")
    _catalog(
        Path(config.hosts_file),
        "  - id: host\n    hostname: host.example\n    mac_addresses: ['02:00:00:00:00:01']\n"
        "    installer_id: rh8\n    kickstart_template_id: ks\n    boot_template_id: boot\n",
    )
    source = Path(config.templates_root) / "source.cfg"
    source.write_text("# template\n", encoding="utf-8")
    for installer, expected in (
        ("rh9", {"kickstart template", "boot template"}),
        ("rh8", set()),
        ("", set()),
    ):
        _catalog(
            Path(config.templates_file),
            f"  - {{id: ks, name: Kickstart, template_type: kickstart, content_path: '{source}', installer_id: '{installer}'}}\n"
            f"  - {{id: boot, name: Boot, template_type: boot, content_path: '{source}', installer_id: '{installer}'}}\n",
        )
        findings = [item for item in validate_catalogs(config) if item.catalog == "hosts" and item.severity == "error"]
        assert {item.message for item in findings} == {
            f"The selected {label} specifies an installer that must match the host's installer."
            for label in expected
        }
