# SPDX-License-Identifier: AGPL-3.0-only
"""Read-only filtering, sorting, and pagination tests."""

import html
import json
import re
from dataclasses import replace
from pathlib import Path
from urllib.parse import urlencode

from provmanager import Config, Identity, dispatch


READER = Identity("reader", "Reader", frozenset(), frozenset({"hosts_read", "catalogs_read"}))


def _config(tmp_path: Path, records: str, page_size: int = 50) -> Config:
    hosts = tmp_path / "hosts.yaml"
    hosts.write_text("schema_version: 1\nrecords:\n" + records, encoding="utf-8")
    catalogs = {}
    for name in ("installers", "templates", "roles"):
        path = tmp_path / f"{name}.yaml"
        path.write_text("schema_version: 1\nrecords: []\n", encoding="utf-8")
        catalogs[f"{name}_file"] = str(path)
    return replace(Config(), hosts_file=str(hosts), list_page_size=page_size, **catalogs)


def _request(config: Config, query: str, identity: Identity = READER):
    return dispatch(
        {"QUERY_STRING": "action=hosts&" + query, "REMOTE_USER": "reader"},
        config=config,
        identity_resolver=lambda username, active: identity,
    )


def test_retired_catalog_records_have_a_separate_collapsed_list(tmp_path: Path) -> None:
    config = _config(tmp_path, " []\n", page_size=1)
    for catalog, label in (("hosts", "hosts"), ("installers", "installers"),
                           ("roles", "ansible roles"), ("templates", "templates")):
        name = "hostname" if catalog == "hosts" else "name"
        retirement = "provisioning_state: retired" if catalog == "hosts" else "retired: true"
        Path(getattr(config, f"{catalog}_file")).write_text(
            "schema_version: 1\nrecords:\n"
            f"  - {{id: regular, {name}: regular.example, enabled: false}}\n"
            f"  - {{id: archived-a, {name}: archived-a.example, enabled: false, {retirement}}}\n"
            f"  - {{id: archived-b, {name}: archived-b.example, enabled: false, {retirement}}}\n",
            encoding="utf-8",
        )

        def listing(extra=""):
            return dispatch({"QUERY_STRING": f"action={catalog}{extra}", "REMOTE_USER": "reader"},
                            config=config, identity_resolver=lambda username, active: READER).body

        regular, retired = listing().split(f"<details><summary>Retired {label} (2)</summary>".encode(), 1)
        assert b"regular.example</a>" in regular and b"archived-a.example</a>" not in regular
        assert b"Showing 1 to 1 of 1 matches." in regular
        assert b"archived-a.example</a>" in retired and b"regular.example</a>" not in retired
        assert b'name="retired_page"' in retired
        second = listing("&retired_page=2")
        assert f"<details open><summary>Retired {label} (2)</summary>".encode() in second
        assert b"archived-b.example</a>" in second and b"archived-a.example</a>" not in second
        assert b"regular.example</a>" in second


def test_template_list_displays_and_sorts_by_reference_names(tmp_path: Path) -> None:
    config = _config(tmp_path, " []\n")
    Path(config.installers_file).write_text(
        "schema_version: 1\nrecords: [{id: a, name: Zulu}, {id: z, name: Alpha}]\n", encoding="utf-8"
    )
    Path(config.roles_file).write_text(
        "schema_version: 1\nrecords: [{id: role-1, name: 'Base <Role>'}, {id: role-2, name: Updates}]\n",
        encoding="utf-8",
    )
    Path(config.templates_file).write_text(
        "schema_version: 1\nrecords: [{id: first, name: First, installer_id: a, role_ids: [role-2, role-1]}, "
        "{id: second, name: Second, installer_id: z, role_ids: [missing-role]}]\n", encoding="utf-8"
    )
    page = dispatch({"QUERY_STRING": "action=templates&sort=installer_id&direction=asc", "REMOTE_USER": "reader"},
                    config=config, identity_resolver=lambda *_: READER).body
    assert b">Installer</a>" in page and b">Ansible Roles</a></th>" in page
    assert page.index(b">Second</a>") < page.index(b">First</a>")
    assert b"<td>Zulu</td><td>Updates, Base &lt;Role&gt;</td>" in page
    assert b"<td>Alpha</td><td>missing-role</td>" in page


def test_hosts_list_links_to_scoped_validation_for_authorized_reader(tmp_path: Path) -> None:
    config = _config(tmp_path, "  - {id: a, hostname: alpha.example, mac_addresses: []}\n")
    viewer = replace(READER, capabilities=READER.capabilities | {"preview"})
    assert b'>Validation</a></th>' not in _request(config, "").body
    body = _request(config, "", viewer).body
    assert b'sort=validation&amp;direction=asc">Validation</a>' in body
    assert b'<a href="?action=validate&amp;host_id=a">1 finding</a>' in body


def test_validation_sort_orders_by_finding_count_before_paging(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, mac_addresses: []}\n"
        "  - {id: b, hostname: beta.example, mac_addresses: ['02:00:00:00:00:02']}\n",
        page_size=1,
    )
    viewer = replace(READER, capabilities=READER.capabilities | {"preview"})
    ascending = _request(config, "sort=validation&direction=asc", viewer).body
    descending = _request(config, "sort=validation&direction=desc", viewer).body
    assert b">beta.example</a>" in ascending and b">alpha.example</a>" not in ascending
    assert b">alpha.example</a>" in descending and b">beta.example</a>" not in descending
    assert b'sort=validation&amp;direction=desc">Validation</a>' in ascending


def test_hosts_list_uses_provisioning_interface_addresses(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, provisioning_interface: eno1, interfaces: {"
        "eno1: {mac_address: '02:00:00:00:00:02', ipv4_address: 192.0.2.20}, "
        "eno2: {mac_address: '02:00:00:00:00:03', ipv4_address: 198.51.100.20}}}\n"
        "  - {id: b, hostname: beta.example, ipv4_address: 192.0.2.10, mac_addresses: ['02:00:00:00:00:01']}\n",
    )
    body = _request(config, "sort=ipv4_address").body
    assert b">MAC Address</a>" in body
    assert b"02:00:00:00:00:03" not in body
    assert body.index(b"beta.example") < body.index(b"alpha.example")
    assert b"<td>192.0.2.20</td><td>02:00:00:00:00:02</td>" in body
    assert b"<td>192.0.2.10</td><td>02:00:00:00:00:01</td>" in body
    assert b"198.51.100.20" not in body
    for query in ("192.0.2.20", "02:00:00:00:00:02"):
        filtered = _request(config, "q=" + query).body
        assert b"alpha.example" in filtered and b"beta.example" not in filtered


def test_search_uses_documented_host_fields_and_escapes_query(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, description: web node, enabled: true}\n"
        "  - {id: b, hostname: beta.example, description: database, enabled: true}\n",
    )
    response = _request(config, "q=web")
    assert b"alpha.example" in response.body
    assert b"beta.example" not in response.body
    malicious = _request(config, "q=%22%3E%3Cscript%3E")
    assert b'&quot;&gt;&lt;script&gt;' in malicious.body
    assert b'"><script>' not in malicious.body


def test_search_does_not_match_sensitive_variables(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - id: a\n    hostname: alpha.example\n    enabled: true\n    variables: {admin_password: hidden-needle}\n",
    )
    response = _request(config, "q=hidden-needle")
    assert b"alpha.example" not in response.body
    assert b"Showing 0 to 0 of 0 matches." in response.body


def test_enabled_filter_and_descending_sort(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, enabled: false}\n"
        "  - {id: b, hostname: beta.example, enabled: true}\n"
        "  - {id: c, hostname: charlie.example, enabled: true}\n",
    )
    response = _request(config, "enabled=true&sort=hostname&direction=desc")
    assert b"alpha.example" not in response.body
    assert response.body.index(b"charlie.example") < response.body.index(b"beta.example")


def test_pagination_clamps_page_and_preserves_filters(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, enabled: true}\n"
        "  - {id: b, hostname: beta.example, enabled: true}\n"
        "  - {id: c, hostname: charlie.example, enabled: true}\n",
        page_size=1,
    )
    first = _request(config, "q=example&enabled=true&page=-10")
    assert b'<option value="1" selected>1</option>' in first.body
    assert b"</select> of 3" in first.body
    assert b"page=2" in first.body and b"q=example" in first.body and b"enabled=true" in first.body
    last = _request(config, "page=999")
    assert b'<option value="3" selected>3</option>' in last.body
    assert b"</select> of 3" in last.body
    assert b"charlie.example" in last.body


def test_pagination_controls_appear_above_and_below_table_with_shared_style(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, enabled: true}\n"
        "  - {id: b, hostname: beta.example, enabled: true}\n",
        page_size=1,
    )
    response = _request(config, "page=1")
    marker = b'<form class="pagination" method="get">'
    assert response.body.count(marker) == 2
    table_start = response.body.index(b"<table>")
    table_end = response.body.index(b"</table>")
    positions = [index for index in range(len(response.body)) if response.body.startswith(marker, index)]
    assert positions[0] < table_start < table_end < positions[1]
    assert b".pagination{font-size:.82rem;text-align:right;margin:.5rem 0}" in response.body
    assert response.body.count(b'<select name="page" aria-label="Page" onchange="this.form.submit()">') == 2
    assert response.body.count(b'<option value="1" selected>1</option><option value="2">2</option>') == 2


def test_upper_pagination_shares_summary_row_with_matching_count(tmp_path: Path) -> None:
    config = _config(tmp_path, "  - {id: a, hostname: alpha.example, enabled: true}\n", page_size=1)
    response = _request(config, "page=1")
    summary_start = response.body.index(b'<div class="list-summary">')
    summary_end = response.body.index(b"</div>", summary_start)
    summary = response.body[summary_start:summary_end]
    assert b"Showing 1 to 1 of 1 matches." in summary
    assert b'<select name="page" aria-label="Page"' in summary
    assert b'<option value="1" selected>1</option></select> of 1' in summary
    assert b".list-summary{display:flex;justify-content:space-between;align-items:center;gap:1rem}" in response.body
    assert b".list-summary,.summary-text{font-size:.82rem}" in response.body


def test_host_filters_combine_and_are_preserved_across_navigation(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, enabled: true, provisioning_state: ready, installer_id: i, kickstart_template_id: ks}\n"
        "  - {id: b, hostname: beta.example, enabled: true, provisioning_state: ready, installer_id: i, boot_template_id: ks}\n"
        "  - {id: c, hostname: charlie.example, enabled: true, provisioning_state: staged, installer_id: i, kickstart_template_id: ks}\n"
        "  - {id: d, hostname: delta.example, enabled: true, provisioning_state: ready, installer_id: other, kickstart_template_id: ks}\n"
        "  - {id: e, hostname: echo.example, enabled: true, provisioning_state: ready, installer_id: i, role_ids: [base]}\n",
        page_size=1,
    )
    for path, metadata in (
        (config.installers_file, "id: i, name: Rocky"),
        (config.templates_file, "id: ks, name: Setup, role_ids: [base]"),
        (config.roles_file, "id: base, name: Base"),
    ):
        Path(path).write_text(f"schema_version: 1\nrecords: [{{{metadata}}}]\n", encoding="utf-8")
    filters = "provisioning_state=ready&installer_id=i&template_id=ks&role_id=base&enabled=true&q=example"
    first = _request(config, filters).body
    assert b"Showing 1 to 1 of 2 matches." in first and b">alpha.example</a>" in first
    assert b'<option value="i" selected>Rocky</option>' in first
    assert b'<option value="ks" selected>Setup</option>' in first
    assert b'<option value="base" selected>Base</option>' in first
    assert first.count(b'<input type="hidden" name="role_id" value="base">') == 3
    assert b'page=2&amp;sort=hostname&amp;direction=asc&amp;q=example&amp;enabled=true&amp;provisioning_state=ready' in first
    assert b'sort=hostname&amp;direction=desc&amp;q=example&amp;enabled=true&amp;provisioning_state=ready' in first
    second = _request(config, filters + "&page=2").body
    assert b"Showing 2 to 2 of 2 matches." in second
    assert b">beta.example</a>" in second and b">charlie.example</a>" not in second
    assert b"Showing 1 to 1 of 5 matches." in _request(config, "role_id=base").body


def test_catalog_views_are_saved_explicitly_and_isolated_by_account(tmp_path: Path) -> None:
    directory = tmp_path / "preferences"
    directory.mkdir()
    config = replace(_config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, provisioning_state: ready}\n"
        "  - {id: b, hostname: beta.example, provisioning_state: staged}\n",
    ), per_user_config_dir=str(directory), lock_dir=str(tmp_path), search_history_limit=2)
    other = replace(READER, username="other")

    def request(query, identity=READER, method="GET", body=b""):
        return dispatch(
            {"QUERY_STRING": query, "REMOTE_USER": identity.username, "REQUEST_METHOD": method,
             "CONTENT_TYPE": "application/x-www-form-urlencoded", "PROVMANAGER_CSRF_SECRET": "test-secret" * 4},
            body, config, lambda username, active: identity,
        )

    def view_form(query):
        response = request(query)
        form = response.body.split(b'action="?action=save_catalog_view">', 1)[1].split(b"</form>", 1)[0]
        return urlencode({
            key.decode(): value.decode()
            for key, value in re.findall(rb'name="([^"]+)" value="([^"]*)"', form)
        }).encode()

    query = "action=hosts&q=alpha&provisioning_state=ready&sort=hostname&direction=desc"
    save = view_form(query)
    assert not list(directory.iterdir())
    assert request("action=save_catalog_view").status == "405 Method Not Allowed"
    assert request("action=save_catalog_view", other, "POST", save).status == "403 Forbidden"
    result = request("action=save_catalog_view", method="POST", body=save)
    assert ("Location", "?action=hosts&view_saved=1") in result.headers
    preference, = directory.iterdir()
    assert preference.stat().st_mode & 0o777 == 0o600
    assert b'"provisioning_state": "ready"' in preference.read_bytes()
    restored = request("action=hosts").body
    assert b">alpha.example</a>" in restored and b">beta.example</a>" not in restored
    assert b'<input type="hidden" name="direction" value="desc">' in restored
    assert b">beta.example</a>" in request("action=hosts", other).body
    assert b">beta.example</a>" in request("action=hosts&reset=1").body
    assert b">beta.example</a>" in request("action=hosts&q=beta").body
    assert request("action=save_catalog_view", method="POST", body=save).status == "409 Conflict"
    cleared = view_form("action=hosts&reset=1")
    assert request("action=save_catalog_view", method="POST", body=cleared).status == "303 See Other"
    assert b">beta.example</a>" in request("action=hosts").body
    search_form = request("action=hosts&provisioning_state=ready").body.split(
        b'action="?action=record_catalog_search">', 1,
    )[1].split(b"</form>", 1)[0]
    search_fields = {
        key.decode(): value.decode()
        for key, value in re.findall(rb'name="([^"]+)" value="([^"]*)"', search_form)
    }
    before = preference.read_bytes()
    request("action=hosts&q=ordinary-get")
    assert preference.read_bytes() == before
    for term in ("first", 'second "<tag>"', "FIRST", ""):
        response = request(
            "action=record_catalog_search", method="POST",
            body=urlencode({**search_fields, "q": term}).encode(),
        )
        assert response.status == "303 See Other"
        assert "provisioning_state=ready" in dict(response.headers)["Location"]
    assert json.loads(preference.read_bytes())["search_history"] == ["FIRST", 'second "<tag>"']
    history = request("action=hosts").body
    assert b'aria-controls="catalog-search-history"' in history
    assert history.index(b'data-history-term="FIRST"') < history.index(b'data-history-term="second &quot;&lt;tag&gt;&quot;"')
    assert b'id="search-history-toggle"' in history and b'id="catalog-search-history" hidden' in history
    assert b'aria-label="Remove FIRST"' in history and b"&#128465;" in history and b"Clear search history" in history
    empty_history = request("action=hosts", other).body
    assert b"No previous searches." in empty_history and b'data-history-term="FIRST"' not in empty_history
    fresh_view = view_form(query)
    assert request("action=save_catalog_view", method="POST", body=fresh_view).status == "303 See Other"
    assert json.loads(preference.read_bytes())["search_history"] == ["FIRST", 'second "<tag>"']
    popup = request("action=hosts&provisioning_state=staged&q=FIRST").body
    remove_form = popup.split(b'action="?action=search_history_update">', 1)[1].split(b"</form>", 1)[0]
    remove = urlencode({
        key.decode(): html.unescape(value.decode())
        for key, value in re.findall(rb'name="([^"]+)" value="([^"]*)"', remove_form)
    }).encode()
    assert request("action=search_history_update").status == "405 Method Not Allowed"
    assert request("action=search_history_update", other, "POST", remove).status == "403 Forbidden"
    removed = request("action=search_history_update", method="POST", body=remove)
    assert removed.status == "303 See Other"
    returned = dict(removed.headers)["Location"]
    assert "provisioning_state=staged" in returned and "q=&" in returned and "FIRST" not in returned
    assert json.loads(preference.read_bytes())["search_history"] == ['second "<tag>"']
    assert request("action=search_history_update", method="POST", body=remove).status == "409 Conflict"
    manage = request("action=search_history").body
    clear_form = manage.rsplit(b'action="?action=search_history_update">', 1)[1].split(b"</form>", 1)[0]
    clear = urlencode({
        key.decode(): html.unescape(value.decode())
        for key, value in re.findall(rb'name="([^"]+)" value="([^"]*)"', clear_form)
    }).encode()
    assert request("action=search_history_update", method="POST", body=clear).status == "303 See Other"
    assert b"No recent searches" in request("action=search_history").body
    assert json.loads(preference.read_bytes())["hosts"]["provisioning_state"] == "ready"


def test_search_controls_share_utility_row_with_welcome(tmp_path: Path) -> None:
    config = _config(tmp_path, "  - {id: a, hostname: alpha.example, enabled: true}\n")
    response = _request(config, "q=alpha")
    row_start = response.body.index(b'<div class="utility-row">')
    row_end = response.body.index(b"</div>", row_start)
    utility_row = response.body[row_start:row_end]
    assert b"Welcome, <strong>Reader</strong>" in utility_row
    assert b'<form class="catalog-search"' in utility_row
    assert b'<label class="visually-hidden" for="catalog-search">Search</label><input' in utility_row
    assert b'placeholder="Search" type="search"' in utility_row
    assert b'<button type="submit">Search</button>' not in utility_row
    assert b"Status" not in utility_row
    assert b".catalog-search{display:flex;justify-content:flex-end" in response.body


def test_status_filter_is_left_aligned_below_page_heading(tmp_path: Path) -> None:
    config = _config(tmp_path, "  - {id: a, hostname: alpha.example, enabled: true}\n")
    response = _request(config, "q=alpha&enabled=true")
    heading = response.body.index(b"<h1>Hosts</h1>")
    status = response.body.index(b'<form class="status-filter"')
    summary = response.body.index(b'<div class="list-summary">')
    assert heading < status < summary
    assert b".status-filter,.validation-filter{display:flex;justify-content:flex-start" in response.body
    status_end = response.body.index(b"</form>", status)
    status_form = response.body[status:status_end]
    assert b'name="q" value="alpha"' in status_form


def test_search_preserves_active_status_filter(tmp_path: Path) -> None:
    config = _config(tmp_path, "  - {id: a, hostname: alpha.example, enabled: true}\n")
    response = _request(config, "enabled=true")
    search = response.body.index(b'<form class="catalog-search"')
    search_end = response.body.index(b"</form>", search)
    search_form = response.body[search:search_end]
    assert b'name="enabled" value="true"' in search_form


def test_page_selector_preserves_active_browse_state(tmp_path: Path) -> None:
    config = _config(
        tmp_path,
        "  - {id: a, hostname: alpha.example, enabled: true}\n"
        "  - {id: b, hostname: beta.example, enabled: true}\n",
        page_size=1,
    )
    response = _request(config, "q=example&enabled=true&sort=hostname&direction=desc&page=1")
    pagination = response.body.index(b'<form class="pagination"')
    pagination_end = response.body.index(b"</form>", pagination)
    form = response.body[pagination:pagination_end]
    assert b'name="action" value="hosts"' in form
    assert b'name="q" value="example"' in form
    assert b'name="enabled" value="true"' in form
    assert b'name="sort" value="hostname"' in form
    assert b'name="direction" value="desc"' in form


def test_browsing_has_no_catalog_side_effect(tmp_path: Path) -> None:
    config = _config(tmp_path, "  - {id: a, hostname: alpha.example, enabled: true}\n")
    path = Path(config.hosts_file)
    before = path.read_bytes()
    _request(config, "q=alpha&sort=hostname")
    assert path.read_bytes() == before
