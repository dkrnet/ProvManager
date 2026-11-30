# SPDX-License-Identifier: AGPL-3.0-only
"""Host catalog save and concurrency checks using temporary files."""

import fcntl
import stat
from dataclasses import replace

import pytest

from provmanager import CatalogError, Config, HostCatalogConflict, _host_catalog_revision, _parse_catalog_document, _prepare_host_update, _save_host_catalog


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
