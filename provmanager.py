# SPDX-License-Identifier: AGPL-3.0-only
"""Core request and configuration support for ProvManager."""

import base64
import fcntl
import grp
import hashlib
import hmac
import html
import ipaddress
import json
import math
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, fields, replace
from datetime import date, datetime, timedelta, timezone
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlsplit

try:
    import yaml
except ImportError:  # pragma: no cover - exercised by deployments without dependencies
    yaml = None

try:
    import bleach
    import markdown
except ImportError:  # pragma: no cover - safe plaintext fallback is tested directly
    bleach = None
    markdown = None


PROVMANAGER_VERSION = "1.0.0"
VARIABLE_NAME_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
INTERFACE_NAME_SYNTAX = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,14}"
INTERFACE_NAME_PATTERN = re.compile(INTERFACE_NAME_SYNTAX)
PRIVATE_IPV4_SUBNETS = tuple(ipaddress.IPv4Network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
))
NETWORK_FORM_FIELDS = {
    "name": "Network name",
    "key": "Network key",
    "connection_name": "Connection name (optional, supports {{ interface_key }}, {{ interface_name }}, and {{ device_name }})",
    "vlan_id": "Default VLAN ID (optional, 1–4094)",
    "firewall_zone": "Default firewall zone (optional)",
    "ipv4_network": "IPv4 network address",
    "ipv4_netmask": "IPv4 netmask (dotted decimal or prefix, such as /24)",
    "ipv4_gateway": "IPv4 gateway (optional)",
}
INTERFACE_FIELDS = ("device_name", "interface_name", "mac_address", "vlan_id", "firewall_zone", "ipv4_address", "ipv4_netmask", "ipv4_gateway", "connection_name")
INTERFACE_TEMPLATE_FIELDS = (*INTERFACE_FIELDS, "ipv4_prefix")
CONNECTION_NAME_PLACEHOLDERS = ("interface_key", "interface_name", "device_name")
CONNECTION_NAME_TOKEN = re.compile(r"\{\{[ 	]*([^{}]*?)[ 	]*\}\}")
TEMPLATE_NAME_SYNTAX = (
    r"[A-Za-z_][A-Za-z0-9_]*|interfaces\." + INTERFACE_NAME_SYNTAX
    + r"\.(?:" + "|".join(INTERFACE_TEMPLATE_FIELDS) + ")"
    + r"|networks\.[A-Za-z_][A-Za-z0-9_]*\.(?:" + "|".join(("interface_key", *INTERFACE_TEMPLATE_FIELDS)) + ")"
)
TEMPLATE_NAME_PATTERN = re.compile(TEMPLATE_NAME_SYNTAX)
TEMPLATE_SCALAR_TYPES = (str, int, float, bool)
HOST_PROVISIONING_STATES = ("unconfigured", "ready", "staged", "provisioning", "completed", "failed", "disabled", "retired")
HOST_TEMPLATE_TYPES = {"template_id": None, "kickstart_template_id": "kickstart", "boot_template_id": "boot"}
HOST_EDIT_REFERENCES = {
    "installer_id": ("installers", "Installer"),
    "kickstart_template_id": ("templates", "Kickstart template"),
    "boot_template_id": ("templates", "Boot template"),
}
INSTALLER_TEMPLATE_PATHS = {
    "installer_kernel_path": "kernel_path",
    "installer_initrd_path": "initrd_path",
    "installer_efi_path": "efi_path",
    "installer_kickstart_path": "kickstart_path",
    "installer_stage2_path": "stage2_path",
}
KICKSTART_HOST_PLACEHOLDER = re.compile(r"\{\{[ \t]*short_hostname[ \t]*\}\}")
PUBLIC_ACTIONS = frozenset({"login", "login_failed", "logged_out", "auth_error", "favicon"})

ROLE_CAPABILITIES = {
    "application_admin": frozenset({"hosts_read", "hosts_write", "catalogs_read", "catalogs_write", "settings_read", "settings_write", "operations_read", "preview", "generate", "apply", "execute", "audit_read"}),
    "application_auditor": frozenset({"hosts_read", "catalogs_read", "settings_read", "audit_read"}),
    "provisioning_admin": frozenset({"hosts_read", "hosts_write", "catalogs_read", "catalogs_write", "settings_read", "operations_read", "preview", "generate", "apply", "execute"}),
    "provisioning_user": frozenset({"hosts_read", "hosts_write", "catalogs_read", "settings_read", "operations_read", "preview"}),
    "provisioning_viewer": frozenset({"hosts_read", "catalogs_read", "preview"}),
}

CATALOG_LIFECYCLE_ACTIONS = frozenset(
    f"{kind}_{action}" for kind in ("installer", "role", "template") for action in ("retire", "restore")
)

ACTION_CAPABILITIES = {
    **dict.fromkeys(CATALOG_LIFECYCLE_ACTIONS, "catalogs_write"),
    "hosts": "hosts_read",
    "save_catalog_view": "hosts_read",
    "record_catalog_search": "hosts_read",
    "search_history": "hosts_read",
    "search_history_update": "hosts_read",
    "host_view": "hosts_read",
    "host_edit": "hosts_write",
    "host_update": "hosts_write",
    "host_create": "hosts_write",
    "host_create_submit": "hosts_write",
    "host_clone": "hosts_write",
    "host_clone_submit": "hosts_write",
    "host_retire": "hosts_write",
    "host_restore": "hosts_write",
    "installers": "catalogs_read",
    "installer_view": "catalogs_read",
    "installer_create": "catalogs_write",
    "installer_create_submit": "catalogs_write",
    "installer_edit": "catalogs_write",
    "installer_update": "catalogs_write",
    "roles": "catalogs_read",
    "role_view": "catalogs_read",
    "role_create": "catalogs_write",
    "role_create_submit": "catalogs_write",
    "role_edit": "catalogs_write",
    "role_update": "catalogs_write",
    "templates": "catalogs_read",
    "networks": "catalogs_read",
    "network_view": "catalogs_read",
    "network_change": "catalogs_write",
    "template_view": "catalogs_read",
    "template_republish": "apply",
    "template_republish_submit": "apply",
    "template_create": "catalogs_write",
    "template_create_submit": "catalogs_write",
    "template_edit": "catalogs_write",
    "template_update": "catalogs_write",
    "template_source_edit": "catalogs_write",
    "template_source_update": "catalogs_write",
    "operations": "operations_read",
    "snapshot_save": "generate",
    "snapshot_rename": "generate",
    "snapshot_apply": "apply",
    "preview": "preview",
    "dhcp_preview": "preview",
    "template_preview": "preview",
    "boot_kickstart_preview": "preview",
    "kickstart_publish": "apply",
    "kickstart_publish_submit": "apply",
    "boot_publish": "apply",
    "boot_publish_submit": "apply",
    "inventory_publish": "apply",
    "inventory_publish_submit": "apply",
    "validate": "preview",
    "generate_submit": "generate",
    "apply": "apply",
    "apply_submit": "apply",
    "execute": "execute",
    "execute_submit": "execute",
    "settings": "settings_read",
    "settings_edit": "settings_write",
    "settings_update": "settings_write",
    "audit": "audit_read",
    "markdown_help": "hosts_read",
}

CATALOG_ACTIONS = {
    "hosts": ("Hosts", "hosts_file", "hostname", ("hostname", "ipv4_address", "mac_addresses", "provisioning_state", "enabled", "updated_at")),
    "installers": ("Installers", "installers_file", "name", ("name", "os_family", "os_version", "architecture", "source_type", "enabled")),
    "roles": ("Ansible Roles", "roles_file", "name", ("name", "role_path", "enabled", "updated_at")),
    "templates": ("Templates", "templates_file", "name", ("name", "template_type", "installer_id", "role_ids", "enabled", "updated_at")),
    "networks": ("Networks", "networks_file", "name", ("name", "key", "connection_name", "updated_at")),
}

DETAIL_ACTIONS = {
    "network_view": ("networks", "Network"),
    "host_view": ("hosts", "Host"),
    "installer_view": ("installers", "Installer"),
    "role_view": ("roles", "Ansible Role"),
    "template_view": ("templates", "Template"),
}

CATALOG_ADD_LINKS = {
    "hosts": ("host_create", "Add host"),
    "installers": ("installer_create", "Add installer"),
    "roles": ("role_create", "Add role"),
    "templates": ("template_create", "Add template"),
    "networks": ("network_change", "Add network"),
}

SEARCH_FIELDS = {
    "networks": ("name", "key", "connection_name", "description"),
    "hosts": ("hostname", "description", "ipv4_address", "ipv6_address", "mac_addresses", "tags"),
    "installers": ("name", "description", "os_family", "os_version", "architecture", "source_type"),
    "roles": ("name", "description", "role_path"),
    "templates": ("name", "description", "template_type"),
}


@dataclass(frozen=True)
class Config:
    site_config_file: str = "/etc/provmanager.conf"
    hosts_file: str = "/data/provisioning/hosts.yaml"
    installers_file: str = "/data/provisioning/installers.yaml"
    roles_file: str = "/data/provisioning/roles.yaml"
    templates_file: str = "/data/provisioning/templates.yaml"
    networks_file: str = "/data/provisioning/networks.yaml"
    audit_log_file: str = "/var/log/provmanager/audit.log"
    auth_audit_log_file: str = ""
    installer_roots: Tuple[str, ...] = ()
    tftp_root: str = "/var/lib/tftpboot/efi/"
    boot_output_subdir: str = ""
    boot_retrieval_subdir: str = ""
    dhcp_config_file: str = "/etc/dhcp/dhcpd.conf"
    dhcp_hosts_file: str = "/etc/dhcp/provmanager-hosts.conf"
    dhcp_validator_file: str = ""
    dhcp_systemctl_file: str = ""
    dhcp_service_unit: str = "dhcpd.service"
    publish_verbose: bool = False
    kickstart_root: str = "/data/provisioning/kickstart/"
    templates_root: str = "/data/provisioning/templates/"
    ansible_root: str = "/data/provisioning/ansible/"
    inventory_output_file: str = "/data/provisioning/ansible/inventory/hosts.yml"
    generated_output_dir: str = "/data/provisioning/generated/"
    lock_dir: str = "/data/provisioning/locks/"
    backup_dir: str = "/data/provisioning/backups/"
    max_backups: int = 10
    per_user_config_dir: str = "/data/provisioning/user-config/"
    pm_admins_group: str = "pm_admins"
    pm_auditors_group: str = "pm_auditors"
    pm_prvadmins_group: str = "pm_prvadmins"
    pm_prvusers_group: str = "pm_prvusers"
    pm_viewers_group: str = "pm_viewers"
    banner_file: str = ""
    banner_dimensions: str = ""
    favicon_mime_type: str = "image/x-icon"
    auth_form_action: str = "/provmanager-login"
    auth_form_username_field: str = "httpd_username"
    auth_form_password_field: str = "httpd_password"
    auth_form_location_field: str = "httpd_location"
    auth_form_default_location: str = "/cgi-bin/provmanager.cgi"
    logout_url: str = "/provmanager-logout"
    list_page_size: int = 50
    search_history_limit: int = 10
    max_description_chars: int = 65536
    max_template_bytes: int = 1048576
    enable_provisioning_execution: bool = False
    enable_service_reload: bool = False
    enable_dhcp_apply: bool = False
    enable_kickstart_publish: bool = False
    enable_boot_publish: bool = False
    enable_inventory_publish: bool = False


@dataclass(frozen=True)
class Identity:
    username: str
    full_name: str
    roles: FrozenSet[str]
    capabilities: FrozenSet[str]


class CatalogError(Exception):
    """A safe, browser-displayable catalog loading failure."""


class BackupLimit(CatalogError):
    def __init__(self, kind, target, limit):
        super().__init__(f"This target has reached its backup limit ({limit}). Delete older backups to continue.")
        self.kind = kind
        self.target = target


class HostCatalogConflict(Exception):
    """The catalog changed or could not be locked in time."""


class DhcpValidationRejected(CatalogError):
    def __init__(self, message: str, diagnostics: str, reproduce_command: str):
        super().__init__(message)
        self.diagnostics = diagnostics
        self.reproduce_command = reproduce_command


class MissingHostTemplateValues(CatalogError):
    def __init__(self, names):
        self.names = names
        super().__init__("Missing required template variables: " + ", ".join(names) + ".")


def _host_catalog_revision(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _host_edit_token(secret: str, actor: str, record_id: str, revision: str, action: str = "host_update") -> str:
    data = json.dumps([action, actor, record_id, revision]).encode("utf-8")
    return hmac.new(secret.encode("utf-8"), data, hashlib.sha256).hexdigest()


AUDIT_ACTIONS = {
    "logon": ("Account", "Signed in"),
    "logon_denied": ("Attempted account", "Sign-in denied"),
    "logoff": ("Account", "Signed out"),
    "network_change": ("Network", "Network catalog change"),
    **{action: (label, f"{label} {operation}")
       for kind, label in (("installer", "Installer"), ("role", "Ansible role"), ("template", "Template"))
       for action, operation in ((f"{kind}_retire", "retirement"), (f"{kind}_restore", "restoration"))},
    "host_create_submit": ("Host", "Host creation"),
    "host_clone_submit": ("Host", "Host cloning"),
    "host_update": ("Host", "Host details and provisioning selections edit"),
    "host_retire": ("Host", "Host retirement"),
    "host_restore": ("Host", "Host restoration"),
    "apply_submit": ("DHCP include", "DHCP reservations apply"),
    "kickstart_publish_submit": ("Host", "Kickstart publish"),
    "boot_publish_submit": ("Host", "UEFI boot configuration publish"),
    "inventory_publish_submit": ("Ansible inventory", "Ansible inventory publish"),
    "template_republish_submit": ("Template", "Republish template host files"),
    "backup_delete": ("Backup", "Managed backup deletion"),
    "installer_create_submit": ("Installer", "Installer creation"),
    "installer_update": ("Installer", "Installer edit"),
    "role_create_submit": ("Ansible role", "Ansible role creation"),
    "role_update": ("Ansible role", "Ansible role edit"),
    "template_create_submit": ("Template", "Template creation"),
    "template_update": ("Template", "Template edit"),
    "template_source_update": ("Template", "Template source edit"),
    "snapshot_save": ("Host", "Saved configuration snapshot"),
    "snapshot_clone": ("Host", "Configuration snapshot cloning"),
    "snapshot_rename": ("Host", "Configuration snapshot rename"),
    "snapshot_apply": ("Host", "Configuration snapshot restore"),
    "settings_update": ("Site configuration", "Settings edit"),
}

AUDIT_OUTCOMES = {
    "prepared": "Prepared", "saved": "Saved", "failed": "Failed", "denied": "Denied",
    "rolled_back": "Rolled back", "rollback_incomplete": "Rollback incomplete",
}


def _host_edit_audit(stream, identity: Identity, event_id: str, record_id: str, outcome: str, action: str = "host_update", *, capability=None, clone=None) -> None:
    event = {
        "event_id": event_id, "timestamp": datetime.now(timezone.utc).isoformat(),
        "actor": identity.username, "roles": sorted(identity.roles), "capability": capability or ACTION_CAPABILITIES[action],
        "action": action, "target_ids": [record_id], "outcome": outcome,
        "summary": AUDIT_ACTIONS[action][1],
    }
    if clone is not None:
        event["clone"] = clone
    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        stream.write(json.dumps(event) + "\n")
        stream.flush()
        os.fsync(stream.fileno())
    finally:
        fcntl.flock(stream, fcntl.LOCK_UN)


def _save_host_catalog(
    config: Config, expected_revision: str, prepare: Callable[[bytes], bytes], *, lock_timeout: float = 2.0
) -> str:
    """Commit prepared host YAML. The caller authenticates and validates the edit."""
    return _replace_managed_file(
        config.hosts_file, config.lock_dir, "hosts.yaml.lock", expected_revision, prepare, "host catalog", lock_timeout
    )


def _replace_managed_file(target, lock_dir, lock_name, expected_revision, prepare, label, lock_timeout=2.0, *,
                          create=False, required_mode_bits=0, after_save=None, new_mode=0o640):
    directory, filename = os.path.split(target)
    if not os.path.isabs(target) or not filename or not os.path.isabs(lock_dir):
        raise CatalogError(f"The {label} and lock directory must use absolute paths.")
    if os.path.realpath(os.path.join(lock_dir, lock_name)) == os.path.realpath(target):
        raise CatalogError(f"The {label} and its lock must be separate files.")
    with _managed_file_lock(lock_dir, lock_name, label, lock_timeout):
        original, payload = _managed_file_snapshot(target, label, create=create)
        revision = _host_catalog_revision(payload) if original is not None else "missing"
        if expected_revision is not None and revision != expected_revision:
            raise HostCatalogConflict(f"The {label} changed. Reload before saving.")

        updated = prepare(payload)
        original_mode = stat.S_IMODE(original.st_mode) if original is not None else new_mode
        mode = original_mode | required_mode_bits
        if updated == payload and mode == original_mode:
            if after_save is not None:
                after_save()
            return revision
        _install_managed_file(target, label, original, updated, mode)
        if after_save is not None:
            after_save()
        return _host_catalog_revision(updated)


@contextmanager
def _managed_file_lock(lock_dir, lock_name, label, lock_timeout=2.0):
    if not os.path.isabs(lock_dir):
        raise CatalogError("LOCK_DIR must be an absolute path.")
    lock_path = os.path.join(lock_dir, lock_name)
    flags = os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(lock_path, os.O_CREAT | os.O_RDWR | flags, 0o600), "r+b") as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise CatalogError(f"The {label} lock must be a regular file.")
        deadline = time.monotonic() + lock_timeout
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise HostCatalogConflict(f"The {label} is busy. Retry the operation.")
                time.sleep(min(0.05, remaining))

        yield


def _install_managed_file(target, label, original, content, mode):
    directory = os.path.dirname(target)
    descriptor, temporary = tempfile.mkstemp(prefix=".provmanager-", dir=directory)
    try:
        with os.fdopen(descriptor, "wb") as output:
            metadata = os.fstat(output.fileno())
            if original is not None and (metadata.st_uid, metadata.st_gid) != (original.st_uid, original.st_gid):
                os.fchown(output.fileno(), original.st_uid, original.st_gid)
            os.fchmod(output.fileno(), mode)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        if original is None:
            try:
                os.link(temporary, target)
            except FileExistsError as error:
                raise HostCatalogConflict(f"The {label} changed. Reload before saving.") from error
            os.unlink(temporary)
            temporary = None
        else:
            latest = os.stat(target, follow_symlinks=False)
            if (latest.st_dev, latest.st_ino, latest.st_ctime_ns) != (
                original.st_dev, original.st_ino, original.st_ctime_ns
            ):
                raise HostCatalogConflict(f"The {label} changed. Reload before saving.")
            os.replace(temporary, target)
            temporary = None
        directory_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary is not None:
            os.unlink(temporary)


def _managed_file_snapshot(target: str, label: str, *, create: bool = False, max_bytes: Optional[int] = None):
    try:
        with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as current:
            metadata = os.fstat(current.fileno())
            if not stat.S_ISREG(metadata.st_mode) or (create and metadata.st_nlink != 1):
                raise CatalogError(f"The {label} must be a regular file with a safe link count.")
            content = current.read(max_bytes + 1) if max_bytes is not None else current.read()
            if max_bytes is not None and len(content) > max_bytes:
                raise CatalogError(f"The {label} exceeds the inspection limit.")
            return metadata, content
    except FileNotFoundError:
        if not create:
            raise
        return None, None


@dataclass(frozen=True)
class Finding:
    severity: str
    resource: str
    message: str
    location: str = ""
    catalog: str = ""
    record_id: str = ""


def _yaml_fields(node):
    if isinstance(node, yaml.MappingNode):
        return {key.value: value for key, value in node.value if isinstance(key, yaml.ScalarNode)}
    return {}


def _source_position(mark):
    return f"line {mark.line + 1}, column {mark.column + 1}"


def load_catalog(path: str, locations: Optional[dict] = None) -> List[Dict[str, Any]]:
    """Read the records in a version-1 catalog."""
    try:
        with open(path, "r", encoding="utf-8") as stream:
            return _parse_catalog_document(stream, locations)["records"]
    except FileNotFoundError:
        raise CatalogError("The catalog file is not available.") from None
    except OSError:
        raise CatalogError("The catalog file could not be read.") from None


def _parse_catalog_document(source, locations: Optional[dict] = None) -> dict:
    if yaml is None:
        raise CatalogError("YAML support is unavailable; install the documented PyYAML dependency.")
    try:
        loader = yaml.SafeLoader(source)
        try:
            node = loader.get_single_node()
            document = loader.construct_document(node) if node is not None else None
        finally:
            loader.dispose()
    except (yaml.YAMLError, UnicodeError) as error:
        message = "The catalog contains invalid YAML and was not loaded."
        mark = getattr(error, "problem_mark", None)
        if mark is not None:
            message += f" The parser stopped at line {mark.line + 1}, column {mark.column + 1}."
        raise CatalogError(message) from None

    def schema_error(message, source):
        return CatalogError(f"{message} ({_source_position(source.start_mark)})" if source is not None else message)

    if not isinstance(document, dict):
        raise schema_error("The catalog must be a versioned mapping.", node)
    fields_by_name = _yaml_fields(node)
    if document.get("schema_version") != 1:
        raise schema_error("The catalog schema version is missing or unsupported.", fields_by_name.get("schema_version", node))
    records = document.get("records")
    records_node = fields_by_name.get("records")
    if not isinstance(records, list) or any(not isinstance(record, dict) for record in records):
        source = records_node or node
        if isinstance(records_node, yaml.SequenceNode) and isinstance(records, list):
            source = next(child for record, child in zip(records, records_node.value) if not isinstance(record, dict))
        raise schema_error("The catalog records value must be a list of mappings.", source)
    identifiers = [record.get("id") for record in records]
    seen_ids = set()
    for index, identifier in enumerate(identifiers):
        record_node = records_node.value[index] if isinstance(records_node, yaml.SequenceNode) else None
        source = _yaml_fields(record_node).get("id", record_node)
        if not isinstance(identifier, str) or not identifier:
            raise schema_error("Every catalog record must have a nonempty string ID.", source)
        if identifier in seen_ids:
            raise schema_error("The catalog contains duplicate record IDs.", source)
        seen_ids.add(identifier)
    if locations is not None and isinstance(records_node, yaml.SequenceNode):
        for identifier, record_node in zip(identifiers, records_node.value):
            locations[identifier] = {key: value.start_mark for key, value in _yaml_fields(record_node).items()}
            locations[identifier][None] = record_node.start_mark
    return document


def _template_content_root(template_type: Any, config: Config) -> Optional[str]:
    if not isinstance(template_type, str):
        return None
    if template_type in ("boot", "kickstart"):
        return config.templates_root
    return config.ansible_root if template_type == "ansible" else None


def _valid_template_source_root(template_type, config):
    if template_type not in ("boot", "kickstart"):
        return True
    root = config.templates_root
    return os.path.isabs(root) and not any(
        _inside(root, output) or _inside(output, root)
        for output in (config.tftp_root, config.kickstart_root)
    )


def _read_template_source(template: Dict[str, Any], config: Config) -> Optional[str]:
    unavailable = None
    root = _template_content_root(template.get("template_type"), config)
    path = template.get("content_path")
    if not root or not _valid_template_source_root(template.get("template_type"), config) or not isinstance(path, str) or not _inside(path, root):
        return unavailable
    try:
        resolved_path = os.path.realpath(path)
        if not _inside(resolved_path, root) or not os.path.isfile(resolved_path):
            return unavailable
        resolved_root = os.path.realpath(root)
        parts = os.path.relpath(resolved_path, resolved_root).split(os.sep)
        if ".." in parts:
            return unavailable
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(resolved_root, directory_flags)
        try:
            for part in parts[:-1]:
                child = os.open(part, directory_flags, dir_fd=directory)
                os.close(directory)
                directory = child
            descriptor = os.open(parts[-1], os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW, dir_fd=directory)
        finally:
            os.close(directory)
        with os.fdopen(descriptor, "rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > config.max_template_bytes:
                return unavailable
            source = stream.read(config.max_template_bytes + 1)
        if len(source) > config.max_template_bytes:
            return unavailable
        return source.decode("utf-8")
    except (OSError, ValueError):
        return unavailable


def _template_source_preview(template: Dict[str, Any], config: Config) -> str:
    heading = "<h2>Template source</h2>"
    source = _read_template_source(template, config)
    if source is None:
        return heading + "<p>Template source is unavailable. Check the content path, readability, and size limit.</p>"
    return heading + "<pre>{}</pre>".format(html.escape(source))


def _template_name_allowed(name: Any, allowed_names) -> bool:
    if name in allowed_names:
        return True
    if not isinstance(name, str):
        return False
    namespace, separator, _ = name.partition(".")
    return (
        bool(separator) and namespace in {"interfaces", "networks"}
        and namespace in allowed_names and TEMPLATE_NAME_PATTERN.fullmatch(name) is not None
    )


def _checked_template_chunks(source: str, allowed_names: set, issues: Optional[List[str]] = None) -> List[str]:
    chunks = []
    end = 0
    pending_closer = None
    token_pattern = r"\{\{[ \t]*(" + TEMPLATE_NAME_SYNTAX + r")[ \t]*\}\}|\{\{|\}\}|\{%|%\}|\{#|#\}"
    for match in re.finditer(token_pattern, source):
        name = match.group(1)
        if name is None or not _template_name_allowed(name, allowed_names):
            # An invalid opener can leave a closing delimiter behind. Report
            # the opener rather than also counting its matching closer.
            if issues is not None and match.group() == pending_closer:
                pending_closer = None
                continue
            line = source.count("\n", 0, match.start()) + 1
            column = match.start() - source.rfind("\n", 0, match.start())
            position = f"source line {line}, column {column}"
            if name is None:
                message = f"Unsupported template syntax at {position}. Use {{{{ variable_name }}}} placeholders."
            else:
                message = f"Template variable {name} is not allowlisted ({position})."
            if issues is None:
                raise ValueError(message)
            if len(issues) == 20:
                issues.append("Additional template source errors were omitted.")
                break
            issues.append(message)
            pending_closer = {"{{": "}}", "{%": "%}", "{#": "#}"}.get(match.group())
            continue
        if issues:
            pending_closer = None
            continue
        chunks.extend((source[end:match.start()], name))
        end = match.end()
    chunks.append(source[end:])
    return chunks


def _short_hostname(host: dict) -> Optional[str]:
    hostname = host.get("hostname")
    if isinstance(hostname, str) and hostname.strip():
        return hostname.partition(".")[0] or None
    return None


def _resolve_kickstart_locator(pattern: Any, host: dict) -> Optional[str]:
    if not isinstance(pattern, str) or _installer_locator_error("kickstart_path", pattern):
        return None
    if not KICKSTART_HOST_PLACEHOLDER.search(pattern):
        return pattern
    short = _short_hostname(host)
    if not short or not _valid_hostname(host.get("hostname")):
        return None
    resolved = KICKSTART_HOST_PLACEHOLDER.sub(short, pattern)
    return resolved if not _installer_locator_error("kickstart_path", resolved) else None


def _kickstart_publish_target(host: dict, config: Config) -> Optional[str]:
    short = _short_hostname(host)
    if not short or not _valid_hostname(host.get("hostname")):
        return None
    return os.path.join(config.kickstart_root, short + ".cfg")


def _boot_subdirectory_parts(path: str) -> Optional[Tuple[str, ...]]:
    parts = tuple(path.rstrip("/").split("/"))
    if any(part in (".", "..") or not re.fullmatch(r"[A-Za-z0-9_.-]+", part) for part in parts):
        return None
    return parts


def _boot_output_root(config: Config) -> Optional[str]:
    root = config.tftp_root
    if not os.path.isabs(root):
        return None
    if not config.boot_output_subdir:
        return root
    parts = _boot_subdirectory_parts(config.boot_output_subdir)
    if parts is None:
        return None
    target = os.path.join(root, *parts)
    if os.path.realpath(target) != os.path.join(os.path.realpath(root), *parts):
        return None
    return target


def _boot_publish_target(host: dict, config: Config) -> Optional[str]:
    interface = _host_interface(host, host.get("provisioning_interface"))
    address = _interface_value(interface, "mac_address")
    root = _boot_output_root(config)
    return os.path.join(root, f"grub.cfg-01-{address.replace(':', '-')}") if root and address else None


def _boot_retrieval_path(target: str, config: Config) -> Optional[str]:
    directory = config.boot_retrieval_subdir or config.boot_output_subdir
    filename = os.path.basename(target)
    if not directory or directory == ".":
        return filename
    parts = _boot_subdirectory_parts(directory)
    return "/".join((*parts, filename)) if parts else None


def _host_interface_label(host: dict, key: str) -> str:
    name = _interface_value(_host_interface(host, key), "interface_name", key) or key
    aliases = host.get("network_interfaces")
    networks = sorted(alias for alias, nic in aliases.items() if isinstance(alias, str) and nic == key) if isinstance(aliases, dict) else []
    details = ([key] if key != name else []) + networks
    return f"{name} ({', '.join(details)})" if details else name


def _host_interface(host: dict, name: Any) -> dict:
    interfaces = host.get("interfaces")
    if not isinstance(interfaces, dict) or not isinstance(name, str):
        return {}
    interface = interfaces.get(name)
    return interface if isinstance(interface, dict) else {}


def _interface_value(interface: dict, field: str, interface_key: Optional[str] = None) -> Optional[str]:
    value = interface.get("ipv4_netmask" if field == "ipv4_prefix" else field)
    if field == "firewall_zone":
        if value in (None, ""):
            return ""
        return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", value) else None
    if field == "vlan_id":
        if value in (None, ""):
            return ""
        if isinstance(value, str) and re.fullmatch(r"[0-9]{1,4}", value):
            value = int(value)
        return str(value) if type(value) is int and 1 <= value <= 4094 else None
    if field == "device_name":
        device = interface_key if value in (None, "") else value
        return device if isinstance(device, str) and INTERFACE_NAME_PATTERN.fullmatch(device) else None
    if field == "interface_name":
        name = interface_key if value in (None, "") else value
        return name if isinstance(name, str) and bool(name.strip()) and name.isprintable() and len(name) <= 120 else None
    if field == "connection_name":
        if isinstance(value, str) and value.strip() and value.isprintable():
            return value
        return None
    if field == "mac_address":
        return _normalize_mac(value)
    if not isinstance(value, str):
        return None
    try:
        if field in ("ipv4_netmask", "ipv4_prefix"):
            mask = ipaddress.IPv4Address(value)
            network = ipaddress.IPv4Network(f"0.0.0.0/{mask}")
            if mask != network.netmask:
                return None
            return f"/{network.prefixlen}" if field == "ipv4_prefix" else str(mask)
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return None


def _vlan_parent_device(interface: dict, interface_key: str) -> Optional[str]:
    vlan_id = _interface_value(interface, "vlan_id")
    device = _interface_value(interface, "device_name", interface_key)
    if not vlan_id or not device:
        return None
    parent, dot, suffix = device.rpartition(".")
    if dot and suffix.isdecimal():
        return parent if int(suffix) == int(vlan_id) else None
    return device


def _managed_ipv4_subnet(record):
    address = record.get("ipv4_network", "")
    mask = record.get("ipv4_netmask", "")
    if address == mask == "":
        return None
    if not isinstance(address, str) or not isinstance(mask, str) or not address or not mask:
        raise ValueError("Enter both an IPv4 network address and netmask.")
    try:
        prefix = mask.removeprefix("/")
        subnet = ipaddress.IPv4Network(f"{address}/{prefix}")
        if not prefix.isdecimal() and prefix != str(subnet.netmask):
            raise ValueError
    except ValueError:
        raise ValueError("Enter an IPv4 network address with zero host bits and a valid netmask.") from None
    return subnet


def _managed_ipv4_gateway(record, subnet):
    if record.get("ipv4_gateway", "") == "":
        return None
    address = _interface_value(record, "ipv4_gateway")
    if address is None or subnet is None:
        raise ValueError("A gateway requires a valid IPv4 address and network subnet.")
    ip = ipaddress.IPv4Address(address)
    if ip not in subnet or (subnet.prefixlen < 31 and ip in (subnet.network_address, subnet.broadcast_address)):
        raise ValueError(f"The IPv4 gateway must be usable on the network subnet ({subnet}).")
    return address


def _private_ipv4_subnet(subnet):
    return any(subnet.subnet_of(private) for private in PRIVATE_IPV4_SUBNETS)


def _interface_network_keys(host):
    aliases = host.get("network_interfaces")
    keys = {}
    if isinstance(aliases, dict):
        for key, nic in aliases.items():
            if isinstance(key, str) and isinstance(nic, str):
                keys.setdefault(nic, []).append(key)
    return keys


def _ipv4_address_scopes(keys, subnets):
    if keys and all(key in subnets and _private_ipv4_subnet(subnets[key]) for key in keys):
        return frozenset(keys)
    return frozenset()


def _ipv4_scopes_conflict(first, second):
    return not first or not second or not first.isdisjoint(second)


def _template_value(name: str, host: dict, values: dict, defaults: dict, installer: Optional[dict]) -> Any:
    if name.startswith("networks."):
        _, alias, field = name.split(".")
        aliases = host.get("network_interfaces")
        selected = aliases.get(alias) if isinstance(aliases, dict) else None
        if not isinstance(selected, str) or not INTERFACE_NAME_PATTERN.fullmatch(selected):
            return None
        interface = _host_interface(host, selected)
        if not interface:
            return None
        return selected if field == "interface_key" else _interface_value(interface, field, selected)
    if name.startswith("interfaces."):
        interface, field = name[len("interfaces."):].rsplit(".", 1)
        nic = _host_interface(host, interface)
        return _interface_value(nic, field, interface) if nic else None
    if name == "provisioning_interface_key":
        selected = host.get("provisioning_interface")
        return selected if _host_interface(host, selected) else None
    if name.startswith("provisioning_") and name[len("provisioning_"):] in INTERFACE_TEMPLATE_FIELDS:
        interface = host.get("provisioning_interface")
        nic = _host_interface(host, interface)
        return _interface_value(nic, name[len("provisioning_"):], interface) if nic else None
    if name in INSTALLER_TEMPLATE_PATHS:
        field = INSTALLER_TEMPLATE_PATHS[name]
        path = installer.get(field) if installer else None
        if field == "kickstart_path":
            return _resolve_kickstart_locator(path, host)
        if field == "stage2_path" and _installer_locator_error(field, path):
            return None
        return path if isinstance(path, str) and path.strip() else None
    if name == "short_hostname":
        return _short_hostname(host)
    if name == "ipv4_address":
        if "provisioning_interface" in host:
            return _interface_value(_host_interface(host, host.get("provisioning_interface")), name)
        address = host.get("ipv4_address")
        if not isinstance(address, str):
            return None
        try:
            return str(ipaddress.IPv4Address(address))
        except ValueError:
            return None
    if name in ("mac_address", "mac_addresses"):
        if isinstance(host.get("interfaces"), dict):
            if name == "mac_address":
                return _interface_value(_host_interface(host, host.get("provisioning_interface")), name)
            addresses = [_interface_value(interface, "mac_address") for interface in host["interfaces"].values() if isinstance(interface, dict)]
            return ",".join(addresses) if addresses and all(address is not None for address in addresses) else None
        addresses = host.get("mac_addresses")
        if not isinstance(addresses, list) or not addresses:
            return None
        normalized = [_normalize_mac(address) for address in addresses]
        if any(address is None for address in normalized):
            return None
        return normalized[0] if name == "mac_address" else ",".join(normalized)
    if name == "role_ids":
        roles = host.get("role_ids", [])
        if isinstance(roles, list) and all(isinstance(role, str) for role in roles):
            return ",".join(roles)
        return None
    if name in values:
        return values[name]
    if name == "hostname":
        hostname = host.get("hostname")
        if isinstance(hostname, str) and hostname.strip():
            return hostname
    return defaults.get(name)


def _render_template_preview(source: str, host: dict, template: dict, limit: int, installer: Optional[dict] = None,
                             *, for_publish: bool = False) -> str:
    allowed = template.get("optional_variables", [])
    required = template.get("required_variables", [])
    defaults = template.get("variable_defaults", {})
    values = host.get("variables", {})
    if not isinstance(allowed, list) or not isinstance(required, list) or not isinstance(defaults, dict) or not isinstance(values, dict):
        raise ValueError("Check the variable declarations on the host and template.")
    if any(not isinstance(name, str) or not TEMPLATE_NAME_PATTERN.fullmatch(name) for name in allowed + required):
        raise ValueError("Check the variable names declared on the template.")
    allowed_names = set(allowed) | set(required)
    if len(allowed_names) != len(allowed) + len(required) or any(
        not _template_name_allowed(name, allowed_names) for name in defaults
    ):
        raise ValueError("Check the template allowlist for duplicate or undeclared names.")
    missing = sorted(name for name in required if _template_value(name, host, values, defaults, installer) is None)
    if missing:
        raise ValueError("Missing required template variables: " + ", ".join(missing) + ".")

    chunks = _checked_template_chunks(source, allowed_names)
    remaining = limit
    for index, chunk in enumerate(chunks):
        if index % 2:
            value = _template_value(chunk, host, values, defaults, installer)
            if value is None:
                raise ValueError(f"Template variable {chunk} has no value.")
            if not isinstance(value, TEMPLATE_SCALAR_TYPES):
                raise ValueError(f"Template variable {chunk} must have a scalar value.")
            if _sensitive_key(chunk):
                if for_publish:
                    raise ValueError(f"Publishing is unavailable because template variable {chunk} is sensitive.")
                chunk = "[redacted]"
            elif isinstance(value, bool):
                chunk = "true" if value else "false"
            else:
                chunk = str(value)
            chunks[index] = chunk
        remaining -= len(chunk.encode("utf-8"))
        if remaining < 0:
            raise ValueError("Rendered preview exceeds MAX_TEMPLATE_BYTES.")
    return "".join(chunks)


def _template_preview_selector(template_id: str, hosts: List[Dict[str, Any]]) -> str:
    heading = "<h2>Rendered preview</h2>"
    associated = [host for host in hosts if any(host.get(field) == template_id for field in HOST_TEMPLATE_TYPES)]
    if not associated:
        return heading + "<p>No hosts select this template.</p>"
    options = "".join(
        '<option value="{}">{}</option>'.format(
            html.escape(host["id"], quote=True),
            html.escape(str(host.get("hostname") or host["id"])),
        )
        for host in associated
    )
    return heading + (
        '<form method="get"><input type="hidden" name="action" value="template_preview">'
        '<input type="hidden" name="template_id" value="{}">'
        '<label for="preview-host">Host</label>'
        '<select id="preview-host" name="host_id" required>'
        '<option value="">Select a host</option>{}</select> '
        '<button type="submit">Preview template</button></form>'
    ).format(html.escape(template_id, quote=True), options)


def _template_variable_reference(template: Dict[str, Any]) -> str:
    heading = "<h2>Template variables</h2>"
    allowed = template.get("optional_variables", [])
    required = template.get("required_variables", [])
    defaults = template.get("variable_defaults", {})
    if not isinstance(allowed, list) or not isinstance(required, list) or not isinstance(defaults, dict):
        return heading + "<p>Variable declarations are invalid. See validation findings.</p>"
    names = allowed + required
    if any(not isinstance(name, str) or not TEMPLATE_NAME_PATTERN.fullmatch(name) for name in names):
        return heading + "<p>Variable declarations are invalid. See validation findings.</p>"
    allowed_names = set(allowed) | set(required)
    if len(allowed_names) != len(allowed) + len(required) or any(
        not _template_name_allowed(name, allowed_names) for name in defaults
    ):
        return heading + "<p>Variable declarations are invalid. See validation findings.</p>"
    if not allowed_names:
        return heading + "<p>No variables are declared.</p>"
    required_names = set(required)
    documented_names = required + allowed
    rows = "".join(
        "<tr><th scope=\"row\"><code>{}</code></th><td>{}</td><td>{}</td></tr>".format(
            html.escape(name), "Yes" if name in required_names else "No",
            "Yes" if defaults.get(name) is not None else "No",
        )
        for name in documented_names
    )
    return heading + (
        '<table><thead><tr><th scope="col">Variable</th><th scope="col">Required</th>'
        '<th scope="col">Has default</th></tr></thead><tbody>{}</tbody></table>'
    ).format(rows)


def _inside(path: str, root: str) -> bool:
    if not path or not root or not os.path.isabs(path) or not os.path.isabs(root):
        return False
    try:
        return os.path.commonpath((os.path.realpath(path), os.path.realpath(root))) == os.path.realpath(root)
    except ValueError:
        return False


def _valid_hostname(value: Any) -> bool:
    if not isinstance(value, str) or len(value) > 253:
        return False
    labels = value.rstrip(".").split(".")
    return bool(labels) and all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label) for label in labels)


def _normalize_mac(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    compact = re.sub(r"[:-]", "", value).lower()
    if not re.fullmatch(r"[0-9a-f]{12}", compact):
        return None
    return ":".join(compact[index:index + 2] for index in range(0, 12, 2))


def _installer_path_findings(resource: str, path: Any, config: Config, expected: str) -> List[Finding]:
    if not isinstance(path, str) or not os.path.isabs(path):
        return [Finding("error", resource, "Installer {} path must be absolute.".format(expected))]
    if ".." in path.split(os.sep) or any(ord(character) < 32 or ord(character) == 127 for character in path):
        return [Finding("error", resource, "Installer {} path contains traversal or control characters.".format(expected))]
    if expected == "tree" and not os.path.isdir(path):
        return [Finding("error", resource, "Installer tree path is not a readable directory.")]
    if expected == "ISO" and (not os.path.isfile(path) or not path.casefold().endswith(".iso")):
        return [Finding("error", resource, "Installer ISO path must be a readable .iso file.")]
    access_mode = os.R_OK | os.X_OK if expected == "tree" else os.R_OK
    if not os.access(path, access_mode):
        return [Finding("error", resource, "Installer {} path is not readable.".format(expected))]
    if not config.installer_roots:
        return [Finding("warning", resource, "Installer path is readable, but no installer-root allowlist is specified yet.")]
    if not any(_inside(path, root) for root in config.installer_roots):
        return [Finding("error", resource, "Installer source path is outside the approved installer roots.")]
    return []


def _network_source_findings(resource: str, value: Any) -> List[Finding]:
    if not isinstance(value, str) or not value or any(character.isspace() or ord(character) == 127 for character in value):
        return [Finding("error", resource, "Network installer source must be a valid HTTP or HTTPS URL.")]
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return [Finding("error", resource, "Network installer source must be a valid HTTP or HTTPS URL.")]
    valid_hostname = False
    if hostname:
        try:
            ipaddress.ip_address(hostname)
            valid_hostname = True
        except ValueError:
            valid_hostname = _valid_hostname(hostname)
    if (
        parsed.scheme.casefold() not in {"http", "https"}
        or not valid_hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
        or port is not None and not 1 <= port <= 65535
    ):
        return [Finding("error", resource, "Network installer source must be a credential-free HTTP or HTTPS URL without a fragment.")]
    return []


def _installer_locator_error(field: str, value: Any) -> Optional[str]:
    if field == "kickstart_path" and isinstance(value, str):
        value = KICKSTART_HOST_PLACEHOLDER.sub("host", value)
        if any(character in value for character in "{}"):
            return "kickstart_path supports only the {{ short_hostname }} placeholder."
    if not isinstance(value, str) or not value or any(
        character.isspace() or ord(character) < 32 or ord(character) == 127 for character in value
    ):
        return f"{field} must be nonempty text without whitespace or control characters."
    if field == "kickstart_path":
        if ":" in value:
            if _network_source_findings("", value):
                return "kickstart_path must be a local file path or a credential-free HTTP(S) URL without a fragment."
        elif ".." in value.split("/"):
            return "kickstart_path must not contain parent-directory traversal."
    elif "://" in value:
        try:
            locator = urlsplit(value)
            if locator.username is not None or locator.password is not None:
                return "stage2_path URLs must not contain credentials."
        except ValueError:
            return "stage2_path contains an invalid URL."
    return None


def _installer_source_findings(installer: Dict[str, Any], config: Config) -> List[Finding]:
    resource = str(installer.get("name") or installer["id"])
    source_type = installer.get("source_type")
    if source_type == "tree":
        return _installer_path_findings(resource, installer.get("source_path"), config, "tree")
    if source_type == "iso":
        return _installer_path_findings(resource, installer.get("iso_path"), config, "ISO")
    if source_type == "network":
        return _network_source_findings(resource, installer.get("source_path"))
    return [Finding("error", resource, "Installer source type must be iso, tree, or network.")]


def _installer_boot_file_findings(resource: str, field: str, value: Any, config: Config) -> List[Finding]:
    label = {"kernel_path": "kernel", "initrd_path": "initrd", "efi_path": "EFI executable"}[field]
    if (
        not isinstance(value, str)
        or not value
        or os.path.isabs(value)
        or ".." in value.split(os.sep)
        or any(ord(character) < 32 or ord(character) == 127 for character in value)
    ):
        return [Finding("error", resource, "Installer {} path must be relative to the TFTP root.".format(label))]
    path = os.path.join(config.tftp_root, value)
    if not _inside(path, config.tftp_root):
        return [Finding("error", resource, "Installer {} path is outside the TFTP root.".format(label))]
    if not os.path.isfile(path) or not os.access(path, os.R_OK):
        return [Finding("error", resource, "Installer {} is not a readable file beneath the TFTP root.".format(label))]
    return []


def _installer_readiness_findings(installer: Dict[str, Any], config: Config) -> List[Finding]:
    resource = str(installer.get("name") or installer["id"])
    findings = _installer_source_findings(installer, config)
    if installer.get("architecture") != "x86_64":
        findings.append(Finding("error", resource, "Installer architecture must be x86_64."))
    if installer.get("boot_modes") != ["uefi"]:
        findings.append(Finding("error", resource, "Installer boot modes must be an ordered list containing only uefi."))
    for field in ("kernel_path", "initrd_path", "efi_path"):
        findings.extend(_installer_boot_file_findings(resource, field, installer.get(field), config))
    return findings


def _is_utc_timestamp(value: Any) -> bool:
    try:
        if isinstance(value, str):
            value = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        return isinstance(value, datetime) and value.utcoffset() == timedelta(0)
    except (ValueError, OverflowError):
        return False


def _has_disabled_role(role_ids: Any, roles: Dict[str, dict]) -> bool:
    return isinstance(role_ids, list) and any(
        isinstance(role_id, str) and roles.get(role_id, {}).get("enabled") is False
        for role_id in role_ids
    )


def validate_catalogs(config: Config) -> List[Finding]:
    """Inspect canonical catalogs and referenced paths without modifying them."""
    return _validated_catalog_snapshot(config)[1]


def _prepare_host_update(
    config: Config, payload: bytes, record_id: str, changes: dict, actor: str,
    interface_edits: Optional[Dict[str, Dict[str, str]]] = None,
    new_interfaces: Tuple[Tuple[str, Dict[str, str]], ...] = (),
    removed_interfaces: Tuple[str, ...] = (),
    *, create: bool = False, template_variables: Optional[dict] = None,
) -> bytes:
    """Build and validate one update from the locked catalog contents."""
    document = _parse_catalog_document(payload)
    record = next((item for item in document["records"] if item["id"] == record_id), None)
    now = datetime.now(timezone.utc).isoformat()
    if create:
        if record is not None:
            raise HostCatalogConflict("This host record already exists. Reload before creating another.")
        record = {
            "id": record_id, "created_at": now, "created_by": actor,
            "enabled": True, "provisioning_state": "unconfigured",
        }
        document["records"].append(record)
    elif record is None:
        raise CatalogError("The host record no longer exists.")
    immutable = {"id", "created_at", "created_by", "updated_at", "updated_by"}
    if immutable.intersection(changes):
        raise CatalogError("Host identity and audit metadata cannot be edited.")
    if record.get("provisioning_state") == "retired" and changes.get("enabled"):
        raise CatalogError("Restore the host before enabling it for provisioning.")
    if "provisioning_state" in changes and (
        create or record.get("provisioning_state", "unconfigured") not in ("unconfigured", "ready")
        or changes["provisioning_state"] not in ("unconfigured", "ready")
    ):
        raise CatalogError("Only Unconfigured and Ready hosts can change provisioning state in the editor.")
    if "provisioning_interface" in changes and not changes["provisioning_interface"] and "interfaces" not in record and "provisioning_interface" not in record:
        changes = {field: value for field, value in changes.items() if field != "provisioning_interface"}
    changed_references = [field for field in HOST_EDIT_REFERENCES if field in changes and changes[field] != record.get(field)]
    previous_roles = record.get("role_ids", [])
    previous_roles = {role for role in previous_roles if isinstance(role, str)} if isinstance(previous_roles, list) else set()
    record.update(changes)
    if template_variables is not None:
        if TEMPLATE_VALUE_PLACEHOLDER in template_variables.values():
            raise CatalogError("Replace the template variable placeholders before saving.")
        existing = record.get("variables", {})
        if not isinstance(existing, dict):
            raise CatalogError("The existing host variables are not a mapping. Correct them in the catalog first.")
        protected = {name: value for name, value in existing.items() if not _editable_template_variable(name, value)}
        if protected.keys() & template_variables.keys():
            raise CatalogError("The form cannot replace a protected template variable.")
        record["variables"] = {**protected, **template_variables}
    if interface_edits or new_interfaces or removed_interfaces:
        interfaces = record.get("interfaces", {})
        if not isinstance(interfaces, dict):
            raise CatalogError("This host has no interfaces to edit.")
        interfaces = dict(interfaces)
        for name, edits in (interface_edits or {}).items():
            if not isinstance(interfaces.get(name), dict):
                raise CatalogError("Only existing interfaces can be edited.")
            if name in removed_interfaces:
                continue
            nic = dict(interfaces[name])
            for field, value in edits.items():
                if field not in INTERFACE_FIELDS:
                    raise CatalogError("An interface field is not editable.")
                if value:
                    nic[field] = value
                else:
                    nic.pop(field, None)
            interfaces[name] = nic
        original_names = set(interfaces)
        for name, nic in new_interfaces:
            if not INTERFACE_NAME_PATTERN.fullmatch(name) or name in interfaces:
                raise CatalogError("Enter a valid, unused interface name.")
            interfaces[name] = nic
        for name in removed_interfaces:
            if name not in original_names:
                raise CatalogError("Only existing interfaces can be removed.")
            del interfaces[name]
        if any(name == record.get("provisioning_interface") for name in removed_interfaces):
            raise CatalogError("Choose another provisioning interface before removing this NIC.")
        aliases = record.get("network_interfaces", {})
        if isinstance(aliases, dict) and any(nic in removed_interfaces for nic in aliases.values()):
            raise CatalogError("Reassign or remove network aliases before removing their NIC.")
        record["interfaces"] = interfaces
    record["updated_at"] = now
    record["updated_by"] = actor
    updated = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
    catalogs, findings = _validated_catalog_snapshot(config, updated)
    if template_variables is not None:
        missing = _missing_editable_template_variables(record, catalogs, config)
        if missing:
            raise MissingHostTemplateValues(missing)
    errors = [finding for finding in findings if finding.severity == "error"]
    relevant = [finding for finding in errors if not finding.catalog or (
        finding.catalog == "hosts" and finding.record_id == record_id
    )]
    if relevant:
        raise CatalogError(relevant[0].message)
    for field in changed_references:
        reference = record.get(field)
        if not reference:
            continue
        catalog, label = HOST_EDIT_REFERENCES[field]
        item = next((item for item in catalogs[catalog] if item["id"] == reference), None)
        if item is None or item.get("enabled", True) is False or any(
            finding.catalog == catalog and finding.record_id == reference for finding in errors
        ):
            raise CatalogError(f"Select an enabled {label.lower()} without blocking validation findings.")
    if "role_ids" in changes:
        added_roles = set(record["role_ids"]) - previous_roles
        available_roles = {
            role["id"] for role in catalogs["roles"] if role.get("enabled", True) is not False
        } - {finding.record_id for finding in errors if finding.catalog == "roles"}
        if added_roles - available_roles:
            raise CatalogError("Select enabled Ansible roles without blocking validation findings.")
    other_host_errors = {
        (finding.record_id, finding.message) for finding in errors if finding.catalog == "hosts"
    }
    if other_host_errors:
        _, previous = _validated_catalog_snapshot(config, payload)
        previous_errors = {
            (finding.record_id, finding.message) for finding in previous
            if finding.catalog == "hosts" and finding.severity == "error"
        }
        if other_host_errors - previous_errors:
            raise CatalogError("This edit introduces a validation error on another host.")
    return updated


def _validated_catalog_snapshot(config: Config, host_payload: Optional[bytes] = None, *,
                                catalog_payloads: Optional[Mapping[str, bytes]] = None,
                                template_sources: Optional[Mapping[str, str]] = None) -> Tuple[Dict[str, List[Dict[str, Any]]], List[Finding]]:
    """Return the catalog records and the findings for those exact records."""
    catalogs = {}
    locations = {}
    invalid_records = {action: set() for action in CATALOG_ACTIONS}

    def report(action, record, finding, field=None):
        finding = replace(finding, catalog=action, record_id=record["id"])
        if finding.severity == "error":
            invalid_records[action].add(record["id"])
        marks = locations[action].get(record["id"], {})
        mark = marks.get(field) or marks.get(None)
        if mark is not None:
            finding = replace(finding, location=f"{CATALOG_ACTIONS[action][0]}, line {mark.line + 1}, column {mark.column + 1}")
        findings.append(finding)

    findings = []
    overrides = {"hosts": host_payload, **(catalog_payloads or {})}
    for action, (title, path_field, _sort, _columns) in CATALOG_ACTIONS.items():
        locations[action] = {}
        try:
            if overrides.get(action) is not None:
                catalogs[action] = _parse_catalog_document(overrides[action], locations[action])["records"]
            elif action == "networks" and not os.path.lexists(config.networks_file):
                catalogs[action] = []
            else:
                catalogs[action] = load_catalog(getattr(config, path_field), locations[action])
        except CatalogError as error:
            catalogs[action] = []
            findings.append(Finding("error", title, str(error)))

    for action, records in catalogs.items():
        seen = {}
        name_field = "hostname" if action == "hosts" else "name"
        for record in records:
            value = record.get(name_field)
            canonical = value.strip().casefold() if isinstance(value, str) else ""
            if not canonical:
                report(action, record, Finding("error", str(record.get("id")), "A required {} is missing.".format(name_field)), name_field)
            elif canonical in seen:
                report(action, record, Finding("error", str(record.get("id")), "The {} duplicates another record.".format(name_field)), name_field)
            else:
                seen[canonical] = record.get("id")
            resource = value if isinstance(value, str) and value else record["id"]
            description = record.get("description")
            if "description" in record and not isinstance(description, str):
                report(action, record, Finding("error", resource, "Description must be text."), "description")
            elif isinstance(description, str) and len(description) > config.max_description_chars:
                report(action, record, Finding("error", resource, "Description exceeds the configured character limit."), "description")
            if not isinstance(record.get("enabled", True), bool):
                report(action, record, Finding("error", resource, "Enabled must be true or false."), "enabled")
            if action != "hosts" and (
                not isinstance(record.get("retired", False), bool)
                or (record.get("retired") is True and record.get("enabled") is not False)
            ):
                report(action, record, Finding("error", resource, "A retired record must be disabled and retired must be true or false."), "retired")
            for field in ("created_at", "updated_at"):
                if field in record and not _is_utc_timestamp(record[field]):
                    report(action, record, Finding("error", resource, f"{field} must be an ISO 8601 UTC timestamp."), field)
            for field in ("created_by", "updated_by"):
                if field in record and (not isinstance(record[field], str) or not record[field].strip()):
                    report(action, record, Finding("error", resource, f"{field} must be nonempty text."), field)

    network_ids = set()
    network_keys = set()
    network_subnets = {}
    network_vlans = {}
    for network in catalogs["networks"]:
        network_ids.add(network["id"])
        key = network.get("key")
        if not isinstance(key, str) or not VARIABLE_NAME_PATTERN.fullmatch(key):
            report("networks", network, Finding("error", network["id"], "Enter a valid network template key."), "key")
        elif key in network_keys:
            report("networks", network, Finding("error", network["id"], "The network template key is already in use."), "key")
        else:
            network_keys.add(key)
            if _interface_value(network, "firewall_zone") is None:
                report("networks", network, Finding("error", network["id"],
                       "Enter a firewall zone using letters, digits, underscores, or hyphens, starting with a letter or digit."),
                       "firewall_zone")
            vlan_id = _interface_value(network, "vlan_id")
            if vlan_id is None:
                report("networks", network, Finding("error", network["id"], "The default VLAN ID must be from 1 to 4094."), "vlan_id")
            elif vlan_id:
                network_vlans[key] = vlan_id
            try:
                subnet = _managed_ipv4_subnet(network)
            except ValueError as error:
                report("networks", network, Finding("error", network["id"], str(error)), "ipv4_network")
                continue
            try:
                _managed_ipv4_gateway(network, subnet)
            except ValueError as error:
                report("networks", network, Finding("error", network["id"], str(error)), "ipv4_gateway")
            if subnet is not None:
                network_subnets[key] = subnet
    subnet_records = [record for record in catalogs["networks"] if isinstance(record.get("key"), str)
                      and record["key"] in network_subnets]
    for index, network in enumerate(subnet_records):
        subnet = network_subnets[network["key"]]
        for other in subnet_records[:index]:
            other_subnet = network_subnets[other["key"]]
            if subnet.overlaps(other_subnet) and not (
                _private_ipv4_subnet(subnet) and _private_ipv4_subnet(other_subnet)
            ):
                for current, peer in ((network, other), (other, network)):
                    message = f"IPv4 subnet {network_subnets[current['key']]} overlaps network {peer['key']}."
                    report("networks", current, Finding("error", current["id"], message), "ipv4_network")
    managed_networks = bool(network_ids) or os.path.lexists(config.networks_file) or "networks" in overrides
    installers = {record["id"]: record for record in catalogs["installers"]}
    roles = {record["id"]: record for record in catalogs["roles"]}
    templates = {record["id"]: record for record in catalogs["templates"]}
    used_macs = {}
    used_ips = {}
    used_interface_ips = {}
    for host in catalogs["hosts"]:
        resource = str(host.get("hostname") or host["id"])
        inventory_groups = host.get("inventory_groups", [])
        if not isinstance(inventory_groups, list) or any(
            not isinstance(name, str) or not VARIABLE_NAME_PATTERN.fullmatch(name)
            or name in {"all", "ungrouped"}
            for name in inventory_groups
        ):
            message = "Inventory groups must be a list of identifiers. The names all and ungrouped are reserved."
            report("hosts", host, Finding("error", resource, message), "inventory_groups")
        elif len(inventory_groups) != len(set(inventory_groups)):
            report("hosts", host, Finding("error", resource, "Inventory groups must not contain duplicate names."), "inventory_groups")
        inventory_variables = host.get("inventory_variables", {})
        if not isinstance(inventory_variables, dict) or any(
            not isinstance(name, str) or not VARIABLE_NAME_PATTERN.fullmatch(name)
            or name.casefold().startswith("ansible_")
            for name in inventory_variables
        ):
            message = "Inventory variables must be a mapping with identifier keys. The ansible_ prefix is reserved."
            report("hosts", host, Finding("error", resource, message), "inventory_variables")
        elif any(
            not isinstance(value, TEMPLATE_SCALAR_TYPES)
            or (isinstance(value, str) and any(token in value for token in ("{{", "{%", "{#")))
            for value in inventory_variables.values()
        ):
            message = "Inventory variable values must be text, numbers, or booleans. Template expressions are unsupported."
            report("hosts", host, Finding("error", resource, message), "inventory_variables")
        variables = host.get("variables", {})
        if not isinstance(variables, dict):
            report("hosts", host, Finding("error", resource, "Host variables must be a mapping of names to values."), "variables")
        elif any(not isinstance(name, str) or not VARIABLE_NAME_PATTERN.fullmatch(name) for name in variables):
            report("hosts", host, Finding("error", resource, "Host variable names must start with an ASCII letter or underscore and contain only ASCII letters, digits, or underscores."), "variables")
        if "provisioning_state" in host and host["provisioning_state"] not in HOST_PROVISIONING_STATES:
            message = "Provisioning state must be one of: " + ", ".join(HOST_PROVISIONING_STATES) + "."
            report("hosts", host, Finding("error", resource, message), "provisioning_state")
        if host.get("provisioning_state") == "retired" and host.get("enabled") is not False:
            report("hosts", host, Finding("error", resource, "A retired host must be disabled."), "enabled")
        if not _valid_hostname(host.get("hostname")):
            report("hosts", host, Finding("error", resource, "Hostname is not a valid DNS name."), "hostname")
        macs = host.get("mac_addresses", [])
        if (not isinstance(macs, list) or not macs) and ("interfaces" not in host or "mac_addresses" in host):
            report("hosts", host, Finding("error", resource, "At least one MAC address is required."), "mac_addresses")
        elif isinstance(macs, list):
            for mac in macs:
                normalized = _normalize_mac(mac)
                if normalized is None:
                    report("hosts", host, Finding("error", resource, "A MAC address is invalid."), "mac_addresses")
                elif host.get("enabled", True) and normalized in used_macs:
                    report("hosts", host, Finding("error", resource, "A MAC address is already used by another enabled host."), "mac_addresses")
                elif host.get("enabled", True):
                    used_macs[normalized] = host["id"]
        for field, version in (("ipv4_address", 4), ("ipv6_address", 6)):
            value = host.get(field)
            if value is None or value == "":
                continue
            try:
                if not isinstance(value, str):
                    raise ValueError
                address = ipaddress.ip_address(value)
                if address.version != version:
                    raise ValueError
                parsed = str(address)
            except ValueError:
                report("hosts", host, Finding("error", resource, "{} is invalid.".format(field.replace("_", " ").upper())), field)
                continue
            if host.get("enabled", True) and (parsed in used_ips or parsed in used_interface_ips):
                report("hosts", host, Finding("error", resource, "An IP address is already used by another enabled host."), field)
            elif host.get("enabled", True):
                used_ips[parsed] = host["id"]
        if "network_interfaces" in host:
            aliases = host["network_interfaces"]
            if not isinstance(aliases, dict):
                report("hosts", host, Finding("error", resource, "Network interfaces must be a mapping of network names to NIC names."), "network_interfaces")
            else:
                interfaces = host.get("interfaces")
                for alias, nic in aliases.items():
                    if not isinstance(alias, str) or not VARIABLE_NAME_PATTERN.fullmatch(alias):
                        message = "Network interface aliases must be valid variable identifiers."
                    elif not isinstance(nic, str) or not isinstance(interfaces, dict) or nic not in interfaces:
                        message = f"Network {alias} must reference an interface defined on this host."
                    else:
                        continue
                    report("hosts", host, Finding("error", resource, message), "network_interfaces")
        if "interfaces" in host or "provisioning_interface" in host:
            interfaces = host.get("interfaces")
            selected = host.get("provisioning_interface")
            if not isinstance(interfaces, dict) or not interfaces:
                report("hosts", host, Finding("error", resource, "Interfaces must be a nonempty mapping."), "interfaces")
            else:
                if not isinstance(selected, str) or selected not in interfaces:
                    report("hosts", host, Finding("error", resource, "Select a provisioning_interface defined in interfaces."), "provisioning_interface")
                interface_macs = {}
                interface_ips = set()
                network_keys_by_nic = _interface_network_keys(host)
                host_subnets = []
                for name, interface in interfaces.items():
                    if not isinstance(name, str) or not INTERFACE_NAME_PATTERN.fullmatch(name) or not isinstance(interface, dict):
                        report("hosts", host, Finding("error", resource, "Each interface must have a valid name and mapping."), "interfaces")
                        continue
                    for field in INTERFACE_FIELDS:
                        if field != "mac_address" and field not in interface:
                            continue
                        if _interface_value(interface, field, name) is None:
                            if field == "vlan_id":
                                report("hosts", host, Finding("error", resource,
                                       f"Interface {name} must have a VLAN ID from 1 to 4094 or be untagged."), "interfaces")
                                continue
                            report("hosts", host, Finding("error", resource, f"Interface {name} has an invalid {field}."), "interfaces")
                    address = _interface_value(interface, "ipv4_address")
                    mask = _interface_value(interface, "ipv4_netmask")
                    gateway = _interface_value(interface, "ipv4_gateway")
                    if bool(address) != bool(mask) or gateway and not (address and mask):
                        report("hosts", host, Finding("error", resource, f"Interface {name} needs both an IPV4 address and netmask for static configuration."), "interfaces")
                    elif gateway and ipaddress.IPv4Address(gateway) not in ipaddress.IPv4Network(f"{address}/{mask}", strict=False):
                        report("hosts", host, Finding("error", resource, f"Interface {name} has an IPV4 gateway outside its subnet."), "interfaces")
                    keys = network_keys_by_nic.get(name, [])
                    vlan_id = _interface_value(interface, "vlan_id")
                    for key in keys:
                        network_vlan = network_vlans.get(key)
                        if vlan_id and network_vlan and vlan_id != network_vlan:
                            report("hosts", host, Finding("error", resource,
                                   f"Interface {name} must use VLAN ID {network_vlan} for network {key} or be untagged."),
                                   "interfaces")
                        subnet = network_subnets.get(key)
                        if subnet is None:
                            continue
                        for previous_key, previous_subnet in host_subnets:
                            if subnet.overlaps(previous_subnet):
                                report("hosts", host, Finding("error", resource,
                                       f"Networks {previous_key} and {key} have overlapping IPv4 subnets on this host."),
                                       "network_interfaces")
                        host_subnets.append((key, subnet))
                        if address:
                            ip = ipaddress.IPv4Address(address)
                            if ip not in subnet or (subnet.prefixlen < 31 and ip in (subnet.network_address, subnet.broadcast_address)):
                                report("hosts", host, Finding("error", resource,
                                       f"Interface {name} IPv4 address {ip} is not usable on network {key} ({subnet})."),
                                       "interfaces")
                            elif mask and mask != str(subnet.netmask):
                                report("hosts", host, Finding("error", resource,
                                       f"Interface {name} IPv4 netmask must match network {key} ({subnet.netmask})."),
                                       "interfaces")

                    mac = _interface_value(interface, "mac_address")
                    enabled = host.get("enabled", True)
                    if mac:
                        parent = _vlan_parent_device(interface, name)
                        # VLAN interfaces can inherit a MAC from their common parent.
                        if mac in interface_macs and (not parent or interface_macs[mac] != parent):
                            report("hosts", host, Finding("error", resource,
                                   f"Interface {name} reuses a MAC address. Within a host, all interfaces sharing it "
                                   "must have a VLAN ID and use the same parent device."), "interfaces")
                        elif enabled and mac in used_macs and used_macs[mac] != host["id"]:
                            report("hosts", host, Finding("error", resource,
                                   f"Interface {name} reuses a MAC address already assigned to another enabled host."), "interfaces")
                        interface_macs.setdefault(mac, parent)
                        if enabled:
                            used_macs.setdefault(mac, host["id"])
                    if address:
                        scopes = _ipv4_address_scopes(keys, network_subnets)
                        previous = used_interface_ips.get(address, ())
                        if address in interface_ips or (enabled and (
                            (address in used_ips and used_ips[address] != host["id"]) or
                            any(owner != host["id"] and _ipv4_scopes_conflict(scopes, other)
                                for owner, other in previous)
                        )):
                            report("hosts", host, Finding("error", resource,
                                   f"Interface {name} reuses an IPv4 address already assigned to an interface or enabled host."),
                                   "interfaces")
                        interface_ips.add(address)
                        if enabled:
                            used_interface_ips.setdefault(address, []).append((host["id"], scopes))
        requires_dependencies = host.get("provisioning_state") in ("ready", "staged")
        has_typed_template = any(host.get(field) not in (None, "") for field in HOST_TEMPLATE_TYPES if field != "template_id")
        if has_typed_template and host.get("template_id") not in (None, ""):
            report("hosts", host, Finding("error", resource, "Use template_id or the typed template references, not both."), "template_id")
        for field, index, label in (
            ("installer_id", installers, "installer"),
            *((field, templates, f"{kind} template" if kind else "template") for field, kind in HOST_TEMPLATE_TYPES.items()),
        ):
            reference = host.get(field)
            if reference is None or reference == "":
                if requires_dependencies and (field == "installer_id" or (field == "template_id" and not has_typed_template)):
                    report("hosts", host, Finding("error", resource, f"A ready or staged host must select its {label}."), field)
            elif not isinstance(reference, str):
                report("hosts", host, Finding("error", resource, f"The {label} reference must be a record ID string."), field)
            elif reference not in index:
                report("hosts", host, Finding("error", resource, "Referenced {} does not exist.".format(label)), field)
            elif HOST_TEMPLATE_TYPES.get(field) and index[reference].get("template_type") != HOST_TEMPLATE_TYPES[field]:
                report("hosts", host, Finding("error", resource, f"Referenced {label} must have template_type: {HOST_TEMPLATE_TYPES[field]}."), field)
            elif field in HOST_TEMPLATE_TYPES and index[reference].get("installer_id") not in (None, "", host.get("installer_id")):
                report("hosts", host, Finding("error", resource, f"The selected {label} specifies an installer that must match the host's installer."), field)
            elif requires_dependencies and index[reference].get("enabled", True) is False:
                report("hosts", host, Finding("error", resource, f"Referenced {label} is disabled."), field)
        role_ids = host.get("role_ids", [])
        if not isinstance(role_ids, list) or any(not isinstance(role_id, str) for role_id in role_ids) or len(role_ids) != len(set(role_ids)):
            report("hosts", host, Finding("error", resource, "Role references must be an ordered list without duplicates."), "role_ids")
        elif any(role_id not in roles for role_id in role_ids):
            report("hosts", host, Finding("error", resource, "A referenced role does not exist."), "role_ids")
        if requires_dependencies:
            if _has_disabled_role(role_ids, roles):
                report("hosts", host, Finding("error", resource, "A role selected by this host is disabled."), "role_ids")
            for field in HOST_TEMPLATE_TYPES:
                template_id = host.get(field)
                template = templates.get(template_id) if isinstance(template_id, str) else None
                if template and _has_disabled_role(template.get("role_ids"), roles):
                    report("hosts", host, Finding("error", resource, "The selected template references a disabled role."), field)

    for role in catalogs["roles"]:
        path = role.get("role_path")
        resource = str(role.get("name") or role["id"])
        if not isinstance(path, str) or not _inside(path, config.ansible_root):
            report("roles", role, Finding("error", resource, "Role path is outside the approved Ansible root."), "role_path")
        elif not os.path.isdir(path) or not os.access(path, os.R_OK):
            report("roles", role, Finding("error", resource, "Role path is not a readable directory."), "role_path")

    if managed_networks:
        networks_by_key = {item.get("key"): item["id"] for item in catalogs["networks"] if isinstance(item.get("key"), str)}
        for host in catalogs["hosts"]:
            aliases = host.get("network_interfaces")
            if not isinstance(aliases, dict):
                continue
            kickstart = next((item for item in catalogs["templates"] if item["id"] == host.get("kickstart_template_id")), {})
            allowed_networks = kickstart.get("network_ids", [])
            for key in aliases:
                if not isinstance(allowed_networks, list) or networks_by_key.get(key) not in allowed_networks:
                    report("hosts", host, Finding("error", str(host.get("hostname") or host["id"]),
                           f"Network {key} is not allowed by the selected Kickstart template."), "network_interfaces")
                elif networks_by_key.get(key) in invalid_records["networks"]:
                    report("hosts", host, Finding("error", str(host.get("hostname") or host["id"]),
                           f"Network {key} has blocking validation findings."), "network_interfaces")
    template_placeholders = {}
    for template in catalogs["templates"]:
        resource = str(template.get("name") or template["id"])
        selected_networks = template.get("network_ids", [])
        if not isinstance(selected_networks, list) or any(
            not isinstance(item, str) or item not in network_ids for item in selected_networks
        ) or len(selected_networks) != len(set(selected_networks)):
            report("templates", template, Finding("error", resource, "Select valid, unique managed networks."), "network_ids")
        declarations = {}
        for field in ("optional_variables", "required_variables"):
            variables = template.get(field, [])
            if not isinstance(variables, list) or any(
                not isinstance(name, str) or not TEMPLATE_NAME_PATTERN.fullmatch(name) for name in variables
            ):
                message = f"{field} must be a list of identifiers or supported dotted interface or network references."
                report("templates", template, Finding("error", resource, message), field)
                continue
            declarations[field] = set(variables)
            if len(declarations[field]) != len(variables):
                report("templates", template, Finding("error", resource, f"{field} contains duplicate names."), field)
        valid_allowlist = len(declarations) == 2
        allowed_names = set().union(*declarations.values())
        if valid_allowlist:
            overlap = declarations["optional_variables"] & declarations["required_variables"]
            if overlap:
                message = "Variables cannot be both optional and required: " + ", ".join(sorted(overlap)) + "."
                report("templates", template, Finding("error", resource, message), "required_variables")
        defaults = template.get("variable_defaults", {})
        if not isinstance(defaults, dict):
            report("templates", template, Finding("error", resource, "variable_defaults must be a mapping of names to values."), "variable_defaults")
        elif valid_allowlist and any(not _template_name_allowed(name, allowed_names) for name in defaults):
            message = "Every variable_defaults key must be listed in optional_variables or required_variables."
            report("templates", template, Finding("error", resource, message), "variable_defaults")
        template_type = template.get("template_type")
        path = template.get("content_path")
        root = _template_content_root(template_type, config)
        if root is None:
            report("templates", template, Finding("error", resource, "Template type is unsupported."), "template_type")
        elif not _valid_template_source_root(template_type, config):
            report("templates", template, Finding(
                "error", resource, "TEMPLATES_ROOT must be absolute and separate from TFTP_ROOT and KICKSTART_ROOT."
            ), "content_path")
        elif not isinstance(path, str) or not _inside(path, root):
            report("templates", template, Finding("error", resource, "Template content path is outside its approved root."), "content_path")
        else:
            try:
                metadata = os.stat(path)
            except OSError:
                metadata = None
            if metadata is None or not stat.S_ISREG(metadata.st_mode) or not os.access(path, os.R_OK):
                report("templates", template, Finding("error", resource, "Template content is not a readable file."), "content_path")
            elif metadata.st_size > config.max_template_bytes:
                message = f"Template content exceeds MAX_TEMPLATE_BYTES ({config.max_template_bytes} bytes)."
                report("templates", template, Finding("error", resource, message), "content_path")
            elif valid_allowlist:
                source = (template_sources or {}).get(os.path.realpath(path))
                if source is None:
                    source = _read_template_source(template, config)
                if source is None:
                    report("templates", template, Finding("error", resource, "Template source could not be read as UTF-8 within the size limit."), "content_path")
                else:
                    issues = []
                    chunks = _checked_template_chunks(source, allowed_names, issues)
                    if issues:
                        for message in issues:
                            report("templates", template, Finding("error", resource, message), "content_path")
                    else:
                        template_placeholders[template["id"]] = set(chunks[1::2])
                        if isinstance(defaults, dict):
                            for name in sorted(template_placeholders[template["id"]]):
                                value = defaults.get(name)
                                if value is not None and not isinstance(value, TEMPLATE_SCALAR_TYPES):
                                    message = f"Default for template variable {name} must have a scalar value."
                                    report("templates", template, Finding("error", resource, message), "variable_defaults")

        installer_id = template.get("installer_id")
        if installer_id and installer_id not in installers:
            report("templates", template, Finding("error", resource, "Referenced installer does not exist."), "installer_id")
        role_ids = template.get("role_ids", [])
        if not isinstance(role_ids, list) or any(not isinstance(role_id, str) for role_id in role_ids) or len(role_ids) != len(set(role_ids)):
            report("templates", template, Finding("error", resource, "Role references must be an ordered list without duplicates."), "role_ids")
        # REGRESSION GUARD: Duplicate references must not hide a separate
        # missing-role finding in the same stored list.
        if isinstance(role_ids, list) and any(isinstance(role_id, str) and role_id not in roles for role_id in role_ids):
            report("templates", template, Finding("error", resource, "A referenced role does not exist."), "role_ids")

    for installer in catalogs["installers"]:
        for finding in _installer_readiness_findings(installer, config):
            report("installers", installer, finding)
        for field in ("kickstart_path", "stage2_path"):
            if field in installer:
                message = _installer_locator_error(field, installer[field])
                if message:
                    resource = str(installer.get("name") or installer["id"])
                    report("installers", installer, Finding("error", resource, message), field)
    dependency_warnings = {
        (finding.catalog, finding.record_id) for finding in findings if finding.severity == "warning"
    }
    for host in catalogs["hosts"]:
        if host.get("provisioning_state") not in ("ready", "staged"):
            continue
        resource = str(host.get("hostname") or host["id"])
        variables = host.get("variables", {})
        template_roles = []
        installer_id = host.get("installer_id")
        installer = installers.get(installer_id) if isinstance(installer_id, str) else None
        for template_field in HOST_TEMPLATE_TYPES:
            template_id = host.get(template_field)
            template = templates.get(template_id, {}) if isinstance(template_id, str) else {}
            if template:
                template_roles.append((template_field, template.get("role_ids"), "The selected template references a role with validation errors."))
                required = template.get("required_variables", [])
                allowed = template.get("optional_variables", [])
                defaults = template.get("variable_defaults", {})
                if isinstance(required, list) and isinstance(allowed, list) and isinstance(variables, dict) and isinstance(defaults, dict):
                    missing = sorted({
                        name for name in (*required, *template_placeholders.get(template_id, ()))
                        if isinstance(name, str) and TEMPLATE_NAME_PATTERN.fullmatch(name)
                        and _template_name_allowed(name, (*allowed, *required)) and _template_value(name, host, variables, defaults, installer) is None
                    })
                    if missing:
                        message = "Missing required template variables: " + ", ".join(missing) + "."
                        field = "installer_id" if all(name in INSTALLER_TEMPLATE_PATHS for name in missing) else (
                            "variables" if "variables" in host else template_field
                        )
                        report("hosts", host, Finding("error", resource, message), field)
                    for name in sorted(template_placeholders.get(template_id, ())):
                        value = _template_value(name, host, variables, defaults, installer)
                        if value is not None and not isinstance(value, TEMPLATE_SCALAR_TYPES):
                            field = "variables" if name in variables else template_field
                            message = f"Template variable {name} must have a scalar value."
                            report("hosts", host, Finding("error", resource, message), field)
        for field, role_ids, message in (
            ("role_ids", host.get("role_ids"), "A role selected by this host has validation errors."),
            *template_roles,
        ):
            if isinstance(role_ids, list) and any(
                isinstance(role_id, str)
                and role_id in invalid_records["roles"]
                and roles[role_id].get("enabled", True) is not False
                for role_id in role_ids
            ):
                report("hosts", host, Finding("error", resource, message), field)
        for action, index, field, label in (
            ("installers", installers, "installer_id", "installer"),
            *(("templates", templates, field, kind + " template" if kind else "template") for field, kind in HOST_TEMPLATE_TYPES.items()),
        ):
            reference = host.get(field)
            if (
                isinstance(reference, str)
                and reference in invalid_records[action]
                and index[reference].get("enabled", True) is not False
            ):
                report("hosts", host, Finding("error", resource, f"The selected {label} has validation errors."), field)
            elif (
                isinstance(reference, str)
                and (action, reference) in dependency_warnings
                and index[reference].get("enabled", True) is not False
            ):
                report("hosts", host, Finding("warning", resource, f"The selected {label} has validation warnings."), field)
    publish_targets = {}
    for host in catalogs["hosts"]:
        if host.get("enabled", True) is False:
            continue
        typed = host.get("kickstart_template_id")
        legacy = host.get("template_id")
        has_kickstart = isinstance(typed, str) and bool(typed)
        if not has_kickstart and isinstance(legacy, str):
            has_kickstart = templates.get(legacy, {}).get("template_type") == "kickstart"
        target = _kickstart_publish_target(host, config) if has_kickstart else None
        if target:
            publish_targets.setdefault(target.casefold(), []).append(host)
    for hosts in publish_targets.values():
        if len(hosts) > 1:
            for host in hosts:
                report("hosts", host, Finding("error", str(host["hostname"]), "Kickstart publish filename conflicts with another enabled host."), "hostname")
    if not findings:
        findings.append(Finding("information", "Catalogs", "No validation findings were reported."))
    return catalogs, findings


def resolve_identity(username: str, config: Config) -> Optional[Identity]:
    """Resolve the current account through NSS on every protected request."""
    try:
        account = pwd.getpwnam(username)
        group_ids = os.getgrouplist(username, account.pw_gid)
        group_names = frozenset(grp.getgrgid(group_id).gr_name for group_id in group_ids)
    except (KeyError, OSError):
        return None
    role_groups = {
        "application_admin": config.pm_admins_group,
        "application_auditor": config.pm_auditors_group,
        "provisioning_admin": config.pm_prvadmins_group,
        "provisioning_user": config.pm_prvusers_group,
        "provisioning_viewer": config.pm_viewers_group,
    }
    roles = frozenset(role for role, group in role_groups.items() if group in group_names)
    if not roles:
        return None
    capabilities = frozenset(
        capability for role in roles for capability in ROLE_CAPABILITIES[role]
    )
    gecos_name = account.pw_gecos.split(",", 1)[0].strip()
    full_name = gecos_name if gecos_name and gecos_name != username else username
    return Identity(username, full_name, roles, capabilities)


_CONFIG_KEYS = {field.name.upper(): field.name for field in fields(Config)}
_PATH_FIELDS = frozenset(
    name for name in _CONFIG_KEYS.values() if name.endswith(("_file", "_dir", "_root"))
)
_BOOL_FIELDS = frozenset({"enable_provisioning_execution", "enable_service_reload", "enable_dhcp_apply",
                          "publish_verbose", "enable_kickstart_publish", "enable_boot_publish", "enable_inventory_publish"})
_PATH_LIST_FIELDS = frozenset({"installer_roots"})
_INT_FIELDS = frozenset(
    {"list_page_size", "search_history_limit", "max_description_chars", "max_template_bytes", "max_backups"}
)
_TRUE = frozenset({"true", "yes", "1", "on"})
_FALSE = frozenset({"false", "no", "0", "off"})


def _valid_banner_url(value: str) -> bool:
    if not value or "\\" in value or any(character.isspace() or not character.isprintable() for character in value):
        return False
    try:
        url = urlsplit(value)
        if url.scheme:
            return url.scheme in {"https", "http"} and bool(url.hostname) and url.username is None and url.password is None
        return value.startswith("/") and not value.startswith("//")
    except ValueError:
        return False


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value.split(" #", 1)[0].strip()


def load_config(path: Optional[str] = None, defaults: Optional[Config] = None, *,
                overridden: Optional[set] = None) -> Tuple[Config, Tuple[str, ...]]:
    """Load supported KEY=value settings without evaluating file content."""
    config = defaults or Config()
    config_path = path if path is not None else config.site_config_file
    try:
        with open(config_path, "r", encoding="utf-8") as stream:
            lines = stream.readlines()
    except FileNotFoundError:
        return config, tuple()
    except OSError:
        return config, ("Site configuration could not be read; safe defaults are active.",)

    updates, diagnostics = _config_updates(lines)
    if overridden is not None:
        overridden.update(updates)
    return replace(config, **updates), diagnostics


def _config_updates(lines):
    diagnostics = []
    updates = {}
    for number, raw_line in enumerate(lines, 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            diagnostics.append("Ignored malformed configuration line {}.".format(number))
            continue
        key, raw_value = line.split("=", 1)
        field_name = _CONFIG_KEYS.get(key.strip())
        if field_name is None:
            continue
        value = _unquote(raw_value)
        try:
            if field_name in _BOOL_FIELDS:
                normalized = value.lower()
                if normalized not in _TRUE | _FALSE:
                    raise ValueError
                parsed = normalized in _TRUE
            elif field_name in _PATH_LIST_FIELDS:
                entries = tuple(item.strip() for item in value.split(",") if item.strip())
                if any(not os.path.isabs(item) for item in entries):
                    raise ValueError
                parsed = entries
            elif field_name in _INT_FIELDS:
                parsed = int(value)
                if parsed <= 0:
                    raise ValueError
            elif field_name == "banner_dimensions":
                if value and not re.fullmatch(r"[1-9][0-9]*x[1-9][0-9]*", value):
                    raise ValueError
                parsed = value
            elif field_name == "banner_file":
                if value and not _valid_banner_url(value):
                    raise ValueError
                parsed = value
            elif field_name in _PATH_FIELDS and value and not os.path.isabs(value):
                raise ValueError
            else:
                parsed = value
        except ValueError:
            diagnostics.append("Ignored invalid value for {}.".format(key.strip()))
            continue
        updates[field_name] = parsed
    return updates, tuple(diagnostics)


@dataclass(frozen=True)
class Response:
    status: str
    headers: Tuple[Tuple[str, str], ...]
    body: bytes

    def to_cgi(self) -> bytes:
        lines = ["Status: {}".format(self.status)]
        lines.extend("{}: {}".format(name, value) for name, value in self.headers)
        return ("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + self.body


def _inventory_data(hosts, findings, *, publishing=False):
    invalid = {finding.record_id for finding in findings if finding.catalog == "hosts" and finding.severity == "error"}
    warned = {finding.record_id for finding in findings if finding.catalog == "hosts" and finding.severity == "warning"}
    included = {}
    included_rows = []
    groups = {}
    excluded = []
    for host in sorted(hosts, key=lambda record: (str(record.get("hostname") or record["id"]).casefold(), record["id"])):
        hostname = host.get("hostname") or host["id"]
        validation_link = ""
        if host.get("provisioning_state") == "retired" or host.get("enabled", True) is False:
            reason = "Retired" if host.get("provisioning_state") == "retired" else "Disabled"
        elif host.get("provisioning_state") not in ("ready", "staged"):
            reason = "Provisioning state must be ready or staged"
        elif host["id"] in invalid:
            if publishing:
                raise CatalogError("An enabled ready or staged host has blocking findings. See Validation.")
            reason = "Has validation errors"
            query = urlencode({"action": "validate", **_validation_scope("hosts", host["id"]), "severity": "error"})
            validation_link = ' (<a href="?{}">View validation errors</a>)'.format(html.escape(query, quote=True))
        else:
            address = _template_value("ipv4_address", host, {}, {}, None) or host.get("ipv6_address")
            if publishing and hostname in included:
                raise CatalogError("The inventory contains duplicate hostnames.")
            included[hostname] = {"ansible_host": address} if address else {}
            for name, value in sorted(host.get("inventory_variables", {}).items()):
                if publishing and _sensitive_key(name):
                    raise CatalogError("An eligible host has a sensitive inventory variable. Remove it before publishing.")
                included[hostname][name] = "[redacted]" if _sensitive_key(name) else value
            membership = sorted(host.get("inventory_groups", []))
            for group in membership:
                groups.setdefault(group, {})[hostname] = {}
            group_label = html.escape(", ".join(membership)) if membership else "No custom groups"
            warning_link = ""
            if host["id"] in warned:
                query = urlencode({"action": "validate", **_validation_scope("hosts", host["id"]), "severity": "warning"})
                warning_link = ' (<a href="?{}">View validation warnings</a>)'.format(html.escape(query, quote=True))
            included_rows.append(f"<li>{_record_link('hosts', host)} — {group_label}{warning_link}</li>")
            continue
        excluded.append(f"<li>{_record_link('hosts', host)} — {reason}{validation_link}</li>")
    all_group = {"hosts": included}
    if groups:
        all_group["children"] = {name: {"hosts": groups[name]} for name in sorted(groups)}
    return {"all": all_group}, included_rows, excluded


def _inventory_preview(hosts: List[Dict[str, Any]], findings: List[Finding], selected_group: str = "") -> str:
    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        return '<p>Inventory preview is unavailable because a catalog could not be loaded. <a href="?action=validate">Open Validation</a>.</p>'
    available_groups = sorted({
        name for host in hosts if isinstance(host.get("inventory_groups"), list)
        for name in host["inventory_groups"]
        if isinstance(name, str) and VARIABLE_NAME_PATTERN.fullmatch(name) and name not in {"all", "ungrouped"}
    })
    options = ['<option value="">All hosts</option>']
    for name in available_groups:
        escaped = html.escape(name, quote=True)
        selected = " selected" if name == selected_group else ""
        options.append(f'<option value="{escaped}"{selected}>{escaped}</option>')
    controls = (
        '<form method="get"><input type="hidden" name="action" value="preview">'
        '<label for="inventory-group">Inventory group</label>'
        '<select id="inventory-group" name="group">{}</select> '
        '<button type="submit">Filter</button></form>'
    ).format("".join(options))
    if selected_group:
        if selected_group not in available_groups:
            return controls + "<p>The requested inventory group was not found.</p>"
        hosts = [
            host for host in hosts
            if isinstance(host.get("inventory_groups"), list) and selected_group in host["inventory_groups"]
        ]
    inventory_data, included_rows, excluded = _inventory_data(hosts, findings)
    inventory = yaml.safe_dump(inventory_data, sort_keys=False, allow_unicode=True)
    inclusions = "<ul>{}</ul>".format("".join(included_rows)) if included_rows else "<p>No hosts included.</p>"
    exclusions = "<ul>{}</ul>".format("".join(excluded)) if excluded else "<p>No hosts excluded.</p>"
    return (
        f"{controls}<p>Read-only preview. {len(included_rows)} included, {len(excluded)} excluded.</p>"
        f"<h2>Included hosts</h2>{inclusions}"
        f"<h2>Excluded hosts</h2>{exclusions}"
        f"<h2>Inventory YAML</h2><pre>{html.escape(inventory)}</pre>"
    )


def _dhcp_reservations(hosts, findings):
    invalid = {finding.record_id for finding in findings if finding.catalog == "hosts" and finding.severity == "error"}
    reservations = []
    included = []
    exclusions = []
    candidates = []

    def exclude(host, reason):
        link = ""
        if host["id"] in invalid:
            query = urlencode({"action": "validate", **_validation_scope("hosts", host["id"]), "severity": "error"})
            link = ' (<a href="?{}">View validation errors</a>)'.format(html.escape(query, quote=True))
        exclusions.append(f"<li>{_record_link('hosts', host)} — {html.escape(reason)}{link}</li>")

    for host in sorted(hosts, key=lambda record: (str(record.get("hostname", "")).casefold(), record["id"])):
        hostname = host.get("hostname")
        nic = _host_interface(host, host.get("provisioning_interface"))
        address = _interface_value(nic, "ipv4_address")
        mac = _interface_value(nic, "mac_address")
        if host.get("provisioning_state") == "retired" or host.get("enabled", True) is False:
            reason = "Retired" if host.get("provisioning_state") == "retired" else "Disabled"
        elif host.get("provisioning_state") not in ("ready", "staged"):
            reason = "Provisioning state must be ready or staged"
        elif not _valid_hostname(hostname):
            reason = "Has validation errors"
        elif not address or not mac:
            reason = "Has validation errors" if host["id"] in invalid else "The provisioning interface needs an IPV4 address and a MAC address"
        else:
            candidates.append((host, hostname.rstrip(".").lower(), mac, address))
            continue
        exclude(host, reason)
    names = Counter(name for _, name, _, _ in candidates)
    macs = Counter(mac for _, _, mac, _ in candidates)
    addresses = Counter(address for _, _, _, address in candidates)
    for host, name, mac, address in candidates:
        conflicts = [
            label for label, count in (
                ("hostname", names[name]), ("MAC address", macs[mac]), ("IPV4 address", addresses[address])
            ) if count > 1
        ]
        if conflicts:
            reason = "Conflicting reservation values: " + ", ".join(conflicts)
        elif host["id"] in invalid:
            reason = "Has validation errors"
        else:
            reservations.append(f"host {name} {{\n    hardware ethernet {mac};\n    fixed-address {address};\n}}")
            nic_name = html.escape(host["provisioning_interface"])
            included.append(f"<li>{_record_link('hosts', host)} — {nic_name}, {mac}, {address}</li>")
            continue
        exclude(host, reason)
    return reservations, included, exclusions


def _dhcp_preview(config: Config, hosts: List[Dict[str, Any]], findings: List[Finding]) -> str:
    target_path = config.dhcp_hosts_file
    if (
        not os.path.isabs(target_path) or not target_path.isprintable()
        or os.path.normpath(target_path) == os.path.normpath(config.dhcp_config_file)
    ):
        return "<p>DHCP_HOSTS_FILE must be a separate, absolute reservations file path.</p>"
    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        return '<p>DHCP preview is unavailable because a catalog could not be loaded. <a href="?action=validate">Open Validation</a>.</p>'
    reservations, included, exclusions = _dhcp_reservations(hosts, findings)
    target = html.escape(target_path)
    main_file = html.escape(config.dhcp_config_file)
    include_path = target_path.replace("\\", "\\\\").replace('"', '\\"')
    include = html.escape(f'include "{include_path}";')
    output = html.escape("\n\n".join(reservations))
    included_summary = "<ul>{}</ul>".format("".join(included)) if included else "<p>No hosts included.</p>"
    excluded = "<ul>{}</ul>".format("".join(exclusions)) if exclusions else "<p>No hosts excluded.</p>"
    return (
        f"<p>Read-only ISC DHCP IPV4 reservation preview. Reservations file <code>{target}</code>.</p>"
        f"<p>One-time setup by an administrator. Add this line at the end of <code>{main_file}</code>.</p>"
        f"<pre>{include}</pre>"
        f"<p>{len(reservations)} included, {len(exclusions)} excluded.</p>"
        f"<h2>Included hosts</h2>{included_summary}<h2>Excluded hosts</h2>{excluded}"
        f"<h2>Reservations</h2><pre>{output}</pre>"
    )


def _operations_summary_table(label, entries):
    headings = "".join(f'<th scope="col">{heading}</th>' for heading, _ in entries)
    cells = "".join(f"<td>{value}</td>" for _, value in entries)
    return (
        '<div class="operations-table">'
        f'<table aria-label="{label}"><thead><tr>{headings}</tr></thead>'
        f'<tbody><tr>{cells}</tr></tbody></table></div>'
    )


def _operations_section(content):
    return f'<section class="operations-section">{content}</section>'


def _operations_dashboard(config: Config, identity: Identity, secret="") -> str:
    catalogs, findings = _validated_catalog_snapshot(config)
    can_preview = "preview" in identity.capabilities
    can_apply = "apply" in identity.capabilities
    attention = []
    validation = []
    validation_errors = 0
    for catalog, (label, *_) in CATALOG_ACTIONS.items():
        if ACTION_CAPABILITIES[catalog] not in identity.capabilities:
            continue
        counts = Counter(
            finding.severity for finding in findings
            if finding.catalog == catalog or (not finding.catalog and finding.resource == label)
        )
        validation_errors += counts["error"]
        status = "Has errors" if counts["error"] else "Valid"
        detail = f' <small>({counts["warning"]} warnings)</small>' if counts["warning"] else ""
        if can_preview:
            status = f'<a href="?action=validate&amp;catalog={catalog}">{status}</a>'
        validation.append((label, status + detail))
    if validation_errors:
        attention.append('<a href="#catalog-validation">Catalog validation errors</a>')
    sections = [
        '<h2 id="catalog-validation">Catalog validation</h2>'
        + _operations_summary_table("Catalog validation", validation)
    ]

    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        readiness = "<p>Host readiness is unavailable because a catalog could not be loaded.</p>"
    else:
        hosts = catalogs["hosts"]
        invalid = {f.record_id for f in findings if f.catalog == "hosts" and f.severity == "error"}
        counts = Counter()
        for host in hosts:
            state = host.get("provisioning_state", "unconfigured")
            if host["id"] in invalid:
                state = "has errors"
            elif state != "retired" and host.get("enabled", True) is False:
                state = "disabled"
            elif state == "staged":
                state = "ready"
            counts[state] += 1
        categories = ("unconfigured", "ready", "disabled", "retired", "has errors")
        readiness = _operations_summary_table("Host readiness", [
            ("Total hosts", len(hosts)),
            *((state.capitalize(), counts[state]) for state in categories),
        ])
        other = [(state, counts[state]) for state in HOST_PROVISIONING_STATES
                 if state not in categories and counts[state]]
        if other:
            total = sum(count for _, count in other)
            breakdown = ", ".join(f"{state.capitalize()} ({count})" for state, count in other)
            readiness += f'<p class="summary-text">Outside the current provisioning workflow: {breakdown}.</p>'
            attention.append(f'<a href="#host-readiness">Hosts outside the current provisioning workflow ({total})</a>')
    sections.append('<h2 id="host-readiness">Host readiness</h2>' + readiness)

    shared_links = []
    for label, preview_action, apply_action, enabled in (
        ("DHCP reservations", "dhcp_preview", "apply", config.enable_dhcp_apply),
        ("Ansible inventory", "preview", "inventory_publish", config.enable_inventory_publish),
    ):
        if can_apply and enabled:
            shared_links.append(f'<a href="?action={apply_action}">Review {label}</a>')
        elif can_preview:
            shared_links.append(f'<a href="?action={preview_action}">Preview {label}</a>')
    if can_apply:
        shared = []
        for label, (status, explanation) in (
            ("DHCP reservations", _dhcp_status(config, catalogs, findings)),
            ("Ansible inventory", _inventory_status(config, catalogs, findings)),
        ):
            if status != "Current":
                attention.append(f'<a href="#shared-configurations">{label} · {status}</a>')
            detail = f"<br><small>{html.escape(explanation)}</small>" if explanation else ""
            note = (
                ' <small class="summary-text">(DHCP status reflects the include file on disk. Service reload is manual.)</small>'
                if label == "DHCP reservations" else ""
            )
            if label == "DHCP reservations" and config.dhcp_systemctl_file:
                restart_needed, service_detail = _dhcp_restart_status(config)
                if restart_needed:
                    attention.append('<a href="#dhcp-service-status">DHCP restart needed</a>')
                detail += f'<br><small id="dhcp-service-status">{html.escape(service_detail)}</small>'
            shared.append((label, f"<strong>{status}</strong>{note}{detail}"))
        shared_table = _operations_summary_table("Shared Configurations", shared)
    shared_actions = f'<p class="operations-table-links">{" · ".join(shared_links)}</p>' if shared_links else ""
    if can_apply:
        sections.append(
            '<h2 id="shared-configurations">Shared Configurations</h2>' + shared_table + shared_actions
        )
    elif shared_actions:
        sections.append('<h2 id="shared-configurations">Shared Configurations</h2>' + shared_actions)
    if can_apply:
        sections.append(_operations_snapshots(config, catalogs, attention))
        publication, issues = _publication_dashboard(config, catalogs, findings, identity)
        if issues:
            attention.append(f'<a href="#published-host-files">Published host files needing attention ({issues})</a>')
        sections.append(publication)
        recovery = os.path.join(config.lock_dir, TEMPLATE_REPUBLISH_PENDING)
        if os.path.lexists(recovery):
            attention.append('<a href="#republish-recovery">Interrupted template republish</a>')
            sections.append(f'<h2 id="republish-recovery">Template republish recovery</h2>'
                            f'<p>Review the affected files and backups in <code>{html.escape(recovery)}</code>.</p>')
    backups, full_targets = _backup_list(config, identity, secret)
    if backups:
        expanded = " open" if full_targets else ""
        sections.append(
            f'<details id="backups"{expanded}><summary><h2 style="display:inline">Backups</h2></summary>{backups}</details>'
        )
        for target, anchor in full_targets:
            attention.append(f'<a href="#{anchor}">Backup limit reached for <code>{html.escape(target)}</code></a>')
    rows = "".join(f"<tr><td>{item}</td></tr>" for item in attention)
    if not rows:
        rows = "<tr><td>No issues found in the checks shown below.</td></tr>"
    notice = f'<h2 id="needs-attention">Needs attention</h2><table aria-labelledby="needs-attention"><tbody>{rows}</tbody></table>'
    return "".join(_operations_section(section) for section in [notice, *sections])


def _navigation(identity: Identity) -> str:
    links = []
    for capability, label, action in (
        ("operations_read", "Operations", "operations"),
        ("hosts_read", "Hosts", "hosts"),
        ("catalogs_read", "Installers", "installers"),
        ("catalogs_read", "Ansible Roles", "roles"),
        ("catalogs_read", "Templates", "templates"),
        ("catalogs_read", "Networks", "networks"),
        ("preview", "Validate", "validate"),
        ("settings_read", "Settings", "settings"),
        ("audit_read", "Audit Log", "audit"),
    ):
        if capability in identity.capabilities:
            links.append('<a href="?action={}">{}</a>'.format(action, label))
    return "<nav>{}</nav>".format(" | ".join(links))


def _html_page(title: str, content: str, public: bool = True, identity: Optional[Identity] = None, config: Optional[Config] = None, top_controls: str = "") -> bytes:
    footer = "" if public else '<footer>ProvManager {}</footer>'.format(html.escape(PROVMANAGER_VERSION))
    welcome = ""
    navigation = ""
    banner = "<header>ProvManager</header>"
    if config is not None and _valid_banner_url(config.banner_file):
        dimensions = re.fullmatch(r"([1-9][0-9]*)x([1-9][0-9]*)", config.banner_dimensions)
        size = f' width="{dimensions[1]}" height="{dimensions[2]}"' if dimensions else ""
        aspect = f";aspect-ratio:{dimensions[1]}/{dimensions[2]}" if dimensions else ""
        banner = (
            '<header style="height:auto;background:none;padding:0">'
            f'<img src="{html.escape(config.banner_file, quote=True)}" alt="ProvManager"{size} '
            f'style="display:block;max-width:100%;height:auto{aspect}"></header>'
        )
    if identity is not None:
        logout_url = config.logout_url if config is not None else Config().logout_url
        welcome = '<p class="welcome">Welcome, <strong>{}</strong> (<a href="{}">Logout</a>)</p>'.format(
            html.escape(identity.full_name), html.escape(logout_url, quote=True)
        )
        navigation = _navigation(identity)
    document = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{0} · ProvManager</title><link rel="icon" href="?action=favicon">
<style>body{{font-family:system-ui,sans-serif;margin:2rem;line-height:1.45}}header{{height:35px;background:linear-gradient(90deg,#E6E9EF,transparent);color:#7b8290;padding:.5rem 1rem}}main{{max-width:70rem;margin:1.5rem auto}}.utility-row{{display:flex;justify-content:space-between;align-items:center;gap:1rem;flex-wrap:wrap}}.welcome{{margin:.5rem 0}}.catalog-search{{display:flex;justify-content:flex-end;align-items:center;font-size:.9rem}}.visually-hidden{{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}}.status-filter label,.validation-filter label{{display:inline;margin:0}}.status-filter,.validation-filter{{display:flex;justify-content:flex-start;align-items:center;gap:.4rem;font-size:.9rem;margin-bottom:.6rem}}nav{{display:flex;gap:.8rem;flex-wrap:wrap}}table{{border-collapse:collapse;width:100%;font-size:.9rem}}th,td{{padding:.4rem;text-align:left;border-bottom:1px solid #ddd;vertical-align:top}}.operations-section{{padding:1rem 0 1.5rem}}.operations-section h2{{margin:0 0 .65rem}}.operations-section table,.operations-section thead th{{border:1px solid #767676}}.operations-section tbody tr:last-child>*{{border-bottom-color:#767676}}.operations-table{{overflow-x:auto}}.operations-table-links{{margin:.45rem 0 0}}.list-summary{{display:flex;justify-content:space-between;align-items:center;gap:1rem}}.list-summary,.summary-text{{font-size:.82rem}}.pagination{{font-size:.82rem;text-align:right;margin:.5rem 0}}.pagination select{{font-size:inherit;padding:.1rem .25rem}}.finding-summary{{display:flex;gap:.75rem;flex-wrap:wrap;margin:.75rem 0}}.severity{{display:inline-block;padding:.1rem .4rem;border-radius:.25rem;font-size:.78rem;font-weight:600}}.severity-error{{background:#f8d7da;color:#842029}}.severity-warning{{background:#fff3cd;color:#664d03}}.severity-information{{background:#cff4fc;color:#055160}}label{{display:block;margin-top:.8rem}}.interface-networks{{margin:.6rem 0;padding:.35rem .6rem}}.interface-networks label{{margin:.15rem 0}}.interface-networks [hidden]{{display:none}}.network-conflicts:not(:empty){{display:block;margin-top:.35rem;color:#842029}}input{{padding:.4rem}}footer{{text-align:center;color:#667;margin-top:3rem}}</style></head>
<body>{6}<main><div class="utility-row">{3}{5}</div>{4}<h1>{0}</h1>{1}</main>{2}</body></html>""".format(
        html.escape(title), content, footer, welcome, navigation, top_controls, banner
    )
    return document.encode("utf-8")


def _html_response(title: str, content: str, status: str = "200 OK", public: bool = True, identity: Optional[Identity] = None, config: Optional[Config] = None, top_controls: str = "") -> Response:
    return Response(
        status,
        (("Content-Type", "text/html; charset=utf-8"), ("Cache-Control", "no-store")),
        _html_page(title, content, public, identity, config, top_controls),
    )


def _sensitive_key(key: str) -> bool:
    normalized = key.casefold().replace("-", "_")
    return any(fragment in normalized for fragment in ("password", "secret", "token", "credential", "private_key"))


TEMPLATE_VALUE_PLACEHOLDER = "<REPLACE WITH A VALUE>"


def _editable_template_variable(name: Any, value: Any, *, allow_dotted: bool = False) -> bool:
    return (
        isinstance(name, str) and (TEMPLATE_NAME_PATTERN if allow_dotted else VARIABLE_NAME_PATTERN).fullmatch(name) is not None
        and not _sensitive_key(name) and (value is None or isinstance(value, TEMPLATE_SCALAR_TYPES))
        and (not isinstance(value, float) or math.isfinite(value))
        and (not isinstance(value, str) or re.search(r"[\ud800-\udfff]", value) is None)
    )


def _parse_template_variables(text: str, *, allow_dotted: bool = False) -> dict:
    variables = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        name, separator, raw = line.partition("=")
        name, raw = name.strip(), raw.strip()
        if not separator:
            raise CatalogError(f"Enter one key=value pair per line. Line {number} is missing an equals sign.")
        if name in variables:
            raise CatalogError(f"Duplicate variable on line {number}.")
        try:
            value = json.loads(raw)
        except (ValueError, RecursionError):
            if raw.startswith('"'):
                raise CatalogError(f"Invalid quoted text on line {number}.") from None
            value = raw
        if not _editable_template_variable(name, value, allow_dotted=allow_dotted):
            raise CatalogError(f"Use a valid, non-sensitive name and a scalar value on line {number}.")
        variables[name] = value
    return variables


def _format_template_variables(variables):
    return "\n".join(f"{key}={json.dumps(value, ensure_ascii=True)}" for key, value in variables.items())


def _template_variable_from_form_fields(name: str) -> bool:
    return name in {
        "hostname", "short_hostname", "ipv4_address", "mac_address", "mac_addresses", "role_ids",
        "provisioning_interface_key", *INSTALLER_TEMPLATE_PATHS,
        *(f"provisioning_{field}" for field in INTERFACE_TEMPLATE_FIELDS),
    } or name.split(".", 1)[0] in {"interfaces", "networks"}


def _declared_template_names(template):
    return {
        name for field in ("optional_variables", "required_variables")
        if isinstance(names := template.get(field), list)
        for name in names if isinstance(name, str)
    }


def _required_template_names(template: dict, allowed_names: set, config: Config) -> set:
    required = template.get("required_variables", [])
    names = {name for name in required if isinstance(name, str)} if isinstance(required, list) else set()
    source = _read_template_source(template, config)
    if source is not None:
        try:
            names.update(_checked_template_chunks(source, allowed_names)[1::2])
        except ValueError:
            pass  # Catalog validation reports invalid template source.
    return names


def _missing_editable_template_variables(host: dict, catalogs: dict, config: Config) -> List[str]:
    values = host.get("variables", {})
    if not isinstance(values, dict):
        return []
    selected = [host.get(field) for field in HOST_TEMPLATE_TYPES]
    installer = next((item for item in catalogs["installers"] if item["id"] == host.get("installer_id")), None)
    missing = set()
    for template in catalogs["templates"]:
        if template["id"] not in selected:
            continue
        defaults = template.get("variable_defaults", {})
        if not isinstance(defaults, dict):
            continue
        allowed_names = _declared_template_names(template)
        for name in _required_template_names(template, allowed_names, config) & allowed_names:
            if (
                _editable_template_variable(name, values.get(name))
                and not _template_variable_from_form_fields(name)
                and _template_value(name, host, values, defaults, installer) is None
            ):
                missing.add(name)
    return sorted(missing)


FIELD_ACRONYMS = {
    token.lower(): token
    for token in ("CPU", "DHCP", "DNS", "EFI", "HTTP", "HTTPS", "ID", "IDs", "IP", "IPV4", "IPV6",
                  "ISO", "MAC", "NIC", "NICs", "OS", "PXE", "TFTP", "UEFI", "URL", "URLs", "UTC", "VLAN", "YAML")
}


def _field_label(key, *, sentence_case=False):
    words = str(key).replace("_", " ").split()
    return " ".join(
        FIELD_ACRONYMS.get(word.lower(), word if sentence_case and index else word.capitalize())
        for index, word in enumerate(words)
    )


def _display_value(value: Any, key: str = "") -> str:
    if _sensitive_key(key):
        return "[redacted]"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    if isinstance(value, list):
        return ", ".join(_display_value(item, key) for item in value)
    if isinstance(value, dict):
        return ", ".join("{}={}".format(item_key, _display_value(item_value, str(item_key))) for item_key, item_value in sorted(value.items(), key=lambda item: str(item[0])))
    if value is None or value == "":
        return "—"
    return str(value)


def _query_value(params: Mapping[str, List[str]], name: str) -> str:
    return params.get(name, [""])[0].strip()


def _search_text(record: Dict[str, Any], fields_to_search: Tuple[str, ...]) -> str:
    return " ".join(_display_value(record.get(field), field) for field in fields_to_search).casefold()


def _page_number(raw_value: str, page_count: int) -> int:
    try:
        requested = int(raw_value)
    except (TypeError, ValueError):
        requested = 1
    return min(max(requested, 1), max(page_count, 1))


def _list_summary(message: str, pagination: str = "") -> str:
    return f'<div class="list-summary"><span>{message}</span>{pagination}</div>'


def _pagination_summary(total: int, start: int, size: int, pagination: str) -> str:
    first = start + 1 if total else 0
    last = min(start + size, total)
    return _list_summary(f"Showing {first} to {last} of {total} matches.", pagination)


def _pagination_controls(action, page, page_count, filters, *, page_key="page"):
    preserved = {key: value for key, value in filters.items() if value}
    links = []
    for label, number in (("Previous", page - 1), ("Next", page + 1)):
        if 1 <= number <= page_count:
            query = urlencode({"action": action, page_key: number, **preserved})
            links.append(f'<a href="?{html.escape(query, quote=True)}">{label}</a>')
    hidden_inputs = "".join(
        '<input type="hidden" name="{}" value="{}">'.format(html.escape(name, quote=True), html.escape(value, quote=True))
        for name, value in {"action": action, **preserved}.items()
    )
    options = "".join(
        f'<option value="{number}"{" selected" if number == page else ""}>{number}</option>'
        for number in range(1, page_count + 1)
    )
    adjacent = " · " + " · ".join(links) if links else ""
    return (
        f'<form class="pagination" method="get">{hidden_inputs}<label class="visually-hidden">Page</label>'
        f'<select name="{page_key}" aria-label="Page" onchange="this.form.submit()">{options}</select> of {page_count}{adjacent}'
        '<noscript> <button type="submit">Go</button></noscript></form>'
    )


def _audit_clone(source_id, source_name, created_id, created_name):
    return {"source": {"id": source_id, "name": source_name},
            "created": {"id": created_id, "name": created_name}}


def _audit_record(line):
    try:
        event = json.loads(line)
        if not isinstance(event, dict):
            return None
        actor, action, outcome, timestamp, targets = (
            event.get(key) for key in ("actor", "action", "outcome", "timestamp", "target_ids")
        )
        if (
            not isinstance(actor, str) or not actor or len(actor) > 256 or not actor.isprintable()
            or not isinstance(action, str) or action not in AUDIT_ACTIONS
            or not isinstance(outcome, str) or outcome not in AUDIT_OUTCOMES
            or not isinstance(timestamp, str) or not _is_utc_timestamp(timestamp)
            or not isinstance(targets, list) or not 1 <= len(targets) <= 32
            or any(not isinstance(item, str) or not item or len(item) > 4096 or not item.isprintable() for item in targets)
        ):
            return None
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        clone = event.get("clone")
        if action not in ("host_clone_submit", "snapshot_clone") or not isinstance(clone, dict) or any(
            not isinstance(clone.get(side), dict)
            or not isinstance(clone[side].get("id"), str) or not clone[side]["id"].isprintable()
            or not 1 <= len(clone[side]["id"]) <= 4096
            or not isinstance(clone[side].get("name"), str) or not clone[side]["name"].isprintable()
            or len(clone[side]["name"]) > 256
            for side in ("source", "created")
        ):
            clone = None
        correlation = None
        event_id = event.get("event_id")
        if isinstance(event_id, str) and event_id and len(event_id) <= 128 and outcome in ("prepared", "saved"):
            comparable = {key: value for key, value in event.items() if key not in ("timestamp", "outcome")}
            correlation = _host_catalog_revision(json.dumps(comparable, sort_keys=True).encode("utf-8"))
        return parsed, actor, action, outcome, targets, clone, correlation
    except (ValueError, UnicodeError, RecursionError):
        return None


def _authentication_audit_record(line):
    match = re.fullmatch(rb"(logon_result|logon_denied|logon|logoff) ([0-9]{1,12}) ([0-9]{3}) ([^\s]{1,256})\n", line)
    if not match:
        return None
    action, seconds, status, user = match.groups()
    if (action == b"logon_denied" and status in (b"302", b"401", b"403")) or (
        action in (b"logon_result", b"logon") and status in (b"401", b"403")
    ):
        event, outcome = "logon_denied", "denied"
    elif action == b"logon_result" and status == b"302":
        event, outcome = "logon", "saved"
    elif action == b"logoff" and status == b"307":
        event, outcome = "logoff", "saved"
    else:
        return None
    try:
        actor = user.decode("utf-8")
        timestamp = datetime.fromtimestamp(int(seconds), timezone.utc)
    except (UnicodeError, OverflowError, OSError, ValueError):
        return None
    if actor == "-" or not actor.isprintable():
        return None
    return timestamp, actor, event, outcome, [actor], None, None


def _audit_records(path, parser):
    if not os.path.isabs(path):
        raise OSError
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError
        while line := stream.readline(65537):
            if len(line) > 65536:
                while line and not line.endswith(b"\n"):
                    line = stream.readline(65537)
                yield None
            else:
                yield parser(line) if line.endswith(b"\n") else None


def _audit_page(config, params):
    filters = {name: _query_value(params, name) for name in ("from", "to", "actor", "event", "resource", "outcome")}
    outcome_choices = {**AUDIT_OUTCOMES, "any_failure": "Any failure"}
    failures = {"failed", "denied", "rolled_back", "rollback_incomplete"}
    try:
        since = date.fromisoformat(filters["from"]) if filters["from"] else None
        until = date.fromisoformat(filters["to"]) if filters["to"] else None
        if since and until and since > until:
            raise ValueError
        if filters["event"] and filters["event"] not in AUDIT_ACTIONS:
            raise ValueError
        if filters["outcome"] and filters["outcome"] not in outcome_choices:
            raise ValueError
    except ValueError:
        return '<p>Choose valid audit filters and an ordered date range. <a href="?action=audit">Reset filters</a>.</p>', "400 Bad Request"

    matches = []
    prepared = {}
    skipped = 0
    name_indexes = {}
    resource_catalogs = {"Network": "networks", "Host": "hosts", "Installer": "installers", "Ansible role": "roles", "Template": "templates"}
    auth_unavailable = False
    sources = [(config.audit_log_file, _audit_record)]
    if config.auth_audit_log_file:
        sources.append((config.auth_audit_log_file, _authentication_audit_record))
    for path, parser in sources:
        try:
            for record in _audit_records(path, parser):
                if record is None:
                    skipped += parser is _audit_record
                    continue
                timestamp, actor, action, outcome, targets, clone, correlation = record
                if outcome == "saved" and correlation:
                    for index in prepared.pop(correlation, ()):
                        matches[index] = None
                resource = AUDIT_ACTIONS[action][0]
                selected_outcome = filters["outcome"]
                outcome_matches = (
                    outcome in failures if selected_outcome == "any_failure"
                    else not selected_outcome or outcome == selected_outcome
                )
                if (
                    (since and timestamp.date() < since) or (until and timestamp.date() > until)
                    or filters["actor"].casefold() not in actor.casefold()
                    or (filters["event"] and action != filters["event"])
                    or not outcome_matches
                ):
                    continue
                catalog = resource_catalogs.get(resource)
                if catalog and catalog not in name_indexes:
                    path_field = CATALOG_ACTIONS[catalog][1]
                    name_field = "hostname" if catalog == "hosts" else "name"
                    try:
                        name_indexes[catalog] = {
                            item["id"]: item[name_field] for item in load_catalog(getattr(config, path_field))
                            if isinstance(item.get(name_field), str) and item[name_field].isprintable()
                        }
                    except CatalogError:
                        name_indexes[catalog] = {}
                names = name_indexes.get(catalog, {})
                display_targets = [
                    f"{names[target]} ({target})" if target in names and names[target] != target else target
                    for target in targets
                ]
                resource_text = f"{resource} {', '.join(display_targets)}"
                if clone:
                    kind = "host" if action == "host_clone_submit" else "snapshot"
                    labels = []
                    for side in ("source", "created"):
                        item = clone[side]
                        name = names.get(item["id"], item["name"]) if kind == "host" else item["name"]
                        display = f'{name} ({item["id"]})' if name and name != item["id"] else item["id"]
                        labels.append(f"{side.capitalize()} {kind} {display}")
                    clone_text = " · ".join(labels)
                    resource_text = clone_text if kind == "host" else f"{resource_text} · {clone_text}"
                if filters["resource"].casefold() in resource_text.casefold():
                    if outcome == "prepared" and correlation:
                        prepared.setdefault(correlation, []).append(len(matches))
                    matches.append((timestamp, actor, action, outcome, resource_text))
        except OSError:
            if parser is _audit_record:
                return "<p>The audit log could not be read. Check the configured path and CGI read permissions.</p>", "503 Service Unavailable"
            auth_unavailable = True

    controls = ['<form method="get"><input type="hidden" name="action" value="audit">']
    for key, label, kind in (
        ("from", "From date (UTC)", "date"), ("to", "Through date (UTC)", "date"),
        ("actor", "Actor", "search"), ("resource", "Resource type, ID, or name", "search"),
    ):
        value = html.escape(filters[key], quote=True)
        controls.append(f'<label for="audit-{key}">{label}</label><input type="{kind}" id="audit-{key}" name="{key}" value="{value}">')
    for key, label, values in (
        ("event", "Action", {action: details[1] for action, details in AUDIT_ACTIONS.items()}),
        ("outcome", "Outcome", outcome_choices),
    ):
        options = '<option value="">All</option>' + "".join(
            f'<option value="{value}"{" selected" if filters[key] == value else ""}>{html.escape(text)}</option>'
            for value, text in values.items()
        )
        controls.append(f'<label for="audit-{key}">{label}</label><select id="audit-{key}" name="{key}">{options}</select>')
    controls.append('<p><button type="submit">Filter</button> <a href="?action=audit">Clear filters</a></p></form>')
    matches = [match for match in reversed(matches) if match is not None]
    matches.sort(key=lambda item: item[0], reverse=True)
    size = config.list_page_size
    pages = max(1, (len(matches) + size - 1) // size)
    page = _page_number(_query_value(params, "page"), pages)
    pagination = _pagination_controls("audit", page, pages, filters)
    rows = []
    for timestamp, actor, action, outcome, resource in matches[(page - 1) * size:page * size]:
        summary = AUDIT_ACTIONS[action][1]
        columns = (timestamp.isoformat(), actor, action, resource, AUDIT_OUTCOMES[outcome], summary)
        rows.append("<tr>" + "".join(f"<td>{html.escape(value)}</td>" for value in columns) + "</tr>")
    headings = "".join(f'<th scope="col">{label}</th>' for label in ("Timestamp (UTC)", "Actor", "Action", "Resource", "Outcome", "Description"))
    notice = f'<p>{skipped} unreadable or unsupported log entries were skipped.</p>' if skipped else ""
    if auth_unavailable:
        notice += "<p>The authentication audit log could not be read.</p>"
    result = _pagination_summary(len(matches), (page - 1) * size, size, pagination)
    return (
        "".join(controls) + notice + result
        + f'<table><thead><tr>{headings}</tr></thead><tbody>{"".join(rows)}</tbody></table>' + pagination,
        "200 OK",
    )


EDITABLE_SETTINGS = {
    "LIST_PAGE_SIZE": "Records per page",
    "MAX_DESCRIPTION_CHARS": "Maximum description characters",
    "MAX_TEMPLATE_BYTES": "Maximum template bytes",
    "MAX_BACKUPS": "Maximum backups per target",
    "PUBLISH_VERBOSE": "Verbose file-save diagnostics",
}


def _settings_page(config: Config, identity: Identity, overridden: Optional[FrozenSet[str]], can_edit: bool) -> str:
    descriptions = {
        "list_page_size": "Default number of records displayed per page.",
        "search_history_limit": "Configured limit for saved searches.",
        "max_description_chars": "Maximum length of a catalog description.",
        "max_template_bytes": "Maximum size of a template source or rendered file.",
        "max_backups": "Maximum number of managed backups for each target.",
        "enable_dhcp_apply": "Allows authorized users to apply DHCP reservations.",
        "enable_kickstart_publish": "Allows authorized users to publish Kickstart files.",
        "enable_boot_publish": "Allows authorized users to publish UEFI boot files.",
        "enable_inventory_publish": "Allows authorized users to publish the full Ansible inventory.",
        "enable_service_reload": "Reserved setting. Service reload is manual in this release.",
        "enable_provisioning_execution": "Reserved setting. Ansible execution is manual in this release.",
        "publish_verbose": "Shows file-save diagnostics to authorized users.",
        "site_config_file": "Default site configuration path.",
        "hosts_file": "Canonical host catalog.",
        "installers_file": "Installer catalog.",
        "roles_file": "Ansible role catalog.",
        "templates_file": "Template catalog.",
        "networks_file": "Managed network names and template keys.",
        "audit_log_file": "Append-only operational audit log.",
        "installer_roots": "Approved roots for installer trees and ISO images.",
        "tftp_root": "TFTP root used to resolve installer boot asset paths.",
        "boot_output_subdir": "Relative directory for published GRUB configurations under TFTP_ROOT. Blank uses TFTP_ROOT.",
        "boot_retrieval_subdir": "TFTP client directory for host GRUB files. Blank follows BOOT_OUTPUT_SUBDIR.",
        "dhcp_config_file": "Administrator-managed ISC DHCP configuration.",
        "dhcp_systemctl_file": "Optional absolute systemctl path for read-only DHCP service status.",
        "dhcp_service_unit": "Local systemd service unit to check for a DHCP restart.",
        "dhcp_hosts_file": "Managed include for DHCP reservations.",
        "dhcp_validator_file": "ISC DHCP executable for checking candidate configurations.",
        "kickstart_root": "Published Kickstart files.",
        "templates_root": "Approved root for boot and Kickstart template sources.",
        "ansible_root": "Approved root for Ansible roles and inventory.",
        "inventory_output_file": "Destination for the published Ansible inventory.",
        "generated_output_dir": "Private destination for staged deployments.",
        "lock_dir": "Stable locks and publication records.",
        "backup_dir": "Private recovery copies of managed files.",
        "per_user_config_dir": "Configured directory for user preferences.",
        "pm_admins_group": "Group for Application Admins.",
        "pm_auditors_group": "Group for Application Auditors.",
        "pm_prvadmins_group": "Group for Provisioning Admins.",
        "pm_prvusers_group": "Group for Provisioning Users.",
        "pm_viewers_group": "Group for Provisioning Viewers.",
        "banner_file": "Optional site banner image.",
        "banner_dimensions": "Optional banner dimensions.",
        "favicon_mime_type": "Media type of the embedded favicon.",
        "auth_form_action": "Apache sign-in form destination.",
        "auth_form_username_field": "Apache sign-in username field.",
        "auth_form_password_field": "Apache sign-in password field name.",
        "auth_form_location_field": "Apache sign-in return-location field.",
        "auth_form_default_location": "Default destination after sign-in.",
        "logout_url": "Apache sign-out destination.",
    }
    can_administer = "settings_write" in identity.capabilities
    can_inspect = bool(identity.capabilities & {"settings_write", "audit_read", "apply"})
    defaults = Config()
    rows = []
    for name, description in descriptions.items():
        if not can_inspect and name not in _INT_FIELDS | _BOOL_FIELDS:
            continue
        if not can_administer and (name == "dhcp_validator_file" or name.startswith("auth_form_")):
            continue
        value = getattr(config, name)
        customized = value != getattr(defaults, name) if overridden is None else name in overridden
        source = "Site configuration" if customized else "Default"
        if isinstance(value, bool):
            display = str(value).lower()
        elif isinstance(value, tuple):
            display = ", ".join(value) or "—"
        else:
            display = str(value) if value != "" else "—"
        rows.append(
            f'<tr><th scope="row"><code>{name.upper()}</code></th><td><code>{html.escape(display)}</code></td>'
            f'<td>{source}</td><td>{html.escape(description)}</td></tr>'
        )
    return (
        ('<p><a href="?action=settings_edit">Edit settings</a></p>' if can_edit else "")
        + '<table><thead><tr><th scope="col">Setting</th><th scope="col">Effective value</th>'
        '<th scope="col">Source</th><th scope="col">Description</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


def _update_config_lines(lines, changes):
    updated = list(lines)
    newline = "\r\n" if any(line.endswith("\r\n") for line in lines) else "\n"
    for key, value in changes.items():
        pattern = re.compile(r"^([ \t]*" + key + r"[ \t]*=[ \t]*)([^\r\n]*)(\r?\n)?$")
        for index in range(len(updated) - 1, -1, -1):
            match = pattern.fullmatch(updated[index])
            if match:
                comment = re.search(r"[ \t]+#.*$", match[2])
                suffix = comment[0] if comment else (" " + match[2] if match[2].startswith("#") else "")
                updated[index] = f"{match[1]}{value}{suffix}{match[3] or ''}"
                break
        else:
            if updated and not updated[-1].endswith("\n"):
                updated[-1] += newline
            updated.append(f"{key}={value}{newline}")
    return "".join(updated).encode("utf-8")


def _edit_settings(action, environ, body, config, identity, config_path):
    def page(content, status="200 OK"):
        return _html_response("Edit settings", content, status, public=False, identity=identity, config=config)

    method = "GET" if action == "settings_edit" else "POST"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Settings editing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    target = config_path or config.site_config_file
    protected = (
        config.hosts_file, config.installers_file, config.roles_file, config.templates_file, config.audit_log_file,
        config.dhcp_config_file, config.dhcp_hosts_file, config.inventory_output_file, config.dhcp_validator_file,
    )
    if not os.path.isabs(target) or any(os.path.realpath(target) == os.path.realpath(path) for path in protected if path):
        return page("<p>The site configuration must be a separate, absolute file path.</p>", "400 Bad Request")

    def token_for(revision):
        return _host_edit_token(secret, identity.username, target, revision, "settings_update")

    def form(values, revision, error=""):
        inputs = []
        for key, label in EDITABLE_SETTINGS.items():
            value = values[key]
            inputs.append(f'<label for="{key}">{label}</label>')
            if key == "PUBLISH_VERBOSE":
                choices = "".join(
                    f'<option value="{choice}"{" selected" if value == choice else ""}>{text}</option>'
                    for choice, text in (("false", "Off"), ("true", "On"))
                )
                inputs.append(f'<select id="{key}" name="{key}">{choices}</select>')
            else:
                inputs.append(f'<input type="number" min="1" required id="{key}" name="{key}" value="{html.escape(value, quote=True)}">')
        message = f'<p role="alert">{html.escape(error)}</p>' if error else ""
        return (
            f'{message}<form method="post" action="?action=settings_update">'
            f'<input type="hidden" name="revision" value="{revision}">'
            f'<input type="hidden" name="csrf" value="{token_for(revision)}">{"".join(inputs)}'
            '<p><button type="submit">Save settings</button> <a href="?action=settings">Cancel</a></p></form>'
        )

    step = "Read the site configuration"
    try:
        if method == "GET":
            payload = _read_managed_output(target, "site configuration", HOST_FORM_LIMIT + 1)
            if len(payload) > HOST_FORM_LIMIT:
                raise CatalogError("The site configuration is too large to edit.")
            parsed, _ = _config_updates(payload.decode("utf-8").splitlines())
            current = replace(Config(), **parsed)
            values = {key: str(getattr(current, key.lower())).lower() for key in EDITABLE_SETTINGS}
            return page(form(values, _host_catalog_revision(payload)))
        if len(body) > HOST_FORM_LIMIT:
            return page("<p>The settings form is too large.</p>", "413 Payload Too Large")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded settings form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=len(EDITABLE_SETTINGS) + 2)
            if set(fields) != {*EDITABLE_SETTINGS, "revision", "csrf"} or any(len(values) != 1 for values in fields.values()):
                raise ValueError
            revision, token = fields["revision"][0], fields["csrf"][0]
            if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in (revision, token)):
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>The settings form is invalid.</p>", "400 Bad Request")
        if not hmac.compare_digest(token, token_for(revision)):
            return page("<p>The settings form could not be verified.</p>", "403 Forbidden")
        values = {key: fields[key][0] for key in EDITABLE_SETTINGS}
        updates, diagnostics = _config_updates(f"{key}={value}" for key, value in values.items() if value.isprintable())
        if (
            diagnostics or set(updates) != {key.lower() for key in EDITABLE_SETTINGS}
            or any(not re.fullmatch(r"[0-9]+", value) for key, value in values.items() if key != "PUBLISH_VERBOSE")
            or values["PUBLISH_VERBOSE"] not in {"true", "false"}
        ):
            return page(form(values, revision, "Enter positive whole numbers and a valid diagnostic setting."), "400 Bad Request")
        event_id = str(uuid.uuid4())
        step = "Open the audit log"
        with _open_host_audit(config, target) as audit:
            def prepare(previous):
                nonlocal step
                if os.stat(target, follow_symlinks=False).st_nlink != 1 or len(previous) > HOST_FORM_LIMIT:
                    raise CatalogError("The site configuration is too large or has an unsafe link count.")
                lines = previous.decode("utf-8").splitlines(keepends=True)
                parsed, _ = _config_updates(lines)
                current = replace(Config(), **parsed)
                changes = {
                    key: str(updates[key.lower()]).lower() for key in EDITABLE_SETTINGS
                    if updates[key.lower()] != getattr(current, key.lower())
                }
                if not changes:
                    return previous
                updated = _update_config_lines(lines, changes)
                step = "Back up the site configuration"
                _backup_published_file(config, "settings", target, previous, updated, None, identity.username)
                step = "Write the settings audit record"
                _host_edit_audit(audit, identity, event_id, target, "prepared", "settings_update")
                step = "Replace the site configuration"
                return updated

            step = "Lock and read the site configuration"
            saved = _replace_managed_file(target, config.lock_dir, "settings.lock", revision, prepare, "site configuration")
            if saved != revision:
                step = "Record the completed settings save"
                _host_edit_audit(audit, identity, event_id, target, "saved", "settings_update")
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="?action=settings_edit">Reload settings</a>.</p>', "409 Conflict")
    except (CatalogError, UnicodeError) as error:
        message = str(error) if isinstance(error, CatalogError) else "The site configuration must be UTF-8."
        return page(f'<p role="alert">{html.escape(message)}</p>', "400 Bad Request")
    except OSError as error:
        return page("<p>The settings save could not be confirmed. Check the configuration, backups, and audit log.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    return Response("303 See Other", (("Location", "?action=settings&result=saved"), ("Cache-Control", "no-store")), b"")


HOST_LIST_FILTERS = ("provisioning_state", "installer_id", "template_id", "role_id")
VIEW_PREFERENCES_LIMIT = 65536


def _catalog_filters(action, params):
    keys = ("q", "enabled", *(HOST_LIST_FILTERS if action == "hosts" else ()))
    return {key: value for key in keys if (value := _query_value(params, key))}


def _catalog_view_keys(action):
    return ("q", "enabled", "sort", "direction", *(HOST_LIST_FILTERS if action == "hosts" else ()))


def _clean_catalog_view(action, values):
    result = {
        key: values[key] for key in _catalog_view_keys(action)
        if isinstance(values.get(key), str) and values[key] and values[key].isprintable()
    }
    if result.get("enabled") not in {"true", "false"}:
        result.pop("enabled", None)
    if result.get("direction") not in {"asc", "desc"}:
        result.pop("direction", None)
    if result.get("sort") not in (*CATALOG_ACTIONS[action][3], "validation"):
        result.pop("sort", None)
    if result.get("provisioning_state") not in HOST_PROVISIONING_STATES:
        result.pop("provisioning_state", None)
    return result


def _catalog_preferences_path(config, identity):
    if not os.path.isabs(config.per_user_config_dir):
        raise CatalogError("PER_USER_CONFIG_DIR must be an absolute directory path.")
    identifier = _host_catalog_revision(identity.username.encode("utf-8"))
    return os.path.join(config.per_user_config_dir, f"catalog-views-{identifier}.json"), identifier


def _catalog_preferences(payload, history_limit):
    if payload is None:
        return {}
    try:
        values = json.loads(payload)
    except (ValueError, RecursionError):
        return {}
    if not isinstance(values, dict):
        return {}
    preferences = {
        action: _clean_catalog_view(action, view) for action, view in values.items()
        if action in CATALOG_ACTIONS and isinstance(view, dict)
    }
    history = values.get("search_history")
    if isinstance(history, list):
        distinct = {}
        for term in history:
            if isinstance(term, str) and term.strip() and term.isprintable():
                distinct.setdefault(term.strip().casefold(), term.strip())
        if distinct:
            preferences["search_history"] = list(distinct.values())[:history_limit]
    return preferences


def _catalog_view_controls(config, identity, action, params, secret):
    try:
        target, _ = _catalog_preferences_path(config, identity)
        if not os.path.isdir(config.per_user_config_dir):
            return params, "", _catalog_search_controls(action, params)
        _, payload = _managed_file_snapshot(target, "catalog preferences", create=True, max_bytes=VIEW_PREFERENCES_LIMIT)
    except (CatalogError, OSError):
        return params, "", _catalog_search_controls(action, params)
    preferences = _catalog_preferences(payload, config.search_history_limit)
    view = preferences.get(action, {})
    if "reset" not in params and not any(key in params for key in _catalog_view_keys(action)):
        params = {**params, **{key: [value] for key, value in view.items()}}
    if len(secret) < 32:
        return params, "", _catalog_search_controls(action, params)
    revision = _host_catalog_revision(payload) if payload is not None else "missing"
    token = _host_edit_token(secret, identity.username, action, revision, "save_catalog_view")
    current = _clean_catalog_view(action, {key: _query_value(params, key) for key in _catalog_view_keys(action)})
    hidden = _hidden_query_inputs({"catalog": action, "revision": revision, "csrf": token, **current})
    notice = '<p role="status">Catalog view saved.</p>' if _query_value(params, "view_saved") == "1" else ""
    if _query_value(params, "history_failed") == "1":
        notice += '<p role="status">The search ran, but its history could not be saved.</p>'
    search_token = _host_edit_token(secret, identity.username, action, "history", "record_catalog_search")
    history_token = _host_edit_token(secret, identity.username, "history", revision, "search_history_update")
    search = _catalog_search_controls(
        action, params, search_token, preferences.get("search_history", []), {"revision": revision, "csrf": history_token},
    )
    return params, (
        f'{notice}<form method="post" action="?action=save_catalog_view">{hidden}'
        '<p><button type="submit">Save this view</button> '
        '<noscript><a href="?action=search_history">Manage search history</a></noscript></p></form>'
    ), search


def _manage_search_history(config, identity, environ, body, action):
    def page(content, status="200 OK"):
        return _html_response("Manage search history", content, status, public=False, identity=identity, config=config)

    updating = action == "search_history_update"
    method = "POST" if updating else "GET"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if updating and len(secret) < 32:
        return page("<p>Updating search history requires a configured CSRF secret.</p>", "503 Service Unavailable")

    def token_for(revision):
        return _host_edit_token(secret, identity.username, "history", revision, "search_history_update")

    step = "Read saved search history"
    try:
        target, identifier = _catalog_preferences_path(config, identity)
        if not updating:
            _, payload = _managed_file_snapshot(target, "catalog preferences", create=True, max_bytes=VIEW_PREFERENCES_LIMIT)
            terms = _catalog_preferences(payload, config.search_history_limit).get("search_history", [])
            if not terms:
                return page("<p>No recent searches.</p>")
            revision = _host_catalog_revision(payload)
            authorization = {"revision": revision, "csrf": token_for(revision)}
            rows = []
            for term in terms:
                label = html.escape(term, quote=True)
                remove = (
                    '<form method="post" action="?action=search_history_update">'
                    f'{_hidden_query_inputs({**authorization, "operation": "remove", "term": term})}'
                    f'<button type="submit" aria-label="Remove {label}">×</button></form>'
                    if len(secret) >= 32 else ""
                )
                rows.append(f"<tr><th scope=\"row\">{label}</th><td>{remove}</td></tr>")
            clear = (
                '<form method="post" action="?action=search_history_update">'
                f'{_hidden_query_inputs({**authorization, "operation": "clear"})}'
                f'<p>{_clear_history_button()}</p></form>'
                if len(secret) >= 32 else ""
            )
            return page(
                '<table><thead><tr><th scope="col">Search term</th><th scope="col">Action</th></tr></thead>'
                f'<tbody>{"".join(rows)}</tbody></table>{clear}'
            )

        if len(body) > VIEW_PREFERENCES_LIMIT:
            return page("<p>The history form is too large.</p>", "413 Payload Too Large")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded history form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=5)
            required = {"revision", "csrf", "operation"}
            if not required.issubset(fields) or any(len(values) != 1 for values in fields.values()):
                raise ValueError
            revision, token, operation = (fields[name][0] for name in ("revision", "csrf", "operation"))
            if not re.fullmatch(r"[0-9a-f]{64}", revision) or not re.fullmatch(r"[0-9a-f]{64}", token):
                raise ValueError
            return_view = fields.pop("return_view", [""])[0]
            if operation == "remove" and set(fields) == required | {"term"} and fields["term"][0]:
                term = fields["term"][0]
            elif operation == "clear" and set(fields) == required:
                term = None
            else:
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>The history form is invalid.</p>", "400 Bad Request")
        if not hmac.compare_digest(token, token_for(revision)):
            return page("<p>The history form could not be verified.</p>", "403 Forbidden")

        def prepare(previous):
            nonlocal step
            if len(previous) > VIEW_PREFERENCES_LIMIT:
                raise CatalogError("The saved catalog preferences are too large.")
            preferences = _catalog_preferences(previous, config.search_history_limit)
            history = preferences.pop("search_history", [])
            if term is not None:
                remaining = [item for item in history if item != term]
                if remaining:
                    preferences["search_history"] = remaining
            step = "Write updated search history"
            return json.dumps(preferences, ensure_ascii=True, sort_keys=True).encode("utf-8")

        step = "Lock and read saved search history"
        _replace_managed_file(target, config.lock_dir, f"catalog-view-{identifier}.lock", revision,
                              prepare, "catalog preferences", create=True, new_mode=0o600)
    except HostCatalogConflict:
        return page('<p>Search history changed. <a href="?action=search_history">Reload it</a> before making changes.</p>', "409 Conflict")
    except CatalogError as error:
        return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")
    except OSError as error:
        return page("<p>Search history could not be accessed. Check the preferences and lock directories.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    destination = {"action": "search_history"}
    if return_view:
        try:
            original = parse_qs(return_view, strict_parsing=True, max_num_fields=11)
        except ValueError:
            original = {}
        catalog = _query_value(original, "action")
        if catalog in CATALOG_ACTIONS and ACTION_CAPABILITIES[catalog] in identity.capabilities:
            current = _clean_catalog_view(catalog, {key: _query_value(original, key) for key in _catalog_view_keys(catalog)})
            if term is not None and current.get("q", "").casefold() == term.casefold():
                current.pop("q")
            destination = {"action": catalog, "q": "", **current}
            if page_number := _query_value(original, "page"):
                destination["page"] = page_number
    return Response("303 See Other", (("Location", "?" + urlencode(destination)), ("Cache-Control", "no-store")), b"")


def _save_catalog_view(config, identity, environ, body, operation):
    recording = operation == "record_catalog_search"

    def page(content, status):
        title = "Search catalog" if recording else "Save catalog view"
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    if environ.get("REQUEST_METHOD", "GET") != "POST":
        response = page("<p>This action requires POST.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", "POST"),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Saving a view requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if len(body) > VIEW_PREFERENCES_LIMIT:
        return page("<p>The catalog view is too large.</p>", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page("<p>Submit the URL-encoded view form.</p>", "415 Unsupported Media Type")
    try:
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=recording, strict_parsing=True, errors="strict", max_num_fields=11)
        required = {"catalog", "csrf", "q" if recording else "revision"}
        if any(len(values) != 1 for values in fields.values()) or not required.issubset(fields):
            raise ValueError
        values = {key: items[0] for key, items in fields.items()}
        action, token = (values.pop(key) for key in ("catalog", "csrf"))
        revision = None if recording else values.pop("revision")
        if action not in CATALOG_ACTIONS or set(values) - set(_catalog_view_keys(action)):
            raise ValueError
        if (revision is not None and not re.fullmatch(r"missing|[0-9a-f]{64}", revision)) or not re.fullmatch(r"[0-9a-f]{64}", token):
            raise ValueError
    except (ValueError, UnicodeError):
        return page("<p>The catalog view form is invalid.</p>", "400 Bad Request")
    if ACTION_CAPABILITIES[action] not in identity.capabilities or not hmac.compare_digest(
        token, _host_edit_token(secret, identity.username, action, "history" if recording else revision, operation),
    ):
        return page("<p>The catalog view could not be verified.</p>", "403 Forbidden")
    view = _clean_catalog_view(action, {key: value.strip() for key, value in values.items()})
    search_query = {"action": action, **view, "q": view.get("q", "")}
    if recording and not view.get("q"):
        return Response("303 See Other", (("Location", "?" + urlencode(search_query)), ("Cache-Control", "no-store")), b"")
    step = "Lock and read catalog preferences"
    try:
        target, identifier = _catalog_preferences_path(config, identity)

        def prepare(previous):
            nonlocal step
            if previous is not None and len(previous) > VIEW_PREFERENCES_LIMIT:
                raise CatalogError("The saved catalog views are too large.")
            preferences = _catalog_preferences(previous, config.search_history_limit)
            if recording:
                term = view["q"]
                history = [item for item in preferences.get("search_history", []) if item.casefold() != term.casefold()]
                preferences["search_history"] = [term, *history][:config.search_history_limit]
            elif view:
                preferences[action] = view
            else:
                preferences.pop(action, None)
            updated = json.dumps(preferences, ensure_ascii=True, sort_keys=True).encode("utf-8")
            if len(updated) > VIEW_PREFERENCES_LIMIT:
                raise CatalogError("The saved catalog views are too large.")
            step = "Write catalog preferences"
            return updated

        _replace_managed_file(target, config.lock_dir, f"catalog-view-{identifier}.lock", revision,
                              prepare, "catalog preferences", create=True, new_mode=0o600)
    except (CatalogError, HostCatalogConflict, OSError) as error:
        if recording:
            if isinstance(error, OSError) and config.publish_verbose:
                link = html.escape(urlencode(search_query), quote=True)
                return page(f'<p>Search history could not be saved. <a href="?{link}">Open results</a>.</p>'
                            + _file_error_detail(config, step, error), "500 Internal Server Error")
            search_query["history_failed"] = "1"
            return Response("303 See Other", (("Location", "?" + urlencode(search_query)), ("Cache-Control", "no-store")), b"")
        if isinstance(error, HostCatalogConflict):
            return page(f'<p>Saved views changed. <a href="?action={action}">Reload the catalog</a> before saving.</p>', "409 Conflict")
        if isinstance(error, CatalogError):
            return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")
        return page("<p>The catalog view could not be saved. Check the preferences and lock directories.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    if recording:
        return Response("303 See Other", (("Location", "?" + urlencode(search_query)), ("Cache-Control", "no-store")), b"")
    return Response("303 See Other", (("Location", f"?action={action}&view_saved=1"), ("Cache-Control", "no-store")), b"")


def _hidden_query_inputs(values):
    return "".join(
        f'<input type="hidden" name="{html.escape(key, quote=True)}" value="{html.escape(value, quote=True)}">'
        for key, value in values.items() if value
    )


def _clear_history_button():
    return '<button type="submit">Clear search history</button>'


def _catalog_search_controls(action: str, params: Mapping[str, List[str]], token: str = "", history=(),
                             history_authorization: Optional[Mapping[str, str]] = None) -> str:
    query = _query_value(params, "q")
    filters = _catalog_filters(action, params)
    filters.pop("q", None)
    filters.update({key: _query_value(params, key) for key in ("sort", "direction")})
    attributes = 'method="post" action="?action=record_catalog_search"' if token else 'method="get"'
    target = {"catalog": action, "csrf": token} if token else {"action": action}
    popup = history_authorization is not None
    history_attributes = ' autocomplete="off" style="padding-left:2rem"' if popup else ""
    form = (
        f'<form class="catalog-search" {attributes}>{_hidden_query_inputs({**target, **filters})}'
        '<label class="visually-hidden" for="catalog-search">Search</label>'
        f'<input id="catalog-search" name="q" value="{html.escape(query, quote=True)}" placeholder="Search" type="search"'
        f'{history_attributes}></form>'
    )
    if not popup:
        return form

    return_view = urlencode({"action": action, "q": query, **filters, "page": _query_value(params, "page")})
    authorization = {**history_authorization, "return_view": return_view}
    rows = []
    for term in history:
        label = html.escape(term, quote=True)
        rows.append(
            '<li style="display:flex;align-items:stretch;gap:.35rem;padding:.15rem .25rem">'
            f'<button type="button" class="search-history-term" data-history-term="{label}">{label}</button>'
            '<form method="post" action="?action=search_history_update">'
            f'{_hidden_query_inputs({**authorization, "operation": "remove", "term": term})}'
            f'<button class="search-history-delete" type="submit" aria-label="Remove {label}" title="Remove search term">&#128465;</button></form></li>'
        )
    entries = (
        f'<ul aria-label="Recent searches" style="list-style:none;margin:0;padding:.25rem 0">{"".join(rows)}</ul>'
        if rows else '<p style="margin:0;padding:.5rem;color:#666">No previous searches.</p>'
    )
    panel = (
        '<div id="catalog-search-history" hidden '
        'style="position:absolute;right:0;top:calc(100% + .25rem);z-index:2;min-width:100%;max-width:min(26rem,85vw);'
        'max-height:18rem;overflow:auto;background:white;border:1px solid #bbb;box-shadow:0 .2rem .6rem #0002">'
        f'{entries}<form method="post" action="?action=search_history_update" '
        'style="border-top:1px solid #ddd;padding:.4rem;text-align:center">'
        f'{_hidden_query_inputs({**authorization, "operation": "clear"})}'
        f'{_clear_history_button() if rows else ""}</form></div>'
    )
    trigger = (
        '<button id="search-history-toggle" type="button" aria-label="Search history" title="Search history" '
        'aria-controls="catalog-search-history" aria-expanded="false" '
        'style="position:absolute;left:.3rem;top:50%;transform:translateY(-50%);border:0;background:transparent;'
        'padding:.1rem .25rem;cursor:pointer">&#128269;</button>'
    )
    styles = """<style>
    .search-history-term {flex:1;overflow-wrap:anywhere;border:0;background:transparent;padding:.25rem .35rem;text-align:left;font:inherit}
    .search-history-term:hover,.search-history-term:focus {background:#f4f4f4}
    .search-history-delete {border:0;background:transparent;color:#333;padding:.25rem .35rem;font-size:1.05rem;cursor:pointer}
    </style>"""
    script = """<script>
    (() => {
      const input = document.getElementById("catalog-search");
      const trigger = document.getElementById("search-history-toggle");
      const panel = document.getElementById("catalog-search-history");
      const wrapper = panel.parentElement;
      const buttons = Array.from(panel.querySelectorAll("[data-history-term]"));
      const toggle = open => {
        panel.hidden = !open;
        trigger.setAttribute("aria-expanded", String(open));
      };
      trigger.addEventListener("click", () => toggle(panel.hidden));
      wrapper.addEventListener("focusout", event => {
        if (!wrapper.contains(event.relatedTarget)) toggle(false);
      });
      document.addEventListener("pointerdown", event => {
        if (!wrapper.contains(event.target)) toggle(false);
      });
      wrapper.addEventListener("keydown", event => {
        if (event.key === "Escape" && !panel.hidden) {
          trigger.focus();
          toggle(false);
          event.preventDefault();
        }
        if (event.key !== "ArrowDown" && event.key !== "ArrowUp") return;
        if (panel.hidden) return;
        if (!buttons.length) return;
        const index = buttons.indexOf(document.activeElement);
        const next = event.key === "ArrowDown" ? (index + 1) % buttons.length
          : (index < 0 ? buttons.length - 1 : (index - 1 + buttons.length) % buttons.length);
        buttons[next].focus();
        event.preventDefault();
      });
      panel.addEventListener("click", event => {
        const button = event.target.closest("[data-history-term]");
        if (!button) return;
        input.value = button.dataset.historyTerm;
        input.form.requestSubmit();
      });
    })();
    </script>"""
    return f'<div style="position:relative">{trigger}{form}{panel}{styles}{script}</div>'


def _host_filter_selects(params, catalogs):
    controls = []
    for key, label, catalog in (
        ("provisioning_state", "Provisioning state", None),
        ("installer_id", "Installer", "installers"),
        ("template_id", "Template", "templates"),
        ("role_id", "Ansible role", "roles"),
    ):
        selected = _query_value(params, key)
        if catalog is None:
            options = {state: state.capitalize() for state in HOST_PROVISIONING_STATES}
        else:
            records = catalogs.get(catalog, [])
            options = {record["id"]: str(record.get("name") or record["id"]) for record in records}
            options = dict(sorted(options.items(), key=lambda item: (item[1].casefold(), item[0])))
        if selected and selected not in options:
            options[selected] = f"{selected} (unavailable)"
        choices = "".join(
            f'<option value="{html.escape(value, quote=True)}"{" selected" if value == selected else ""}>'
            f'{html.escape(text)}</option>'
            for value, text in {"": "All", **options}.items()
        )
        controls.append(f'<label for="{key}-filter">{label}</label><select id="{key}-filter" name="{key}">{choices}</select>')
    return "".join(controls)


def _catalog_status_controls(action: str, params: Mapping[str, List[str]], catalogs) -> str:
    query = _query_value(params, "q")
    enabled_filter = _query_value(params, "enabled").casefold()
    preserved = {key: _query_value(params, key) for key in ("sort", "direction")}
    return """<form class="status-filter" method="get"{style}><input type="hidden" name="action" value="{action}">{hidden}
<label for="enabled-filter">Status</label><select id="enabled-filter" name="enabled">
<option value="">All</option><option value="true"{true_selected}>Enabled</option><option value="false"{false_selected}>Disabled</option>
</select>{host_filters}<button type="submit">Filter</button><a href="?action={action}&amp;reset=1">Reset</a></form>""".format(
        action=action,
        style=' style="flex-wrap:wrap"' if action == "hosts" else "",
        hidden=_hidden_query_inputs({"q": query, **preserved}),
        host_filters=_host_filter_selects(params, catalogs) if action == "hosts" else "",
        true_selected=" selected" if enabled_filter == "true" else "",
        false_selected=" selected" if enabled_filter == "false" else "",
    )


def _validation_scope(catalog: str, record_id: str) -> Dict[str, str]:
    if catalog == "hosts":
        return {"host_id": record_id}
    return {"catalog": catalog, "record_id": record_id}


def _host_list_record(record: Dict[str, Any]) -> Dict[str, Any]:
    if "interfaces" not in record:
        addresses = record.get("mac_addresses")
        address = _normalize_mac(addresses[0]) if isinstance(addresses, list) and len(addresses) == 1 else None
        return {**record, "mac_addresses": address}
    interface = _host_interface(record, record.get("provisioning_interface"))
    return {
        **record,
        "ipv4_address": _interface_value(interface, "ipv4_address"),
        "mac_addresses": _interface_value(interface, "mac_address"),
    }


def _filter_hosts(records, filters, templates):
    for key in ("provisioning_state", "installer_id"):
        if key in filters:
            default = "unconfigured" if key == "provisioning_state" else None
            records = [host for host in records if host.get(key, default) == filters[key]]
    if template_id := filters.get("template_id"):
        records = [host for host in records if any(host.get(field) == template_id for field in HOST_TEMPLATE_TYPES)]
    if role_id := filters.get("role_id"):
        selected_templates = {
            item["id"] for item in templates
            if isinstance(item.get("role_ids"), list) and role_id in item["role_ids"]
        }
        records = [
            host for host in records if (isinstance(host.get("role_ids"), list) and role_id in host["role_ids"])
            or any(isinstance(host.get(field), str) and host[field] in selected_templates for field in HOST_TEMPLATE_TYPES)
        ]
    return records


def _catalog_table(action: str, records: List[Dict[str, Any]], params: Mapping[str, List[str]], config: Config,
                   finding_counts: Optional[Mapping[str, int]] = None, can_add_record: bool = False,
                   *, filter_catalogs: Optional[Mapping[str, list]] = None) -> str:
    title, _path_field, sort_field, columns = CATALOG_ACTIONS[action]
    filters = _catalog_filters(action, params)
    filter_catalogs = filter_catalogs or {}
    if action == "hosts":
        records = [_host_list_record(record) for record in _filter_hosts(records, filters, filter_catalogs.get("templates", []))]
    reference_names = {}
    column_labels = {"mac_addresses": "MAC Address"} if action == "hosts" else {}
    if action == "templates":
        column_labels = {"installer_id": "Installer", "role_ids": "Ansible Roles"}
        reference_names = {
            field: {item["id"]: item.get("name") or item["id"] for item in filter_catalogs.get(catalog, [])}
            for field, catalog in (("installer_id", "installers"), ("role_ids", "roles"))
        }
    elif action == "networks":
        column_labels = {"name": "Network name", "key": "Network key"}

    def column_value(record, column):
        value = record.get(column)
        names = reference_names.get(column, {})
        if isinstance(value, str):
            return names.get(value, value)
        if isinstance(value, list) and names:
            return [names.get(item, item) if isinstance(item, str) else item for item in value]
        return value

    query = _query_value(params, "q")
    enabled_filter = _query_value(params, "enabled").casefold()
    selected_sort = _query_value(params, "sort")
    sortable_columns = (*columns, "validation") if finding_counts is not None else columns
    if selected_sort not in sortable_columns:
        selected_sort = sort_field
    direction = "desc" if _query_value(params, "direction").casefold() == "desc" else "asc"
    filtered = records
    if query:
        needle = query.casefold()
        filtered = [record for record in filtered if needle in _search_text(record, SEARCH_FIELDS[action])]
    if enabled_filter in {"true", "false"}:
        desired = enabled_filter == "true"
        filtered = [record for record in filtered if record.get("enabled") is desired]
    def sort_key(record):
        if selected_sort == "validation" and finding_counts is not None:
            return finding_counts.get(record["id"], 0), record["id"]
        value = column_value(record, selected_sort) if selected_sort in reference_names else record.get(selected_sort, "")
        return str(value).casefold(), record["id"]

    regular, retired = [], []
    for record in sorted(filtered, key=sort_key, reverse=direction == "desc"):
        is_retired = record.get("provisioning_state") == "retired" if action == "hosts" else record.get("retired") is True
        (retired if is_retired else regular).append(record)

    def table(items, *, retired_table=False):
        page_key = "retired_page" if retired_table else "page"
        page_count = max(1, (len(items) + config.list_page_size - 1) // config.list_page_size)
        page = _page_number(_query_value(params, page_key), page_count)
        start = (page - 1) * config.list_page_size
        page_records = items[start:start + config.list_page_size]
        other_key = "page" if retired_table else "retired_page"
        other_page = {other_key: _query_value(params, other_key)}
        heading_cells = []
        for column in sortable_columns:
            next_direction = "desc" if selected_sort == column and direction == "asc" else "asc"
            heading_query = {"action": action, "sort": column, "direction": next_direction, **filters}
            if retired_table:
                heading_query["retired_page"] = 1
            heading_cells.append('<th scope="col"><a href="?{}">{}</a></th>'.format(
                html.escape(urlencode(heading_query), quote=True),
                html.escape(column_labels.get(column, _field_label(column)))
            ))
        headings = "".join(heading_cells)
        if not page_records:
            rows = '<tr><td colspan="{}">No {} are configured.</td></tr>'.format(len(heading_cells), html.escape(title.lower()))
        else:
            detail_action = {"hosts": "host_view", "installers": "installer_view", "roles": "role_view", "templates": "template_view", "networks": "network_view"}[action]
            rendered_rows = []
            for record in page_records:
                cells = []
                for index, column in enumerate(columns):
                    value = html.escape(_display_value(column_value(record, column), column))
                    if column == "enabled" and action != "hosts" and record.get("retired") is True:
                        value = "Retired"
                    if index == 0:
                        value = '<a href="?action={}&amp;id={}">{}</a>'.format(
                            detail_action, html.escape(str(record["id"]), quote=True), value
                        )
                    cells.append("<td>{}</td>".format(value))
                if finding_counts is not None:
                    count = finding_counts.get(record["id"], 0)
                    if count:
                        validation_query = urlencode({"action": "validate", **_validation_scope(action, record["id"])})
                        label = "1 finding" if count == 1 else f"{count} findings"
                        cells.append('<td><a href="?{}">{}</a></td>'.format(html.escape(validation_query, quote=True), label))
                    else:
                        cells.append("<td>—</td>")
                rendered_rows.append("<tr>{}</tr>".format("".join(cells)))
            rows = "".join(rendered_rows)
        page_controls = _pagination_controls(
            action, page, page_count, {"sort": selected_sort, "direction": direction, **filters, **other_page},
            page_key=page_key,
        )
        summary = _pagination_summary(len(items), start, config.list_page_size, page_controls)
        footer = page_controls
        if can_add_record and not retired_table and action in CATALOG_ADD_LINKS:
            create_action, label = CATALOG_ADD_LINKS[action]
            footer = f'<div class="list-summary"><a href="?action={create_action}">{label}</a>{page_controls}</div>'
        return f'{summary}<table><thead><tr>{headings}</tr></thead><tbody>{rows}</tbody></table>{footer}'

    content = _catalog_status_controls(action, params, filter_catalogs) + table(regular)
    if retired:
        expanded = " open" if _query_value(params, "retired_page") else ""
        content += (
            f'<details{expanded}><summary>Retired {html.escape(title.lower())} ({len(retired)})</summary>'
            + table(retired, retired_table=True) + "</details>"
        )
    return content


def _record_link(action: str, record: Dict[str, Any], *, unnamed=None) -> str:
    label = record.get("hostname") or record.get("name") or unnamed or record["id"]
    detail_action = {"hosts": "host_view", "installers": "installer_view", "roles": "role_view", "templates": "template_view", "networks": "network_view"}[action]
    query = urlencode({"action": detail_action, "id": record["id"]})
    return '<a href="?{}">{}</a>'.format(html.escape(query, quote=True), html.escape(str(label)))


def _reference_value(key: str, value: Any, catalogs: Mapping[str, List[Dict[str, Any]]]) -> Optional[str]:
    reference_types = {"installer_id": "installers", **dict.fromkeys(HOST_TEMPLATE_TYPES, "templates")}
    if key in reference_types:
        if not value:
            return "—"
        action = reference_types[key]
        kind = "installer" if action == "installers" else "template"
        target = next((record for record in catalogs[action] if record["id"] == value), None)
        return _record_link(action, target, unnamed=f"Unnamed {kind}") if target is not None else f"<strong>Missing {kind}</strong>"
    if key == "network_ids" and isinstance(value, list):
        networks = {item["id"]: item for item in catalogs.get("networks", [])}
        return ", ".join(_record_link("networks", networks[item]) if isinstance(item, str) and item in networks
                         else "<strong>Missing network</strong>" for item in value) or "—"
    if key == "role_ids":
        if not value:
            return "—"
        if not isinstance(value, list):
            return "<strong>Invalid Ansible role references</strong>"
        roles = {record["id"]: record for record in catalogs["roles"]}
        links = []
        for role_id in value:
            target = roles.get(role_id) if isinstance(role_id, str) else None
            links.append(_record_link("roles", target, unnamed="Unnamed Ansible role")
                         if target is not None else "<strong>Missing Ansible role</strong>")
        return ", ".join(links)
    return None


def _network_template_pattern(prefix):
    return re.compile(r"(\{\{[ \t]*)" + re.escape(prefix) + r"(?=[A-Za-z_][A-Za-z0-9_]*[ \t]*\}\})")


def _catalog_dependents(catalog_action, record_id, catalogs, *, config=None):
    dependencies = []
    if catalog_action == "installers":
        dependencies.extend(("hosts", item) for item in catalogs["hosts"] if item.get("installer_id") == record_id)
        dependencies.extend(("templates", item) for item in catalogs["templates"] if item.get("installer_id") == record_id)
    elif catalog_action == "roles":
        for catalog in ("hosts", "templates"):
            dependencies.extend(
                (catalog, item) for item in catalogs[catalog]
                if isinstance(item.get("role_ids"), list) and record_id in item["role_ids"]
            )
    elif catalog_action == "templates":
        dependencies.extend(("hosts", item) for item in catalogs["hosts"] if any(item.get(field) == record_id for field in HOST_TEMPLATE_TYPES))
    elif catalog_action == "networks":
        network = next((item for item in catalogs.get("networks", []) if item["id"] == record_id), {})
        key = network.get("key")
        prefix = f"networks.{key}." if isinstance(key, str) and VARIABLE_NAME_PATTERN.fullmatch(key) else ""
        if prefix:
            dependencies.extend(("hosts", item) for item in catalogs.get("hosts", [])
                                if isinstance(item.get("network_interfaces"), dict) and key in item["network_interfaces"])
        source_pattern = _network_template_pattern(prefix) if prefix and config is not None else None
        for template in catalogs["templates"]:
            selected = template.get("network_ids")
            references = _declared_template_names(template)
            defaults = template.get("variable_defaults")
            if isinstance(defaults, dict):
                references.update(name for name in defaults if isinstance(name, str))
            if (isinstance(selected, list) and record_id in selected) or (
                prefix and any(name.startswith(prefix) for name in references)
            ) or (source_pattern is not None and source_pattern.search(_read_template_source(template, config) or "")):
                dependencies.append(("templates", template))
    return dependencies


def _dependency_section(catalog_action, record, catalogs, *, config=None):
    dependencies = _catalog_dependents(catalog_action, record["id"], catalogs, config=config)
    if catalog_action == "hosts":
        return ""
    if not dependencies:
        return "<h2>Referenced by</h2><p>No records reference this item.</p>"
    items = "".join("<li>{}: {}</li>".format(html.escape(action.rstrip("s").title()), _record_link(action, item, unnamed=f"Unnamed {action.rstrip('s')}")) for action, item in dependencies)
    return "<h2>Referenced by</h2><ul>{}</ul>".format(items)


def _host_interfaces_detail(interfaces: Any, aliases: dict) -> str:
    networks_by_interface = {}
    unused = []
    interface_fields = interfaces if isinstance(interfaces, dict) else {}
    for network, name in sorted(aliases.items(), key=lambda item: str(item[0])):
        if isinstance(name, str) and isinstance(interface_fields.get(name), dict):
            networks_by_interface.setdefault(name, []).append(str(network))
        else:
            unused.append(str(network))
    unused_note = (
        f'<p style="overflow-wrap:anywhere">Unused network names: {html.escape(", ".join(unused))}</p>'
        if unused else ""
    )
    if not isinstance(interfaces, dict) or not interfaces or any(
        not isinstance(fields, dict) for fields in interfaces.values()
    ):
        return html.escape(_display_value(interfaces, "interfaces")) + unused_note
    columns = ["interface_name", *sorted(
        {field for fields in interfaces.values() for field in fields if field != "interface_name"}, key=str
    )]
    headers = "".join(
        f'<th scope="col">{html.escape(_field_label(field))}</th>'
        for field in columns
    )
    rows = []
    for name, fields in sorted(interfaces.items(), key=lambda item: str(item[0])):
        sensitive_name = _sensitive_key(str(name))
        cells = "".join(
            '<td>{}</td>'.format(html.escape(_display_value(
                _interface_value(fields, field, name) if field == "interface_name" else fields.get(field),
                str(name) if sensitive_name else str(field),
            )))
            for field in columns
        )
        networks = html.escape(", ".join(networks_by_interface.get(name, ()))) or "—"
        rows.append(f'<tr><th scope="row">{html.escape(str(name))}</th><td>{networks}</td>{cells}</tr>')
    return (
        '<table aria-label="Interfaces" style="overflow-wrap:anywhere">'
        f'<thead><tr><th scope="col">Interface key</th><th scope="col">Network keys</th>{headers}</tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>{unused_note}'
    )


CATALOG_DETAIL_FIELDS = {
    "networks": ("key", "connection_name", "vlan_id", "firewall_zone", "ipv4_network", "ipv4_netmask", "ipv4_gateway"),
    "hosts": (
        "provisioning_state", "installer_id", "boot_template_id", "kickstart_template_id",
        "provisioning_interface", "interfaces", "network_interfaces", "network", "mac_addresses",
        "ipv4_address", "ipv6_address", "role_ids", "inventory_groups", "inventory_variables",
        "variables", "tags",
    ),
    "installers": (
        "os_family", "os_version", "architecture", "boot_modes", "source_path", "iso_path",
        "kernel_path", "initrd_path", "efi_path", "kickstart_path", "stage2_path", "retired",
    ),
    "roles": (
        "role_path", "version", "metadata", "optional_variables", "required_variables", "variable_defaults",
        "retired",
    ),
    "templates": (
        "content_path", "installer_id", "role_ids", "optional_variables", "required_variables",
        "variable_defaults", "retired",
    ),
}


CATALOG_REFERENCE_LABELS = {
    "ipv4_network": "IPv4 Network Address",
    "ipv4_gateway": "IPv4 Gateway",
    "ipv4_netmask": "IPv4 Netmask",
    "installer_id": "Installer",
    "network_ids": "Allowed Networks",
    "template_id": "Template",
    "boot_template_id": "Boot Template",
    "kickstart_template_id": "Kickstart Template",
    "role_ids": "Ansible Roles",
}


def _record_detail(catalog_action: str, record: Dict[str, Any], catalogs: Mapping[str, List[Dict[str, Any]]], *, config=None) -> str:
    rows = []
    aliases = record.get("network_interfaces") if catalog_action == "hosts" else None
    if isinstance(aliases, dict):
        record = {"interfaces": None, **record}
    name_field = "hostname" if catalog_action == "hosts" else "name"
    type_field = {"installers": "source_type", "templates": "template_type"}.get(catalog_action, "type")
    first = ("id", name_field, "description", "enabled", type_field)
    last = ("created_at", "created_by", "updated_at", "updated_by")
    grouped = CATALOG_DETAIL_FIELDS[catalog_action]
    extra = sorted(set(record).difference(first, grouped, last), key=str)
    always_shown = {"id", name_field, "description", "enabled", "updated_at", "updated_by"}
    for key in (*first, *grouped, *extra, *last):
        if key not in record and key not in always_shown:
            continue
        value = record.get(key, True) if key == "enabled" else record.get(key)
        if key == "network_interfaces" and isinstance(aliases, dict):
            continue
        reference = _reference_value(key, value, catalogs)
        if catalog_action == "hosts" and key == "provisioning_interface" and isinstance(value, str) and value:
            rendered_value = html.escape(_host_interface_label(record, value))
        elif catalog_action == "hosts" and key == "interfaces":
            rendered_value = _host_interfaces_detail(value, aliases if isinstance(aliases, dict) else {})
        elif catalog_action == "hosts" and key == "variables" and isinstance(value, dict) and value:
            variable_rows = "".join(
                '<tr><th scope="row">{}</th><td>{}</td></tr>'.format(
                    html.escape(str(name)), html.escape(_display_value(value, str(name)))
                )
                for name, value in sorted(value.items(), key=lambda item: str(item[0]))
            )
            rendered_value = (
                '<table aria-label="Variables" style="overflow-wrap:anywhere">'
                '<thead><tr><th scope="col">Key</th><th scope="col">Value</th></tr></thead>'
                f'<tbody>{variable_rows}</tbody></table>'
            )
        elif reference is not None:
            rendered_value = reference
        else:
            rendered_value = render_markdown(str(value)) if key == "description" and value else html.escape(_display_value(value, str(key)))
        label = CATALOG_REFERENCE_LABELS.get(key, _field_label(key))
        if catalog_action == "networks" and key in ("name", "key"):
            label = NETWORK_FORM_FIELDS[key]
        rows.append(
            "<tr><th scope=\"row\">{}</th><td>{}</td></tr>".format(html.escape(label), rendered_value)
        )
    return "<table><tbody>{}</tbody></table>{}".format("".join(rows), _dependency_section(catalog_action, record, catalogs, config=config))


def render_markdown(source: str) -> str:
    """Render the documented Markdown subset and sanitize the resulting HTML."""
    if markdown is None or bleach is None:
        return "<pre>{}</pre>".format(html.escape(source))
    with_strikethrough = re.sub(r"~~([^\n~]+)~~", r"<del>\1</del>", source)
    rendered = markdown.markdown(with_strikethrough, extensions=["fenced_code"])
    return bleach.clean(
        rendered,
        tags={"p", "br", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "strong", "em", "del", "code", "pre", "a", "blockquote"},
        attributes={"a": ["href", "title"]},
        protocols={"http", "https", "mailto"},
        strip=True,
    )


def _markdown_help() -> str:
    examples = """# Heading

Use **bold**, *emphasis*, and ~~strikethrough~~.

- Bulleted item
- Another item

1. Numbered item
2. Another item

`inline code` and [safe links](https://example.invalid) are supported.

```text
fenced code block
```"""
    return '<p>Descriptions support the following safely rendered syntax.</p>{}<h2>Source</h2><pre>{}</pre>'.format(
        render_markdown(examples), html.escape(examples)
    )


def _severity_badge(severity: str) -> str:
    return '<span class="severity severity-{}">{}</span>'.format(
        html.escape(severity, quote=True), html.escape(severity.title())
    )


def _findings_table(findings: List[Finding], params: Mapping[str, List[str]], catalogs: Mapping[str, List[Dict[str, Any]]]) -> str:
    resource_links = {
        (action, record["id"]): _record_link(action, record)
        for action, records in catalogs.items()
        for record in records
    }
    selected_severity = _query_value(params, "severity").casefold()
    resource_query = _query_value(params, "resource")
    filtered = findings
    if selected_severity in {"error", "warning", "information"}:
        filtered = [finding for finding in filtered if finding.severity == selected_severity]
    if resource_query:
        needle = resource_query.casefold()
        filtered = [finding for finding in filtered if needle in finding.resource.casefold() or needle in finding.message.casefold()]
    counts = {severity: sum(1 for finding in findings if finding.severity == severity) for severity in ("error", "warning", "information")}
    summary = '<div class="finding-summary"><span class="severity severity-error">{} Errors</span><span class="severity severity-warning">{} Warnings</span><span class="severity severity-information">{} Information</span></div>'.format(
        counts["error"], counts["warning"], counts["information"]
    )
    options = "".join(
        '<option value="{}"{}>{}</option>'.format(value, " selected" if selected_severity == value else "", label)
        for value, label in (("", "All severities"), ("error", "Errors"), ("warning", "Warnings"), ("information", "Information"))
    )
    scope = {key: _query_value(params, key) for key in ("host_id", "catalog", "record_id") if _query_value(params, key)}
    scope_input = "".join(
        '<input type="hidden" name="{}" value="{}">'.format(key, html.escape(value, quote=True))
        for key, value in scope.items()
    )
    reset_query = urlencode({"action": "validate", **scope})
    controls = '<form class="validation-filter" method="get"><input type="hidden" name="action" value="validate">{}<label for="severity-filter">Severity</label><select id="severity-filter" name="severity">{}</select><label for="resource-filter">Resource</label><input id="resource-filter" name="resource" value="{}"><button type="submit">Filter</button><a href="?{}">Reset</a></form>'.format(
        scope_input, options, html.escape(resource_query, quote=True), html.escape(reset_query, quote=True)
    )
    rows = "".join(
        '<tr><td>{}</td><td>{}</td><td>{}</td></tr>'.format(
            _severity_badge(finding.severity),
            resource_links.get((finding.catalog, finding.record_id), html.escape(finding.resource)),
            html.escape(f"{finding.message} ({finding.location})" if finding.location else finding.message),
        )
        for finding in filtered
    )
    if not rows:
        rows = '<tr><td colspan="3">No validation findings match the selected filters.</td></tr>'
    return '<p>Read-only validation; no files were changed.</p>{}{}{}<table><thead><tr><th scope="col">Severity</th><th scope="col">Resource</th><th scope="col">Finding</th></tr></thead><tbody>{}</tbody></table>'.format(
        summary, controls, _list_summary(f"{len(filtered)} matching finding(s)"), rows
    )


def _login(config: Config) -> Response:
    content = """<p>Sign in to continue.</p><form method="post" action="{action}">
<label for="username">Username</label><input id="username" name="{username}" autocomplete="username" required autofocus>
<label for="password">Password</label><input id="password" type="password" name="{password}" autocomplete="current-password" required>
<input type="hidden" name="{location}" value="{destination}"><p><button type="submit">Sign in</button></p></form>""".format(
        action=html.escape(config.auth_form_action, quote=True),
        username=html.escape(config.auth_form_username_field, quote=True),
        password=html.escape(config.auth_form_password_field, quote=True),
        location=html.escape(config.auth_form_location_field, quote=True),
        destination=html.escape(config.auth_form_default_location, quote=True),
    )
    return _html_response("Login", content, config=config)


HOST_FORM_LIMIT = 1024 * 1024
HOST_ROLE_LIMIT = 512


def _host_role_picker(roles: List[str], available: Dict[str, str]) -> str:
    selected = dict.fromkeys(roles)
    order = [*selected, *(role for role in available if role not in selected)]
    rows = []
    for index, role in enumerate(order):
        checked = " checked" if role in selected else ""
        name = available.get(role, "Unavailable")
        rows.append(
            '<li><input id="host-role-{}" type="checkbox" name="role_ids" value="{}"{}> '
            '<button type="button" data-move="up" aria-label="Move {} up" hidden>↑</button> '
            '<button type="button" data-move="down" aria-label="Move {} down" hidden>↓</button> '
            '<label for="host-role-{}" style="display:inline">{} <small>(<code>{}</code>)</small></label></li>'.format(
                index, html.escape(role, quote=True), checked,
                html.escape(role, quote=True), html.escape(role, quote=True),
                index, html.escape(name), html.escape(role),
            )
        )
    if not rows:
        return "<fieldset><legend>Ansible roles</legend><p>No roles available.</p></fieldset>"
    return (
        '<fieldset><legend>Ansible roles</legend><p>Checked roles are saved in the order shown.</p>'
        '<ul id="host-role-picker">' + "".join(rows) + '</ul></fieldset>'
        """<script>
        (() => {
          const list = document.getElementById("host-role-picker");
          const checkbox = row => row.querySelector("input");
          const checkedRows = () => Array.from(list.children).filter(row => checkbox(row).checked);
          const refresh = () => {
            const checked = checkedRows();
            for (const row of list.children) {
              const index = checked.indexOf(row);
              const up = row.querySelector('[data-move="up"]');
              const down = row.querySelector('[data-move="down"]');
              up.hidden = down.hidden = index < 0;
              up.setAttribute("aria-disabled", String(index <= 0));
              down.setAttribute("aria-disabled", String(index < 0 || index === checked.length - 1));
            }
          };
          list.addEventListener("change", event => {
            if (!event.target.matches('input[name="role_ids"]')) return;
            const row = event.target.closest("li");
            if (event.target.checked) {
              const other = checkedRows().filter(item => item !== row);
              if (other.length) other[other.length - 1].after(row);
            } else {
              list.append(row);
            }
            event.target.focus();
            refresh();
          });
          list.addEventListener("click", event => {
            const button = event.target.closest("button[data-move]");
            if (!button || button.getAttribute("aria-disabled") === "true") return;
            const row = button.closest("li");
            const checked = checkedRows();
            const index = checked.indexOf(row);
            if (button.dataset.move === "up") checked[index - 1].before(row);
            else checked[index + 1].after(row);
            refresh();
            button.focus();
          });
          refresh();
        })();
        </script>"""
    )


def _open_host_audit(config: Config, catalog_file: Optional[str] = None):
    if not os.path.isabs(config.audit_log_file):
        raise OSError("Audit path must be absolute")
    flags = os.O_WRONLY | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK
    audit = os.fdopen(os.open(config.audit_log_file, flags), "a", encoding="utf-8")
    try:
        audit_stat = os.fstat(audit.fileno())
        catalog_stat = os.stat(catalog_file or config.hosts_file, follow_symlinks=False)
        if not stat.S_ISREG(audit_stat.st_mode) or os.path.samestat(audit_stat, catalog_stat):
            raise OSError("Audit log must be a separate regular file")
    except OSError:
        audit.close()
        raise
    return audit


def _dhcp_change_summary(previous: bytes, proposed: bytes) -> str:
    reservations = []
    for content in (previous, proposed):
        entries = {}
        for block in content.strip().split(b"\n\n") if content.strip() else ():
            match = re.fullmatch(
                rb"host ([a-z0-9.-]+) \{\n    hardware ethernet [0-9a-f:]+;\n"
                rb"    fixed-address [0-9.]+;\n\}", block,
            )
            if not match or match[1] in entries:
                return "<p>The current include could not be summarized. Review the complete replacement below.</p>"
            entries[match[1]] = block
        reservations.append(entries)
    old, new = reservations
    groups = (
        ("Added", new.keys() - old.keys()),
        ("Changed", {name for name in new.keys() & old.keys() if new[name] != old[name]}),
        ("Removed", old.keys() - new.keys()),
    )
    rows = []
    for label, names in groups:
        listed = ", ".join(name.decode("ascii") for name in sorted(names)[:20])
        if len(names) > 20:
            listed += ", and others"
        rows.append(f"<li>{label}: {len(names)}" + (f" ({listed})" if listed else "") + "</li>")
    return '<h2>Reservation changes</h2><ul>' + "".join(rows) + "</ul>"


def _validate_dhcp_candidate(config: Config, content: bytes) -> None:
    if not os.path.isabs(config.dhcp_validator_file):
        raise CatalogError("Configure DHCP_VALIDATOR_FILE with the absolute path to the ISC dhcpd executable.")
    if not os.path.isabs(config.dhcp_config_file):
        raise CatalogError("DHCP_CONFIG_FILE must be an absolute path.")
    step = f"read the main configuration at {config.dhcp_config_file}"
    try:
        with open(config.dhcp_config_file, "rb") as main:
            configuration = main.read(4 * 1024 * 1024 + 1)
        if len(configuration) > 4 * 1024 * 1024:
            raise CatalogError("The main DHCP configuration exceeds the 4 MiB validation limit.")
        include_path = config.dhcp_hosts_file.replace("\\", "\\\\").replace('"', '\\"').encode("utf-8")
        include = rb'(?im)^([ \t]*include[ \t]+")' + re.escape(include_path) + rb'("[ \t]*;[ \t]*(?:#[^\r\n]*)?\r?$)'
        step = f"prepare temporary validation files under {config.lock_dir}"
        directory = tempfile.mkdtemp(prefix="dhcp-validation-", dir=config.lock_dir)
        retain = False
        try:
            alternate_include = os.path.join(directory, "reservations.conf")
            alternate_main = os.path.join(directory, "dhcpd.conf")
            temporary_path = alternate_include.replace("\\", "\\\\").replace('"', '\\"').encode("utf-8")
            shadow, count = re.subn(include, lambda match: match[1] + temporary_path + match[2], configuration)
            if count != 1:
                raise CatalogError("The main DHCP configuration must contain exactly one standalone include line for DHCP_HOSTS_FILE.")
            with open(alternate_include, "wb") as stream:
                stream.write(content)
            with open(alternate_main, "wb") as stream:
                stream.write(shadow)
            with tempfile.TemporaryFile(dir=directory) as diagnostics:
                working_directory = os.path.dirname(config.dhcp_config_file)
                step = f"start {config.dhcp_validator_file} from {working_directory}"
                command = [config.dhcp_validator_file, "-t", "-cf", alternate_main]
                result = subprocess.run(
                    command,
                    cwd=working_directory, env={"LC_ALL": "C"},
                    stdin=subprocess.DEVNULL, stdout=diagnostics, stderr=subprocess.STDOUT, timeout=10,
                )
                step = "read the validator result and clean up temporary files"
                if result.returncode:
                    diagnostics.seek(0)
                    output = diagnostics.read(8193)
                    locations = []
                    for path, label in ((alternate_main, "main configuration"), (alternate_include, "proposed reservations")):
                        lines = re.findall(re.escape(os.fsencode(path)) + rb" line ([0-9]{1,8}):", output)
                        locations.extend(f"{label} line {line.decode('ascii')}" for line in dict.fromkeys(lines))
                    detail = " (" + ", ".join(locations[:5]) + ")" if locations else ""
                    message = f"ISC DHCP rejected the proposed configuration{detail}. Check the DHCP configuration and validator permissions."
                    if config.publish_verbose:
                        text = output[:8192].decode("utf-8", errors="replace")
                        if len(output) > 8192:
                            text += "\n[Validator output truncated]"
                        reproduce = f"cd {shlex.quote(working_directory)} && LC_ALL=C {shlex.join(command)}"
                        retain = True
                        raise DhcpValidationRejected(message, text or "(No validator output.)", reproduce)
                    raise CatalogError(message)
        finally:
            if not retain:
                shutil.rmtree(directory)
    except subprocess.TimeoutExpired as error:
        raise CatalogError("ISC DHCP validation timed out. The managed include was not changed.") from error
    except OSError as error:
        reason = os.strerror(error.errno) if error.errno is not None else type(error).__name__
        raise CatalogError(f"ISC DHCP validation could not {step} ({reason}). The managed include was not changed.") from error


def _file_error_detail(config: Config, step: str, error: OSError) -> str:
    if not config.publish_verbose:
        return ""
    reason = os.strerror(error.errno) if error.errno is not None else type(error).__name__
    paths = [os.fsdecode(path) for path in (error.filename, error.filename2) if path is not None]
    location = " (" + " → ".join(paths) + ")" if paths else ""
    return f'<h2>File operation diagnostics</h2><pre>{html.escape(f"{step}: {reason}{location}")}</pre>'


def _dhcp_include_target(config: Config) -> str:
    target = config.dhcp_hosts_file
    protected = (
        config.dhcp_config_file, config.hosts_file, config.installers_file, config.roles_file,
        config.templates_file, config.audit_log_file, config.site_config_file,
    )
    if (
        not os.path.isabs(target) or not target.isprintable()
        or any(os.path.realpath(target) == os.path.realpath(path) for path in protected if path)
    ):
        raise CatalogError("DHCP_HOSTS_FILE must be a separate, absolute reservations file path.")
    return target


def _read_managed_output(target: str, label: str, size: int = -1) -> bytes:
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as current:
        metadata = os.fstat(current.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1:
            raise CatalogError(f"The {label} must be an existing regular file with one link.")
        return current.read(size)


def _dhcp_candidate(catalogs, findings) -> bytes:
    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        raise CatalogError("A catalog could not be loaded. See Validation.")
    hosts = catalogs["hosts"]
    reservations, included, _ = _dhcp_reservations(hosts, findings)
    eligible = sum(
        host.get("enabled", True) is not False and host.get("provisioning_state") in ("ready", "staged")
        for host in hosts
    )
    if len(included) != eligible:
        raise CatalogError("An enabled ready or staged host cannot be included. Review Validation and the DHCP preview.")
    return ("\n\n".join(reservations) + ("\n" if reservations else "")).encode("utf-8")


def _dhcp_status(config, catalogs, findings):
    explanation = ""
    try:
        content = _dhcp_candidate(catalogs, findings)
        target = _dhcp_include_target(config)
        published = _read_managed_output(target, "DHCP include", len(content) + 1)
        status = "Current" if published == content else "Update required"
    except CatalogError as error:
        status, explanation = "Unable to check", str(error)
    except FileNotFoundError:
        status, explanation = "Unable to check", "The managed include is missing."
    except OSError:
        status, explanation = "Unable to check", "The managed include could not be read."
    return status, explanation


def _dhcp_restart_status(config):
    unavailable = (False, "DHCP service restart status could not be determined.")
    if not os.path.isabs(config.dhcp_systemctl_file) or not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9_.@-]*\.service", config.dhcp_service_unit
    ):
        return unavailable
    try:
        target = _dhcp_include_target(config)
        result = subprocess.run(
            [config.dhcp_systemctl_file, "--system", "--no-pager", "--timestamp=us+utc", "show",
             "--property=LoadState,ActiveState,MainPID,ExecMainStartTimestamp", "--", config.dhcp_service_unit],
            env={"LC_ALL": "C", "TZ": "UTC"}, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=2, encoding="ascii", errors="replace",
        )
        if result.returncode:
            return unavailable
        properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if properties.get("LoadState") != "loaded":
            return unavailable
        if properties.get("ActiveState") in ("inactive", "failed"):
            return False, "The DHCP service is not running."
        if properties.get("ActiveState") != "active" or not re.fullmatch(r"[1-9][0-9]*", properties.get("MainPID", "")):
            return unavailable
        timestamp = properties.get("ExecMainStartTimestamp", "")
        match = re.fullmatch(r"[A-Za-z]{3} (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d{6}) UTC", timestamp)
        if not match:
            return unavailable
        started = datetime.fromisoformat(match[1]).replace(tzinfo=timezone.utc)
        elapsed = started - datetime(1970, 1, 1, tzinfo=timezone.utc)
        started_us = (elapsed.days * 86400 + elapsed.seconds) * 1000000 + elapsed.microseconds
        metadata = os.stat(target, follow_symlinks=False)
        if not stat.S_ISREG(metadata.st_mode):
            return unavailable
    except (CatalogError, OSError, ValueError, subprocess.TimeoutExpired):
        return unavailable
    if metadata.st_mtime_ns // 1000 > started_us:
        return True, "The include file is newer than the running DHCP service. Restart DHCP manually."
    return False, "The running DHCP service started after or at the last include file update."


def _shared_review_navigation(environ, review_action, submit_action):
    params = parse_qs(environ.get("QUERY_STRING", ""))
    origin = _query_value(params, "from")
    host_id = _query_value(params, "return_host")
    if review_action == "apply" and host_id and len(host_id) <= 256 and host_id.isprintable():
        context = {"return_host": host_id}
        back = {"action": "host_view", "id": host_id, "result": "dhcp_update"}
    elif (review_action, origin) in (("apply", "hosts"), ("inventory_publish", "roles")):
        context = {"from": origin}
        back = {"action": origin}
    else:
        context = {}
        back = {"action": "operations"}

    def link(query):
        return "?" + html.escape(urlencode(query), quote=True)

    return (link({"action": review_action, **context}), link({"action": submit_action, **context}), link(back))


def _dhcp_apply(action: str, environ: Mapping[str, str], body: bytes, config: Config, identity: Identity) -> Response:
    title = "Review DHCP reservations"
    review, submit, back = _shared_review_navigation(environ, "apply", "apply_submit")
    no_changes = '<p>The managed DHCP include already matches the proposed reservations.</p>'
    cancel = f'<a href="{back}">Cancel</a>'

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    method = "GET" if action == "apply" else "POST"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    if action == "apply" and _query_value(parse_qs(environ.get("QUERY_STRING", "")), "result") == "applied":
        return _html_response(
            "DHCP reservations saved",
            '<p role="status">The managed DHCP include was successfully saved. Reload the DHCP service manually.</p>',
            public=False, identity=identity, config=config,
        )
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Applying DHCP reservations requires a configured CSRF secret.</p>", "503 Service Unavailable")
    try:
        target = _dhcp_include_target(config)
        if not os.path.isabs(config.lock_dir):
            raise CatalogError("LOCK_DIR must be an absolute path.")
    except CatalogError as error:
        return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")

    def token_for(target_revision, content):
        revision = f"{target_revision}:{_host_catalog_revision(content)}"
        return _host_edit_token(secret, identity.username, target, revision, "apply_submit")

    step = "Read the managed DHCP include"
    try:
        if action == "apply":
            previous = _read_managed_output(target, "DHCP include")
            content = _dhcp_candidate(*_validated_catalog_snapshot(config))
            revision = _host_catalog_revision(previous)
            proposed = html.escape(content.decode("utf-8")) if content else "(No reservations.)"
            if content == previous:
                return page(f'{no_changes}<h2>DHCP reservations</h2><pre>{proposed}</pre><p>{cancel}</p>')
            summary = _dhcp_change_summary(previous, content)
            return page(
                f'<p>Review the reservations for <code>{html.escape(target)}</code>.</p>'
                '<p>ProvManager will validate the complete DHCP configuration and back up the current include before replacing it. Restart DHCP manually after applying.</p>'
                f'{summary}<h2>Proposed include</h2><pre>{proposed}</pre><form method="post" action="{submit}">'
                f'<input type="hidden" name="revision" value="{revision}">'
                f'<input type="hidden" name="csrf" value="{token_for(revision, content)}">'
                f'<button type="submit">Apply DHCP reservations</button> {cancel}</form>'
            )
        if len(body) > HOST_FORM_LIMIT:
            return page("<p>The confirmation form is too large.</p>", "413 Payload Too Large")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded confirmation form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=2)
            if set(fields) != {"csrf", "revision"} or any(
                len(values) != 1 or not re.fullmatch(r"[0-9a-f]{64}", values[0]) for values in fields.values()
            ):
                raise ValueError
            token, revision = fields["csrf"][0], fields["revision"][0]
        except (ValueError, UnicodeError):
            return page("<p>The confirmation form is invalid.</p>", "400 Bad Request")
        event_id = str(uuid.uuid4())
        step = "Open the audit log"
        with _open_host_audit(config) as audit:
            def prepare(previous):
                nonlocal step
                if os.stat(target, follow_symlinks=False).st_nlink != 1:
                    raise CatalogError("The DHCP include must have only one link.")
                content = _dhcp_candidate(*_validated_catalog_snapshot(config))
                if not hmac.compare_digest(token, token_for(revision, content)):
                    raise HostCatalogConflict("The confirmation is stale or invalid. Review the reservations again.")
                if content == previous:
                    return previous
                _validate_dhcp_candidate(config, content)
                step = "Back up the DHCP include"
                with tempfile.NamedTemporaryFile(
                    prefix="dhcp-reservations-", suffix=".bak", dir=config.lock_dir, delete=False
                ) as backup:
                    backup.write(previous)
                    backup.flush()
                    os.fsync(backup.fileno())
                directory = os.open(config.lock_dir, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
                step = "Write the audit record"
                _host_edit_audit(audit, identity, event_id, target, "prepared", action)
                step = "Replace the DHCP include"
                return content

            step = "Lock and read the DHCP include"
            saved_revision = _replace_managed_file(
                target, config.lock_dir, "dhcp-reservations.lock", revision, prepare, "DHCP include"
            )
            if saved_revision == revision:
                return page(no_changes)
            step = "Record the completed DHCP update"
            _host_edit_audit(audit, identity, event_id, target, "saved", action)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="{review}">Review DHCP reservations</a>.</p>', "409 Conflict")
    except DhcpValidationRejected as error:
        return page(
            f'<p role="alert">{html.escape(str(error))}</p>'
            f'<h2>ISC DHCP validator output</h2><pre>{html.escape(error.diagnostics)}</pre>'
            '<h2>Repeat the configuration test</h2>'
            '<p>The rejected files are in a private directory under LOCK_DIR. Remove that directory after troubleshooting.</p>'
            f'<pre>{html.escape(error.reproduce_command)}</pre>'
            f'<p><a href="{review}">Review DHCP reservations</a></p>',
            "400 Bad Request",
        )
    except CatalogError as error:
        return page(f'<p role="alert">{html.escape(str(error))}</p><p><a href="{review}">Review DHCP reservations</a></p>', "400 Bad Request")
    except OSError as error:
        return page("<p>The DHCP update could not be confirmed. Check the include and audit log before reloading DHCP.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    return Response("303 See Other", (("Location", "?action=apply&result=applied"), ("Cache-Control", "no-store")), b"")


def _inventory_candidate(config, catalogs, findings) -> bytes:
    target = config.inventory_output_file
    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        raise CatalogError("A catalog could not be loaded. See Validation.")
    protected = [config.hosts_file, config.installers_file, config.roles_file, config.templates_file,
                 config.audit_log_file, config.site_config_file, config.dhcp_hosts_file, config.dhcp_config_file]
    protected.extend(item.get("content_path") for item in catalogs.get("templates", []))
    resolved = os.path.realpath(target)
    if (
        not _inside(target, config.ansible_root) or resolved == os.path.realpath(config.ansible_root)
        or any(_inside(target, root) for root in (config.tftp_root, config.kickstart_root, config.templates_root, config.backup_dir, config.lock_dir))
        or any(resolved == os.path.realpath(path) for path in protected if isinstance(path, str) and path)
        or any(_inside(target, path) for item in catalogs.get("roles", [])
               if isinstance(path := item.get("role_path"), str) and path)
    ):
        raise CatalogError("INVENTORY_OUTPUT_FILE must be inside ANSIBLE_ROOT and separate from other provisioning files.")
    data, _, _ = _inventory_data(catalogs["hosts"], findings, publishing=True)
    rendered = yaml.safe_dump(data, sort_keys=False, allow_unicode=True)
    if yaml.safe_load(rendered) != data:
        raise CatalogError("The generated inventory failed YAML validation.")
    return rendered.encode("utf-8")


def _inventory_status(config, catalogs, findings):
    explanation = ""
    try:
        content = _inventory_candidate(config, catalogs, findings)
        published = _read_managed_output(config.inventory_output_file, "Ansible inventory", len(content) + 1)
        status = "Current" if published == content else "Update required"
    except CatalogError as error:
        status, explanation = "Unable to check", str(error)
    except FileNotFoundError:
        status, explanation = "Unable to check", "The published inventory is missing."
    except OSError:
        status, explanation = "Unable to check", "The published inventory could not be read."
    return status, explanation


def _operations_snapshots(config, catalogs, attention):
    activity = '<h2 id="snapshot-activity">Recent snapshot activity</h2>'
    hosts = {host["id"]: host for host in catalogs["hosts"]}
    try:
        root = _snapshot_root(config)
        pending = _snapshot_pending(root)
        recent = _snapshot_activity(root)
    except (CatalogError, OSError):
        attention.append('<a href="#snapshot-activity">Snapshot restore status unavailable</a>')
        activity += "<p>Snapshot restore status is unavailable.</p>"
    else:
        if pending:
            attention.append('<a href="#snapshot-recovery">Snapshot restore needs recovery review</a>')
            activity += '<details id="snapshot-recovery" open><summary>Snapshot recovery</summary>' + _snapshot_recovery_notice(pending) + "</details>"
        rows = []
        for item in recent:
            host_id = item["host_id"]
            if host_id in hosts:
                host = _record_link("hosts", hosts[host_id])
                url = html.escape(urlencode({"action": "host_view", "id": host_id, "snapshot": item["snapshot"]}))
                snapshot = f'<a href="?{url}#configuration-snapshots">{html.escape(item["name"])}</a>'
            else:
                host = html.escape(host_id)
                snapshot = html.escape(item["name"])
            rows.append(
                f'<tr><th scope="row">{snapshot}</th><td>{host}</td><td>{html.escape(item["timestamp"])}</td>'
                f'<td>{html.escape(item["actor"])}</td></tr>'
            )
        if not rows:
            rows.append('<tr><td colspan="4">No completed snapshot restores recorded.</td></tr>')
        activity += (
            '<table><thead><tr><th scope="col">Snapshot</th><th scope="col">Host</th>'
            '<th scope="col">Applied (UTC)</th><th scope="col">Applied by</th></tr></thead>'
            f'<tbody>{"".join(rows)}</tbody></table>'
        )
    return activity


def _snapshot_target_revision(target: str, label: str) -> dict:
    with os.fdopen(os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        before = os.fstat(stream.fileno())
        if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
            raise CatalogError(f"The {label} destination must be a regular file with one link.")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
        if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
            raise CatalogError(f"The {label} destination changed during review.")
        return {"sha256": digest.hexdigest(), "mode": stat.S_IMODE(before.st_mode),
                "uid": before.st_uid, "gid": before.st_gid}


@dataclass(frozen=True)
class SnapshotOutput:
    kind: str
    label: str
    target: Optional[str]
    enabled: bool
    status: str
    explanation: str
    content: Optional[bytes]
    baseline: Optional[dict]
    locator: Optional[str]


def _snapshot_output_plan(config, selected, catalogs, findings, *, saved_host_outputs) -> List[SnapshotOutput]:
    host_id = selected["id"]
    rows = []
    for kind, label, target, enabled in (
        ("boot", "UEFI boot configuration", _boot_publish_target(selected, config), config.enable_boot_publish),
        ("kickstart", "Kickstart", _kickstart_publish_target(selected, config), config.enable_kickstart_publish),
        ("dhcp", "DHCP reservations", config.dhcp_hosts_file, config.enable_dhcp_apply),
        ("inventory", "Ansible inventory", config.inventory_output_file, config.enable_inventory_publish),
    ):
        explanation = ""
        content = None
        baseline = None
        locator = None
        try:
            if kind in ("boot", "kickstart"):
                target, locator, content = _host_file_candidate(config, kind, host_id, catalogs, findings)
                content = saved_host_outputs[kind]
                if not content.strip() or b"\x00" in content or len(content) > config.max_template_bytes:
                    raise CatalogError(f"The saved {label} contents are empty, invalid, or too large.")
            elif kind == "dhcp":
                target = _dhcp_include_target(config)
                content = _dhcp_candidate(catalogs, findings)
            else:
                content = _inventory_candidate(config, catalogs, findings)
            baseline = _snapshot_target_revision(target, label)
            current = baseline["sha256"] == _host_catalog_revision(content)
            if current and kind == "boot":
                current = bool(baseline["mode"] & stat.S_IROTH)
            status = "Current" if current else "Needs update"
        except CatalogError as error:
            status, explanation = "Blocked", str(error)
        except FileNotFoundError:
            if kind == "dhcp":
                status, explanation = "Blocked", "The managed DHCP include must already exist."
            elif not os.path.isdir(os.path.dirname(target)):
                status, explanation = "Blocked", "The destination directory must already exist."
            else:
                status = "New file"
        except OSError:
            status, explanation = "Unable to check", "The destination could not be read."
        rows.append(SnapshotOutput(kind, label, target, enabled, status, explanation, content, baseline, locator))

    counts = Counter(os.path.realpath(row.target) for row in rows if row.target)
    return [
        replace(row, status="Blocked", explanation="Multiple snapshot outputs resolve to this destination.")
        if row.target and counts[os.path.realpath(row.target)] > 1 else row
        for row in rows
    ]


SNAPSHOT_LIMIT = 32 * 1024 * 1024


def _snapshot_root(config):
    paths = (config.hosts_file, config.installers_file, config.roles_file, config.templates_file,
             config.dhcp_config_file, config.dhcp_hosts_file, config.inventory_output_file,
             config.site_config_file, config.audit_log_file, config.per_user_config_dir, *config.installer_roots,
             config.tftp_root, config.kickstart_root, config.templates_root, config.ansible_root, config.backup_dir, config.lock_dir)
    root = config.generated_output_dir
    if not os.path.isabs(root) or any(_inside(root, path) or _inside(path, root) for path in paths):
        raise CatalogError("GENERATED_OUTPUT_DIR must be separate from live destinations and provisioning roots.")
    return root


def _snapshot_prefix(host_id):
    return "snapshot-" + _host_catalog_revision(host_id.encode("utf-8")) + "-"


def _snapshot_read(path, host_id, revision):
    payload = _read_managed_output(path, "snapshot", SNAPSHOT_LIMIT + 1)
    return _snapshot_decode(payload, host_id, revision)


def _snapshot_decode(payload, host_id, revision):
    try:
        if len(payload) > SNAPSHOT_LIMIT:
            raise ValueError
        data = json.loads(payload)
        if (
            data["format"] != 1 or data["host_id"] != host_id or data["revision"] != revision
            or not all(isinstance(data[key], str) for key in ("name", "description", "actor", "created_at", "settings"))
            or not _is_utc_timestamp(data["created_at"])
            or set(data["outputs"]) != {"UEFI boot", "Kickstart", "DHCP reservation", "Ansible inventory entry"}
            or not all(isinstance(value, str) for value in data["outputs"].values())
            or ("references" in data and not _valid_catalog_references(data["references"]))
            or ("network_keys" in data and (not isinstance(data["network_keys"], dict)
                or not all(isinstance(value, str) for value in data["network_keys"].values())))
        ):
            raise ValueError
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError) as error:
        raise CatalogError("The snapshot could not be read.") from error
    return data


def _snapshot_candidates(config, host, catalogs, findings):
    outputs, errors = {}, {}
    for kind, label in (("boot", "UEFI boot"), ("kickstart", "Kickstart")):
        try:
            _, _, content = _host_file_candidate(config, kind, host["id"], catalogs, findings)
            outputs[label] = content.decode("utf-8")
        except CatalogError as error:
            errors[label] = str(error)
    reservations, _, _ = _dhcp_reservations([host], findings)
    live_candidates, _, _ = _dhcp_reservations(catalogs["hosts"], findings)
    if reservations and reservations[0] in live_candidates:
        outputs["DHCP reservation"] = reservations[0] + "\n"
    else:
        errors["DHCP reservation"] = "This host has no eligible, conflict-free DHCP reservation."
    try:
        inventory, _, _ = _inventory_data([host], findings, publishing=True)
        if not inventory["all"]["hosts"]:
            raise CatalogError("This host has no eligible inventory entry.")
        outputs["Ansible inventory entry"] = yaml.safe_dump(inventory, sort_keys=False, allow_unicode=True)
    except CatalogError as error:
        errors["Ansible inventory entry"] = str(error)
    return outputs, errors


def _snapshot_sensitive(value):
    if isinstance(value, dict):
        return any((isinstance(key, str) and _sensitive_key(key)) or _snapshot_sensitive(item)
                   for key, item in value.items())
    if isinstance(value, (tuple, list)):
        return any(_snapshot_sensitive(item) for item in value)
    return False


def _snapshot_settings(host):
    try:
        if _snapshot_sensitive(host):
            raise CatalogError("Remove sensitive settings before saving this snapshot.")
        return yaml.safe_dump(host, sort_keys=True, allow_unicode=True)
    except (RecursionError, yaml.YAMLError) as error:
        raise CatalogError("The host settings cannot be saved in a snapshot.") from error


def _snapshot_preview(outputs, errors):
    parts = []
    for label in ("UEFI boot", "Kickstart", "DHCP reservation", "Ansible inventory entry"):
        if label in outputs:
            content = f"<pre>{html.escape(outputs[label])}</pre>"
        else:
            content = f"<p>{html.escape(errors[label])}</p>"
        parts.append(f"<h3>{label}</h3>{content}")
    return "".join(parts)


def _snapshot_token(secret, identity, host_id, settings, outputs, *, source=""):
    snapshot = json.dumps([source, settings, outputs], sort_keys=True).encode("utf-8")
    return _host_edit_token(secret, identity.username, host_id, _host_catalog_revision(snapshot), "snapshot_save")


def _snapshot_restore_conflicts(config, selected, hosts, networks):
    provisioning_interface = selected.get("provisioning_interface")
    nic = _host_interface(selected, provisioning_interface)
    subnets = {}
    for network in networks:
        try:
            subnet = _managed_ipv4_subnet(network)
        except ValueError:
            continue  # Already reported by catalog validation.
        if subnet is not None and isinstance(network.get("key"), str):
            subnets[network["key"]] = subnet
    selected_keys = _interface_network_keys(selected)
    selected_interfaces = selected.get("interfaces")
    selected_ips = []
    if isinstance(selected_interfaces, dict):
        for name in selected_interfaces:
            address = _interface_value(_host_interface(selected, name), "ipv4_address")
            if address:
                scopes = _ipv4_address_scopes(selected_keys.get(name, []), subnets)
                selected_ips.append((name, address, scopes))
    hostname = str(selected.get("hostname") or "").rstrip(".").casefold()
    kickstart = _kickstart_publish_target(selected, config)
    conflicts = []
    for other in hosts:
        if other["id"] == selected["id"] or other.get("enabled", True) is False or other.get("provisioning_state") in ("disabled", "retired"):
            continue
        owner = f'{other.get("hostname") or other["id"]} ({other["id"]})'
        if hostname and hostname == str(other.get("hostname") or "").rstrip(".").casefold():
            conflicts.append(f"Hostname {hostname} is used by {owner}.")
        if kickstart and kickstart == _kickstart_publish_target(other, config):
            conflicts.append(f"Kickstart destination {kickstart} is used by {owner}.")
        interfaces = other.get("interfaces")
        keys_by_nic = _interface_network_keys(other)
        other_ips = []
        legacy_ip = _interface_value(other, "ipv4_address")
        if legacy_ip:
            other_ips.append((legacy_ip, frozenset()))
        if isinstance(interfaces, dict):
            mac = _interface_value(nic, "mac_address")
            for name in interfaces:
                interface = _host_interface(other, name)
                if mac and _interface_value(interface, "mac_address") == mac:
                    conflicts.append(f"Provisioning MAC address {mac} is used by {owner}.")
                address = _interface_value(interface, "ipv4_address")
                if address:
                    scopes = _ipv4_address_scopes(keys_by_nic.get(name, []), subnets)
                    other_ips.append((address, scopes))
        for name, address, scopes in selected_ips:
            if any(address == value and _ipv4_scopes_conflict(scopes, other_scopes)
                   for value, other_scopes in other_ips):
                label = "Provisioning IPV4 address" if name == provisioning_interface else f"Interface {name} IPv4 address"
                conflicts.append(f"{label} {address} is used by {owner}.")
    return conflicts


def _snapshot_proposal(config, host_id, document, settings):
    try:
        selected = yaml.safe_load(settings)
        if not isinstance(selected, dict) or selected.get("id") != host_id:
            raise CatalogError("The host settings must keep the original host ID.")
        _snapshot_settings(selected)
        hosts = [selected if host["id"] == host_id else host for host in document["records"]]
        proposed = yaml.safe_dump({**document, "records": hosts}, sort_keys=False, allow_unicode=True)
    except (yaml.YAMLError, RecursionError) as error:
        raise CatalogError("The saved host settings are invalid.") from error
    proposed_catalogs, findings = _validated_catalog_snapshot(config, host_payload=proposed.encode("utf-8"))
    conflicts = _snapshot_restore_conflicts(config, selected, hosts, proposed_catalogs.get("networks", []))
    conflicts.extend(
        finding.message for finding in findings if finding.severity == "error"
        and (not finding.catalog or (finding.catalog == "hosts" and finding.record_id == host_id))
    )
    return selected, proposed_catalogs, findings, list(dict.fromkeys(conflicts))


def _snapshot_settings_with_current_networks(config, saved):
    saved_networks = saved.get("network_keys", {})
    if not saved_networks:
        return saved["settings"]
    networks = {record["id"]: record.get("key") for record in load_catalog(config.networks_file)}
    try:
        settings = yaml.safe_load(saved["settings"])
    except (yaml.YAMLError, RecursionError) as error:
        raise CatalogError("The snapshot has invalid host settings.") from error
    if not isinstance(settings, dict):
        raise CatalogError("The snapshot has invalid host settings.")
    aliases = settings.get("network_interfaces", {})
    if not isinstance(aliases, dict):
        raise CatalogError("The snapshot has invalid network mappings.")
    remapped = {}
    for key, nic in aliases.items():
        if key in saved_networks:
            current = networks.get(saved_networks[key])
            if not isinstance(current, str) or not VARIABLE_NAME_PATTERN.fullmatch(current):
                raise CatalogError(f"The snapshot references a missing managed network ({key}).")
        else:
            current = key
        if current in remapped:
            raise CatalogError("Two snapshot network mappings resolve to the same key.")
        remapped[current] = nic
    settings["network_interfaces"] = remapped
    return yaml.safe_dump(settings, sort_keys=True, allow_unicode=True)


def _snapshot_restore_plan(config, current, document, saved):
    selected, proposed_catalogs, findings, conflicts = _snapshot_proposal(
        config, current["id"], document, _snapshot_settings_with_current_networks(config, saved)
    )
    for catalog, references in saved.get("references", {}).items():
        current_records = {record["id"]: record for record in proposed_catalogs[catalog]}
        for record_id in references:
            record = current_records.get(record_id)
            if record is None:
                conflicts.append(f'The snapshot references a missing {catalog[:-1]} ({record_id}).')
            elif record.get("retired") is True:
                conflicts.append(f'The snapshot references retired {catalog[:-1]} {record.get("name") or record_id}.')
    if conflicts:
        return selected, [], conflicts
    outputs = saved["outputs"]
    plan = _snapshot_output_plan(config, selected, proposed_catalogs, findings, saved_host_outputs={
        "boot": outputs["UEFI boot"].encode("utf-8"),
        "kickstart": outputs["Kickstart"].encode("utf-8"),
    })
    return selected, plan, []



def _snapshot_restore_state(config, host_id, saved):
    if not os.path.isabs(config.hosts_file):
        raise CatalogError("HOSTS_FILE must be absolute.")
    metadata, payload = _managed_file_snapshot(config.hosts_file, "host catalog", create=True)
    if metadata is None:
        raise CatalogError("The host catalog is unavailable.")
    document = _parse_catalog_document(payload)
    current = next((host for host in document["records"] if host["id"] == host_id), None)
    if current is None:
        raise CatalogError("The host is no longer in the catalog.")
    selected, plan, conflicts = _snapshot_restore_plan(config, current, document, saved)
    if not conflicts:
        document["records"] = [selected if host["id"] == host_id else host for host in document["records"]]
        content = payload if current == selected else yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
        baseline = _managed_file_state(metadata, payload)
        status = "Current" if content == payload else "Needs update"
        plan.append(SnapshotOutput("hosts", "Host catalog", config.hosts_file, True, status, "", content, baseline, None))
    return current, selected, plan, conflicts


def _snapshot_apply_token(secret, identity, saved, plan):
    reviewed = [[row.kind, row.target, row.locator, row.status, row.baseline,
                 _host_catalog_revision(row.content)] for row in plan]
    configuration = {key: value for key, value in saved.items() if key != "name"}
    payload = json.dumps([configuration, reviewed], sort_keys=True, ensure_ascii=False).encode("utf-8")
    return _host_edit_token(secret, identity.username, saved["host_id"],
                            _host_catalog_revision(payload), "snapshot_apply")


def _snapshot_apply_eligible(plan):
    return all(row.status == "Current" or (row.enabled and row.status in ("Needs update", "New file")) for row in plan)


def _snapshot_restore_preview(config, host_id, saved, identity, secret):
    title = "<h3>Restore preview</h3>"
    try:
        current, selected, plan, conflicts = _snapshot_restore_state(config, host_id, saved)
    except CatalogError as error:
        return title + f'<p role="alert">{html.escape(str(error))}</p>'
    except OSError:
        return title + '<p role="alert">Could not read the restore inputs.</p>'
    if conflicts:
        rows = "".join(f"<li>{html.escape(conflict)}</li>" for conflict in conflicts)
        return (
            title + '<p role="alert">Restore is blocked. Resolve these conflicts before applying.</p>'
            f"<ul>{rows}</ul>"
            "<p>If the host settings need to change, preview the revised configuration and save it as a new snapshot.</p>"
        )
    changed_fields = sorted(str(key) for key in set(current) | set(selected) if current.get(key) != selected.get(key))
    settings = (
        f'<p>Host settings that would change: {html.escape(", ".join(changed_fields))}.</p>'
        if changed_fields else "<p>The host settings already match this snapshot.</p>"
    )
    rows = []
    details = []
    for row in plan:
        target = f'<code>{html.escape(row.target or "Unavailable")}</code>'
        explanation = row.explanation
        if row.status in ("Needs update", "New file") and not row.enabled:
            explanation = "Publishing is disabled for this output."
        changes = f"<br><small>{html.escape(explanation)}</small>" if explanation else ""
        if row.kind == "boot" and row.locator:
            target += f"<br>TFTP client path <code>{html.escape(row.locator)}</code>"
        rows.append(
            f'<tr><th scope="row">{row.label}</th><td>{target}</td><td>{row.status}{changes}</td></tr>'
        )
        if row.content is not None and row.kind in ("dhcp", "inventory"):
            text = html.escape(row.content.decode("utf-8"))
            details.append(f"<details><summary>Proposed {row.label}</summary><pre>{text}</pre></details>")
    paths = []
    for label, target_for in (("UEFI boot", _boot_publish_target), ("Kickstart", _kickstart_publish_target)):
        old, new = target_for(current, config), target_for(selected, config)
        if old and new and old != new:
            paths.append(f"<li>{label} destination changes from <code>{html.escape(old)}</code> to <code>{html.escape(new)}</code>.</li>")
    path_notice = (f'<ul>{"".join(paths)}</ul><p>Files at the previous destinations are left in place.</p>' if paths else "")
    confirmation = ""
    if _snapshot_apply_eligible(plan):
        if all(row.status == "Current" for row in plan):
            confirmation = (
                "<p>The host and all outputs already match this snapshot. "
                "Operations checks what ProvManager would publish from current settings and templates.</p>"
            )
        elif "hosts_write" in identity.capabilities and len(secret) >= 32:
            try:
                pending = _snapshot_pending(_snapshot_root(config))
            except (OSError, CatalogError):
                confirmation = '<p role="alert">Snapshot recovery status is unavailable.</p>'
            else:
                if pending:
                    confirmation = _snapshot_recovery_notice(pending)
                else:
                    query = html.escape(urlencode({"action": "snapshot_apply", "id": host_id, "snapshot": saved["revision"]}))
                    token = _snapshot_apply_token(secret, identity, saved, plan)
                    confirmation = (
                        f'<form method="post" action="?{query}"><input type="hidden" name="csrf" value="{token}">'
                        '<p><button type="submit">Apply snapshot</button></p></form>'
                    )
    return (
        title + settings + path_notice
        + '<p>DHCP and Ansible outputs use the saved host settings and the current settings for all other hosts.</p>'
        + '<table><thead><tr><th scope="col">Output</th><th scope="col">Destination</th><th scope="col">Status</th>'
        + f'</tr></thead><tbody>{"".join(rows)}</tbody></table>{"".join(details)}' + confirmation
    )


def _snapshot_clone_cancel(host_id, source):
    query = html.escape(urlencode({"action": "host_view", "id": host_id, "snapshot": source}))
    return f'<a href="?{query}#configuration-snapshots">Cancel</a>'


def _snapshot_draft_form(host_id, source, token, settings, name="", description=""):
    action = html.escape(urlencode({"action": "snapshot_save", "id": host_id, "source": source}))
    return (
        f'<form method="post" action="?{action}"><input type="hidden" name="csrf" value="{token}">'
        '<label for="draft-name">New snapshot name (required)</label>'
        f'<input id="draft-name" name="name" maxlength="120" required value="{html.escape(name)}">'
        '<label for="draft-description">Description</label>'
        f'<textarea id="draft-description" name="description" maxlength="2000">{html.escape(description)}</textarea>'
        '<label for="draft-settings">Host settings (YAML)</label>'
        f'<textarea id="draft-settings" name="settings" rows="24" cols="80" required>{html.escape(settings)}</textarea>'
        '<p><button name="intent" value="preview" type="submit">Preview cloned configuration</button>'
        f' {_snapshot_clone_cancel(host_id, source)}</p></form>'
    )


def _snapshot_draft_token(secret, identity, host_id, source):
    return _host_edit_token(secret, identity.username, host_id, source, "snapshot_revise")


def _snapshot_draft_preview(identity, secret, host, source, settings, name, description, outputs, errors):
    host_id = host["id"]
    draft = _snapshot_draft_form(
        host_id, source, _snapshot_draft_token(secret, identity, host_id, source), settings, name, description
    )
    if errors:
        return '<p role="alert">Resolve the findings before saving.</p>' + "".join(
            f"<p>{html.escape(label)} · {html.escape(message)}</p>" for label, message in errors.items()
        ) + draft
    action = html.escape(urlencode({"action": "snapshot_save", "id": host_id, "source": source}))
    token = _snapshot_token(secret, identity, host_id, settings, outputs, source=source)
    fields = {"csrf": token, "name": name, "description": description, "settings": settings, "intent": "save"}
    hidden = "".join(f'<textarea hidden name="{key}">{html.escape(value)}</textarea>' for key, value in fields.items())
    return (
        _snapshot_preview(outputs, {})
        + f'<form method="post" action="?{action}">{hidden}<p><button type="submit">Save as new snapshot</button>'
        + f' {_snapshot_clone_cancel(host_id, source)}</p></form>'
        + f"<details><summary>Edit the draft</summary>{draft}</details>"
    )


def _host_snapshots(config, host, catalogs, findings, identity, secret, params):
    host_id = host["id"]
    base = urlencode({"action": "host_view", "id": host_id})
    content = '<h2 id="configuration-snapshots">Configuration snapshots</h2>'
    if _query_value(params, "result") == "snapshot_saved":
        content += '<p role="status">Snapshot saved.</p>'
    creating = _query_value(params, "snapshot_preview") == "1"
    if not creating:
        content += f'<p><a href="?{html.escape(base + "&snapshot_preview=1")}#configuration-snapshots">Create snapshot</a></p>'
    revision = _query_value(params, "snapshot")
    try:
        root = _snapshot_root(config)
        storage_error = ""
    except CatalogError as error:
        storage_error = str(error)
    if creating:
        cancel = f'<a href="?{html.escape(base)}">Cancel</a>'
        outputs, errors = _snapshot_candidates(config, host, catalogs, findings)
        content += _snapshot_preview(outputs, errors)
        if "generate" in identity.capabilities and not errors and len(secret) >= 32 and not storage_error:
            try:
                settings = _snapshot_settings(host)
            except CatalogError as error:
                content += f"<p>{html.escape(str(error))}</p>"
            else:
                submit = html.escape(urlencode({"action": "snapshot_save", "id": host_id}))
                token = _snapshot_token(secret, identity, host_id, settings, outputs)
                content += (
                    f'<form method="post" action="?{submit}"><input type="hidden" name="csrf" value="{token}">'
                    '<label for="snapshot-name">Snapshot name (required)</label>'
                    '<input id="snapshot-name" name="name" maxlength="120" required>'
                    '<label for="snapshot-description">Description</label>'
                    '<textarea id="snapshot-description" name="description" maxlength="2000"></textarea>'
                    f'<p><button type="submit">Save snapshot</button> {cancel}</p></form>'

                )
                cancel = ""
        if cancel:
            content += f"<p>{cancel}</p>"
    if storage_error:
        return content + f"<p>{html.escape(storage_error)}</p>"
    prefix = _snapshot_prefix(host_id)
    if revision:
        try:
            if not re.fullmatch(r"[0-9a-f]{32}", revision):
                raise CatalogError("Choose a valid snapshot ID.")
            saved = _snapshot_read(os.path.join(root, prefix + revision + ".json"), host_id, revision)
        except (CatalogError, OSError) as error:
            message = str(error) if isinstance(error, CatalogError) else "The snapshot is unavailable."
            content += f'<p role="alert">{html.escape(message)}</p>'
        else:
            result = _query_value(params, "result")
            if result == "snapshot_renamed":
                content += '<p role="status">Snapshot renamed.</p>'
            elif result == "snapshot_applied":
                content += '<p role="status">Snapshot applied. Reload DHCP manually if reservations changed.</p>'
            content += f'<h3>{html.escape(saved["name"])}</h3>'
            content += f'<p>{html.escape(saved["description"])}</p>' if saved["description"] else ""
            content += '<details><summary>Saved host settings</summary>'
            content += f'<pre>{html.escape(saved["settings"])}</pre></details>'
            content += _snapshot_preview(saved["outputs"], {})
            if "apply" in identity.capabilities:
                if _query_value(params, "snapshot_restore") == "1":
                    content += _snapshot_restore_preview(config, host_id, saved, identity, secret)
                else:
                    query = html.escape(base + "&snapshot=" + revision + "&snapshot_restore=1")
                    content += f'<p><a href="?{query}#configuration-snapshots">Preview restore</a></p>'
            if {"generate", "hosts_write"}.issubset(identity.capabilities) and len(secret) >= 32:
                rename = html.escape(urlencode({"action": "snapshot_rename", "id": host_id, "snapshot": revision}))
                content += f'<p><a href="?{rename}">Rename snapshot</a></p>'
                if _query_value(params, "snapshot_revise") == "1":
                    token = _snapshot_draft_token(secret, identity, host_id, revision)
                    try:
                        draft_settings = _snapshot_settings_with_current_networks(config, saved)
                    except CatalogError as error:
                        content += f"<p>{html.escape(str(error))}</p>"
                        draft_settings = saved["settings"]
                    content += '<h3>Clone snapshot</h3>' + _snapshot_draft_form(host_id, revision, token, draft_settings)
                else:
                    query = html.escape(base + "&snapshot=" + revision + "&snapshot_revise=1")
                    content += f'<p><a href="?{query}#configuration-snapshots">Clone snapshot</a></p>'
            if isinstance(parent := saved.get("source"), str) and re.fullmatch(r"[0-9a-f]{32}", parent):
                query = html.escape(base + "&snapshot=" + parent)
                content += f'<p><a href="?{query}#configuration-snapshots">Source snapshot</a></p>'
    history = []
    unreadable = False
    try:
        with os.scandir(root) as entries:
            for entry in entries:
                match = re.fullmatch(re.escape(prefix) + r"([0-9a-f]{32})\.json", entry.name)
                if match:
                    try:
                        saved = _snapshot_read(entry.path, host_id, match[1])
                        history.append({key: saved[key] for key in ("revision", "name", "created_at", "actor")})
                    except (CatalogError, OSError):
                        unreadable = True
    except FileNotFoundError:
        pass
    except OSError:
        unreadable = True
    content += "<h3>Snapshot history</h3>"
    if unreadable:
        content += "<p>Some snapshots could not be read.</p>"
    if not history:
        return content + "<p>No saved snapshots.</p>"
    rows = []
    for saved in sorted(history, key=lambda item: (item["created_at"], item["revision"]), reverse=True):
        query = html.escape(base + "&snapshot=" + saved["revision"])
        rows.append(
            f'<tr><th scope="row"><a href="?{query}#configuration-snapshots">{html.escape(saved["name"])}</a></th>'
            f'<td>{html.escape(saved["created_at"])}</td><td>{html.escape(saved["actor"])}</td></tr>'
        )
    return (content + '<table><thead><tr><th scope="col">Name</th><th scope="col">Saved (UTC)</th>'
            f'<th scope="col">Saved by</th></tr></thead><tbody>{"".join(rows)}</tbody></table>')


def _rename_snapshot(config, host_id, revision, environ, body, identity):
    action = "snapshot_rename"

    def page(content, status="200 OK"):
        return _html_response("Rename snapshot", content, status, public=False, identity=identity, config=config)

    if not {"hosts_read", "hosts_write", "catalogs_read", "preview"}.issubset(identity.capabilities):
        return page("<p>Host write and catalog preview access are required.</p>", "403 Forbidden")
    method = environ.get("REQUEST_METHOD", "GET")
    if method not in ("GET", "POST"):
        response = page("<p>This action requires GET or POST.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", "GET, POST"),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Renaming requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if not host_id or not re.fullmatch(r"[0-9a-f]{32}", revision):
        return page("<p>Select a valid snapshot.</p>", "400 Bad Request")
    if len(body) > HOST_FORM_LIMIT:
        return page("<p>The rename form is too large.</p>", "413 Payload Too Large")
    if method == "POST":
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded rename form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=2)
            if set(fields) != {"csrf", "name"} or any(len(items) != 1 for items in fields.values()):
                raise ValueError
            token, name = fields["csrf"][0], fields["name"][0].strip()
            if not name or len(name) > 120 or not name.isprintable() or not re.fullmatch(r"[0-9a-f]{64}", token):
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>Enter a valid snapshot name.</p>", "400 Bad Request")

    query = {"id": host_id, "snapshot": revision}
    detail = "?" + urlencode({"action": "host_view", **query}) + "#configuration-snapshots"
    submit = "?" + urlencode({"action": action, **query})
    try:
        root = _snapshot_root(config)
        path = os.path.join(root, _snapshot_prefix(host_id) + revision + ".json")
        with ExitStack() as stack:
            if method == "POST":
                stack.enter_context(_managed_file_lock(config.lock_dir, "snapshots.lock", "Configuration snapshots"))
            metadata, payload = _managed_file_snapshot(path, "snapshot", create=True, max_bytes=SNAPSHOT_LIMIT)
            if metadata is None:
                return page("<p>The snapshot was not found.</p>", "404 Not Found")
            saved = _snapshot_decode(payload, host_id, revision)
            expected = _host_edit_token(secret, identity.username, revision, _host_catalog_revision(payload), action)
            if method == "GET":
                return page(
                    f'<form method="post" action="{html.escape(submit)}">'
                    f'<input type="hidden" name="csrf" value="{expected}">'
                    '<label for="snapshot-name">Snapshot name</label>'
                    f'<input id="snapshot-name" name="name" value="{html.escape(saved["name"])}" maxlength="120" required autofocus>'
                    f'<p><button type="submit">Rename snapshot</button> <a href="{html.escape(detail)}">Cancel</a></p></form>'
                )
            if not hmac.compare_digest(token, expected):
                raise HostCatalogConflict("The snapshot rename could not be verified. Open Rename snapshot again.")
            if saved["name"] != name:
                updated = json.dumps({**saved, "name": name}, ensure_ascii=False).encode("utf-8")
                if len(updated) > SNAPSHOT_LIMIT:
                    raise CatalogError("The snapshot exceeds the storage size limit.")
                event_id = str(uuid.uuid4())
                with _open_host_audit(config) as audit:
                    _host_edit_audit(audit, identity, event_id, host_id, "prepared", action)
                    _install_managed_file(path, "snapshot", metadata, updated, stat.S_IMODE(metadata.st_mode))
                    _host_edit_audit(audit, identity, event_id, host_id, "saved", action)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))}</p><p><a href="{html.escape(submit)}">Reload rename form</a></p>', "409 Conflict")
    except CatalogError as error:
        return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")
    except OSError:
        return page("<p>The rename could not be confirmed. Check snapshot history and the audit log before retrying.</p>",
                    "500 Internal Server Error")
    location = "?" + urlencode({"action": "host_view", **query, "result": "snapshot_renamed"}) + "#configuration-snapshots"
    return Response("303 See Other", (("Location", location), ("Cache-Control", "no-store")), b"")


def _write_snapshot(root, audit, identity, host, catalogs, name, description, settings, outputs, source=None):
    revision = uuid.uuid4().hex
    host_id = host["id"]
    event_id = str(uuid.uuid4())
    data = {"format": 1, "revision": revision, "host_id": host_id, "name": name, "description": description,
            "created_at": datetime.now(timezone.utc).isoformat(), "actor": identity.username,
            "audit_event_id": event_id, "settings": settings, "outputs": outputs,
            "references": _host_catalog_references(host, catalogs["templates"])}
    aliases = host.get("network_interfaces", {})
    if isinstance(aliases, dict):
        network_keys = {item["key"]: item["id"] for item in catalogs.get("networks", [])
                        if isinstance(item.get("key"), str) and item["key"] in aliases}
        if network_keys:
            data["network_keys"] = network_keys
    clone = None
    if source:
        data["source"] = source["revision"]
        clone = _audit_clone(source["revision"], source["name"], revision, name)
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    if len(payload) > SNAPSHOT_LIMIT:
        raise CatalogError("The snapshot exceeds the storage size limit.")
    path = os.path.join(root, _snapshot_prefix(host_id) + revision + ".json")
    action = "snapshot_clone" if clone else "snapshot_save"
    _host_edit_audit(audit, identity, event_id, host_id, "prepared", action, capability="generate", clone=clone)
    _install_managed_file(path, "snapshot", None, payload, 0o600)
    _host_edit_audit(audit, identity, event_id, host_id, "saved", action, capability="generate", clone=clone)


def _snapshot_for_host_edit(config, host, catalogs, findings):
    if not host:
        raise CatalogError("The current host settings could not be read.")
    root = _snapshot_root(config)
    settings = _snapshot_settings(host)
    outputs, errors = _snapshot_candidates(config, host, catalogs, findings)
    if errors:
        raise CatalogError("The original configuration is not ready to snapshot. " + " ".join(errors.values()))
    return root, settings, outputs


def _save_snapshot(config, host_id, source, environ, body, identity):
    def page(message, status):
        return _html_response("Save snapshot", f"<p>{html.escape(message)}</p>", status,
                              public=False, identity=identity, config=config)

    if not {"hosts_read", "catalogs_read", "preview"}.issubset(identity.capabilities):
        return page("Host and catalog preview access is required.", "403 Forbidden")
    if source and "hosts_write" not in identity.capabilities:
        return page("Host write access is required to revise a snapshot.", "403 Forbidden")
    if environ.get("REQUEST_METHOD", "GET") != "POST":
        response = page("This action requires POST.", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", "POST"),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("Saving requires a configured CSRF secret.", "503 Service Unavailable")
    if len(body) > HOST_FORM_LIMIT:
        return page("The snapshot form is too large.", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page("Submit the URL-encoded snapshot form.", "415 Unsupported Media Type")
    try:
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=5)
        expected = {"csrf", "name", "description"}
        if source:
            expected |= {"settings", "intent"}
        if set(fields) != expected or any(len(values) != 1 for values in fields.values()):
            raise ValueError
        token, name, description = (fields[key][0].strip() for key in ("csrf", "name", "description"))
        if (not re.fullmatch(r"[0-9a-f]{64}", token) or not name or len(name) > 120 or not name.isprintable()
            or len(description) > 2000 or any(not char.isprintable() and char not in "\r\n\t" for char in description)):
            raise ValueError
    except (ValueError, UnicodeError):
        return page("The snapshot form is invalid.", "400 Bad Request")
    source_snapshot = None
    try:
        root = _snapshot_root(config)
        if source:
            if not re.fullmatch(r"[0-9a-f]{32}", source) or fields["intent"][0] not in ("preview", "save"):
                return page("The snapshot draft form is invalid.", "400 Bad Request")
            preview = fields["intent"][0] == "preview"
            if preview and not hmac.compare_digest(token, _snapshot_draft_token(secret, identity, host_id, source)):
                return page("The snapshot draft could not be verified.", "403 Forbidden")
            try:
                source_snapshot = _snapshot_read(os.path.join(root, _snapshot_prefix(host_id) + source + ".json"), host_id, source)
            except FileNotFoundError:
                return page("The source snapshot was not found.", "404 Not Found")
            document = _parse_catalog_document(_read_managed_output(config.hosts_file, "host catalog"))
            if not any(record["id"] == host_id for record in document["records"]):
                return page("The host was not found.", "404 Not Found")
            settings = fields["settings"][0]
            try:
                host, catalogs, findings, conflicts = _snapshot_proposal(config, host_id, document, settings)
                settings = _snapshot_settings(host)
            except CatalogError as error:
                if not preview:
                    raise
                content = f'<p role="alert">{html.escape(str(error))}</p>' + _snapshot_draft_form(
                    host_id, source, token, settings, name, description
                )
                return _html_response("Clone snapshot", content, "400 Bad Request", public=False, identity=identity, config=config)
            if conflicts:
                outputs = {}
                errors = {f"Finding {number}": message for number, message in enumerate(conflicts, 1)}
            else:
                outputs, errors = _snapshot_candidates(config, host, catalogs, findings)
            if preview:
                content = _snapshot_draft_preview(identity, secret, host, source, settings, name, description, outputs, errors)
                return _html_response("Clone snapshot", content, public=False, identity=identity, config=config)
        else:
            catalogs, findings = _validated_catalog_snapshot(config)
            host = next((record for record in catalogs["hosts"] if record["id"] == host_id), None)
            if host is None:
                return page("The host was not found.", "404 Not Found")
            outputs, errors = _snapshot_candidates(config, host, catalogs, findings)
            settings = _snapshot_settings(host)
        if errors or not hmac.compare_digest(token, _snapshot_token(secret, identity, host_id, settings, outputs, source=source)):
            return page("The configuration could not be verified. Preview it again before saving.", "409 Conflict")
        with _managed_file_lock(config.lock_dir, "snapshots.lock", "Configuration snapshots"):
            with _open_host_audit(config) as audit:
                _write_snapshot(root, audit, identity, host, catalogs, name, description, settings, outputs, source_snapshot)
    except HostCatalogConflict as error:
        return page(str(error), "409 Conflict")
    except CatalogError as error:
        return page(str(error), "400 Bad Request")
    except OSError:
        return page("Snapshot save could not be confirmed. Check the generated-output directory and audit log.", "500 Internal Server Error")
    query = urlencode({"action": "host_view", "id": host_id, "result": "snapshot_saved"})
    return Response("303 See Other", (("Location", f"?{query}#configuration-snapshots"), ("Cache-Control", "no-store")), b"")


def _managed_file_state(metadata, content):
    if metadata is None:
        return None
    return {"sha256": _host_catalog_revision(content), "mode": stat.S_IMODE(metadata.st_mode),
            "uid": metadata.st_uid, "gid": metadata.st_gid}


def _rollback_snapshot(attempted):
    failed = []
    for row, original, previous, mode in reversed(attempted):
        try:
            metadata, current = _managed_file_snapshot(row.target, row.label, create=True)
            if _managed_file_state(metadata, current) == row.baseline:
                continue
            if (
                metadata is None or current != row.content or stat.S_IMODE(metadata.st_mode) != mode
                or (original is not None and (metadata.st_uid, metadata.st_gid) != (original.st_uid, original.st_gid))
            ):
                raise HostCatalogConflict("The destination changed during snapshot restore.")
            if original is None:
                latest = os.stat(row.target, follow_symlinks=False)
                if (latest.st_dev, latest.st_ino, latest.st_ctime_ns) != (
                    metadata.st_dev, metadata.st_ino, metadata.st_ctime_ns
                ):
                    raise HostCatalogConflict("The destination changed during rollback.")
                os.unlink(row.target)
                directory = os.open(os.path.dirname(row.target), os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            else:
                _install_managed_file(row.target, row.label, metadata, previous, stat.S_IMODE(original.st_mode))
        except (OSError, CatalogError, HostCatalogConflict):
            failed.append(row.target)
    return failed


def _snapshot_pending(root):
    try:
        payload = _read_managed_output(os.path.join(root, SNAPSHOT_PENDING), "snapshot recovery record", 65537)
    except FileNotFoundError:
        return None
    try:
        record = json.loads(payload)
        if (
            len(payload) > 65536 or not isinstance(record, dict)
            or not isinstance(record.get("host_id"), str) or not record["host_id"].isprintable()
            or not isinstance(record.get("snapshot"), str) or not re.fullmatch(r"[0-9a-f]{32}", record["snapshot"])
            or not isinstance(record.get("files"), list) or not 1 <= len(record["files"]) <= 5
        ):
            raise ValueError
        for item in record["files"]:
            if (
                not isinstance(item, dict)
                or any(not isinstance(item.get(key), str) or not item[key].isprintable()
                       for key in ("target", "proposed_sha256"))
                or item.get("backup") is not None and (
                    not isinstance(item["backup"], str) or not item["backup"].isprintable()
                )
            ):
                raise ValueError
        return record
    except (ValueError, RecursionError) as error:
        raise CatalogError("The snapshot recovery record is invalid. Inspect the generated-output directory before retrying.") from error


def _snapshot_recovery_notice(record):
    rows = []
    for item in record["files"]:
        backup = f'<code>{html.escape(item["backup"])}</code>' if item.get("backup") else "Destination did not exist"
        target = html.escape(item["target"])
        rows.append(f"<li><code>{target}</code> · {backup}</li>")
    return (
        '<p role="alert">This Apply is in progress or was interrupted. Verify the live files and backups before retrying.</p>'
        '<h2>Recovery files</h2><ul>' + "".join(rows) + '</ul>'
        '<p><a href="?action=operations">Operations</a></p>'
    )


def _clear_snapshot_recovery(path):
    os.unlink(path)
    directory = os.open(os.path.dirname(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


SNAPSHOT_PENDING = "snapshot-restore-pending.json"
SNAPSHOT_LATEST = "snapshot-restore-activity.json"


def _snapshot_activity(root):
    try:
        payload = _read_managed_output(os.path.join(root, SNAPSHOT_LATEST), "snapshot activity", 32769)
    except FileNotFoundError:
        return []
    try:
        records = json.loads(payload)
        if len(payload) > 32768 or not isinstance(records, list) or len(records) > 5:
            raise ValueError
        for item in records:
            if (not isinstance(item, dict) or not all(isinstance(item.get(key), str) for key in
                ("host_id", "snapshot", "name", "actor", "timestamp")) or not _is_utc_timestamp(item["timestamp"])):
                raise ValueError
        return records
    except (ValueError, RecursionError) as error:
        raise CatalogError("The snapshot activity record is invalid.") from error


def _apply_snapshot(config, host_id, revision, environ, body, identity):
    action = "snapshot_apply"

    def page(content, status):
        return _html_response("Apply snapshot", content, status, public=False, identity=identity, config=config)

    if not {"hosts_read", "hosts_write", "catalogs_read", "preview"}.issubset(identity.capabilities):
        return page("<p>Host write and catalog preview access are required.</p>", "403 Forbidden")
    if environ.get("REQUEST_METHOD", "GET") != "POST":
        response = page("<p>This action requires POST.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", "POST"),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Applying requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if len(body) > HOST_FORM_LIMIT:
        return page("<p>The confirmation form is too large.</p>", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page("<p>Submit the URL-encoded Apply form.</p>", "415 Unsupported Media Type")
    if not host_id or not re.fullmatch(r"[0-9a-f]{32}", revision):
        return page("<p>Select a valid snapshot.</p>", "400 Bad Request")
    try:
        fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=1)
        if set(fields) != {"csrf"} or not re.fullmatch(r"[0-9a-f]{64}", fields["csrf"][0]):
            raise ValueError
        token = fields["csrf"][0]
    except (ValueError, UnicodeError):
        return page("<p>The Apply form is invalid.</p>", "400 Bad Request")
    query = {"action": "host_view", "id": host_id, "snapshot": revision}
    review = html.escape(urlencode({**query, "snapshot_restore": "1"}))
    step = "Lock restore destinations"
    try:
        root = _snapshot_root(config)
        pending_path = os.path.join(root, SNAPSHOT_PENDING)
        latest_path = os.path.join(root, SNAPSHOT_LATEST)
        with ExitStack() as stack:
            for lock in ("hosts.yaml.lock", "dhcp-reservations.lock", "host-publications.lock", "inventory-publication.lock"):
                stack.enter_context(_managed_file_lock(config.lock_dir, lock, "Snapshot restore"))
            if os.path.lexists(os.path.join(config.lock_dir, TEMPLATE_REPUBLISH_PENDING)):
                raise HostCatalogConflict("Resolve the interrupted template republish before applying a snapshot.")
            pending = _snapshot_pending(root)
            if pending:
                return page(_snapshot_recovery_notice(pending), "409 Conflict")
            step = "Read the snapshot and recheck the restore plan"
            try:
                saved = _snapshot_read(os.path.join(root, _snapshot_prefix(host_id) + revision + ".json"), host_id, revision)
            except FileNotFoundError:
                return page("<p>The snapshot was not found.</p>", "404 Not Found")
            _, selected, plan, conflicts = _snapshot_restore_state(config, host_id, saved)
            if (conflicts or not _snapshot_apply_eligible(plan)
                or not hmac.compare_digest(token, _snapshot_apply_token(secret, identity, saved, plan))):
                raise HostCatalogConflict("The restore could not be verified. Preview it again to check current settings and destinations.")
            references = saved.get("references")
            if references is None:
                references = _host_catalog_references(selected, load_catalog(config.templates_file))
            recent = _snapshot_activity(root)
            latest, _ = _managed_file_snapshot(latest_path, "snapshot activity", create=True, max_bytes=32768)
            changes = []
            for row in plan:
                if row.status == "Current":
                    continue
                original, previous = _managed_file_snapshot(row.target, row.label, create=True)
                if _managed_file_state(original, previous) != row.baseline:
                    raise HostCatalogConflict("A restore destination changed. Preview the restore again.")
                mode = stat.S_IMODE(original.st_mode) if original is not None else 0o640
                changes.append((row, original, previous, mode | (stat.S_IROTH if row.kind == "boot" else 0)))
            if not changes:
                raise HostCatalogConflict("The host and all outputs already match this snapshot.")
            for row, _, _, _ in changes:
                if row.kind == "dhcp":
                    step = "Validate the proposed DHCP configuration"
                    _validate_dhcp_candidate(config, row.content)
            step = "Back up restore destinations and record recovery information"
            for row, _, previous, _ in changes:
                if previous is not None:
                    _check_backup_capacity(config, row.kind, row.target)
            event_id = str(uuid.uuid4())
            with _open_host_audit(config) as audit:
                recovery_files = []
                for row, _, previous, mode in changes:
                    backup = None if previous is None else _backup_published_file(
                        config, row.kind, row.target, previous, row.content, host_id, identity.username
                    )
                    recovery_files.append({"target": row.target, "backup": backup, "previous": row.baseline,
                                           "proposed_sha256": _host_catalog_revision(row.content), "proposed_mode": mode})
                _host_edit_audit(audit, identity, event_id, host_id, "prepared", action)
                record = {"host_id": host_id, "snapshot": revision, "actor": identity.username,
                          "audit_event_id": event_id, "started_at": datetime.now(timezone.utc).isoformat(),
                          "files": recovery_files}
                _install_managed_file(pending_path, "snapshot recovery record", None, json.dumps(record).encode(), 0o600)
                attempted = []
                try:
                    for row, original, previous, mode in changes:
                        step = f"Install {row.label}"
                        attempted.append((row, original, previous, mode))
                        _install_managed_file(row.target, row.label, original, row.content, mode)
                except (OSError, CatalogError, HostCatalogConflict) as error:
                    failed = _rollback_snapshot(attempted)
                    _host_edit_audit(audit, identity, event_id, host_id, "rollback_incomplete" if failed else "rolled_back", action)
                    if failed:
                        return page("<p>Rollback incomplete. Check the recovery files.</p>" + _snapshot_recovery_notice(record), "500 Internal Server Error")
                    _clear_snapshot_recovery(pending_path)
                    detail = _file_error_detail(config, step, error) if isinstance(error, OSError) else ""
                    return page("<p>Restore failed. All attempted file changes were rolled back.</p>" + detail, "500 Internal Server Error")
                step = "Record the completed snapshot restore"
                for row in plan:
                    if row.kind in ("boot", "kickstart"):
                        _record_publication(config, row.kind, host_id, identity.username, row.target, row.locator, row.content, references)
                result = {"host_id": host_id, "snapshot": revision, "actor": identity.username, "name": saved["name"],
                          "timestamp": datetime.now(timezone.utc).isoformat(), "audit_event_id": event_id}
                history = json.dumps([result, *recent[:4]], ensure_ascii=False).encode("utf-8")
                _install_managed_file(latest_path, "snapshot activity", latest, history, 0o600)
                _host_edit_audit(audit, identity, event_id, host_id, "saved", action)
                _clear_snapshot_recovery(pending_path)
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))}</p><p><a href="?{review}">Preview restore</a></p>', "409 Conflict")
    except CatalogError as error:
        detail = f'<p role="alert">{html.escape(str(error))}</p>'
        if isinstance(error, DhcpValidationRejected):
            detail += f'<pre>{html.escape(error.diagnostics)}</pre><pre>{html.escape(error.reproduce_command)}</pre>'
        return page(detail, "400 Bad Request")
    except OSError as error:
        return page("<p>Restore could not be confirmed. Check Operations, the live files, and the audit log.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    query["result"] = "snapshot_applied"
    return Response("303 See Other", (("Location", f"?{urlencode(query)}#configuration-snapshots"),
                                     ("Cache-Control", "no-store")), b"")


def _publish_inventory(action, environ, body, config, identity):
    title = "Review Ansible inventory"

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    if not {"hosts_read", "catalogs_read"}.issubset(identity.capabilities):
        return page("<p>Host and catalog read access are required.</p>", "403 Forbidden")
    method = "GET" if action == "inventory_publish" else "POST"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Publishing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    target = config.inventory_output_file
    review_url, submit, back = _shared_review_navigation(environ, "inventory_publish", "inventory_publish_submit")
    review = f'<p><a href="{review_url}">Review Ansible inventory</a>.</p>'
    cancel = f'<a href="{back}">Cancel</a>'

    def token_for(revision, content):
        resolved_revision = _publication_revision(target, None, content)
        return _host_edit_token(secret, identity.username, target, f"{revision}:{resolved_revision}", "inventory_publish_submit")

    step = "Read the inventory target"
    try:
        if method == "GET":
            content = _inventory_candidate(config, *_validated_catalog_snapshot(config))
            _, previous = _managed_file_snapshot(target, "Ansible inventory target", create=True)
            revision = _host_catalog_revision(previous) if previous is not None else "missing"
            confirmation = (
                f'<p>The published inventory already matches this output.</p><p>{cancel}</p>' if previous == content else
                f'<form method="post" action="{submit}">'
                f'<input type="hidden" name="revision" value="{revision}">'
                f'<input type="hidden" name="csrf" value="{token_for(revision, content)}">'
                f'<button type="submit">Apply Ansible inventory</button> {cancel}</form>'
            )
            return page(
                f'<p>Publish the complete inventory to <code>{html.escape(target)}</code>.</p>'
                f'<h2>Proposed inventory</h2><pre>{html.escape(content.decode("utf-8"))}</pre>{confirmation}'
            )
        if len(body) > HOST_FORM_LIMIT:
            return page("<p>The confirmation form is too large.</p>", "413 Payload Too Large")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded confirmation form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=2)
            if set(fields) != {"csrf", "revision"} or any(len(values) != 1 for values in fields.values()):
                raise ValueError
            token, revision = fields["csrf"][0], fields["revision"][0]
            if not re.fullmatch(r"[0-9a-f]{64}", token) or not re.fullmatch(r"missing|[0-9a-f]{64}", revision):
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>The confirmation form is invalid.</p>", "400 Bad Request")
        event_id = str(uuid.uuid4())
        step = "Open the audit log"
        with _open_host_audit(config) as audit:
            def prepare(previous):
                nonlocal step
                step = "Recheck the proposed inventory"
                content = _inventory_candidate(config, *_validated_catalog_snapshot(config))
                if not hmac.compare_digest(token, token_for(revision, content)):
                    raise HostCatalogConflict("The confirmation is stale or invalid.")
                if previous == content:
                    return content
                if previous is not None:
                    step = "Back up the current inventory"
                    _backup_published_file(config, "inventory", target, previous, content, None, identity.username)
                step = "Write the audit record"
                _host_edit_audit(audit, identity, event_id, target, "prepared", action)
                step = "Write the inventory"
                return content

            # Check the configured path before opening it and recheck inside the lock.
            _inventory_candidate(config, *_validated_catalog_snapshot(config))
            step = "Lock and read the inventory target"
            saved = _replace_managed_file(target, config.lock_dir, "inventory-publication.lock", revision,
                                          prepare, "Ansible inventory target", create=True)
            if saved != revision:
                step = "Record the completed publish"
                _host_edit_audit(audit, identity, event_id, target, "saved", action)
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))}</p>' + review, "409 Conflict")
    except CatalogError as error:
        return page(f'<p role="alert">{html.escape(str(error))}</p>', "400 Bad Request")
    except OSError as error:
        return page("<p>Inventory publishing could not be confirmed. Check the target, backup, and audit log.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    return Response("303 See Other", (("Location", "?action=preview&result=inventory_published"), ("Cache-Control", "no-store")), b"")


def _host_catalog_references(host, templates):
    selected = {host[field] for field in HOST_TEMPLATE_TYPES if isinstance(host.get(field), str) and host[field]}
    sources = [host, *(template for template in templates if template["id"] in selected)]
    return {
        "templates": sorted(selected),
        "installers": sorted({item["installer_id"] for item in sources if isinstance(item.get("installer_id"), str)}),
        "roles": sorted({role_id for item in sources if isinstance(item.get("role_ids"), list)
                         for role_id in item["role_ids"] if isinstance(role_id, str)}),
    }


def _valid_catalog_references(value):
    return isinstance(value, dict) and set(value) == {"installers", "roles", "templates"} and all(
        isinstance(ids, list) and all(isinstance(item, str) for item in ids) for ids in value.values()
    )


def _publication_path(config, kind, host_id):
    identifier = _host_catalog_revision(host_id.encode("utf-8"))
    return os.path.join(config.lock_dir, f"published-{kind}-{identifier}.json")


def _read_publication(config, kind, host_id):
    _, payload = _managed_file_snapshot(
        _publication_path(config, kind, host_id), "publication record", create=True, max_bytes=16384
    )
    if payload is None:
        return None
    try:
        record = json.loads(payload)
        if (
            not isinstance(record, dict) or record.get("host_id") != host_id or record.get("kind") != kind
            or any(not isinstance(record.get(field), str) for field in ("target", "revision", "published_at"))
            or ("references" in record and not _valid_catalog_references(record["references"]))
        ):
            raise ValueError
        return record
    except (ValueError, UnicodeError) as error:
        raise CatalogError("The publication record is invalid.") from error


def _publication_revision(target, locator, content):
    return _host_catalog_revision(
        json.dumps([target, locator, _host_catalog_revision(content)]).encode("utf-8")
    )


def _publication_payload(kind, host_id, actor, target, locator, content, references):
    record = {
        "host_id": host_id, "kind": kind, "actor": actor, "target": target,
        "revision": _publication_revision(target, locator, content), "references": references,
        "sha256": _host_catalog_revision(content), "published_at": datetime.now(timezone.utc).isoformat(),
    }
    return json.dumps(record).encode("utf-8")


def _record_publication(config, kind, host_id, actor, target, locator, content, references):
    payload = _publication_payload(kind, host_id, actor, target, locator, content, references)
    descriptor, temporary = tempfile.mkstemp(prefix=".publication-", dir=config.lock_dir)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, _publication_path(config, kind, host_id))
        temporary = None
        directory = os.open(config.lock_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if temporary is not None:
            os.unlink(temporary)


def _host_publish_link(config, host, kind, label):
    if not getattr(config, f"enable_{kind}_publish") or not host.get(f"{kind}_template_id"):
        return ""
    if host.get("enabled", True) is False or host.get("provisioning_state") not in ("ready", "staged"):
        return ""
    query = html.escape(urlencode({"action": f"{kind}_publish", "host_id": host["id"]}))
    return f'<a href="?{query}">Review {label} publishing</a>'


def _publication_dashboard(config, catalogs, findings, identity):
    heading = '<h2 id="published-host-files">Published host files</h2>'
    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        return heading + "<p>Status is unavailable until the catalogs can be loaded.</p>", 0
    rows = []
    issues = 0
    for host in catalogs["hosts"]:
        for kind, label in (("kickstart", "Kickstart"), ("boot", "UEFI boot")):
            record = None
            target = None
            try:
                record = _read_publication(config, kind, host["id"])
            except (CatalogError, OSError):
                status = "Publication record unavailable"
            else:
                if record is None:
                    if not host.get(f"{kind}_template_id"):
                        continue
                    target = _boot_publish_target(host, config) if kind == "boot" else _kickstart_publish_target(host, config)
                    # Existing files can predate their publication records.
                    if not target or not os.path.isabs(target) or not os.path.lexists(target):
                        continue
                try:
                    target, locator, content = _host_file_candidate(config, kind, host["id"], catalogs, findings)
                    if record is not None and record["revision"] != _publication_revision(target, locator, content):
                        status = "Needs publishing"
                    else:
                        metadata, actual = _managed_file_snapshot(
                            target, label, create=True, max_bytes=config.max_template_bytes
                        )
                        if actual is None:
                            status = "Published file missing"
                        elif actual != content or (kind == "boot" and not metadata.st_mode & stat.S_IROTH):
                            status = "Published file changed" if record is not None else "Needs publishing"
                        else:
                            status = "Current"
                except CatalogError:
                    status = "Needs review"
                except OSError:
                    status = "Published file unavailable"
            issues += status != "Current"
            target_text = html.escape(record["target"] if record else target or "—")
            timestamp = html.escape(record["published_at"]) if record else "—"
            review = ""
            if status in ("Needs publishing", "Published file missing", "Published file changed") and {
                "hosts_read", "catalogs_read"
            }.issubset(identity.capabilities):
                link = _host_publish_link(config, host, kind, label)
                if link:
                    review = f"<br>{link}"
            rows.append(
                f"<tr><th scope=\"row\">{_record_link('hosts', host)}</th><td>{label}</td>"
                f"<td><code>{target_text}</code></td><td>{status}{review}</td><td>{timestamp}</td></tr>"
            )
    if not rows:
        return heading + "<p>No published host files were found.</p>", 0
    return (
        heading + f'<details{" open" if issues else ""}><summary>{len(rows) - issues} current · {issues} needing attention</summary>'
        + "<p>File status compares the published files with the output from current host settings and templates.</p>"
        + '<table aria-label="Published host files"><thead><tr><th scope="col">Host</th>'
        '<th scope="col">File</th><th scope="col">Published path</th><th scope="col">Status</th>'
        f'<th scope="col">Last published (UTC)</th></tr></thead><tbody>{"".join(rows)}</tbody></table></details>', issues
    )


def _host_file_candidate(config, kind, host_id, catalogs, findings, *, source=None):
    boot = kind == "boot"
    label = "UEFI boot configuration" if boot else "Kickstart"
    root = _boot_output_root(config) if boot else config.kickstart_root
    if boot and root is None:
        raise CatalogError("BOOT_OUTPUT_SUBDIR must be a relative directory under an absolute TFTP_ROOT, without traversal or symlink redirection.")
    if boot and config.boot_output_subdir and not os.path.isdir(root):
        raise CatalogError("Create the configured boot output directory before publishing.")
    if any(not finding.catalog and finding.severity == "error" for finding in findings):
        raise CatalogError("A catalog could not be loaded. See Validation.")
    host = next((item for item in catalogs["hosts"] if item["id"] == host_id), None)
    if host is None:
        raise CatalogError("The host was not found.")
    if host.get("enabled", True) is False or host.get("provisioning_state") not in ("ready", "staged"):
        raise CatalogError("Publishing requires an enabled Ready or Staged host.")
    template = next((item for item in catalogs["templates"] if item["id"] == host.get(f"{kind}_template_id")), None)
    installer = next((item for item in catalogs["installers"] if item["id"] == host.get("installer_id")), None)
    if not template or template.get("template_type") != kind or not template.get("enabled", True):
        raise CatalogError(f"Select an enabled {label} template.")
    if not installer or not installer.get("enabled", True):
        raise CatalogError("Select an enabled installer.")
    locator = None if boot else _resolve_kickstart_locator(installer.get("kickstart_path"), host)
    if not boot and not locator:
        raise CatalogError("The installer must supply a usable Kickstart retrieval location.")
    blocked = {("hosts", host_id), ("templates", template["id"]), ("installers", installer["id"])}
    if any(finding.severity == "error" and (finding.catalog, finding.record_id) in blocked for finding in findings):
        raise CatalogError("The host, installer, or template has blocking findings. See Validation.")
    target = _boot_publish_target(host, config) if boot else _kickstart_publish_target(host, config)
    if boot:
        if not target:
            raise CatalogError("The provisioning interface must have a valid MAC address.")
        locator = _boot_retrieval_path(target, config)
        if locator is None:
            raise CatalogError("BOOT_RETRIEVAL_SUBDIR must be a TFTP-relative directory without traversal, or a dot for the TFTP root.")
    protected = [config.hosts_file, config.installers_file, config.roles_file, config.templates_file, config.networks_file,
                 config.audit_log_file, config.site_config_file, config.dhcp_hosts_file,
                 config.dhcp_config_file, config.inventory_output_file]
    protected.extend(item.get("content_path") for item in catalogs["templates"])
    if boot:
        protected.extend(
            os.path.join(config.tftp_root, item[field])
            for item in catalogs["installers"] for field in ("kernel_path", "initrd_path", "efi_path")
            if isinstance(item.get(field), str) and item[field]
        )
        if any(
            item["id"] != host_id and item.get("enabled", True) is not False
            and _boot_publish_target(item, config) == target for item in catalogs["hosts"]
        ):
            raise CatalogError("Another enabled host uses this provisioning MAC address.")
    if (
        not target or not os.path.isabs(target)
        or os.path.realpath(target) != os.path.join(os.path.realpath(root), os.path.basename(target))
        or any(os.path.realpath(target) == os.path.realpath(path) for path in protected if isinstance(path, str) and path)
    ):
        raise CatalogError(f"The {label} publish target is unsafe or overlaps a configured input or output.")
    if source is None:
        source = _read_template_source(template, config)
    if source is None:
        raise CatalogError(f"The {label} template source is unavailable.")
    try:
        rendered = _render_template_preview(source, host, template, config.max_template_bytes, installer, for_publish=True)
    except ValueError as error:
        raise CatalogError(str(error)) from error
    if not rendered.strip() or "\x00" in rendered:
        raise CatalogError(f"The rendered {label} file is empty or contains a NUL character.")
    return target, locator, rendered.encode("utf-8")



def _publish_host_file(action, host_id, environ, body, config, identity):
    boot = action.startswith("boot_")
    kind, label = ("boot", "UEFI boot configuration") if boot else ("kickstart", "Kickstart")
    required_mode_bits = stat.S_IROTH if boot else 0
    review_action = f"{kind}_publish"
    submit_action = f"{kind}_publish_submit"
    title = f"Publish {label}"

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    if not {"hosts_read", "catalogs_read"}.issubset(identity.capabilities):
        return page("<p>Host and catalog read access are required.</p>", "403 Forbidden")
    method = "GET" if action == review_action else "POST"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Publishing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if not host_id:
        return page("<p>Select a host.</p>", "400 Bad Request")
    review_query = html.escape(urlencode({"action": review_action, "host_id": host_id}), quote=True)
    detail_query = urlencode({"action": "host_view", "id": host_id})
    submit_query = html.escape(urlencode({"action": submit_action, "host_id": host_id}), quote=True)

    def candidate():
        catalogs, findings = _validated_catalog_snapshot(config)
        target, locator, content = _host_file_candidate(config, kind, host_id, catalogs, findings)
        host = next(item for item in catalogs["hosts"] if item["id"] == host_id)
        return target, locator, content, _host_catalog_references(host, catalogs["templates"])

    def token_for(target, locator, content, revision, references):
        reviewed = json.dumps([_publication_revision(target, locator, content), revision, references], sort_keys=True)
        return _host_edit_token(secret, identity.username, host_id, reviewed, submit_action)

    def is_recorded(target, locator, content, references):
        record = _read_publication(config, kind, host_id)
        return (record is not None and record.get("references") == references
                and record["revision"] == _publication_revision(target, locator, content))

    step = f"Prepare the {label} candidate"
    try:
        if method == "POST":
            if len(body) > HOST_FORM_LIMIT:
                return page("<p>The confirmation form is too large.</p>", "413 Payload Too Large")
            if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
                return page("<p>Submit the URL-encoded confirmation form.</p>", "415 Unsupported Media Type")
            try:
                fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=2)
                if set(fields) != {"csrf", "revision"} or any(len(values) != 1 for values in fields.values()):
                    raise ValueError
                token, revision = fields["csrf"][0], fields["revision"][0]
                if not re.fullmatch(r"[0-9a-f]{64}", token) or not re.fullmatch(r"missing|[0-9a-f]{64}", revision):
                    raise ValueError
            except (ValueError, UnicodeError):
                return page("<p>The confirmation form is invalid.</p>", "400 Bad Request")
        target, locator, content, references = candidate()
        if method == "GET":
            step = f"Read the {label} target"
            metadata, previous = _managed_file_snapshot(target, f"{label} target", create=True)
            revision = _host_catalog_revision(previous) if previous is not None else "missing"
            needs_read_permission = boot and metadata is not None and not metadata.st_mode & stat.S_IROTH
            current = previous == content and not needs_read_permission
            recorded = current and is_recorded(target, locator, content, references)
            adopt_notice = (
                '<p>The existing file matches this output. Confirm to record it without rewriting it.</p>'
                if current and not recorded else ""
            )
            confirmation = (
                '<p>The published file already matches this output.</p>' if recorded else
                f'{adopt_notice}'
                f'<form method="post" action="?{submit_query}">'
                f'<input type="hidden" name="revision" value="{revision}">'
                f'<input type="hidden" name="csrf" value="{token_for(target, locator, content, revision, references)}">'
                f'<button type="submit">{title}</button></form>'
            )
            locator_label = "TFTP client retrieval path" if boot else "Installer retrieval location"
            retrieval = f'<p>{locator_label} <code>{html.escape(locator)}</code></p>' if locator else ""
            return page(
                f'<p>Local publish target <code>{html.escape(target)}</code></p>'
                f'{retrieval}<h2>Proposed {label}</h2><pre>{html.escape(content.decode("utf-8"))}</pre>{confirmation}'
            )

        event_id = str(uuid.uuid4())
        publishing = False
        step = "Open the audit log"
        with _open_host_audit(config) as audit:
            def prepare(previous):
                nonlocal step, publishing
                step = f"Recheck the {label} candidate"
                if os.path.lexists(os.path.join(config.lock_dir, TEMPLATE_REPUBLISH_PENDING)):
                    raise HostCatalogConflict("Resolve the interrupted template republish before publishing.")
                latest_target, latest_locator, latest_content, latest_references = candidate()
                if target != latest_target or not hmac.compare_digest(
                    token, token_for(latest_target, latest_locator, latest_content, revision, latest_references)
                ):
                    raise HostCatalogConflict("The confirmation is stale or invalid. Review the candidate again.")
                needs_read_permission = boot and previous is not None and not (
                    os.stat(target, follow_symlinks=False).st_mode & stat.S_IROTH
                )
                unchanged = previous == latest_content and not needs_read_permission
                if unchanged and is_recorded(latest_target, latest_locator, latest_content, latest_references):
                    return latest_content
                if previous is not None and not unchanged:
                    step = f"Back up the {label} target"
                    _backup_published_file(config, kind, target, previous, latest_content, host_id, identity.username)
                step = "Write the audit record"
                _host_edit_audit(audit, identity, event_id, host_id, "prepared", action)
                step = f"Write the {label} target"
                publishing = True
                return latest_content

            def record_success():
                nonlocal step
                if publishing:
                    step = "Record the published file"
                    _record_publication(config, kind, host_id, identity.username, target, locator, content, references)
                    step = "Record the completed publish"
                    _host_edit_audit(audit, identity, event_id, host_id, "saved", action)

            step = f"Lock and read the {label} target"
            _replace_managed_file(target, config.lock_dir, "host-publications.lock", revision, prepare, f"{label} target",
                                  create=True, required_mode_bits=required_mode_bits, after_save=record_success)
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="?{review_query}">Reload review</a>.</p>', "409 Conflict")
    except CatalogError as error:
        return page(f'<p role="alert">{html.escape(str(error))}</p>', "400 Bad Request")
    except OSError as error:
        return page("<p>Publishing could not be confirmed. Check the target, backup and lock directories, and audit log.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    location = f"?{detail_query}&result={kind}_published"
    return Response("303 See Other", (("Location", location), ("Cache-Control", "no-store")), b"")


TEMPLATE_REPUBLISH_PENDING = "template-republish-pending.json"


class TemplateRepublishFailure(Exception):
    """A batch write failed after starting publication."""


@dataclass(frozen=True)
class TemplatePublication:
    host: dict
    output: SnapshotOutput
    metadata: Any
    previous: Optional[bytes]
    references: dict


def _template_publications(config, template, catalogs, findings):
    kind = template["template_type"]
    source = _read_template_source(template, config)
    if source is None:
        raise CatalogError("The template source is unavailable.")
    if any(finding.catalog == "templates" and finding.record_id == template["id"] and finding.severity == "error"
           for finding in findings):
        raise CatalogError("The template has blocking findings. See Validation.")
    rows, blocked, skipped = [], [], []
    for host in sorted(catalogs["hosts"], key=lambda item: item["id"]):
        if host.get(f"{kind}_template_id") != template["id"]:
            continue
        target = _boot_publish_target(host, config) if kind == "boot" else _kickstart_publish_target(host, config)
        try:
            recorded = _read_publication(config, kind, host["id"])
            if recorded is None and not (target and os.path.isabs(target) and os.path.lexists(target)):
                continue
            if host.get("enabled", True) is False or host.get("provisioning_state") not in ("ready", "staged"):
                skipped.append(host)
                continue
            target, locator, content = _host_file_candidate(config, kind, host["id"], catalogs, findings, source=source)
            metadata, previous = _managed_file_snapshot(target, "published host file", create=True)
            current = previous == content and (kind != "boot" or metadata.st_mode & stat.S_IROTH)
            output = SnapshotOutput(kind, "published host file", target, True,
                                    "Current" if current else "Needs publishing", "", content,
                                    _managed_file_state(metadata, previous), locator)
            rows.append(TemplatePublication(host, output, metadata, previous,
                                            _host_catalog_references(host, catalogs["templates"])))
        except CatalogError as error:
            blocked.append((host, str(error)))
        except OSError:
            blocked.append((host, "The publication or its destination could not be read."))
    destinations = Counter(os.path.realpath(row.output.target) for row in rows)
    for row in rows:
        if destinations[os.path.realpath(row.output.target)] > 1:
            blocked.append((row.host, "More than one host resolves to this publication target."))
    return rows, blocked, skipped


def _template_republish(config, identity, environ, body, params, action):
    def page(content, status="200 OK"):
        return _html_response("Republish template", content, status, public=False, identity=identity, config=config)

    if not {"hosts_read", "catalogs_read"}.issubset(identity.capabilities):
        return page("<p>Host and catalog read access are required.</p>", "403 Forbidden")
    method = "POST" if action == "template_republish_submit" else "GET"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Publishing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    template_id = _query_value(params, "id")
    review = "?" + urlencode({"action": "template_republish", "id": template_id})
    detail = "?" + urlencode({"action": "template_view", "id": template_id})
    submit = "?" + urlencode({"action": "template_republish_submit", "id": template_id})
    retry = f'<p><a href="{html.escape(review, quote=True)}">Review republishing again</a></p>'
    pending = os.path.join(config.lock_dir, TEMPLATE_REPUBLISH_PENDING)

    if method == "POST":
        if len(body) > HOST_FORM_LIMIT:
            return page("<p>The confirmation form is too large.</p>", "413 Payload Too Large")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded confirmation form.</p>", "415 Unsupported Media Type")
        try:
            form = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=1)
            if set(form) != {"csrf"} or not re.fullmatch(r"[0-9a-f]{64}", form["csrf"][0]):
                raise ValueError
            token = form["csrf"][0]
        except (ValueError, UnicodeError):
            return page("<p>The confirmation form is invalid.</p>", "400 Bad Request")

    try:
        with ExitStack() as stack:
            if method == "POST":
                for catalog in CATALOG_ACTIONS:
                    stack.enter_context(_managed_file_lock(config.lock_dir, f"{catalog}.yaml.lock", "Template republishing"))
            catalogs, findings = _validated_catalog_snapshot(config)
            if any(not finding.catalog and finding.severity == "error" for finding in findings):
                raise CatalogError("A catalog could not be loaded. See Validation.")
            template = next((item for item in catalogs["templates"] if item["id"] == template_id), None)
            if template is None:
                return page("<p>The template was not found.</p>", "404 Not Found")
            kind = template.get("template_type")
            if kind not in ("boot", "kickstart") or not getattr(config, f"enable_{kind}_publish"):
                return page("<p>Publishing is unavailable for this template type.</p>", "403 Forbidden")
            if template.get("enabled", True) is False:
                raise CatalogError("Enable the template before republishing.")
            if method == "POST":
                path = template.get("content_path")
                if not isinstance(path, str):
                    raise CatalogError("The template source is unavailable.")
                source_lock = _host_catalog_revision(os.fsencode(os.path.realpath(path)))
                stack.enter_context(_managed_file_lock(config.lock_dir, f"template-source-{source_lock}.lock", "Template source"))
                stack.enter_context(_managed_file_lock(config.lock_dir, "host-publications.lock", "Host publications"))
                if _snapshot_pending(config.generated_output_dir):
                    raise HostCatalogConflict("Resolve the pending snapshot restore before republishing.")
            if os.path.lexists(pending):
                raise HostCatalogConflict("Review the interrupted template republish in Operations before retrying.")
            rows, blocked, skipped = _template_publications(config, template, catalogs, findings)
            changes = [row for row in rows if row.output.status != "Current"]
            signature = json.dumps([
                [row.host["id"], row.output.baseline,
                 _publication_revision(row.output.target, row.output.locator, row.output.content), row.references]
                for row in rows
            ], sort_keys=True)
            expected = _host_edit_token(secret, identity.username, template_id, signature, "template_republish_submit")
            if method == "GET":
                return page(_template_republish_review(template, rows, changes, blocked, skipped, detail, submit, params, expected))
            if blocked or not changes or not hmac.compare_digest(token, expected):
                raise HostCatalogConflict("The batch changed or could not be verified. Review it again before republishing.")
            _apply_template_publications(config, identity, kind, template_id, changes, pending)
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f"<p>{html.escape(str(error))}</p>" + retry, "409 Conflict")
    except CatalogError as error:
        return page(f'<p role="alert">{html.escape(str(error))}</p>' + retry, "400 Bad Request")
    except TemplateRepublishFailure as error:
        return page(f'<p role="alert">{html.escape(str(error))}</p>' + retry, "500 Internal Server Error")
    except OSError:
        return page("<p>Republishing could not be confirmed. Check Operations for any pending recovery.</p>" + retry,
                    "500 Internal Server Error")
    link = html.escape(detail, quote=True)
    return page(f'<p role="status">Republished {len(changes)} host files.</p><p><a href="{link}">Return to template</a></p>')


def _template_republish_review(template, rows, changes, blocked, skipped, detail, submit, params, token):
    title = html.escape(str(template.get("name") or template["id"]))
    content = [f'<p>Review existing publications for <strong>{title}</strong>.</p>']
    if skipped:
        content.append('<p>Skipped hosts that are disabled or outside Ready and Staged.</p><ul>' +
                       "".join(f"<li>{_record_link('hosts', host)}</li>" for host in skipped) + "</ul>")
    if blocked:
        content.append('<p role="alert">Resolve the following issues before republishing.</p><ul>' +
                       "".join(f"<li>{_record_link('hosts', host)} · {html.escape(error)}</li>" for host, error in blocked) + "</ul>")
    if rows:
        items = "".join(
            f"<tr><th scope=\"row\">{_record_link('hosts', row.host)}</th>"
            f"<td><code>{html.escape(row.output.target)}</code></td><td>{row.output.status}</td></tr>"
            for row in rows
        )
        content.append('<table><thead><tr><th scope="col">Host</th><th scope="col">Published file</th>'
                       f'<th scope="col">Status</th></tr></thead><tbody>{items}</tbody></table>')
        sample_id = _query_value(params, "host_id")
        sample = next((row for row in rows if row.host["id"] == sample_id), (changes or rows)[0])
        options = "".join(
            f'<option value="{html.escape(row.host["id"], quote=True)}"'
            f'{" selected" if row is sample else ""}>{html.escape(str(row.host.get("hostname") or row.host["id"]))}</option>'
            for row in rows
        )
        content.append(
            '<h2>Rendered file preview</h2><form method="get">'
            '<input type="hidden" name="action" value="template_republish">'
            f'<input type="hidden" name="id" value="{html.escape(template["id"], quote=True)}">'
            '<label for="republish-host">Preview host</label>'
            f'<select id="republish-host" name="host_id">{options}</select> '
            '<button type="submit">Preview file</button></form>'
            f'<pre>{html.escape(sample.output.content.decode("utf-8"))}</pre>'
        )
    elif not blocked:
        content.append("<p>No published files are eligible for republishing.</p>")
    if changes and not blocked:
        content.append(
            f'<form method="post" action="{html.escape(submit, quote=True)}">'
            f'<input type="hidden" name="csrf" value="{token}">'
            f'<button type="submit">Republish {len(changes)} host files</button></form>'
        )
    elif rows and not blocked:
        content.append("<p>All published files are current.</p>")
    content.append(f'<p><a href="{html.escape(detail, quote=True)}">Return to template</a></p>')
    return "".join(content)


def _apply_template_publications(config, identity, kind, template_id, changes, pending):
    for row in changes:
        if row.previous is not None:
            _check_backup_capacity(config, kind, row.output.target)
    event = str(uuid.uuid4())
    recovery, writes = [], []
    with _open_host_audit(config) as audit:
        for row in changes:
            output = row.output
            mode = stat.S_IMODE(row.metadata.st_mode) if row.metadata else 0o640
            if kind == "boot":
                mode |= stat.S_IROTH
            backup = None if row.previous is None else _backup_published_file(
                config, kind, output.target, row.previous, output.content, row.host["id"], identity.username
            )
            recovery.append({"target": output.target, "backup": backup, "previous": output.baseline,
                             "proposed_sha256": _host_catalog_revision(output.content)})
            writes.append((output, row.metadata, row.previous, mode))
            path = _publication_path(config, kind, row.host["id"])
            metadata, previous = _managed_file_snapshot(path, "publication record", create=True, max_bytes=16384)
            payload = _publication_payload(kind, row.host["id"], identity.username, output.target, output.locator,
                                           output.content, row.references)
            entry = SnapshotOutput("publication", "publication record", path, True, "", "", payload,
                                   _managed_file_state(metadata, previous), None)
            recovery.append({"target": path, "previous": entry.baseline,
                             "previous_record": json.loads(previous) if previous is not None else None,
                             "proposed_sha256": _host_catalog_revision(payload)})
            writes.append((entry, metadata, previous, stat.S_IMODE(metadata.st_mode) if metadata else 0o600))
        _host_edit_audit(audit, identity, event, template_id, "prepared", "template_republish_submit")
        _install_managed_file(pending, "template republish recovery record", None,
                              json.dumps({"template_id": template_id, "files": recovery}).encode("utf-8"), 0o600)
        attempted = []
        try:
            for row, original, previous, mode in writes:
                attempted.append((row, original, previous, mode))
                _install_managed_file(row.target, row.label, original, row.content, mode)
        except (OSError, CatalogError, HostCatalogConflict) as error:
            failed = _rollback_snapshot(attempted)
            outcome = "rollback_incomplete" if failed else "rolled_back"
            _host_edit_audit(audit, identity, event, template_id, outcome, "template_republish_submit")
            if not failed:
                _clear_snapshot_recovery(pending)
            message = ("Republish failed and rollback was incomplete. Check Operations for recovery."
                       if failed else "Republish failed. All attempted file changes were rolled back.")
            raise TemplateRepublishFailure(message) from error
        _host_edit_audit(audit, identity, event, template_id, "saved", "template_republish_submit")
        _clear_snapshot_recovery(pending)


BACKUP_TYPES = {
    "boot": ("apply", "host-publications.lock"),
    "kickstart": ("apply", "host-publications.lock"),
    "inventory": ("apply", "inventory-publication.lock"),
    "dhcp": ("apply", "dhcp-reservations.lock"),
    "hosts": ("apply", "hosts.yaml.lock"),
    "settings": ("settings_write", "settings.lock"),
    "template-source": ("catalogs_write", None),
    "network-change": ("catalogs_write", None),
}


def _backup_previous_name(kind):
    return {"inventory": "previous.yml", "hosts": "previous.yml", "settings": "previous.conf"}.get(kind, "previous.cfg")


def _backup_prefix(config, kind, target):
    roots = (config.kickstart_root, config.tftp_root, config.templates_root)
    if kind in ("template-source", "settings", "network-change"):
        roots += (config.ansible_root,)
    if not os.path.isabs(config.backup_dir) or any(_inside(config.backup_dir, root) for root in roots):
        raise CatalogError("BACKUP_DIR must be an absolute path outside the applicable provisioning roots.")
    return f"{kind}-{_host_catalog_revision(os.fsencode(os.path.realpath(target)))}-"


def _check_backup_capacity(config, kind, target):
    prefix = _backup_prefix(config, kind, target)
    with os.scandir(config.backup_dir) as entries:
        if sum(entry.name.startswith(prefix) for entry in entries) >= config.max_backups:
            raise BackupLimit(kind, target, config.max_backups)
    return prefix


def _backup_published_file(config, kind, target, previous, content, host_id, actor):
    prefix = _check_backup_capacity(config, kind, target)
    directory = tempfile.mkdtemp(prefix=prefix, dir=config.backup_dir)
    record_key = "template_id" if kind == "template-source" else "host_id"
    manifest = {
        "timestamp": datetime.now(timezone.utc).isoformat(), "actor": actor, record_key: host_id, "target": target,
        "previous_sha256": _host_catalog_revision(previous), "candidate_sha256": _host_catalog_revision(content),
    }
    try:
        previous_name = _backup_previous_name(kind)
        for name, data in ((previous_name, previous), ("manifest.json", json.dumps(manifest).encode("utf-8"))):
            with open(os.path.join(directory, name), "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
        for path in (directory, config.backup_dir):
            descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    except OSError:
        shutil.rmtree(directory)
        raise
    return os.path.join(directory, previous_name)


def _backup_groups(config, identity, scope=None):
    if not os.path.isabs(config.backup_dir):
        raise CatalogError("BACKUP_DIR must be absolute.")
    groups = {}
    prefix = _backup_prefix(config, *scope) if scope else None
    try:
        with os.scandir(config.backup_dir) as entries:
            for entry in entries:
                match = re.fullmatch(r"([a-z-]+)-[0-9a-f]{64}-[A-Za-z0-9_-]+", entry.name)
                if (not match or match[1] not in BACKUP_TYPES or not entry.is_dir(follow_symlinks=False)
                    or BACKUP_TYPES[match[1]][0] not in identity.capabilities
                    or (prefix and not entry.name.startswith(prefix))):
                    continue
                kind = match[1]
                try:
                    _, payload = _managed_file_snapshot(os.path.join(entry.path, "manifest.json"),
                                                       "backup manifest", max_bytes=16384)
                    manifest = json.loads(payload)
                    target = manifest.get("target") if isinstance(manifest, dict) else None
                    if (not isinstance(target, str) or not os.path.isabs(target) or not target.isprintable()
                        or (scope and scope != (kind, target))
                        or not entry.name.startswith(_backup_prefix(config, kind, target))
                        or not _is_utc_timestamp(manifest.get("timestamp"))
                        or not all(re.fullmatch(r"[0-9a-f]{64}", str(manifest.get(key)))
                                   for key in ("previous_sha256", "candidate_sha256"))):
                        continue
                    with os.scandir(entry.path) as files:
                        stats = {item.name: item.stat(follow_symlinks=False) for item in files}
                    if set(stats) != {"manifest.json", _backup_previous_name(kind)} or any(
                        not stat.S_ISREG(item.st_mode) or item.st_nlink != 1 for item in stats.values()
                    ):
                        continue
                    directory = entry.stat(follow_symlinks=False)
                except (CatalogError, OSError, ValueError, RecursionError):
                    continue
                fingerprints = [(item.st_dev, item.st_ino, item.st_ctime_ns)
                                for item in (directory, stats["manifest.json"], stats[_backup_previous_name(kind)])]
                groups.setdefault((kind, target), {})[entry.name] = (manifest["timestamp"], fingerprints)
    except FileNotFoundError:
        pass
    return groups


def _backup_delete_token(config, identity, secret, kind, target, entries):
    digest = _host_catalog_revision(json.dumps(
        [os.path.realpath(config.backup_dir), kind, entries], sort_keys=True
    ).encode("utf-8"))
    return _host_edit_token(secret, identity.username, target, digest, "backup_delete")


def _backup_list(config, identity, secret, scope=None):
    if not any(capability in identity.capabilities for capability, _ in BACKUP_TYPES.values()):
        return "", []
    try:
        groups = _backup_groups(config, identity, scope)
    except (CatalogError, OSError):
        return "<p>Managed backups could not be listed.</p>", []
    if not groups:
        return "<p>No managed backups were found.</p>", []
    sections = []
    full_targets = []
    for (kind, target), entries in sorted(groups.items()):
        rows = []
        for name, (timestamp, _) in sorted(entries.items(), key=lambda item: item[1][0], reverse=True):
            path = os.path.join(config.backup_dir, name, _backup_previous_name(kind))
            details = f'<code>{html.escape(path)}</code> <small>({html.escape(timestamp)})</small>'
            if len(secret) >= 32:
                details = f'<label><input type="checkbox" name="backup" value="{name}"> {details}</label>'
            rows.append(f"<li>{details}</li>")
        listing = f'<ul>{"".join(rows)}</ul>'
        if len(secret) >= 32:
            token = _backup_delete_token(config, identity, secret, kind, target, entries)
            listing = (
                '<form method="post" action="?action=backup_delete">'
                f'<input type="hidden" name="kind" value="{kind}">'
                f'<input type="hidden" name="target" value="{html.escape(target, quote=True)}">'
                f'<input type="hidden" name="csrf" value="{token}">{listing}'
                '<button type="submit">Delete selected backups</button></form>'
            )
        full = len(entries) >= config.max_backups
        anchor = f"backups-{kind}-{_host_catalog_revision(os.fsencode(target))}"
        if full:
            full_targets.append((target, anchor))
        expanded = " open" if scope or full else ""
        sections.append(
            f'<details id="{anchor}"{expanded}><summary><code>{html.escape(target)}</code>'
            f' ({len(entries)})</summary>{listing}</details>'
        )
    return "".join(sections), full_targets


def _backup_limit_page(page, config, identity, secret, error):
    backups, _ = _backup_list(config, identity, secret, (error.kind, error.target))
    return page(f'<p role="alert">{html.escape(str(error))}</p>'
                + backups
                + '<p><a href="?action=operations#backups">View all backups</a></p>', "409 Conflict")


def _delete_backups(environ, body, config, identity):
    def page(message, status):
        return _html_response("Delete backups", f"<p>{html.escape(message)}</p>"
                              '<p><a href="?action=operations#backups">Return to Backups</a></p>',
                              status, public=False, identity=identity, config=config)

    if environ.get("REQUEST_METHOD", "GET") != "POST":
        return page("Backup deletion requires POST.", "405 Method Not Allowed")
    if len(body) > HOST_FORM_LIMIT:
        return page("The backup selection is too large.", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page("Submit the URL-encoded backup selection.", "415 Unsupported Media Type")
    try:
        fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=256)
        selected = fields.pop("backup", [])
        if (set(fields) != {"kind", "target", "csrf"} or any(len(values) != 1 for values in fields.values())
            or not selected or len(set(selected)) != len(selected)):
            raise ValueError
        kind, target, token = (fields[key][0] for key in ("kind", "target", "csrf"))
        if kind not in BACKUP_TYPES or not os.path.isabs(target) or not target.isprintable():
            raise ValueError
    except (ValueError, UnicodeError):
        return page("Choose one or more backups to delete.", "400 Bad Request")
    capability, lock = BACKUP_TYPES[kind]
    if capability not in identity.capabilities:
        return page("You do not have permission to delete these backups.", "403 Forbidden")
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32 or not re.fullmatch(r"[0-9a-f]{64}", token):
        return page("The backup selection could not be verified.", "403 Forbidden")
    locks = [lock] if lock else ([f"{catalog}.yaml.lock" for catalog in CATALOG_ACTIONS]
                                if kind == "network-change" else
                                [f"template-source-{_host_catalog_revision(os.fsencode(target))}.lock"])
    removed = 0
    try:
        with ExitStack() as stack:
            for name in locks:
                stack.enter_context(_managed_file_lock(config.lock_dir, name, "Backup deletion"))
            entries = _backup_groups(config, identity, (kind, target)).get((kind, target), {})
            expected = _backup_delete_token(config, identity, secret, kind, target, entries)
            if not set(selected).issubset(entries) or not hmac.compare_digest(token, expected):
                raise HostCatalogConflict("The backup list changed or the selection is invalid. Reload Backups.")
            if capability == "apply":
                pending = _snapshot_pending(config.generated_output_dir)
                protected = {os.path.realpath(item["backup"]) for item in pending["files"] if item.get("backup")} if pending else set()
                selected_paths = {os.path.realpath(os.path.join(config.backup_dir, name, _backup_previous_name(kind)))
                                  for name in selected}
                if protected.intersection(selected_paths):
                    raise HostCatalogConflict("A selected backup is needed for snapshot recovery.")
            if kind in ("boot", "kickstart") and os.path.lexists(os.path.join(config.lock_dir, TEMPLATE_REPUBLISH_PENDING)):
                raise HostCatalogConflict("Resolve the interrupted template republish before deleting its backups.")
            if kind == "network-change" and os.path.lexists(os.path.join(config.lock_dir, "network-change-pending.json")):
                raise HostCatalogConflict("Resolve the pending network change before deleting its backups.")
            audit = stack.enter_context(_open_host_audit(config))
            root = os.open(config.backup_dir, os.O_RDONLY | os.O_DIRECTORY)
            stack.callback(os.close, root)
            for name in selected:
                path = os.path.join(config.backup_dir, name)
                event = str(uuid.uuid4())
                _host_edit_audit(audit, identity, event, path, "prepared", "backup_delete", capability=capability)
                try:
                    directory = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=root)
                    try:
                        current = os.fstat(directory)
                        if (current.st_dev, current.st_ino, current.st_ctime_ns) != entries[name][1][0]:
                            raise HostCatalogConflict("A selected backup changed. Reload Backups.")
                        os.unlink(_backup_previous_name(kind), dir_fd=directory)
                        os.unlink("manifest.json", dir_fd=directory)
                    finally:
                        os.close(directory)
                    os.rmdir(name, dir_fd=root)
                    removed += 1
                    os.fsync(root)
                except (HostCatalogConflict, OSError):
                    _host_edit_audit(audit, identity, event, path, "failed", "backup_delete", capability=capability)
                    raise
                _host_edit_audit(audit, identity, event, path, "saved", "backup_delete", capability=capability)
    except (CatalogError, HostCatalogConflict) as error:
        return page(f"{error} Backups deleted before stopping: {removed}.", "409 Conflict")
    except OSError:
        return page(f"Backup deletion could not be completed. Backups deleted before stopping: {removed}.",
                    "500 Internal Server Error")
    return page(f"Deleted {removed} selected backup(s).", "200 OK")


def _ready_catalog_dependents(catalog, record_id, catalogs):
    ready = [host for host in catalogs["hosts"] if host.get("provisioning_state") in ("ready", "staged")]
    if catalog == "installers":
        return any(host.get("installer_id") == record_id for host in ready)
    if catalog == "templates":
        return any(any(host.get(field) == record_id for field in HOST_TEMPLATE_TYPES) for host in ready)
    templates_using_role = {
        template["id"] for template in catalogs["templates"]
        if isinstance(template.get("role_ids"), list) and record_id in template["role_ids"]
    }
    return any(
        (isinstance(host.get("role_ids"), list) and record_id in host["role_ids"])
        or any(isinstance(host.get(field), str) and host[field] in templates_using_role for field in HOST_TEMPLATE_TYPES)
        for host in ready
    )


def _catalog_retirement_blockers(config, catalog, record_id, catalogs):
    blockers = []
    for source, item in _catalog_dependents(catalog, record_id, catalogs):
        if (source == "hosts" and item.get("provisioning_state") == "retired") or item.get("retired") is True:
            continue
        name = (item.get("hostname") if source == "hosts" else item.get("name")) or item["id"]
        label = "Host" if source == "hosts" else "Template"
        blockers.append(f"{label} {name} references this record.")
    if os.path.isabs(config.generated_output_dir) and _snapshot_pending(config.generated_output_dir):
        blockers.append("Resolve the interrupted snapshot apply before retiring records.")
    return blockers + _published_catalog_references(config, catalog, record_id, catalogs["hosts"])


def _published_catalog_references(config, catalog, record_id, hosts):
    references_found = []
    for host in hosts:
        for kind, label in (("boot", "UEFI boot"), ("kickstart", "Kickstart")):
            record = _read_publication(config, kind, host["id"])
            if not record:
                continue
            references = record.get("references")
            if references is not None and record_id not in references[catalog]:
                continue
            root = config.tftp_root if kind == "boot" else config.kickstart_root
            if not _inside(record["target"], root):
                raise CatalogError("A published configuration target is outside its configured root.")
            try:
                revision = _snapshot_target_revision(record["target"], label)
            except FileNotFoundError:
                continue
            if revision["sha256"] == record.get("sha256"):
                name = host.get("hostname") or "Unnamed host"
                if references is None:
                    references_found.append(f"The published {label} configuration for {name} has unverified references. Review its publication first.")
                else:
                    references_found.append(f"The published {label} configuration for {name} references this record.")
    return references_found


def _catalog_lifecycle(action, environ, body, record_id, config, identity):
    kind, operation = action.split("_")
    catalog = kind + "s"
    retiring = operation == "retire"
    title = f"{operation.capitalize()} {kind}"
    path_field = CATALOG_ACTIONS[catalog][1]
    target = getattr(config, path_field)
    other_paths = [getattr(config, definition[1]) for name, definition in CATALOG_ACTIONS.items() if name != catalog]
    other_paths.extend((config.site_config_file, config.audit_log_file, config.dhcp_config_file,
                        config.dhcp_hosts_file, config.inventory_output_file))
    detail = "?" + urlencode({"action": f"{kind}_view", "id": record_id})
    confirm = "?" + urlencode({"action": action, "id": record_id})

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Catalog changes require a configured CSRF secret.</p>", "503 Service Unavailable")
    if not record_id:
        return page("<p>A record ID is required.</p>", "400 Bad Request")
    if not os.path.isabs(target) or any(os.path.realpath(target) == os.path.realpath(path) for path in other_paths if path):
        return page(f"<p>{path_field.upper()} must be a separate, absolute catalog path.</p>", "400 Bad Request")
    method = environ.get("REQUEST_METHOD", "GET")
    if method not in ("GET", "POST"):
        response = page("<p>This action requires GET or POST.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", "GET, POST"),))
    if len(body) > HOST_FORM_LIMIT:
        return page("<p>The confirmation form is too large.</p>", "413 Payload Too Large")
    if method == "POST":
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded confirmation form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=2)
            if set(fields) != {"csrf", "revision"} or any(len(values) != 1 for values in fields.values()):
                raise ValueError
            token, revision = fields["csrf"][0], fields["revision"][0]
            if not re.fullmatch(r"[0-9a-f]{64}", revision):
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>The confirmation form is invalid.</p>", "400 Bad Request")
        if not hmac.compare_digest(token, _host_edit_token(secret, identity.username, record_id, revision, action)):
            return page("<p>The confirmation could not be verified.</p>", "403 Forbidden")

    try:
        with ExitStack() as stack:
            if method == "POST":
                for name in CATALOG_ACTIONS:
                    stack.enter_context(_managed_file_lock(config.lock_dir, f"{name}.yaml.lock", title))
                stack.enter_context(_managed_file_lock(config.lock_dir, "host-publications.lock", title))
            original, payload = _managed_file_snapshot(target, f"{kind} catalog", create=True)
            if original is None:
                raise CatalogError(f"The {kind} catalog must already exist.")
            current_revision = _host_catalog_revision(payload)
            if method == "POST" and revision != current_revision:
                raise HostCatalogConflict("The catalog changed. Reload confirmation and try again.")
            document = _parse_catalog_document(payload)
            record = next((item for item in document["records"] if item["id"] == record_id), None)
            if record is None:
                return page(f"<p>The {kind} was not found.</p>", "404 Not Found")
            if retiring == (record.get("retired") is True):
                raise CatalogError(f"This {kind} is already retired." if retiring else f"Only retired {kind}s can be restored.")
            if retiring:
                catalogs = {name: load_catalog(getattr(config, definition[1]))
                            for name, definition in CATALOG_ACTIONS.items()
                            if name != catalog and (name != "networks" or os.path.lexists(config.networks_file))}
                catalogs[catalog] = document["records"]
                blockers = _catalog_retirement_blockers(config, catalog, record_id, catalogs)
                if blockers:
                    items = "".join(f"<li>{html.escape(message)}</li>" for message in blockers)
                    return page(f'<p>Retirement is blocked by current references.</p><ul>{items}</ul>'
                                f'<p><a href="{html.escape(detail)}">Return to {kind}</a></p>', "409 Conflict")
            if method == "GET":
                token = _host_edit_token(secret, identity.username, record_id, current_revision, action)
                name = html.escape(str(record.get("name") or record_id))
                explanation = ("The record will be disabled and retained." if retiring
                               else "The record will remain disabled until you enable it.")
                return page(
                    f'<p>{title} <strong>{name}</strong>?</p><p>{explanation}</p>'
                    f'<form method="post" action="{html.escape(confirm)}">'
                    f'<input type="hidden" name="revision" value="{current_revision}">'
                    f'<input type="hidden" name="csrf" value="{token}">'
                    f'<button type="submit">{title}</button> <a href="{html.escape(detail)}">Cancel</a></form>'
                )
            if retiring:
                record["retired"] = True
            else:
                record.pop("retired", None)
            record.update(enabled=False, updated_at=datetime.now(timezone.utc).isoformat(), updated_by=identity.username)
            updated = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
            event_id = str(uuid.uuid4())
            with _open_host_audit(config, target) as audit:
                _host_edit_audit(audit, identity, event_id, record_id, "prepared", action)
                _install_managed_file(target, f"{kind} catalog", original, updated, stat.S_IMODE(original.st_mode))
                _host_edit_audit(audit, identity, event_id, record_id, "saved", action)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="{html.escape(confirm)}">Reload confirmation</a>.</p>', "409 Conflict")
    except CatalogError as error:
        return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")
    except OSError as error:
        return page("<p>The catalog change could not be confirmed. Check the catalog and audit log.</p>"
                    + _file_error_detail(config, title, error), "500 Internal Server Error")
    result = "retired" if retiring else "restored"
    return Response("303 See Other", (("Location", f"{detail}&result={result}"), ("Cache-Control", "no-store")), b"")


def _network_key_change(document, old, new):
    for host in document["records"]:
        aliases = host.get("network_interfaces")
        if isinstance(aliases, dict) and old in aliases:
            if new in aliases:
                raise CatalogError("A host already maps the new key to an interface.")
            host["network_interfaces"] = {new if key == old else key: nic for key, nic in aliases.items()}


def _network_source_changes(config, record, new_key, delete):
    old = record.get("key")
    network_id = record["id"]
    if not isinstance(old, str) or not VARIABLE_NAME_PATTERN.fullmatch(old):
        raise CatalogError("Correct the invalid network key before renaming or deleting it.")
    if not delete and new_key == old:
        return {}, {}
    locations = {}
    sources = {}
    for catalog in ("hosts", "templates"):
        target = getattr(config, CATALOG_ACTIONS[catalog][1])
        metadata, payload = _managed_file_snapshot(target, f"{catalog} catalog", create=True)
        if metadata is None:
            raise CatalogError(f"The {catalog} catalog is unavailable.")
        document = _parse_catalog_document(payload)
        if catalog == "hosts":
            if delete and any(isinstance(item.get("network_interfaces"), dict) and old in item["network_interfaces"]
                              for item in document["records"]):
                raise CatalogError("A host still uses this network. Remove its mapping before deleting the network.")
            if not delete:
                _network_key_change(document, old, new_key)
        else:
            prefix = f"networks.{old}."
            replacement = f"networks.{new_key}."
            pattern = _network_template_pattern(prefix)
            for item in document["records"]:
                selected = item.get("network_ids", [])
                if not isinstance(selected, list):
                    raise CatalogError("A template has invalid network selections. See Validation.")
                if delete and network_id in selected:
                    raise CatalogError(f'Template {item.get("name") or item["id"]} allows this network.')
                for field in ("optional_variables", "required_variables"):
                    names = item.get(field)
                    if isinstance(names, list):
                        if delete and any(isinstance(name, str) and name.startswith(prefix) for name in names):
                            raise CatalogError(f'Template {item.get("name") or item["id"]} declares this network.')
                        if not delete:
                            item[field] = [replacement + name[len(prefix):] if isinstance(name, str) and name.startswith(prefix) else name for name in names]
                defaults = item.get("variable_defaults")
                if isinstance(defaults, dict):
                    if delete and any(isinstance(name, str) and name.startswith(prefix) for name in defaults):
                        raise CatalogError("A template default still references this network.")
                    if not delete:
                        updated = {replacement + name[len(prefix):] if isinstance(name, str) and name.startswith(prefix) else name: value
                                   for name, value in defaults.items()}
                        if len(updated) != len(defaults):
                            raise CatalogError("A template already has a default for the new network key.")
                        item["variable_defaults"] = updated
                path = item.get("content_path")
                if not path:
                    continue
                source = _read_template_source(item, config)
                if source is None:
                    raise CatalogError(f'Template {item.get("name") or item["id"]} has an unavailable source.')
                if not pattern.search(source):
                    continue
                if delete:
                    raise CatalogError(f'Template {item.get("name") or item["id"]} uses this network in its source.')
                target_path = os.path.realpath(path)
                protected = [*(getattr(config, definition[1]) for definition in CATALOG_ACTIONS.values()),
                             config.audit_log_file, config.site_config_file, config.dhcp_config_file,
                             config.dhcp_hosts_file, config.inventory_output_file]
                if any(value and target_path == os.path.realpath(value) for value in protected) or any(
                    _inside(target_path, directory) for directory in (config.lock_dir, config.backup_dir, config.generated_output_dir)
                ):
                    raise CatalogError("A template source overlaps a managed file or private directory.")
                modified = pattern.sub(lambda match: match[1] + replacement, source)
                sources[target_path] = (source, modified)
        if document != _parse_catalog_document(payload):
            encoded = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
            locations[catalog] = (target, metadata, payload, encoded)
    return locations, sources


def _network_plan(config, record_id, fields):
    target = config.networks_file
    other = [getattr(config, definition[1]) for name, definition in CATALOG_ACTIONS.items() if name != "networks"]
    other.extend((config.site_config_file, config.audit_log_file, config.dhcp_config_file, config.dhcp_hosts_file,
                  config.inventory_output_file))
    if not os.path.isabs(target) or any(path and os.path.realpath(target) == os.path.realpath(path) for path in other):
        raise CatalogError("NETWORKS_FILE must be an absolute, separate catalog path.")
    metadata, payload = _managed_file_snapshot(target, "network catalog", create=True)
    document = _parse_catalog_document(payload) if payload is not None else {"schema_version": 1, "records": []}
    existing = next((item for item in document["records"] if item["id"] == record_id), None)
    if record_id and existing is None:
        raise CatalogError("The network was not found.")
    delete = fields["delete"] == "1"
    if delete and existing is None:
        raise CatalogError("Choose a network to delete.")
    key, name, connection = (fields[field].strip() for field in ("key", "name", "connection_name"))
    if not delete and (not VARIABLE_NAME_PATTERN.fullmatch(key) or not name or not name.isprintable()
                       or len(name) > 120 or (connection and not connection.isprintable()) or len(connection) > 120):
        raise CatalogError("Enter a name, a template key made of letters, numbers and underscores, and an optional connection name.")
    if not delete and any(item["id"] != record_id and (
        item.get("key") == key or str(item.get("name") or "").casefold() == name.casefold()
    ) for item in document["records"]):
        raise CatalogError("The network name or template key is already in use.")
    if not delete and any(token not in CONNECTION_NAME_PLACEHOLDERS for token in CONNECTION_NAME_TOKEN.findall(connection)):
        raise CatalogError("Connection names support only interface_key, interface_name, and device_name placeholders.")
    changes, sources = _network_source_changes(config, existing, key, delete) if existing else ({}, {})
    records = document["records"]
    network_fields = dict(name=name, key=key, connection_name=connection)
    if not delete:
        network_fields.update({field: fields[field].strip() for field in ("vlan_id", "firewall_zone", "ipv4_network", "ipv4_netmask", "ipv4_gateway")})
        try:
            subnet = _managed_ipv4_subnet(network_fields)
            _managed_ipv4_gateway(network_fields, subnet)
        except ValueError as error:
            raise CatalogError(str(error)) from error
        if subnet is not None:
            network_fields.update(ipv4_network=str(subnet.network_address), ipv4_netmask=str(subnet.netmask))
    if delete:
        records.remove(existing)
    elif existing:
        existing.update(network_fields)
    else:
        records.append({"id": fields["new_id"], **network_fields})
    encoded = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
    changes["networks"] = (target, metadata, payload, encoded)
    if not delete or sources or len(changes) > 1:
        # Use an empty catalog for the baseline on first save so unrelated
        # mappings do not appear to become invalid merely by creating the file.
        _, before = _validated_catalog_snapshot(
            config, catalog_payloads={"networks": payload if payload is not None else b"schema_version: 1\nrecords: []\n"}
        )
        _, after = _validated_catalog_snapshot(config, catalog_payloads={name: change[3] for name, change in changes.items()},
                                              template_sources={path: updated for path, (_, updated) in sources.items()})
        existing_errors = {(f.catalog, f.record_id, f.message) for f in before if f.severity == "error"}
        for item in after:
            if item.severity != "error":
                continue
            if item.catalog == "networks" and item.record_id == (record_id or fields["new_id"]):
                raise CatalogError(item.message)
            if (item.catalog, item.record_id, item.message) not in existing_errors:
                raise CatalogError(f"{item.resource}: {item.message}")
    plan = list(changes.values())
    for path, (previous, source) in sources.items():
        original, current = _managed_file_snapshot(path, "template source", create=True, max_bytes=config.max_template_bytes)
        if original is None or current != previous.encode("utf-8"):
            raise HostCatalogConflict("A template source changed. Review the change again.")
        updated = source.encode("utf-8")
        if len(updated) > config.max_template_bytes:
            raise CatalogError("The renamed template source exceeds MAX_TEMPLATE_BYTES.")
        plan.append((path, original, current, updated))
    return plan


def _network_editor(config, identity, environ, params, body):
    action = "network_change"
    network_id = _query_value(params, "id")
    query = html.escape(urlencode({"action": action, **({"id": network_id} if network_id else {})}))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    method = environ.get("REQUEST_METHOD", "GET")

    def page(content, status="200 OK"):
        return _html_response("Manage network", content, status, public=False, identity=identity, config=config)

    def form(fields, token, preview=False):
        if fields["delete"] == "1":
            inputs = f'<p>Delete {html.escape(fields["name"])}?</p>'
            inputs += "".join(f'<input type="hidden" name="{key}" value="{html.escape(fields[key])}">'
                              for key in NETWORK_FORM_FIELDS)
        else:
            hints = {
                "name": " <small>(shown in the app)</small>",
                "key": " <small>(used in template references)</small>",
            }
            inputs = "".join(
                f'<label for="network-{key}">{label}{hints.get(key, "")}</label>'
                f'<input id="network-{key}" name="{key}" value="{html.escape(fields[key])}">'
                for key, label in NETWORK_FORM_FIELDS.items()
            )
        if preview:
            inputs = "".join(f'<input type="hidden" name="{key}" value="{html.escape(fields[key])}">'
                             for key in NETWORK_FORM_FIELDS)
        button = "Confirm change" if preview else "Preview change"
        return (f'<form method="post" action="?{query}">{inputs}'
                f'<input type="hidden" name="csrf" value="{token}"><input type="hidden" name="delete" value="{fields["delete"]}">'
                f'<input type="hidden" name="new_id" value="{fields["new_id"]}">'
                f'<p><button name="intent" value="{"save" if preview else "preview"}">{button}</button> '
                '<a href="?action=networks">Cancel</a></p></form>')

    if len(secret) < 32:
        return page("<p>Network changes require a configured CSRF secret.</p>", "503 Service Unavailable")
    if method not in ("GET", "POST"):
        return page("<p>This action requires GET or POST.</p>", "405 Method Not Allowed")
    try:
        if method == "GET":
            networks = load_catalog(config.networks_file) if os.path.lexists(config.networks_file) else []
            current = next((item for item in networks if item["id"] == network_id), {})
            if network_id and not current:
                return page("<p>The network was not found.</p>", "404 Not Found")
            fields = {key: str(current.get(key) or "") for key in NETWORK_FORM_FIELDS}
            fields["delete"] = "1" if _query_value(params, "delete") == "1" else "0"
            fields["new_id"] = str(uuid.uuid4())
            token = _host_edit_token(secret, identity.username, network_id, fields["new_id"], action)
            return page(form(fields, token))
        if len(body) > HOST_FORM_LIMIT or environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit a valid URL-encoded network form.</p>", "400 Bad Request")
        try:
            values = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True,
                              max_num_fields=len(NETWORK_FORM_FIELDS) + 4)
            if set(values) != {*NETWORK_FORM_FIELDS, "delete", "new_id", "csrf", "intent"}:
                raise ValueError
            fields = {key: value[0] for key, value in values.items()}
            if (str(uuid.UUID(fields["new_id"])) != fields["new_id"] or fields["delete"] not in ("0", "1")
                or fields["intent"] not in ("preview", "save")):
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>The network form is invalid.</p>", "400 Bad Request")
        if fields["intent"] == "preview":
            token = _host_edit_token(secret, identity.username, network_id, fields["new_id"], action)
            if not hmac.compare_digest(fields["csrf"], token):
                return page("<p>The network form could not be verified.</p>", "403 Forbidden")
        with ExitStack() as locks:
            if fields["intent"] == "save":
                for catalog in CATALOG_ACTIONS:
                    locks.enter_context(_managed_file_lock(config.lock_dir, f"{catalog}.yaml.lock", "Network change"))
            plan = _network_plan(config, network_id, fields)
            if fields["intent"] == "save":
                catalog_paths = {getattr(config, definition[1]) for definition in CATALOG_ACTIONS.values()}
                for path, _, _, _ in sorted(plan, key=lambda item: item[0]):
                    if path not in catalog_paths:
                        lock = f"template-source-{_host_catalog_revision(os.fsencode(path))}.lock"
                        locks.enter_context(_managed_file_lock(config.lock_dir, lock, "Template source"))
                plan = _network_plan(config, network_id, fields)
            signature = json.dumps([fields["delete"], [(path, _managed_file_state(metadata, old),
                         _host_catalog_revision(new)) for path, metadata, old, new in plan]], sort_keys=True)
            token = _host_edit_token(secret, identity.username, network_id or fields["new_id"], signature, action)
            if fields["intent"] == "preview":
                files = []
                catalog_paths = {getattr(config, definition[1]) for definition in CATALOG_ACTIONS.values()}
                for path, _, old, new in plan:
                    items = ""
                    if path in catalog_paths and old is not None:
                        prior = {item["id"]: item for item in _parse_catalog_document(old)["records"]}
                        updated = _parse_catalog_document(new)["records"]
                        changed = [str(item.get("name") or item.get("hostname") or item["id"])
                                   for item in updated if prior.get(item["id"]) != item]
                        if changed:
                            items = " · " + html.escape(", ".join(changed))
                    files.append(f"<li><code>{html.escape(path)}</code>{items}</li>")
                name, key = html.escape(fields["name"]), html.escape(fields["key"])
                summary = f"<p>Delete {name}?</p>" if fields["delete"] == "1" else f"<p>{name} · <code>networks.{key}</code></p>"
                if fields["delete"] != "1":
                    subnet = _managed_ipv4_subnet({field: fields[field].strip() for field in NETWORK_FORM_FIELDS})
                    if subnet is not None:
                        summary += f"<p>IPv4 subnet <code>{subnet}</code> ({subnet.netmask})</p>"
                    if fields["firewall_zone"].strip():
                        zone = html.escape(fields["firewall_zone"].strip())
                        summary += f"<p>Default firewall zone <code>{zone}</code></p>"
                    if fields["vlan_id"].strip():
                        vlan = html.escape(fields["vlan_id"].strip())
                        summary += f"<p>Default VLAN ID <code>{vlan}</code></p>"
                    if fields["ipv4_gateway"].strip():
                        gateway = html.escape(fields["ipv4_gateway"].strip())
                        summary += f"<p>IPv4 gateway <code>{gateway}</code></p>"
                return page(f'<h2>Review network change</h2>{summary}<p>Files to update</p><ul>{"".join(files)}</ul>' + form(fields, token, True))
            if not hmac.compare_digest(fields["csrf"], token):
                raise HostCatalogConflict("The network or a dependent file changed. Preview the change again.")
            event = str(uuid.uuid4())
            target_id = network_id or fields["new_id"]
            if fields["delete"] != "1":
                # Stamp the confirmed save after token verification so preview
                # and confirmation can hash the same proposed catalog.
                index = next(i for i, item in enumerate(plan) if item[0] == config.networks_file)
                path, metadata, old, new = plan[index]
                document = _parse_catalog_document(new)
                record = next(item for item in document["records"] if item["id"] == target_id)
                record.update(updated_at=datetime.now(timezone.utc).isoformat(), updated_by=identity.username)
                stamped = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
                plan[index] = (path, metadata, old, stamped)
            attempted = []
            pending = os.path.join(config.lock_dir, "network-change-pending.json")
            if os.path.lexists(pending):
                raise HostCatalogConflict("Review the pending network change recovery record before retrying.")
            if len(plan) > 1:
                for path, _, old, _ in plan:
                    if old is not None:
                        _check_backup_capacity(config, "network-change", path)
            with _open_host_audit(config) as audit:
                _host_edit_audit(audit, identity, event, target_id, "prepared", action)
                recovery = []
                if len(plan) > 1:
                    for path, metadata, old, new in plan:
                        backup = _backup_published_file(config, "network-change", path, old, new, target_id, identity.username) if old is not None else None
                        recovery.append({"target": path, "backup": backup, "previous": _managed_file_state(metadata, old),
                                         "proposed_sha256": _host_catalog_revision(new)})
                    _install_managed_file(pending, "network recovery record", None, json.dumps(recovery).encode(), 0o600)
                try:
                    for path, metadata, old, new in plan:
                        mode = stat.S_IMODE(metadata.st_mode) if metadata is not None else 0o640
                        row = SnapshotOutput("network", "network configuration", path, True, "", "", new,
                                               _managed_file_state(metadata, old), None)
                        attempted.append((row, metadata, old, mode))
                        _install_managed_file(path, row.label, metadata, new, mode)
                except (OSError, CatalogError, HostCatalogConflict):
                    failed = _rollback_snapshot(attempted)
                    _host_edit_audit(audit, identity, event, target_id, "rollback_incomplete" if failed else "rolled_back", action)
                    if failed:
                        return page("<p>Rollback was incomplete. Review network-change-pending.json in LOCK_DIR.</p>", "500 Internal Server Error")
                    if recovery:
                        _clear_snapshot_recovery(pending)
                    raise
                _host_edit_audit(audit, identity, event, target_id, "saved", action)
                if recovery:
                    _clear_snapshot_recovery(pending)
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f"<p>{html.escape(str(error))}</p>", "409 Conflict")
    except CatalogError as error:
        return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")
    except OSError as error:
        return page("<p>The network change could not be confirmed.</p>" + _file_error_detail(config, "Save network", error),
                    "500 Internal Server Error")
    location = "?action=networks" if fields["delete"] == "1" else "?" + urlencode({"action": "network_view", "id": target_id})
    return Response("303 See Other", (("Location", location), ("Cache-Control", "no-store")), b"")


def _catalog_editor(action, environ, body, record_id, config, identity):
    kind = action.partition("_")[0]
    catalog = f"{kind}s"
    installer = kind == "installer"
    template = kind == "template"
    creating = action in (f"{kind}_create", f"{kind}_create_submit")
    submit = f"{kind}_create_submit" if creating else f"{kind}_update"
    title = f"{'Add' if creating else 'Edit'} {kind}"
    labels = {"name": "Name", "description": "Description"}
    if installer:
        labels.update({
            "os_family": "OS family", "os_version": "OS version",
            "source_type": "Source type", "source_path": "Tree path or network URL", "iso_path": "ISO path",
            "kernel_path": "Kernel path", "initrd_path": "Initrd path", "efi_path": "EFI executable path",
            "kickstart_path": "Kickstart retrieval location", "stage2_path": "Rescue stage2 location",
        })
    elif template:
        labels.update({
            "template_type": "Template type", "content_path": "Template source path", "installer_id": "Installer",
            "optional_variables": "Optional variables (one per line)", "required_variables": "Required variables (one per line)",
            "variable_defaults": "Variable defaults (one key=value per line)",
        })
    else:
        labels["role_path"] = "Role path"
    labels["enabled"] = "Enabled"

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    method = "POST" if action == submit else "GET"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page(f"<p>{kind.capitalize()} editing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if action == f"{kind}_create":
        record_id = str(uuid.uuid4())
    if not record_id:
        return page(f"<p>A {kind} record ID is required.</p>", "400 Bad Request")
    if creating:
        try:
            if str(uuid.UUID(record_id)) != record_id:
                raise ValueError
        except ValueError:
            return page(f"<p>The {kind} record ID is invalid.</p>", "400 Bad Request")
    path_field = CATALOG_ACTIONS[catalog][1]
    target = getattr(config, path_field)
    other_files = [
        getattr(config, definition[1]) for name, definition in CATALOG_ACTIONS.items() if name != catalog
    ]
    other_files.extend((config.site_config_file, config.audit_log_file, config.dhcp_config_file,
                        config.dhcp_hosts_file, config.inventory_output_file))
    if not os.path.isabs(target) or any(os.path.realpath(target) == os.path.realpath(path) for path in other_files if path):
        return page(f"<p>{path_field.upper()} must be a separate, absolute catalog path.</p>", "400 Bad Request")
    detail_url = "?" + urlencode({"action": f"{kind}_view", "id": record_id})
    submit_url = html.escape("?" + urlencode({"action": submit, "id": record_id}), quote=True)
    reload_url = f"?action={kind}_create" if creating else "?" + urlencode({"action": f"{kind}_edit", "id": record_id})
    cancel_url = f"?action={catalog}" if creating else detail_url

    disable_message = (
        "Reassign the installer on Ready or Staged hosts before disabling it." if installer
        else "Reassign the template on Ready or Staged hosts before disabling it." if template
        else "Remove the role from Ready or Staged hosts and their selected templates before disabling it."
    )

    def form(values, revision, error="", dependencies="", role_ids=None):
        token = _host_edit_token(secret, identity.username, record_id, revision, submit)
        fields = []
        for name, label in labels.items():
            raw = values.get(name)
            if name in ("optional_variables", "required_variables") and isinstance(raw, list):
                raw = "\n".join(str(value) for value in raw)
            elif name == "variable_defaults":
                defaults = raw if isinstance(raw, dict) else {}
                raw = _format_template_variables({
                    key: value for key, value in defaults.items()
                    if _editable_template_variable(key, value, allow_dotted=True)
                })
            value = html.escape(raw, quote=True) if isinstance(raw, str) else ""
            fields.append(f'<label for="{name}">{label}</label>')
            if name in {"description", "optional_variables", "required_variables", "variable_defaults"}:
                fields.append(f'<textarea id="{name}" name="{name}">{value}</textarea>')
            elif name == "enabled":
                enabled = raw is not False and raw != "false"
                fields.append(
                    '<select id="enabled" name="enabled">'
                    f'<option value="true"{"" if not enabled else " selected"}>Yes</option>'
                    f'<option value="false"{"" if enabled else " selected"}>No</option></select>'
                )
            elif name in ("source_type", "template_type"):
                choices = (
                    (("", "Select a source type"), ("tree", "Tree"), ("iso", "ISO"), ("network", "Network"))
                    if name == "source_type" else
                    (("", "Select a template type"), ("kickstart", "Kickstart"), ("boot", "Boot"), ("ansible", "Ansible"))
                )
                options = "".join(
                    f'<option value="{choice}"{" selected" if raw == choice else ""}>{text}</option>'
                    for choice, text in choices
                )
                fields.append(f'<select id="{name}" name="{name}" required>{options}</select>')
            elif name == "installer_id":
                try:
                    installers = load_catalog(config.installers_file)
                except CatalogError:
                    installers = []
                options = {"": "No installer"}
                options.update((item["id"], str(item.get("name") or item["id"]))
                               for item in installers if item.get("enabled", True) is not False)
                selected = raw if isinstance(raw, str) else ""
                if selected not in options:
                    options[selected] = f"{selected} (unavailable)"
                items = "".join(
                    '<option value="{}"{}>{}</option>'.format(html.escape(key, quote=True),
                     " selected" if key == selected else "", html.escape(text))
                    for key, text in options.items()
                )
                fields.append(f'<select id="{name}" name="{name}">{items}</select>')
            else:
                required = " required" if name in {"name", "kernel_path", "initrd_path", "efi_path", "role_path", "content_path"} else ""
                fields.append(f'<input id="{name}" name="{name}" value="{value}"{required}>')
        if template:
            try:
                roles = load_catalog(config.roles_file)
            except CatalogError:
                roles = []
            selected = values.get("role_ids", []) if role_ids is None else role_ids
            selected = [item for item in selected if isinstance(item, str)] if isinstance(selected, list) else []
            options = {item["id"]: str(item.get("name") or item["id"]) for item in roles if item.get("enabled", True) is not False}
            fields.append(_host_role_picker(selected, options))
        if template:
            try:
                networks = load_catalog(config.networks_file) if os.path.lexists(config.networks_file) else []
            except CatalogError:
                networks = []
            selected_networks = values.get("network_ids", [])
            if not isinstance(selected_networks, list):
                selected_networks = []
            if networks:
                choices = []
                for item in sorted(networks, key=lambda record: str(record.get("name") or "").casefold()):
                    key = item["id"]
                    checked = " checked" if key in selected_networks else ""
                    choices.append(f'<label><input type="checkbox" name="network_ids" value="{html.escape(key)}"{checked}> '
                                   f'{html.escape(str(item.get("name") or key))}</label>')
                fields.append('<fieldset><legend>Allowed networks</legend>' + "".join(choices) + "</fieldset>")
        message = f'<p role="alert">{html.escape(error)}</p>' if error else ""
        guidance = (
            "<p>Architecture: x86_64. Boot mode: UEFI. Boot paths are relative to the TFTP root.</p>" if installer
            else "<p>Use an existing source file under TEMPLATES_ROOT for boot or Kickstart, or under ANSIBLE_ROOT for Ansible.</p>" if template
            else "<p>Enter the absolute path to the role directory under ANSIBLE_ROOT.</p>"
        )
        return (
            f'{message}{dependencies}{guidance}'
            f'<form method="post" action="{submit_url}">'
            f'<input type="hidden" name="revision" value="{revision}"><input type="hidden" name="csrf" value="{token}">'
            f'{"".join(fields)}<p><button type="submit">Save {kind}</button> '
            f'<a href="{html.escape(cancel_url, quote=True)}">Cancel</a></p></form>'
        )

    if method == "GET":
        try:
            _, payload = _managed_file_snapshot(target, f"{kind} catalog", create=True)
            if payload is None:
                raise CatalogError(f"The {kind} catalog must already exist.")
            records = _parse_catalog_document(payload)["records"]
        except (CatalogError, OSError):
            return page(f"<p>The {kind} catalog could not be read. See Validation.</p>", "500 Internal Server Error")
        record = {} if creating else next((item for item in records if item["id"] == record_id), None)
        if record is None:
            return page(f"<p>The {kind} was not found.</p>", "404 Not Found")
        if record.get("retired") is True:
            return page(f"<p>Restore this {kind} before editing it.</p>", "409 Conflict")
        dependencies = ""
        if not creating:
            try:
                catalogs = {"hosts": load_catalog(config.hosts_file), "templates": load_catalog(config.templates_file)}
                dependencies = _dependency_section(catalog, record, catalogs)
                if _ready_catalog_dependents(catalog, record_id, catalogs):
                    dependencies += f"<p>{disable_message}</p>"
            except CatalogError:
                dependencies = f"<p>{kind.capitalize()} references could not be loaded. See Validation.</p>"
        return page(form(record, _host_catalog_revision(payload), dependencies=dependencies))

    if len(body) > HOST_FORM_LIMIT:
        return page("<p>The form is too large.</p>", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page(f"<p>Submit the URL-encoded {kind} form.</p>", "415 Unsupported Media Type")
    try:
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True,
                          errors="strict", max_num_fields=len(labels) + 2 + (2 * HOST_ROLE_LIMIT if template else 0))
        role_ids = fields.pop("role_ids", []) if template else []
        network_ids = fields.pop("network_ids", []) if template else []
        if max(len(role_ids), len(network_ids)) > HOST_ROLE_LIMIT:
            raise ValueError
        if set(fields) != {*labels, "revision", "csrf"} or any(len(values) != 1 for values in fields.values()):
            raise ValueError
        revision, token = fields["revision"][0], fields["csrf"][0]
        if not re.fullmatch(r"[0-9a-f]{64}", revision) or not re.fullmatch(r"[0-9a-f]{64}", token):
            raise ValueError
    except (ValueError, UnicodeError):
        return page(f"<p>The {kind} form is invalid.</p>", "400 Bad Request")
    if not hmac.compare_digest(token, _host_edit_token(secret, identity.username, record_id, revision, submit)):
        return page(f"<p>The {kind} form could not be verified.</p>", "403 Forbidden")
    values = {name: fields[name][0].strip() if name != "description" else fields[name][0] for name in labels}
    form_values = {**values, "network_ids": network_ids} if template else values
    if values["enabled"] not in {"true", "false"}:
        return page("<p>Choose Yes or No for Enabled.</p>", "400 Bad Request")
    defaults = {}
    if template:
        try:
            defaults = _parse_template_variables(values["variable_defaults"], allow_dotted=True)
        except CatalogError as error:
            return page(form(form_values, revision, str(error), role_ids=role_ids), "400 Bad Request")
    event_id = str(uuid.uuid4())
    step = f"Open the audit log at {config.audit_log_file}"
    try:
        with _open_host_audit(config, target) as audit:
            def prepare(payload):
                nonlocal step
                step = f"Validate the updated {kind} catalog"
                if os.stat(target, follow_symlinks=False).st_nlink != 1:
                    raise CatalogError(f"The {kind} catalog must have only one link.")
                document = _parse_catalog_document(payload)
                records = document["records"]
                record = next((item for item in records if item["id"] == record_id), None)
                timestamp = datetime.now(timezone.utc).isoformat()
                if creating:
                    if record is not None:
                        raise HostCatalogConflict(f"This {kind} already exists.")
                    record = {"id": record_id, "enabled": True, "created_at": timestamp, "created_by": identity.username}
                    records.append(record)
                elif record is None:
                    raise HostCatalogConflict(f"The {kind} no longer exists.")
                if record.get("retired") is True:
                    raise CatalogError(f"Restore this {kind} before editing it.")
                disabling = not creating and record.get("enabled", True) is not False and values["enabled"] == "false"
                previous_installer = record.get("installer_id")
                old_roles = record.get("role_ids", [])
                old_roles = {name for name in old_roles if isinstance(name, str)} if isinstance(old_roles, list) else set()
                if any(item["id"] != record_id and isinstance(item.get("name"), str)
                       and item["name"].strip().casefold() == values["name"].casefold() for item in records):
                    raise CatalogError(f"The name duplicates another {kind}.")
                for name, value in values.items():
                    if name == "enabled":
                        record[name] = value == "true"
                    elif name in ("optional_variables", "required_variables"):
                        record[name] = [line.strip() for line in value.splitlines() if line.strip()]
                    elif name == "variable_defaults":
                        existing = record.get(name, {})
                        preserved = {
                            key: item for key, item in existing.items() if isinstance(key, str) and _sensitive_key(key)
                        } if isinstance(existing, dict) else {}
                        record[name] = {**preserved, **defaults}
                    elif value:
                        record[name] = value
                    else:
                        record.pop(name, None)
                if installer:
                    record.update(architecture="x86_64", boot_modes=["uefi"])
                elif template:
                    record["role_ids"] = role_ids
                    if network_ids or "network_ids" in record:
                        record["network_ids"] = network_ids
                record.update(updated_at=timestamp, updated_by=identity.username)
                updated = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
                catalogs, findings = _validated_catalog_snapshot(config, catalog_payloads={catalog: updated})
                if disabling and _ready_catalog_dependents(catalog, record_id, catalogs):
                    raise CatalogError(disable_message)
                errors = [item for item in findings if item.severity == "error"]
                for item in errors:
                    if not item.catalog or (item.catalog == catalog and item.record_id == record_id):
                        raise CatalogError(item.message)
                if template:
                    bad = {(item.catalog, item.record_id) for item in errors}
                    selected_installer = record.get("installer_id")
                    if selected_installer and selected_installer != previous_installer and not any(
                        item["id"] == selected_installer and item.get("enabled", True) is not False
                        and ("installers", item["id"]) not in bad for item in catalogs["installers"]
                    ):
                        raise CatalogError("Select an enabled installer without blocking findings.")
                    available_roles = {
                        item["id"] for item in catalogs["roles"] if item.get("enabled", True) is not False
                        and ("roles", item["id"]) not in bad
                    }
                    if set(role_ids) - old_roles - available_roles:
                        raise CatalogError("Select enabled roles without blocking findings.")
                downstream = {
                    (item.catalog, item.record_id, item.message) for item in errors if item.catalog in {"hosts", "templates"}
                }
                if downstream:
                    _, before = _validated_catalog_snapshot(config, catalog_payloads={catalog: payload})
                    previous = {
                        (item.catalog, item.record_id, item.message) for item in before if item.severity == "error"
                    }
                    if downstream - previous:
                        raise CatalogError("This edit introduces validation errors on a dependent host or template.")
                step = f"Write the {kind} audit record"
                _host_edit_audit(audit, identity, event_id, record_id, "prepared", submit)
                step = f"Replace the {kind} catalog at {target}"
                return updated

            step = f"Lock and read the {kind} catalog at {target}"
            _replace_managed_file(target, config.lock_dir, f"{catalog}.yaml.lock", revision, prepare, f"{kind} catalog")
            step = f"Record the completed {kind} save"
            _host_edit_audit(audit, identity, event_id, record_id, "saved", submit)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="{html.escape(reload_url, quote=True)}">Reload form</a>.</p>', "409 Conflict")
    except CatalogError as error:
        safe_values = {**form_values, "variable_defaults": defaults} if template else values
        return page(form(safe_values, revision, str(error), role_ids=role_ids), "400 Bad Request")
    except OSError as error:
        return page(f"<p>The save could not be confirmed. Check the {kind} catalog and audit log before retrying.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    return Response("303 See Other", (("Location", detail_url), ("Cache-Control", "no-store")), b"")


def _template_source_form_limit(config: Config) -> int:
    return 6 * config.max_template_bytes + 4096


def _edit_template_source(action, environ, body, record_id, config, identity):
    title = "Edit template source"

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    method = "GET" if action == "template_source_edit" else "POST"
    if environ.get("REQUEST_METHOD", "GET") != method:
        response = page(f"<p>This action requires {method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Template source editing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if not record_id:
        return page("<p>A template record ID is required.</p>", "400 Bad Request")
    detail = "?" + urlencode({"action": "template_view", "id": record_id})
    edit = html.escape("?" + urlencode({"action": "template_source_edit", "id": record_id}), quote=True)
    submit = html.escape("?" + urlencode({"action": "template_source_update", "id": record_id}), quote=True)

    def editable_target():
        templates = load_catalog(config.templates_file)
        template = next((item for item in templates if item["id"] == record_id), None)
        if template is None:
            return None
        if template.get("retired") is True:
            raise CatalogError("Restore this template before editing its source.")
        path = template.get("content_path")
        root = _template_content_root(template.get("template_type"), config)
        if not _valid_template_source_root(template.get("template_type"), config):
            raise CatalogError("TEMPLATES_ROOT must be absolute and separate from TFTP_ROOT and KICKSTART_ROOT.")
        if not root or not isinstance(path, str) or not _inside(path, root) or os.path.islink(path):
            raise CatalogError("The template source must be a regular file inside its configured root.")
        protected = [
            *(getattr(config, definition[1]) for definition in CATALOG_ACTIONS.values()),
            config.site_config_file, config.audit_log_file, config.dhcp_config_file, config.dhcp_hosts_file,
            config.inventory_output_file,
        ]
        for host in load_catalog(config.hosts_file):
            protected.extend((_boot_publish_target(host, config), _kickstart_publish_target(host, config)))
        for installer in load_catalog(config.installers_file):
            protected.extend(
                os.path.join(config.tftp_root, installer[field]) for field in ("kernel_path", "initrd_path", "efi_path")
                if isinstance(installer.get(field), str) and installer[field]
            )
        target = os.path.realpath(path)
        if any(target == os.path.realpath(item) for item in protected if item) or any(
            _inside(target, directory) for directory in (config.lock_dir, config.backup_dir, config.generated_output_dir)
        ):
            raise CatalogError("The template source overlaps a managed input or output file.")
        return target

    def token_for(target, revision):
        return _host_edit_token(secret, identity.username, record_id, f"{target}:{revision}", "template_source_update")

    def form(target, source, revision, error=""):
        message = f'<p role="alert">{html.escape(error)}</p>' if error else ""
        return (
            f'{message}<p>Source file <code>{html.escape(target)}</code></p>'
            f'<form method="post" action="{submit}">'
            f'<input type="hidden" name="revision" value="{revision}">'
            f'<input type="hidden" name="csrf" value="{token_for(target, revision)}">'
            '<label for="template-source">Template source</label>'
            f'<textarea id="template-source" name="source" rows="24" cols="100" spellcheck="false" '
            f'style="max-width:100%;font-family:monospace">\n{html.escape(source)}</textarea>'
            f'<p><button type="submit">Save source</button> <a href="{html.escape(detail, quote=True)}">Cancel</a></p></form>'
        )

    step = "Read the template source"
    source = None
    try:
        target = editable_target()
        if target is None:
            return page("<p>The template was not found.</p>", "404 Not Found")
        if method == "GET":
            _, original = _managed_file_snapshot(target, "template source", create=True, max_bytes=config.max_template_bytes)
            if original is None:
                raise CatalogError("The template source does not exist.")
            try:
                source = original.decode("utf-8")
            except UnicodeError as error:
                raise CatalogError("The template source must be UTF-8.") from error
            return page(form(target, source, _host_catalog_revision(original)))
        if len(body) > _template_source_form_limit(config):
            return page("<p>The source form is too large.</p>", "413 Payload Too Large")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
            return page("<p>Submit the URL-encoded source form.</p>", "415 Unsupported Media Type")
        try:
            fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=3)
            if set(fields) != {"source", "revision", "csrf"} or any(len(values) != 1 for values in fields.values()):
                raise ValueError
            revision, token = fields["revision"][0], fields["csrf"][0]
            if any(not re.fullmatch(r"[0-9a-f]{64}", value) for value in (revision, token)):
                raise ValueError
        except (ValueError, UnicodeError):
            return page("<p>The source form is invalid.</p>", "400 Bad Request")
        if not hmac.compare_digest(token, token_for(target, revision)):
            return page("<p>The source form could not be verified. Reload the editor.</p>", "403 Forbidden")
        source = fields["source"][0].replace("\r\n", "\n").replace("\r", "\n")
        content = source.encode("utf-8")
        if len(content) > config.max_template_bytes or "\x00" in source:
            return page(form(target, source, revision, "Source exceeds MAX_TEMPLATE_BYTES or contains a NUL character."), "400 Bad Request")
        event_id = str(uuid.uuid4())
        step = "Open the audit log"
        with _open_host_audit(config, target) as audit:
            def prepare(previous):
                nonlocal step
                if editable_target() != target or os.stat(target, follow_symlinks=False).st_nlink != 1:
                    raise HostCatalogConflict("The template source path changed. Reload the editor.")
                if previous.replace(b"\r\n", b"\n").replace(b"\r", b"\n") == content:
                    return previous
                step = "Validate the proposed template source"
                catalogs, findings = _validated_catalog_snapshot(config, template_sources={target: source})
                affected = {
                    item["id"] for item in catalogs["templates"]
                    if isinstance(item.get("content_path"), str) and os.path.realpath(item["content_path"]) == target
                }
                for item in findings:
                    if item.severity == "error" and (not item.catalog or (item.catalog == "templates" and item.record_id in affected)):
                        location = f" ({item.location})" if item.location else ""
                        raise CatalogError(item.message + location)
                host_errors = {(item.record_id, item.message) for item in findings if item.catalog == "hosts" and item.severity == "error"}
                if host_errors:
                    _, before = _validated_catalog_snapshot(config)
                    old_errors = {(item.record_id, item.message) for item in before if item.catalog == "hosts" and item.severity == "error"}
                    if host_errors - old_errors:
                        raise CatalogError("This source introduces errors on a dependent host. Check its template variables.")
                step = "Back up the template source"
                _backup_published_file(config, "template-source", target, previous, content, record_id, identity.username)
                step = "Write the template source audit record"
                _host_edit_audit(audit, identity, event_id, record_id, "prepared", action)
                step = "Replace the template source"
                return content

            step = "Lock and read the template source"
            lock = f"template-source-{_host_catalog_revision(os.fsencode(target))}.lock"
            updated = _replace_managed_file(target, config.lock_dir, lock, revision, prepare, "template source")
            if updated != revision:
                step = "Record the completed template source save"
                _host_edit_audit(audit, identity, event_id, record_id, "saved", action)
    except BackupLimit as error:
        return _backup_limit_page(page, config, identity, secret, error)
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="{edit}">Reload editor</a>.</p>', "409 Conflict")
    except CatalogError as error:
        if method == "POST" and source is not None:
            return page(form(target, source, revision, str(error)), "400 Bad Request")
        return page(f'<p role="alert">{html.escape(str(error))}</p>', "400 Bad Request")
    except OSError as error:
        return page("<p>The source save could not be confirmed. Check the source, backup directory, and audit log.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    return Response("303 See Other", (("Location", detail + "&result=source_saved"), ("Cache-Control", "no-store")), b"")


def _host_lifecycle(action: str, environ: Mapping[str, str], body: bytes, record_id: str, config: Config, identity: Identity) -> Response:
    retiring = action == "host_retire"
    title = "Retire host" if retiring else "Restore host"

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Host changes require a configured CSRF secret.</p>", "503 Service Unavailable")
    if not record_id:
        return page("<p>A host record ID is required.</p>", "400 Bad Request")
    detail_url = "?" + urlencode({"action": "host_view", "id": record_id})
    action_url = "?" + urlencode({"action": action, "id": record_id})
    method = environ.get("REQUEST_METHOD", "GET")
    if method == "GET":
        try:
            with open(config.hosts_file, "rb") as stream:
                payload = stream.read()
            records = _parse_catalog_document(payload)["records"]
        except (OSError, CatalogError):
            return page("<p>The host catalog could not be read. See Validation.</p>", "500 Internal Server Error")
        record = next((item for item in records if item["id"] == record_id), None)
        if record is None:
            return page("<p>The host was not found.</p>", "404 Not Found")
        revision = _host_catalog_revision(payload)
        token = _host_edit_token(secret, identity.username, record_id, revision, action)
        description = (
            "Retirement excludes this host from future provisioning and keeps its record and history."
            if retiring else "The host will return to Unconfigured and stay disabled until you enable it."
        )
        return page(
            f'<p>{title} <strong>{html.escape(str(record.get("hostname") or record_id))}</strong>?</p><p>{description}</p>'
            f'<form method="post" action="{html.escape(action_url, quote=True)}">'
            f'<input type="hidden" name="revision" value="{revision}"><input type="hidden" name="csrf" value="{token}">'
            f'<button type="submit">{title}</button> <a href="{html.escape(detail_url, quote=True)}">Cancel</a></form>'
        )
    if method != "POST":
        response = page("<p>This action requires GET or POST.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", "GET, POST"),))
    if len(body) > HOST_FORM_LIMIT:
        return page("<p>The host form is too large.</p>", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page("<p>Submit the URL-encoded host form.</p>", "415 Unsupported Media Type")
    try:
        fields = parse_qs(body.decode("utf-8"), strict_parsing=True, errors="strict", max_num_fields=2)
        if set(fields) != {"csrf", "revision"} or any(len(values) != 1 for values in fields.values()):
            raise ValueError
        token, revision = fields["csrf"][0], fields["revision"][0]
    except (ValueError, UnicodeError):
        return page("<p>The confirmation form is invalid.</p>", "400 Bad Request")
    if not re.fullmatch(r"[0-9a-f]{64}", token) or not hmac.compare_digest(
        token, _host_edit_token(secret, identity.username, record_id, revision, action)
    ):
        return page("<p>The confirmation could not be verified. Reload Host Detail and try again.</p>", "403 Forbidden")
    event_id = str(uuid.uuid4())
    step = f"Open the audit log at {config.audit_log_file}"
    try:
        with _open_host_audit(config) as audit:
            def prepare(payload):
                nonlocal step
                document = _parse_catalog_document(payload)
                record = next((item for item in document["records"] if item["id"] == record_id), None)
                if record is None:
                    raise CatalogError("The host no longer exists.")
                state = record.get("provisioning_state")
                if state == "provisioning":
                    raise CatalogError("The host is currently provisioning. Wait for the operation to finish.")
                if retiring == (state == "retired"):
                    raise CatalogError("The host is already retired." if retiring else "Only retired hosts can be restored.")
                record.update(
                    provisioning_state="retired" if retiring else "unconfigured", enabled=False,
                    updated_at=datetime.now(timezone.utc).isoformat(), updated_by=identity.username,
                )
                updated = yaml.safe_dump(document, sort_keys=False, allow_unicode=True).encode("utf-8")
                step = "Write the host lifecycle audit record"
                _host_edit_audit(audit, identity, event_id, record_id, "prepared", action)
                step = f"Replace the host catalog at {config.hosts_file}"
                return updated

            step = f"Lock and read the host catalog at {config.hosts_file}"
            _save_host_catalog(config, revision, prepare)
            try:
                _host_edit_audit(audit, identity, event_id, record_id, "saved", action)
            except OSError as error:
                return page("<p>The host was saved, but its audit completion could not be recorded.</p>"
                            + _file_error_detail(config, "Record the completed host lifecycle change", error),
                            "500 Internal Server Error")
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="{html.escape(action_url, quote=True)}">Reload confirmation</a>.</p>', "409 Conflict")
    except CatalogError as error:
        return page(f"<p>{html.escape(str(error))}</p>", "400 Bad Request")
    except OSError as error:
        return page("<p>The save could not be confirmed. Check the host catalog and audit log before retrying.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    result = "retired" if retiring else "restored"
    location = f"{detail_url}&result={result}"
    return Response("303 See Other", (("Location", location), ("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")), b"Host saved.\n")


def _clone_interface_rows(host):
    interfaces = host.get("interfaces")
    if not isinstance(interfaces, dict):
        return {}
    aliases = host.get("network_interfaces")
    aliases = aliases if isinstance(aliases, dict) else {}
    rows = {}
    for name, interface in interfaces.items():
        if not isinstance(name, str) or not INTERFACE_NAME_PATTERN.fullmatch(name) or not isinstance(interface, dict):
            continue
        row = {"interface_key": name, "device_name": _interface_value(interface, "device_name", name) or ""}
        if vlan_id := _interface_value(interface, "vlan_id"):
            row["vlan_id"] = vlan_id
        for field in ("interface_name", "connection_name", "firewall_zone", "ipv4_netmask", "ipv4_gateway"):
            if isinstance(value := interface.get(field), str):
                row[field] = value
        row["network_names"] = ", ".join(
            network for network, nic in aliases.items() if isinstance(network, str) and nic == name
        )
        if host.get("provisioning_interface") == name:
            row["provisioning"] = "yes"
        rows[len(rows)] = row
    return rows


def _host_editor(action: str, environ: Mapping[str, str], body: bytes, record_id: str, config: Config, identity: Identity) -> Response:
    cloning = action in ("host_clone", "host_clone_submit")
    creating = cloning or action in ("host_create", "host_create_submit")
    submit_action = "host_clone_submit" if cloning else "host_create_submit" if creating else "host_update"
    title = "Clone host" if cloning else "Add host" if creating else "Edit host"

    def page(content, status="200 OK"):
        return _html_response(title, content, status, public=False, identity=identity, config=config)

    method = environ.get("REQUEST_METHOD", "GET")
    required_method = "GET" if action in ("host_edit", "host_create", "host_clone") else "POST"
    if method != required_method:
        response = page(f"<p>This action requires {required_method}.</p>", "405 Method Not Allowed")
        return replace(response, headers=response.headers + (("Allow", required_method),))
    secret = environ.get("PROVMANAGER_CSRF_SECRET", "")
    if len(secret) < 32:
        return page("<p>Host editing requires a configured CSRF secret.</p>", "503 Service Unavailable")
    if action == "host_create":
        record_id = str(uuid.uuid4())
    if not record_id:
        return page("<p>A host record ID is required.</p>", "400 Bad Request")
    if cloning and "hosts_read" not in identity.capabilities:
        return page("<p>Access to the source host is required.</p>", "403 Forbidden")
    target_id = str(uuid.uuid4()) if cloning else record_id
    detail_url = "?" + urlencode({"action": "host_view", "id": target_id})
    if cloning:
        edit_url = "?" + urlencode({"action": "host_clone", "id": record_id})
        cancel_url = "?" + urlencode({"action": "host_view", "id": record_id})
    else:
        edit_url = "?action=host_create" if creating else "?" + urlencode({"action": "host_edit", "id": record_id})
        cancel_url = "?action=hosts" if creating else detail_url
    update_url = "?" + urlencode({"action": submit_action, "id": record_id})

    snapshot_name = ""

    def form(hostname, description, tags, roles, references, revision, error="",
             interface_edits=None, new_nics=None, removed_nics=(), variables_text=None):
        token = _host_edit_token(secret, identity.username, record_id, revision, submit_action)
        message = f'<p role="alert">{html.escape(error)}</p>' if error else ""
        catalogs, findings = _validated_catalog_snapshot(config)
        blocked = {(finding.catalog, finding.record_id) for finding in findings if finding.severity == "error"}
        role_options = {
            role["id"]: str(role.get("name") or role["id"])
            for role in sorted(catalogs["roles"], key=lambda item: item["id"])
            if role.get("enabled", True) is not False and ("roles", role["id"]) not in blocked
        }
        current_host = next((item for item in catalogs["hosts"] if item["id"] == target_id), {})
        if cloning:
            current_host = references
        if variables_text is None:
            current_variables = current_host.get("variables", {})
            editable = {
                name: value for name, value in current_variables.items() if _editable_template_variable(name, value)
            } if isinstance(current_variables, dict) else {}
            for name in _missing_editable_template_variables(current_host, catalogs, config):
                editable[name] = TEMPLATE_VALUE_PLACEHOLDER
            variables_text = _format_template_variables(editable)
        selected_template_ids = [references.get(field) for field in HOST_TEMPLATE_TYPES]
        variable_notes = []
        for template in catalogs["templates"]:
            if template["id"] not in selected_template_ids:
                continue
            allowed_names = _declared_template_names(template)
            required_names = _required_template_names(template, allowed_names, config)
            editable_names = {name for name in allowed_names if not _template_variable_from_form_fields(name)}
            defaults = template.get("variable_defaults", {})
            defaulted_names = {
                name for name in editable_names if isinstance(defaults, dict) and defaults.get(name) is not None
            }
            required_names = (required_names & editable_names) - defaulted_names
            optional_names = editable_names - required_names - defaulted_names
            if editable_names:
                label = html.escape(str(template.get("name") or template["id"]))
                groups = (
                    ("Value required", required_names),
                    ("Has a default", defaulted_names),
                    ("Optional", optional_names),
                )
                items = "".join(
                    f"<li>{heading}: {html.escape(', '.join(sorted(names)))}</li>"
                    for heading, names in groups if names
                )
                variable_notes.append(f"<li>{label}<ul>{items}</ul></li>")
        variable_help = "<p>Variables by selected template</p><ul>" + "".join(variable_notes) + "</ul>" if variable_notes else ""
        managed = os.path.lexists(config.networks_file)

        def vlan_default_checkbox(prefix, values):
            if not managed:
                return ""
            checked = " checked" if values.get("use_network_vlan") else ""
            return (f'<label><input type="checkbox" name="{prefix}use_network_vlan" value="yes"{checked}> '
                    'Use the selected network’s VLAN ID on save</label>')
        device_hint = " <small>(required)</small>"
        connection_hint = " <small>(Supports {{ interface_key }}, {{ interface_name }}, and {{ device_name }})</small>"
        interface_name_hint = " <small>(defaults to the interface key)</small>"
        vlan_hint = " <small>(1–4094, leave blank for untagged)</small>"
        network_default_hint = ' <small>(Leave blank to use the selected network’s default)</small>' if managed else ""
        network_options = {}
        kickstart_id = references.get("kickstart_template_id")
        for network in sorted(catalogs.get("networks", []), key=lambda item: str(item.get("name") or "").casefold()):
            key = network.get("key")
            if not isinstance(key, str) or not VARIABLE_NAME_PATTERN.fullmatch(key):
                continue
            templates = [item["id"] for item in catalogs["templates"] if item.get("template_type") == "kickstart"
                         and isinstance(item.get("network_ids"), list) and network["id"] in item["network_ids"]]
            try:
                subnet = _managed_ipv4_subnet(network)
            except ValueError:
                subnet = None
            network_options[key] = (str(network.get("name") or key), templates, subnet)

        def network_picker(prefix, selected, nic_name=""):
            if not managed:
                value = html.escape(selected if isinstance(selected, str) else ", ".join(selected), quote=True)
                key = prefix + "network_names"
                return (f'<label for="{key}">Network names <small>(comma-separated)</small></label>'
                        f'<input id="{key}" name="{key}" value="{value}">')
            selected = [key.strip() for key in selected.split(",") if key.strip()] if isinstance(selected, str) else selected
            options = []
            for key in dict.fromkeys([*network_options, *selected]):
                name, templates, subnet = network_options.get(key, (key, [], None))
                checked = key in selected
                available = kickstart_id in templates
                if not templates and not checked:
                    continue
                details = f' <small>({subnet})</small>' if subnet is not None else ""
                subnet_range = (f' data-first="{int(subnet.network_address)}" data-last="{int(subnet.broadcast_address)}"'
                                if subnet is not None else "")
                options.append(
                    f'<label{" hidden" if not available and not checked else ""}>'
                    f'<input type="checkbox" name="{prefix}network_keys" value="{html.escape(key, quote=True)}"'
                    f' data-templates="{html.escape(json.dumps(templates), quote=True)}"'
                    f' data-network-name="{html.escape(name, quote=True)}"{subnet_range}{" checked" if checked else ""}> '
                    f'{html.escape(name)}{details}<small class="network-assignment">'
                    f'{" (unavailable for this template)" if checked and not available else ""}</small></label>'
                )
            empty = " hidden" if any(key in selected or kickstart_id in data[1] for key, data in network_options.items()) or any(selected) else ""
            return (
                f'<fieldset class="interface-networks" data-nic="{html.escape(nic_name, quote=True)}"><legend>Networks</legend>'
                f'<input type="hidden" name="{prefix}network_keys" value="">'
                + "".join(options)
                + f'<small class="network-empty"{empty}>No networks available for the selected Kickstart template.</small>'
                '<small class="network-conflicts" aria-live="polite"></small></fieldset>'
            )

        interfaces = current_host.get("interfaces")
        selected_nic = references.get("provisioning_interface")
        selected_nic = selected_nic if isinstance(selected_nic, str) else ""
        enabled = references.get("enabled", True) is not False
        selectors = ['<input type="hidden" name="enabled" value="false">'] if current_host.get("provisioning_state") == "retired" else [
            '<label for="host-enabled">Enabled for provisioning '
            '<small>(Affects future DHCP and Ansible inventory previews)</small></label>'
            '<select id="host-enabled" name="enabled">'
            '<option value="true"{}>Yes</option><option value="false"{}>No</option></select>'
            .format(
                " selected" if enabled else "", "" if enabled else " selected"
            )
        ]
        current_state = current_host.get("provisioning_state", "unconfigured")
        if not creating and current_state in ("unconfigured", "ready"):
            state = references.get("provisioning_state") or current_state
            selectors.append(
                '<label for="host-provisioning-state">Provisioning state</label>'
                '<select id="host-provisioning-state" name="provisioning_state">'
                '<option value="unconfigured"{}>Unconfigured</option>'
                '<option value="ready"{}>Ready</option></select>'.format(
                    " selected" if state == "unconfigured" else "",
                    " selected" if state == "ready" else "",
                )
            )
        else:
            selectors.append('<input type="hidden" name="provisioning_state" value="">')
        for field, (catalog, label) in HOST_EDIT_REFERENCES.items():
            selected = references.get(field) or ""
            selected = selected if isinstance(selected, str) else ""
            kind = HOST_TEMPLATE_TYPES.get(field)
            choices = {"": f"No {label.lower()}"}
            for item in sorted(catalogs[catalog], key=lambda item: (str(item.get("name", "")).casefold(), item["id"])):
                if item.get("enabled", True) is not False and (catalog, item["id"]) not in blocked and (
                    kind is None or item.get("template_type") == kind
                ):
                    choices[item["id"]] = str(item.get("name") or item["id"])
            if selected not in choices:
                choices[selected] = f"{selected} (unavailable)"
            options = "".join(
                '<option value="{}"{}>{}</option>'.format(
                    html.escape(value, quote=True), " selected" if value == selected else "", html.escape(name)
                )
                for value, name in choices.items()
            )
            selectors.append(f'<label for="{field}">{label}</label><select id="{field}" name="{field}">{options}</select>')
        if isinstance(interfaces, dict) and interfaces:
            nics = sorted(name for name, nic in interfaces.items() if isinstance(name, str) and isinstance(nic, dict))
            options = ['<option value="">Select an interface</option>']
            for name in nics:
                escaped = html.escape(name, quote=True)
                selected = " selected" if name == selected_nic else ""
                label = _host_interface_label(current_host, name)
                options.append(f'<option value="{escaped}"{selected}>{html.escape(label)}</option>')
            if selected_nic and selected_nic not in nics:
                escaped = html.escape(selected_nic, quote=True)
                options.append(f'<option value="{escaped}" selected>{escaped} (unavailable)</option>')
            selectors.append(
                '<label for="provisioning-interface">Provisioning interface</label>'
                '<select id="provisioning-interface" name="provisioning_interface">'
                + "".join(options) + "</select>"
            )
            for name in nics:
                if not INTERFACE_NAME_PATTERN.fullmatch(name):
                    continue
                inputs = []
                edits = (interface_edits or {}).get(name, {})
                aliases = current_host.get("network_interfaces")
                network_names = ", ".join(
                    sorted(network for network, nic in aliases.items() if isinstance(network, str) and nic == name)
                ) if isinstance(aliases, dict) else ""
                for field in INTERFACE_FIELDS:
                    key = f"nic.{name}.{field}"
                    label = _field_label(field, sentence_case=True)
                    if field in ("connection_name", "firewall_zone", "ipv4_netmask", "ipv4_gateway"):
                        label += network_default_hint
                        if field == "connection_name":
                            label += connection_hint
                    elif field == "device_name":
                        label += device_hint
                    elif field == "interface_name":
                        label += interface_name_hint
                    elif field == "vlan_id":
                        label += vlan_hint
                    stored = interfaces[name].get(field, "")
                    if field == "device_name" and stored in ("", None):
                        stored = name
                    value = edits.get(field, stored)
                    escaped_value = html.escape(str(value) if value is not None else "", quote=True)
                    inputs.append(f'<label for="{key}">{label}</label><input id="{key}" name="{key}" value="{escaped_value}">')
                    if field == "vlan_id":
                        inputs.append(vlan_default_checkbox(f"nic.{name}.", edits))
                inputs.append(network_picker(f"nic.{name}.", edits.get("network_keys", edits.get("network_names", network_names)), name))
                checked = " checked" if name in removed_nics else ""
                inputs.append(f'<label><input type="checkbox" name="remove_nic" value="{html.escape(name, quote=True)}"{checked}> Remove this interface on save</label>')
                selectors.append(f'<fieldset><legend>{html.escape(_host_interface_label(current_host, name))}</legend>{"".join(inputs)}</fieldset>')
        else:
            selectors.append('<input type="hidden" name="provisioning_interface" value="">')
        aliases = current_host.get("network_interfaces")
        if isinstance(aliases, dict):
            unused = sorted(str(network) for network, nic in aliases.items() if not _host_interface(current_host, nic))
            if unused:
                selectors.append(
                    f'<p>Unused network names: {html.escape(", ".join(unused))}. '
                    'Assign any networks you want to keep to an interface before saving.</p>'
                )
        new_nics = new_nics or {0: {}}
        nic_rows = []
        for index, nic in sorted(new_nics.items()):
            prefix = "new_nic." if index == 0 else f"new_nic.{index}."
            new_fields = []
            for field in ("device_name", "interface_key", *INTERFACE_FIELDS[1:]):
                key = prefix + field
                label = {"interface_key": "Interface key <small>(used in mappings and templates, defaults to device name)</small>", "mac_address": "MAC address <small>(required)</small>"}.get(
                    field, _field_label(field, sentence_case=True)
                )
                if field in ("connection_name", "firewall_zone", "ipv4_netmask", "ipv4_gateway"):
                    label += network_default_hint
                    if field == "connection_name":
                        label += connection_hint
                elif field == "device_name":
                    label += device_hint
                elif field == "interface_name":
                    label += interface_name_hint
                elif field == "vlan_id":
                    label += vlan_hint
                value = html.escape(nic.get(field, ""), quote=True)
                required = " required" if creating and (index == 0 or nic.get("interface_key") or nic.get("device_name")) and field in ("device_name", "mac_address") else ""
                new_fields.append(f'<label for="{key}">{label}</label><input id="{key}" name="{key}" value="{value}"{required}>')
                if field == "vlan_id":
                    new_fields.append(vlan_default_checkbox(prefix, nic))
            new_fields.append(network_picker(prefix, nic.get("network_keys", nic.get("network_names", ""))))
            checked = " checked" if nic.get("provisioning") else ""
            new_fields.append(f'<label><input type="checkbox" name="{prefix}provisioning" value="yes"{checked}> Use as provisioning interface</label>')
            new_fields.append('<button type="button" class="remove-nic-row" hidden>Remove interface</button>')
            nic_rows.append(f'<fieldset data-index="{index}"><legend>New interface</legend>{"".join(new_fields)}</fieldset>')
        open_details = " open" if creating or any(any(nic.values()) for nic in new_nics.values()) else ""
        selectors.append(
            f'<details{open_details}><summary>Add interface</summary>'
            f'<div id="new-nic-rows">{"".join(nic_rows)}</div>'
            '<button id="add-nic-row" type="button" hidden>Add another interface</button></details>'
            """<script>
            (() => {
              const rows = document.getElementById("new-nic-rows");
              const button = document.getElementById("add-nic-row");
              let index = Math.max(...Array.from(rows.children, row => Number(row.dataset.index)));
              button.hidden = false;
              for (const remove of rows.querySelectorAll(".remove-nic-row")) remove.hidden = false;
              // Keep a detached row to clone even after all visible rows are removed.
              const rowTemplate = rows.firstElementChild.cloneNode(true);
              function refreshNetworks() {
                const template = document.getElementById("kickstart_template_id");
                const groups = Array.from(document.querySelectorAll(".interface-networks"));
                const selections = [];
                for (const group of groups) {
                  const row = group.parentElement;
                  const name = row.querySelector('input[name$=".interface_name"]')?.value || group.dataset.nic ||
                    row.querySelector('input[name$=".interface_key"]')?.value ||
                    row.querySelector('input[name$=".device_name"]')?.value || "another new interface";
                  const removed = row.querySelector('input[name="remove_nic"]')?.checked;
                  for (const input of group.querySelectorAll('input[type="checkbox"]:checked')) {
                    if (!removed) selections.push({input, group, name});
                  }
                }
                for (const group of groups) {
                  let visible = false;
                  const conflicts = new Set();
                  for (const input of group.querySelectorAll('input[type="checkbox"]')) {
                    const available = JSON.parse(input.dataset.templates).includes(template?.value);
                    const label = input.closest("label");
                    label.hidden = !available && !input.checked;
                    visible ||= !label.hidden;
                    const note = label.querySelector(".network-assignment");
                    const other = selections.find(item => item.input !== input && item.input.value === input.value);
                    const notes = [];
                    if (!available && input.checked) notes.push("unavailable for this template");
                    if (other) notes.push("assigned to " + other.name);
                    note.textContent = notes.length ? " (" + notes.join(", ") + ")" : "";
                    if (!input.dataset.first || !selections.some(item => item.input === input)) continue;
                    for (const {input: peer} of selections) {
                      if (peer.value !== input.value && peer.dataset.first &&
                          Number(input.dataset.first) <= Number(peer.dataset.last) &&
                          Number(peer.dataset.first) <= Number(input.dataset.last)) {
                        const names = [input.dataset.networkName, peer.dataset.networkName].sort();
                        conflicts.add(names.join(" and ") + " have overlapping IPv4 subnets.");
                      }
                    }
                  }
                  group.querySelector(".network-empty").hidden = visible;
                  group.querySelector(".network-conflicts").textContent = Array.from(conflicts).join(" ");
                }
              }
              document.addEventListener("DOMContentLoaded", refreshNetworks);
              document.addEventListener("change", event => {
                if (event.target.matches('#kickstart_template_id, .interface-networks input, input[name="remove_nic"]')) {
                  refreshNetworks();
                }
              });
              document.addEventListener("input", event => {
                if (event.target.matches('input[name$=".interface_name"], input[name$=".interface_key"], input[name$=".device_name"]')) refreshNetworks();
              });
              rows.addEventListener("click", event => {
                if (!event.target.matches(".remove-nic-row")) return;
                const row = event.target.closest("fieldset[data-index]");
                const next = row.nextElementSibling || row.previousElementSibling;
                row.remove();
                refreshNetworks();
                (next?.querySelector("input") || button).focus();
              });
              button.addEventListener("click", () => {
                const row = rowTemplate.cloneNode(true);
                row.dataset.index = String(++index);
                for (const input of row.querySelectorAll("input")) {
                  const field = input.name.split(".").pop();
                  const name = "new_nic." + index + "." + field;
                  // Hidden network fields have no labels collection.
                  if (input.id) {
                    const label = input.labels?.[0];
                    if (label) label.htmlFor = name;
                    input.id = name;
                  }
                  input.name = name;
                  input.required = false;
                  if (input.type === "checkbox") input.checked = false;
                  else if (input.type !== "hidden") input.value = "";
                }
                rows.append(row);
                refreshNetworks();
                row.querySelector("input").focus();
              });
            })();
            </script>"""
        )
        snapshot_controls = ""
        if not creating and "generate" in identity.capabilities:
            snapshot_token = ""
            availability = ""
            try:
                _, settings, outputs = _snapshot_for_host_edit(config, current_host, catalogs, findings)
            except (CatalogError, OSError):
                availability = "<p>The current configuration is unavailable for snapshoting.</p>"
            else:
                snapshot_token = _snapshot_token(secret, identity, record_id, settings, outputs)
            snapshot_controls = (
                '<fieldset><legend>Before saving</legend>'
                '<label for="snapshot-before-name">Snapshot name '
                '<small>(optional, leave blank to save without a snapshot)</small></label>'
                f'<input id="snapshot-before-name" name="snapshot_name" maxlength="120" '
                f'value="{html.escape(snapshot_name, quote=True)}">'
                f'<input type="hidden" name="snapshot_before" value="{snapshot_token}">'
                f'{availability}</fieldset>'
            )
        return message + (
            '<form method="post" action="{}">'
            '<input type="hidden" name="revision" value="{}"><input type="hidden" name="csrf" value="{}">'
            '<label for="hostname">Hostname</label><input id="hostname" name="hostname" value="{}" required autofocus>'
            '<label for="description">Description</label><textarea id="description" name="description">{}</textarea>'
            '<label for="tags">Tags <small>(one per line)</small></label><textarea id="tags" name="tags">{}</textarea>'
            '<label for="template-variables">Template variables <small>(one key=value per line)</small></label>'
            '<textarea id="template-variables" name="variables" rows="6" spellcheck="false">{}</textarea>'
            '{}'
            '{}'
            '{}'
            '<p><button type="submit">Save</button> <a href="{}">Cancel</a></p></form>'
        ).format(
            *(html.escape(value, quote=True) for value in (update_url, revision, token, hostname, description, tags, variables_text)),
            variable_help, _host_role_picker(roles, role_options) + "".join(selectors), snapshot_controls, html.escape(cancel_url, quote=True),
        )

    if required_method == "GET":
        try:
            with open(config.hosts_file, "rb") as stream:
                payload = stream.read()
            records = _parse_catalog_document(payload)["records"]
        except (OSError, CatalogError):
            return page("<p>The host catalog could not be read. See Validation.</p>", "500 Internal Server Error")
        if creating and not cloning:
            return page(form("", "", "", [], {}, _host_catalog_revision(payload)))
        host = next((record for record in records if record["id"] == record_id), None)
        if host is None:
            return page("<p>The host was not found.</p>", "404 Not Found")
        tags = host.get("tags", [])
        tag_text = "\n".join(str(tag) for tag in tags) if isinstance(tags, list) else str(tags or "")
        roles = host.get("role_ids", [])
        selected_roles = [str(role) for role in roles] if isinstance(roles, list) else ([str(roles)] if roles else [])
        if cloning:
            references = {field: host[field] for field in HOST_EDIT_REFERENCES if field in host}
            references["variables"] = host.get("variables", {})
            return page(form("", str(host.get("description") or ""), tag_text, selected_roles,
                             references, _host_catalog_revision(payload), new_nics=_clone_interface_rows(host)))
        return page(form(str(host.get("hostname") or ""), str(host.get("description") or ""), tag_text,
                         selected_roles, host, _host_catalog_revision(payload)))

    if len(body) > HOST_FORM_LIMIT:
        return page("<p>The host form is too large.</p>", "413 Payload Too Large")
    if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/x-www-form-urlencoded":
        return page("<p>Submit the URL-encoded host edit form.</p>", "415 Unsupported Media Type")
    try:
        expected_fields = {"hostname", "description", "tags", "variables", "enabled", "provisioning_state", "provisioning_interface", "revision", "csrf", *HOST_EDIT_REFERENCES}
        fields = parse_qs(body.decode("utf-8"), keep_blank_values=True, strict_parsing=True, errors="strict", max_num_fields=len(expected_fields) + HOST_ROLE_LIMIT + 512)
        roles = fields.pop("role_ids", [])
        snapshot_before = []
        if not creating:
            snapshot_before = fields.pop("snapshot_before", [])
            names = fields.pop("snapshot_name", [""])
            if len(snapshot_before) > 1 or len(names) != 1:
                raise ValueError
            snapshot_name = names[0].strip()
        removed_nics = tuple(fields.pop("remove_nic", []))
        if any(not INTERFACE_NAME_PATTERN.fullmatch(name) for name in removed_nics) or len(set(removed_nics)) != len(removed_nics):
            raise ValueError
        def read_network_keys(items):
            keys = [item for item in items if item]
            if items.count("") > 1 or not all(VARIABLE_NAME_PATTERN.fullmatch(key) for key in keys):
                raise ValueError
            return keys

        new_nics = {0: {}}
        for key in [name for name in fields if name.startswith("new_nic.")]:
            match = re.fullmatch(r"new_nic\.(?:([1-9][0-9]{0,2})\.)?([a-z_0-9]+)", key)
            items = fields.pop(key)
            if not match:
                raise ValueError
            index, field = int(match.group(1) or 0), match.group(2)
            if field == "network_keys":
                new_nics.setdefault(index, {})[field] = read_network_keys(items)
                continue
            if len(items) != 1 or field not in ("interface_key", "provisioning", "use_network_vlan", *INTERFACE_FIELDS, "network_names"):
                raise ValueError
            if field in ("provisioning", "use_network_vlan") and items[0] != "yes":
                raise ValueError
            new_nics.setdefault(index, {})[field] = items[0].strip()
        interface_edits = {}
        for key in [name for name in fields if name.startswith("nic.")]:
            # VLAN interface keys may contain a dot, so split off the field at the end.
            name, separator, field = key[len("nic."):].rpartition(".")
            items = fields.pop(key)
            if not separator or not INTERFACE_NAME_PATTERN.fullmatch(name):
                raise ValueError
            if field == "network_keys":
                interface_edits.setdefault(name, {})[field] = read_network_keys(items)
            elif field == "use_network_vlan" and items == ["yes"]:
                interface_edits.setdefault(name, {})[field] = "yes"
            elif len(items) == 1 and field in (*INTERFACE_FIELDS, "network_names"):
                interface_edits.setdefault(name, {})[field] = items[0].strip()
            else:
                raise ValueError
        if len(roles) > HOST_ROLE_LIMIT or set(fields) != expected_fields or any(len(items) != 1 for items in fields.values()):
            raise ValueError
    except (ValueError, UnicodeError):
        return page("<p>The host edit form is invalid.</p>", "400 Bad Request")
    hostname, description, tags, revision, token = (
        fields[key][0] for key in ("hostname", "description", "tags", "revision", "csrf")
    )
    references = {field: fields[field][0] or None for field in HOST_EDIT_REFERENCES}
    enabled = fields["enabled"][0]
    if enabled not in {"true", "false"}:
        return page("<p>Choose Yes or No for Enabled for provisioning.</p>", "400 Bad Request")
    references["enabled"] = enabled == "true"
    state = fields["provisioning_state"][0]
    if state:
        references["provisioning_state"] = state
    references["provisioning_interface"] = fields["provisioning_interface"][0] or None
    variables_text = fields["variables"][0]
    if not re.fullmatch(r"[0-9a-f]{64}", token) or not hmac.compare_digest(token, _host_edit_token(secret, identity.username, record_id, revision, submit_action)):
        return page("<p>The form could not be verified. Reload Host Detail and try again.</p>", "403 Forbidden")
    if snapshot_name and "generate" not in identity.capabilities:
        return page("<p>Generate permission is required to save a snapshot.</p>", "403 Forbidden")
    if snapshot_name and (len(snapshot_name) > 120 or not snapshot_name.isprintable()):
        return page(form(hostname, description, tags, roles, references, revision,
                         "Enter a printable snapshot name of up to 120 characters.",
                         interface_edits, new_nics, removed_nics, variables_text), "400 Bad Request")
    try:
        template_variables = _parse_template_variables(variables_text)
    except CatalogError as error:
        return page(form(hostname, description, tags, roles, references, revision,
                         str(error), interface_edits, new_nics, removed_nics), "400 Bad Request")
    if TEMPLATE_VALUE_PLACEHOLDER in template_variables.values():
        return page(form(hostname, description, tags, roles, references, revision,
                         "Replace the template variable placeholders before saving.",
                         interface_edits, new_nics, removed_nics, variables_text), "400 Bad Request")
    event_id = str(uuid.uuid4())
    dhcp_changed = False
    clone_audit = None
    step = f"Open the audit log at {config.audit_log_file}"
    try:
        with _open_host_audit(config) as audit:
            def prepare(payload):
                nonlocal dhcp_changed, clone_audit, step
                step = "Validate the updated host catalog"
                tag_list = [line.strip() for line in tags.splitlines() if line.strip()]
                changes = {"hostname": hostname, "description": description, "tags": tag_list, "role_ids": roles, **references}
                aliases = {}
                def add_network_names(nic_name, fields):
                    names = fields.get("network_keys")
                    if names is None:
                        text = fields.get("network_names", "")
                        names = [part.strip() for part in text.split(",")] if text else []
                    for name in names:
                        if not VARIABLE_NAME_PATTERN.fullmatch(name):
                            raise CatalogError("Enter valid network names separated by commas.")
                        if name in aliases:
                            raise CatalogError(f"Network name {name} is listed more than once.")
                        aliases[name] = nic_name

                for name, edits in interface_edits.items():
                    add_network_names(name, edits)
                try:
                    managed_networks = load_catalog(config.networks_file) if os.path.lexists(config.networks_file) else []
                except CatalogError:
                    raise CatalogError("The network catalog could not be read. See Validation.") from None
                networks_by_key = {item["key"]: item for item in managed_networks if isinstance(item.get("key"), str)}

                def apply_vlan_default(name, interface, form_values):
                    if not form_values.get("use_network_vlan"):
                        return
                    defaults = {
                        _interface_value(networks_by_key.get(alias, {}), "vlan_id")
                        for alias, device in aliases.items() if device == name
                    } - {"", None}
                    if len(defaults) != 1:
                        raise CatalogError(f"Interface {name} needs one default VLAN ID among its selected networks.")
                    interface["vlan_id"] = defaults.pop()

                def apply_network_defaults(name, interface, *, device_name, interface_name, editing=False, address=None):
                    for alias, device in aliases.items():
                        network = networks_by_key.get(alias)
                        if device != name or not network:
                            continue
                        connection = network.get("connection_name")
                        if isinstance(connection, str) and connection and not interface.get("connection_name") and (
                            not editing or "connection_name" in interface
                        ):
                            interface["connection_name"] = connection
                        zone = _interface_value(network, "firewall_zone")
                        if zone and not interface.get("firewall_zone") and (not editing or "firewall_zone" in interface):
                            interface["firewall_zone"] = zone
                        if not address:
                            continue
                        try:
                            subnet = _managed_ipv4_subnet(network)
                            gateway = _managed_ipv4_gateway(network, subnet)
                        except ValueError:
                            continue  # Catalog validation reports invalid selected networks.
                        if subnet is None:
                            continue
                        netmask = str(subnet.netmask)
                        ip = _interface_value({"ipv4_address": address}, "ipv4_address")
                        if not ip or ipaddress.IPv4Address(ip) not in subnet or interface.get("ipv4_netmask") not in (None, "", netmask):
                            gateway = None
                        for field, value in (("ipv4_netmask", netmask), ("ipv4_gateway", gateway)):
                            if value and not interface.get(field) and (not editing or field in interface):
                                interface[field] = value
                    if connection := interface.get("connection_name"):
                        substitutions = {"interface_key": name, "interface_name": interface_name, "device_name": device_name}
                        if any(token not in substitutions for token in CONNECTION_NAME_TOKEN.findall(connection)):
                            raise CatalogError("Connection names support only interface_key, interface_name, and device_name placeholders.")
                        interface["connection_name"] = CONNECTION_NAME_TOKEN.sub(
                            lambda match: substitutions[match[1]], connection,
                        )

                new_interfaces = []
                new_provisioning = []
                for index, nic in sorted(new_nics.items()):
                    if not any(nic.values()):
                        continue
                    device_name = nic.get("device_name", "")
                    name = nic.get("interface_key") or device_name
                    if not INTERFACE_NAME_PATTERN.fullmatch(device_name):
                        raise CatalogError("Enter a valid device name for the new interface.")
                    if not INTERFACE_NAME_PATTERN.fullmatch(name) or not nic.get("mac_address"):
                        raise CatalogError("Enter a valid interface key and MAC address for the new interface.")
                    add_network_names(name, nic)
                    interface = {field: nic[field] for field in INTERFACE_FIELDS if nic.get(field)}
                    apply_vlan_default(name, interface, nic)
                    apply_network_defaults(name, interface, device_name=device_name,
                                           interface_name=interface.get("interface_name") or name,
                                           address=interface.get("ipv4_address"))
                    new_interfaces.append((name, interface))
                    if nic.get("provisioning"):
                        new_provisioning.append(name)
                if len(new_provisioning) > 1:
                    raise CatalogError("Select only one provisioning interface.")
                if cloning:
                    source = next((item for item in _parse_catalog_document(payload)["records"] if item["id"] == record_id), None)
                    if source is None:
                        raise CatalogError("The source host no longer exists.")
                    source_name = source.get("hostname")
                    clone_audit = _audit_clone(record_id, source_name if _valid_hostname(source_name) else record_id,
                                              target_id, hostname.strip())
                    legacy_macs = source.get("mac_addresses", [])
                    source_macs = {_normalize_mac(mac) for mac in legacy_macs} if isinstance(legacy_macs, list) else set()
                    source_interfaces = source.get("interfaces", {})
                    if isinstance(source_interfaces, dict):
                        source_macs.update(
                            _normalize_mac(fields.get("mac_address"))
                            for fields in source_interfaces.values() if isinstance(fields, dict)
                        )
                    source_macs.discard(None)
                    if any(_normalize_mac(fields["mac_address"]) in source_macs for _, fields in new_interfaces):
                        raise CatalogError("The clone must use MAC addresses different from the source host.")
                if new_provisioning:
                    changes["provisioning_interface"] = new_provisioning[0]
                elif creating:
                    if not new_interfaces:
                        raise CatalogError("Add at least one interface to save this host.")
                    changes["provisioning_interface"] = new_interfaces[0][0]
                if aliases or changes["provisioning_interface"] or any(
                    "network_keys" in edits or "network_names" in edits for edits in interface_edits.values()
                ):
                    changes["network_interfaces"] = aliases
                physical_edits = {
                    name: {field: value for field, value in edits.items() if field in INTERFACE_FIELDS}
                    for name, edits in interface_edits.items()
                }
                if physical_edits:
                    current = next((item for item in _parse_catalog_document(payload)["records"]
                                    if item["id"] == target_id), {})
                    for name, edits in physical_edits.items():
                        if name not in removed_nics:
                            if "device_name" in edits and not INTERFACE_NAME_PATTERN.fullmatch(edits["device_name"]):
                                raise CatalogError(f"Enter a valid device name for interface {name}.")
                            original_nic = _host_interface(current, name)
                            address = edits.get("ipv4_address", original_nic.get("ipv4_address"))
                            device_name = edits.get("device_name") or _interface_value(original_nic, "device_name", name) or name
                            apply_vlan_default(name, edits, interface_edits[name])
                            interface_name = edits.get("interface_name", original_nic.get("interface_name")) or name
                            apply_network_defaults(name, edits, device_name=device_name, interface_name=interface_name,
                                                   editing=True, address=address)
                updated = _prepare_host_update(
                    config, payload, target_id, changes, identity.username, physical_edits,
                    tuple(new_interfaces), removed_nics, create=creating,
                    template_variables=template_variables,
                )
                if snapshot_name or (not creating and config.enable_dhcp_apply):
                    previous_catalogs, previous_findings = _validated_catalog_snapshot(config, payload)
                if snapshot_name:
                    original = next((item for item in previous_catalogs["hosts"] if item["id"] == record_id), None)
                    with _managed_file_lock(config.lock_dir, "snapshots.lock", "Configuration snapshots"):
                        root, settings, outputs = _snapshot_for_host_edit(
                            config, original, previous_catalogs, previous_findings,
                        )
                        expected = _snapshot_token(secret, identity, record_id, settings, outputs)
                        if not snapshot_before or not hmac.compare_digest(snapshot_before[0], expected):
                            raise CatalogError("The snapshot could not be verified. Review the edit form and save again.")
                        step = "Save a snapshot of the current host configuration"
                        _write_snapshot(root, audit, identity, original, previous_catalogs, snapshot_name,
                                          "", settings, outputs)
                if config.enable_dhcp_apply and action == "host_update":
                    current_catalogs, current_findings = _validated_catalog_snapshot(config, updated)
                    before, _, _ = _dhcp_reservations(previous_catalogs["hosts"], previous_findings)
                    after, _, _ = _dhcp_reservations(current_catalogs["hosts"], current_findings)
                    dhcp_changed = before != after
                step = "Write the host audit record"
                _host_edit_audit(audit, identity, event_id, target_id, "prepared", submit_action, clone=clone_audit)
                step = f"Replace the host catalog at {config.hosts_file}"
                return updated

            step = f"Lock and read the host catalog at {config.hosts_file}"
            _save_host_catalog(config, revision, prepare)
            try:
                _host_edit_audit(audit, identity, event_id, target_id, "saved", submit_action, clone=clone_audit)
            except OSError as error:
                return page("<p>The host was saved, but its audit completion could not be recorded.</p>"
                            + _file_error_detail(config, "Record the completed host save", error),
                            "500 Internal Server Error")
    except HostCatalogConflict as error:
        return page(f'<p>{html.escape(str(error))} <a href="{html.escape(edit_url, quote=True)}">Reload edit form</a>.</p>', "409 Conflict")
    except MissingHostTemplateValues as error:
        template_variables.update(dict.fromkeys(error.names, TEMPLATE_VALUE_PLACEHOLDER))
        return page(form(hostname, description, tags, roles, references, revision,
                         str(error), interface_edits, new_nics, removed_nics,
                         _format_template_variables(template_variables)), "400 Bad Request")
    except CatalogError as error:
        return page(form(hostname, description, tags, roles, references, revision,
                         str(error), interface_edits, new_nics, removed_nics, variables_text), "400 Bad Request")
    except OSError as error:
        return page("<p>The save could not be confirmed. Reload the host and check the catalog and audit log before retrying.</p>"
                    + _file_error_detail(config, step, error), "500 Internal Server Error")
    location = f"{detail_url}&result=dhcp_update" if dhcp_changed else detail_url
    return Response("303 See Other", (("Location", location), ("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")), b"Host saved.\n")


def dispatch(
    environ: Mapping[str, str],
    body: bytes = b"",
    config: Optional[Config] = None,
    identity_resolver: Callable[[str, Config], Optional[Identity]] = resolve_identity,
    *,
    config_overrides: Optional[FrozenSet[str]] = None,
    site_config_path: Optional[str] = None,
) -> Response:
    """Dispatch an authenticated CGI request."""
    active = config or Config()
    params: Dict[str, list] = parse_qs(environ.get("QUERY_STRING", ""), keep_blank_values=True)
    action = params.get("action", [""])[0]
    user = environ.get("REMOTE_USER", "").strip()
    if not action and not user:
        action = "login"
    if action == "favicon":
        return Response("200 OK", (("Content-Type", active.favicon_mime_type), ("Cache-Control", "public, max-age=86400")), FAVICON_BYTES)
    if action == "login":
        return _login(active)
    messages = {
        "login_failed": ("Login failed", "The sign-in attempt was not accepted. Please try again.", True),
        "logged_out": ("Signed out", "You have been signed out.", True),
        "auth_error": ("Sign-in error", "Sign-in could not be completed.", False),
    }
    if action in messages:
        title, message, show_login_link = messages[action]
        login_link = ' <a href="?action=login">Return to login</a>.' if show_login_link else ""
        return _html_response(title, "<p>{}{}</p>".format(html.escape(message), login_link), config=active)
    if not user:
        location = "?action=login"
        return Response("303 See Other", (("Location", location), ("Content-Type", "text/plain; charset=utf-8"), ("Cache-Control", "no-store")), b"Authentication required.\n")
    identity = identity_resolver(user, active)
    if identity is None:
        return _html_response("Forbidden", "<p>Your account is not authorized to use ProvManager.</p>", "403 Forbidden", public=False)
    if not action:
        action = "operations" if {"operations_read", "hosts_read"}.issubset(identity.capabilities) else "hosts"
    required = ACTION_CAPABILITIES.get(action)
    if required is not None and required not in identity.capabilities:
        return _html_response("Forbidden", "<p>You do not have permission to perform this action.</p>", "403 Forbidden", public=False, identity=identity, config=active)
    if action in ("host_edit", "host_update", "host_create", "host_create_submit", "host_clone", "host_clone_submit"):
        return _host_editor(action, environ, body, params.get("id", [""])[0], active, identity)
    if action in ("template_republish", "template_republish_submit"):
        return _template_republish(active, identity, environ, body, params, action)
    if action == "backup_delete":
        return _delete_backups(environ, body, active, identity)
    if action == "network_change":
        return _network_editor(active, identity, environ, params, body)
    if action in CATALOG_LIFECYCLE_ACTIONS:
        return _catalog_lifecycle(action, environ, body, _query_value(params, "id"), active, identity)
    if action in ("host_retire", "host_restore"):
        return _host_lifecycle(action, environ, body, params.get("id", [""])[0], active, identity)
    if action in (
        "installer_create", "installer_create_submit", "installer_edit", "installer_update",
        "role_create", "role_create_submit", "role_edit", "role_update",
        "template_create", "template_create_submit", "template_edit", "template_update",
    ):
        return _catalog_editor(action, environ, body, _query_value(params, "id"), active, identity)
    if action in ("template_source_edit", "template_source_update"):
        return _edit_template_source(action, environ, body, _query_value(params, "id"), active, identity)
    if action in ("apply", "apply_submit") and active.enable_dhcp_apply:
        return _dhcp_apply(action, environ, body, active, identity)
    if action in ("inventory_publish", "inventory_publish_submit") and active.enable_inventory_publish:
        return _publish_inventory(action, environ, body, active, identity)
    if (
        (action in ("kickstart_publish", "kickstart_publish_submit") and active.enable_kickstart_publish)
        or (action in ("boot_publish", "boot_publish_submit") and active.enable_boot_publish)
    ):
        return _publish_host_file(action, _query_value(params, "host_id"), environ, body, active, identity)
    if action == "operations":
        if "hosts_read" not in identity.capabilities:
            return _html_response("Operations", "<p>Host read access is required.</p>", "403 Forbidden", public=False, identity=identity, config=active)
        if environ.get("REQUEST_METHOD", "GET") != "GET":
            response = _html_response("Operations", "<p>This action requires GET.</p>", "405 Method Not Allowed", public=False, identity=identity, config=active)
            return replace(response, headers=response.headers + (("Allow", "GET"),))
        return _html_response("Operations", _operations_dashboard(active, identity, environ.get("PROVMANAGER_CSRF_SECRET", "")), public=False, identity=identity, config=active)
    if action == "audit":
        if environ.get("REQUEST_METHOD", "GET") != "GET":
            response = _html_response("Audit Log", "<p>This action requires GET.</p>", "405 Method Not Allowed",
                                      public=False, identity=identity, config=active)
            return replace(response, headers=response.headers + (("Allow", "GET"),))
        content, status = _audit_page(active, params)
        return _html_response("Audit Log", content, status, public=False, identity=identity, config=active)
    if action == "settings":
        if environ.get("REQUEST_METHOD", "GET") != "GET":
            response = _html_response("Settings", "<p>This action requires GET.</p>", "405 Method Not Allowed",
                                      public=False, identity=identity, config=active)
            return replace(response, headers=response.headers + (("Allow", "GET"),))
        can_edit = "settings_write" in identity.capabilities and len(environ.get("PROVMANAGER_CSRF_SECRET", "")) >= 32
        content = _settings_page(active, identity, config_overrides, can_edit)
        if can_edit and _query_value(params, "result") == "saved":
            content = '<p role="status">Settings saved. Changes take effect on the next request.</p>' + content
        return _html_response("Settings", content, public=False, identity=identity, config=active)
    if action in ("settings_edit", "settings_update"):
        return _edit_settings(action, environ, body, active, identity, site_config_path)
    if action == "snapshot_apply":
        return _apply_snapshot(active, _query_value(params, "id"), _query_value(params, "snapshot"),
                                 environ, body, identity)
    if action == "snapshot_rename":
        return _rename_snapshot(active, _query_value(params, "id"), _query_value(params, "snapshot"),
                                  environ, body, identity)
    if action == "snapshot_save":
        return _save_snapshot(active, _query_value(params, "id"), _query_value(params, "source"), environ, body, identity)
    if action in ("save_catalog_view", "record_catalog_search"):
        return _save_catalog_view(active, identity, environ, body, action)
    if action in ("search_history", "search_history_update"):
        return _manage_search_history(active, identity, environ, body, action)
    if action in CATALOG_ACTIONS:
        title, path_field, _sort_field, _columns = CATALOG_ACTIONS[action]
        params, view_controls, search_controls = _catalog_view_controls(
            active, identity, action, params, environ.get("PROVMANAGER_CSRF_SECRET", "")
        )
        can_validate = "preview" in identity.capabilities
        try:
            if can_validate:
                catalogs, findings = _validated_catalog_snapshot(active)
                for finding in findings:
                    if not finding.catalog and finding.resource == title and finding.severity == "error":
                        raise CatalogError(finding.message)
                records = catalogs[action]
            else:
                records = [] if action == "networks" and not os.path.lexists(active.networks_file) else load_catalog(getattr(active, path_field))
        except CatalogError as error:
            content = "<p>{}</p>".format(html.escape(str(error)))
            return _html_response(title, content, "500 Internal Server Error", public=False, identity=identity, config=active)
        finding_counts = None
        if can_validate:
            finding_counts = {}
            for finding in findings:
                if finding.catalog == action:
                    finding_counts[finding.record_id] = finding_counts.get(finding.record_id, 0) + 1
        add_link = CATALOG_ADD_LINKS.get(action)
        can_add_record = (
            add_link is not None and ACTION_CAPABILITIES[add_link[0]] in identity.capabilities
            and len(environ.get("PROVMANAGER_CSRF_SECRET", "")) >= 32
        )
        filter_catalogs = {}
        if action in ("hosts", "templates") and "catalogs_read" in identity.capabilities:
            if can_validate:
                filter_catalogs = catalogs
            else:
                names = ("installers", "templates", "roles") if action == "hosts" else ("installers", "roles")
                for name in names:
                    try:
                        filter_catalogs[name] = load_catalog(getattr(active, CATALOG_ACTIONS[name][1]))
                    except CatalogError:
                        pass
        content = _catalog_table(
            action, records, params, active, finding_counts, can_add_record, filter_catalogs=filter_catalogs
        ) + view_controls
        if action == "hosts" and can_validate:
            dhcp_action = "apply&amp;from=hosts" if active.enable_dhcp_apply and "apply" in identity.capabilities else "dhcp_preview"
            content = f'<p><a href="?action={dhcp_action}">DHCP preview</a></p>' + content
        if action == "roles" and {"preview", "hosts_read"}.issubset(identity.capabilities):
            inventory_action = "inventory_publish&amp;from=roles" if active.enable_inventory_publish and "apply" in identity.capabilities else "preview"
            content = f'<p><a href="?action={inventory_action}">Inventory preview</a></p>' + content
        return _html_response(
            title,
            content,
            public=False,
            identity=identity,
            config=active,
            top_controls=search_controls,
        )
    if action in DETAIL_ACTIONS:
        catalog_action, singular_title = DETAIL_ACTIONS[action]
        _catalog_title, path_field, _sort_field, _columns = CATALOG_ACTIONS[catalog_action]
        record_id = params.get("id", [""])[0]
        if not record_id:
            return _html_response("Invalid request", "<p>A record ID is required.</p>", "400 Bad Request", public=False, identity=identity, config=active)
        can_validate = "preview" in identity.capabilities
        try:
            if can_validate:
                catalogs, findings = _validated_catalog_snapshot(active)
                for finding in findings:
                    if not finding.catalog and finding.severity == "error":
                        raise CatalogError(finding.message)
            else:
                catalogs = {
                    catalog_name: ([] if catalog_name == "networks" and not os.path.lexists(active.networks_file)
                                   else load_catalog(getattr(active, catalog_definition[1])))
                    for catalog_name, catalog_definition in CATALOG_ACTIONS.items()
                }
            records = catalogs[catalog_action]
        except CatalogError as error:
            return _html_response(singular_title, "<p>{}</p>".format(html.escape(str(error))), "500 Internal Server Error", public=False, identity=identity, config=active)
        record = next((item for item in records if item["id"] == record_id), None)
        if record is None:
            return _html_response("Not found", "<p>The requested record was not found.</p>", "404 Not Found", public=False, identity=identity, config=active)
        display_name = record.get("hostname") or record.get("name") or record["id"]
        if (
            catalog_action == "hosts" and active.enable_dhcp_apply and "hosts_write" in identity.capabilities
            and _query_value(params, "result") == "dhcp_update"
        ):
            detail_query = html.escape(urlencode({"action": "host_view", "id": record_id}), quote=True)
            review_query = html.escape(urlencode({"action": "apply", "return_host": record_id}), quote=True)
            dhcp_link = f' · <a href="?{review_query}">Review DHCP reservations</a>' if "apply" in identity.capabilities else ""
            return _html_response(
                "Host saved",
                '<p role="status">The host was saved. Its changes affect the generated DHCP reservations.</p>'
                f'<p><a href="?{detail_query}">View host details</a>{dhcp_link}</p>',
                public=False, identity=identity, config=active,
            )
        detail_catalogs = ({**catalogs, "hosts": []} if catalog_action == "networks" and
                           "hosts_read" not in identity.capabilities else catalogs)
        detail = _record_detail(catalog_action, record, detail_catalogs, config=active)
        if catalog_action not in ("hosts", "networks") and "hosts_read" in identity.capabilities:
            try:
                published = _published_catalog_references(active, catalog_action, record_id, catalogs["hosts"])
            except (CatalogError, OSError):
                detail += "<h2>Published references</h2><p>Published references could not be verified.</p>"
            else:
                if published:
                    items = "".join(f"<li>{html.escape(message)}</li>" for message in published)
                    detail += f"<h2>Published references</h2><ul>{items}</ul>"
        if catalog_action == "networks":
            if "catalogs_write" in identity.capabilities:
                edit = html.escape(urlencode({"action": "network_change", "id": record_id}))
                delete = html.escape(urlencode({"action": "network_change", "id": record_id, "delete": "1"}))
                detail = f'<p><a href="?{edit}">Edit network</a> · <a href="?{delete}">Delete network</a></p>' + detail
        elif catalog_action != "hosts":
            kind = catalog_action[:-1]
            actions = []
            notice = ""
            if "catalogs_write" in identity.capabilities and len(environ.get("PROVMANAGER_CSRF_SECRET", "")) >= 32:
                retired = record.get("retired") is True
                operation = "restore" if retired else "retire"
                lifecycle = html.escape(urlencode({"action": f"{kind}_{operation}", "id": record_id}))
                result = _query_value(params, "result")
                if not retired:
                    edit_query = html.escape(urlencode({"action": f"{kind}_edit", "id": record_id}), quote=True)
                    actions.append(f'<a href="?{edit_query}">Edit {kind}</a>')
                    if catalog_action == "templates":
                        source_query = html.escape(urlencode({"action": "template_source_edit", "id": record_id}), quote=True)
                        actions.append(f'<a href="?{source_query}">Edit template source</a>')
                        if result == "source_saved":
                            notice = '<p role="status">Template source saved.</p>'
                actions.append(f'<a href="?{lifecycle}">{operation.capitalize()} {kind}</a>')
                if result == "retired" and retired:
                    notice = f'<p role="status">{kind.capitalize()} retired.</p>'
                elif result == "restored" and not retired and record.get("enabled") is False:
                    notice = f'<p role="status">{kind.capitalize()} restored and disabled.</p>'
            if catalog_action == "templates" and {"hosts_read", "apply"}.issubset(identity.capabilities):
                template_kind = record.get("template_type")
                if template_kind in ("boot", "kickstart") and getattr(active, f"enable_{template_kind}_publish") and record.get("enabled", True):
                    query = html.escape(urlencode({"action": "template_republish", "id": record_id}), quote=True)
                    actions.append(f'<a href="?{query}">Republish host files</a>')
            if can_validate:
                query = html.escape(urlencode({"action": "validate", **_validation_scope(catalog_action, record_id)}), quote=True)
                actions.append(f'<a href="?{query}">Validate {kind}</a>')
            if actions:
                detail = notice + f'<p>{" · ".join(actions)}</p>' + detail
        if (
            catalog_action == "hosts" and active.enable_kickstart_publish and "apply" in identity.capabilities
            and _query_value(params, "result") == "kickstart_published"
        ):
            detail = '<p role="status">Kickstart published successfully.</p>' + detail
        if (
            catalog_action == "hosts" and active.enable_boot_publish and "apply" in identity.capabilities
            and _query_value(params, "result") == "boot_published"
        ):
            detail = '<p role="status">UEFI boot configuration published successfully.</p>' + detail
        if catalog_action == "hosts":
            actions = []
            notice = ""
            if "hosts_write" in identity.capabilities and len(environ.get("PROVMANAGER_CSRF_SECRET", "")) >= 32:
                retired = record.get("provisioning_state") == "retired"
                for action_name, label in (
                    ("host_edit", "Edit host"),
                    ("host_clone", "Clone host"),
                    ("host_restore" if retired else "host_retire", "Restore host" if retired else "Retire host"),
                ):
                    query = html.escape(urlencode({"action": action_name, "id": record_id}), quote=True)
                    actions.append(f'<a href="?{query}">{label}</a>')
                result = _query_value(params, "result")
                if result == "retired" and retired:
                    notice = '<p role="status">Host retired.</p>'
                elif result == "restored" and record.get("provisioning_state") == "unconfigured" and record.get("enabled") is False:
                    notice = '<p role="status">Host restored. Enable it when it is ready for provisioning.</p>'
            if {"apply", "catalogs_read"}.issubset(identity.capabilities):
                publish_links = [
                    link for kind, label in (("kickstart", "Kickstart"), ("boot", "UEFI boot"))
                    if (link := _host_publish_link(active, record, kind, label))
                ]
                if publish_links:
                    detail = f'<p>{" · ".join(publish_links)}</p>' + detail
            if can_validate:
                query = html.escape(urlencode({"action": "validate", **_validation_scope("hosts", record_id)}), quote=True)
                actions.append(f'<a href="?{query}">Validate host</a>')
            if actions:
                detail = notice + f'<p>{" · ".join(actions)}</p>' + detail
        if can_validate:
            if catalog_action == "hosts":
                if "catalogs_read" in identity.capabilities:
                    detail += _host_snapshots(
                        active, record, catalogs, findings, identity,
                        environ.get("PROVMANAGER_CSRF_SECRET", ""), params,
                    )
            record_findings = [
                finding for finding in findings
                if finding.catalog == catalog_action and finding.record_id == record_id
            ]
            if record_findings:
                items = []
                for finding in record_findings:
                    location = f" ({finding.location})" if finding.location else ""
                    items.append("<li>{} {}</li>".format(_severity_badge(finding.severity), html.escape(finding.message + location)))
                detail += "<h2>Validation findings</h2><ul>{}</ul>".format("".join(items))
            if catalog_action == "templates":
                if "hosts_read" in identity.capabilities:
                    detail += _template_preview_selector(record_id, catalogs["hosts"])
                detail += _template_variable_reference(record)
                detail += _template_source_preview(record, active)
        return _html_response(
            "{}: {}".format(singular_title, display_name),
            detail,
            public=False,
            identity=identity,
            config=active,
        )
    if action == "dhcp_preview":
        title = "DHCP preview"
        if "hosts_read" not in identity.capabilities:
            return _html_response(title, "<p>Host read access is required.</p>", "403 Forbidden", public=False, identity=identity, config=active)
        catalogs, findings = _validated_catalog_snapshot(active)
        content = _dhcp_preview(active, catalogs["hosts"], findings)
        return _html_response(title, content, public=False, identity=identity, config=active)
    if action == "preview":
        title = "Ansible inventory preview"
        if "hosts_read" not in identity.capabilities:
            return _html_response(title, "<p>Host read access is required.</p>", "403 Forbidden", public=False, identity=identity, config=active)
        catalogs, findings = _validated_catalog_snapshot(active)
        host_error = next((finding for finding in findings if not finding.catalog and finding.resource == CATALOG_ACTIONS["hosts"][0] and finding.severity == "error"), None)
        if host_error:
            return _html_response(title, f"<p>{html.escape(host_error.message)}</p>", "500 Internal Server Error", public=False, identity=identity, config=active)
        content = _inventory_preview(catalogs["hosts"], findings, _query_value(params, "group"))
        if active.enable_inventory_publish and "apply" in identity.capabilities and _query_value(params, "result") == "inventory_published":
            content = '<p role="status">Ansible inventory published successfully.</p>' + content
        return _html_response(title, content, public=False, identity=identity, config=active)
    if action == "boot_kickstart_preview":
        title = "Boot and Kickstart preview"
        if not {"hosts_read", "catalogs_read"}.issubset(identity.capabilities):
            return _html_response(title, "<p>Host and catalog read access are required.</p>", "403 Forbidden", public=False, identity=identity, config=active)
        host_id = _query_value(params, "host_id")
        if not host_id:
            return _html_response(title, "<p>Select a host.</p>", "400 Bad Request", public=False, identity=identity, config=active)
        catalogs, findings = _validated_catalog_snapshot(active)
        if any(not finding.catalog and finding.severity == "error" for finding in findings):
            return _html_response(title, '<p>A catalog could not be loaded. <a href="?action=validate">Open Validation</a>.</p>', "500 Internal Server Error", public=False, identity=identity, config=active)
        host = next((record for record in catalogs["hosts"] if record["id"] == host_id), None)
        if host is None:
            return _html_response(title, "<p>The host was not found.</p>", "404 Not Found", public=False, identity=identity, config=active)
        installer = next((record for record in catalogs["installers"] if record["id"] == host.get("installer_id")), None)
        target = _kickstart_publish_target(host, active)
        boot_target = _boot_publish_target(host, active)
        boot_retrieval = _boot_retrieval_path(boot_target, active) if boot_target else None
        locator = _resolve_kickstart_locator(installer.get("kickstart_path"), host) if installer else None
        content = (
            f"<p>Read-only preview for {_record_link('hosts', host)}.</p>"
            f"<dl><dt>UEFI boot publish target</dt><dd><code>{html.escape(boot_target or 'Unavailable')}</code></dd>"
            f"<dt>TFTP client retrieval path</dt><dd><code>{html.escape(boot_retrieval or 'Unavailable')}</code></dd>"
            f"<dt>Local Kickstart publish target</dt><dd><code>{html.escape(target or 'Unavailable')}</code></dd>"
            f"<dt>Installer Kickstart retrieval location</dt><dd><code>{html.escape(locator or 'Unavailable')}</code></dd></dl>"
        )
        errors = [
            finding.message for finding in findings
            if finding.catalog == "hosts" and finding.record_id == host_id and finding.severity == "error"
        ]
        if not locator:
            errors.append("The selected installer does not supply a usable Kickstart retrieval location.")
        if errors:
            content += "<h2>Blocking findings</h2><ul>" + "".join(f"<li>{html.escape(message)}</li>" for message in errors) + "</ul>"
        for field, kind, label in (
            ("boot_template_id", "boot", "Boot output"),
            ("kickstart_template_id", "kickstart", "Kickstart output"),
        ):
            content += f"<h2>{label}</h2>"
            template = next((record for record in catalogs["templates"] if record["id"] == host.get(field)), None)
            if not template or template.get("template_type") != kind:
                content += f"<p>Select a valid {kind} template for this host.</p>"
                continue
            source = _read_template_source(template, active)
            try:
                if source is None:
                    raise ValueError("Template source is unavailable.")
                rendered = _render_template_preview(source, host, template, active.max_template_bytes, installer)
            except ValueError as error:
                content += f"<p>{html.escape(str(error))}</p>"
            else:
                content += f"<pre>{html.escape(rendered)}</pre>"
                if getattr(active, f"enable_{kind}_publish") and "apply" in identity.capabilities:
                    review = html.escape(urlencode({"action": f"{kind}_publish", "host_id": host_id}), quote=True)
                    label = "Kickstart" if kind == "kickstart" else "UEFI boot configuration"
                    content += f'<p><a href="?{review}">Review {label} for publishing</a></p>'
        return _html_response(title, content, public=False, identity=identity, config=active)
    if action == "template_preview":
        title = "Rendered template preview"
        if not {"hosts_read", "catalogs_read"}.issubset(identity.capabilities):
            return _html_response(title, "<p>Host and template read access are required.</p>", "403 Forbidden", public=False, identity=identity, config=active)
        host_id = _query_value(params, "host_id")
        template_id = _query_value(params, "template_id")
        if not host_id or not template_id:
            return _html_response(title, "<p>Select a host and template.</p>", "400 Bad Request", public=False, identity=identity, config=active)
        try:
            host = next((record for record in load_catalog(active.hosts_file) if record["id"] == host_id), None)
            template = next((record for record in load_catalog(active.templates_file) if record["id"] == template_id), None)
        except CatalogError as error:
            return _html_response(title, f"<p>{html.escape(str(error))}</p>", "500 Internal Server Error", public=False, identity=identity, config=active)
        if host is None or template is None:
            return _html_response(title, "<p>The host or template was not found.</p>", "404 Not Found", public=False, identity=identity, config=active)
        installer = None
        installer_id = host.get("installer_id")
        if isinstance(installer_id, str) and installer_id and _declared_template_names(template).intersection(INSTALLER_TEMPLATE_PATHS):
            try:
                installer = next((record for record in load_catalog(active.installers_file) if record["id"] == installer_id), None)
            except CatalogError as error:
                return _html_response(title, f"<p>{html.escape(str(error))}</p>", "500 Internal Server Error", public=False, identity=identity, config=active)
        source = _read_template_source(template, active)
        try:
            if source is None:
                raise ValueError("Template source is unavailable. Check the content path, readability, encoding, and size limit.")
            rendered = _render_template_preview(source, host, template, active.max_template_bytes, installer)
        except ValueError as error:
            return _html_response(title, f"<p>{html.escape(str(error))}</p>", "400 Bad Request", public=False, identity=identity, config=active)
        context = "<p>Host {} · Template {}</p>".format(_record_link("hosts", host), _record_link("templates", template))
        content = context + f"<pre>{html.escape(rendered)}</pre>"
        for kind, label, enabled in (
            ("kickstart", "Kickstart", active.enable_kickstart_publish),
            ("boot", "UEFI boot configuration", active.enable_boot_publish),
        ):
            if enabled and "apply" in identity.capabilities and host.get(f"{kind}_template_id") == template_id:
                review = html.escape(urlencode({"action": f"{kind}_publish", "host_id": host_id}), quote=True)
                content += f'<p><a href="?{review}">Review {label} for publishing</a></p>'
        return _html_response(title, content, public=False, identity=identity, config=active)
    if action == "validate":
        host_id = _query_value(params, "host_id")
        scope_catalog = _query_value(params, "catalog")
        scope_id = _query_value(params, "record_id")
        if host_id:
            scope_catalog, scope_id = "hosts", host_id
        if (scope_catalog or scope_id) and scope_catalog not in CATALOG_ACTIONS:
            return _html_response("Invalid request", "<p>Choose a valid catalog for scoped validation.</p>", "400 Bad Request", public=False, identity=identity, config=active)
        title = "Validation"
        if scope_catalog:
            capability = ACTION_CAPABILITIES[scope_catalog]
            if capability not in identity.capabilities:
                return _html_response("Forbidden", "<p>You do not have permission to view this catalog.</p>", "403 Forbidden", public=False, identity=identity, config=active)
        catalogs, findings = _validated_catalog_snapshot(active)
        if scope_catalog and not scope_id:
            catalog_title = CATALOG_ACTIONS[scope_catalog][0]
            title = f"{catalog_title} validation"
            catalogs = {scope_catalog: catalogs[scope_catalog]}
            findings = [
                finding for finding in findings
                if finding.catalog == scope_catalog or (not finding.catalog and finding.resource == catalog_title)
            ]
        elif scope_catalog:
            catalog_title = CATALOG_ACTIONS[scope_catalog][0]
            catalog_error = next(
                (finding for finding in findings if not finding.catalog and finding.resource == catalog_title and finding.severity == "error"),
                None,
            )
            if catalog_error:
                return _html_response(title, f"<p>{html.escape(catalog_error.message)}</p>", "500 Internal Server Error", public=False, identity=identity, config=active)
            record = next((item for item in catalogs[scope_catalog] if item["id"] == scope_id), None)
            if record is None:
                return _html_response("Not found", "<p>The requested record was not found.</p>", "404 Not Found", public=False, identity=identity, config=active)
            title = "Validation: {}".format(record.get("hostname") or record.get("name") or scope_id)
            catalogs = {scope_catalog: [record]}
            findings = [
                finding for finding in findings
                if (not finding.catalog and finding.severity == "error")
                or (finding.catalog == scope_catalog and finding.record_id == scope_id)
            ]
        return _html_response(
            title,
            _findings_table(findings, params, catalogs),
            public=False,
            identity=identity,
            config=active,
        )
    if action == "markdown_help":
        return _html_response("Markdown Help", _markdown_help(), public=False, identity=identity, config=active)
    if action in ACTION_CAPABILITIES:
        return _html_response("Not implemented", "<p>This authorized action is not implemented in the initial slice.</p>", "501 Not Implemented", public=False, identity=identity, config=active)
    return _html_response("Not found", "<p>The requested action is not available.</p>", "404 Not Found", public=False, identity=identity, config=active)


def run_cgi(environ: Optional[Mapping[str, str]] = None) -> bytes:
    source = os.environ if environ is None else environ
    overridden = set()
    config, _diagnostics = load_config(source.get("PROVMANAGER_CONFIG"), overridden=overridden)
    body = b""
    if environ is None and source.get("REQUEST_METHOD") == "POST":
        length = source.get("CONTENT_LENGTH", "")
        if length.isdecimal() and len(length) <= 8:
            action = _query_value(parse_qs(source.get("QUERY_STRING", "")), "action")
            limit = _template_source_form_limit(config) if action == "template_source_update" else HOST_FORM_LIMIT
            body = sys.stdin.buffer.read(min(int(length), limit + 1))
    return dispatch(
        source, body=body, config=config, config_overrides=frozenset(overridden),
        site_config_path=source.get("PROVMANAGER_CONFIG") or Config().site_config_file,
    ).to_cgi()


# Keep the embedded image after executable source; production icons can be much larger.
FAVICON_BYTES = base64.b64decode(
    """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"""
)
