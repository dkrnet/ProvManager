# ProvManager

**ProvManager** is a lightweight, Python-based web application for managing Linux host and network provisioning. Designed for small, internal, and isolated computing environments, it provides a centralized interface for maintaining host definitions, operating-system installers, Ansible roles, and provisioning templates.

Start with [First-run setup](#first-run-setup) to install ProvManager and choose which publishing workflows to enable.

## Goals

ProvManager is designed to make host provisioning easier to administer without requiring a large provisioning platform, a database server, or a cloud service. Its design emphasizes:

- A straightforward browser interface deployed as a Python CGI application.
- Canonical, human-inspectable YAML records.
- Operating-system group–based permissions.
- Clear separation between editing records, previewing changes, saving snapshots, and applying configuration.
- Auditable changes, safe file updates, and recovery from failed operations.
- Compatibility with controlled or air-gapped environments.

## Capabilities

### Host management

Create, edit, clone, enable, disable, and retire host records. Host definitions include hostnames, MAC and IP addresses, installer and template references, ordered Ansible roles, variables, tags, and provisioning status. Lists support searching, filtering, sorting, and pagination.

### Operating-system installers

Maintain a catalog of network-bootable OS installers, including ISO, installation-tree, and network sources. Validate boot files, architecture, supported boot modes, and allowed filesystem paths before generating provisioning output.

### Ansible role management

Catalog approved Ansible roles, reference them from hosts and templates, preserve role order, and generate Ansible inventory. Browsing a role or generating inventory will not execute a playbook.

### Provisioning templates

Manage boot, Kickstart, and Ansible-related templates with controlled variable substitution, dependency checking, and safe content preview. Saving a template will not silently overwrite deployed files.

### Controlled provisioning workflow

Provisioning is organized into separate stages:

1. **Validate** host and catalog data, references, boot sources, and template inputs.
2. **Preview** the proposed inventory, DHCP, boot, and Kickstart content without applying changes.
3. **Save a snapshot** for the host's validated settings and outputs.
4. **Apply** a saved snapshot after confirmation, backups, and revalidation.
5. **Run Ansible manually** using the published inventory. In-app job submission, execution, and tracking are planned for a future release.

Apply requires explicit permission and confirmation. DHCP service restarts are manual.

## Access control

Authentication is delegated to the HTTP authentication layer, which passes the authenticated username through `REMOTE_USER`. ProvManager does not validate or store passwords. Authorization uses operating-system/NSS group membership.

| OS group | Role | Principal permissions |
| --- | --- | --- |
| `pm_admins` | Application Admin | Full record and operational settings management; authorized provisioning operations; audit access |
| `pm_auditors` | Application Auditor | Read-only access to records, operational settings, and audit data |
| `pm_prvadmins` | Provisioning Admin | Manage records, save snapshots, and apply configuration; read settings |
| `pm_prvusers` | Provisioning User | Manage hosts; view catalogs; preview configurations and inventory |
| `pm_viewers` | Provisioning Viewer | Read-only access to provisioning records and permitted non-sensitive previews |

Every protected action must enforce permissions on the server, including requests made directly to CGI endpoints.

## Architecture

- **Runtime:** Python 3.9–3.12.
- **Web model:** Single CGI entry point, `provmanager.cgi`, with `action`-based routing.
- **Web server:** Intended for deployment behind an HTTP authentication layer such as Apache.
- **Storage:** YAML catalogs and filesystem-based provisioning artifacts; no database service.
- **Integrations:** DHCP, EFI/TFTP, Kickstart, and Ansible through configured local paths and approved executables.
- **Interface:** Server-rendered HTML/CSS with limited JavaScript.
- **License:** GNU Affero General Public License version 3 only (`AGPL-3.0-only`).

Python 3.13 is not part of the initial supported runtime range because the standard-library `cgi` module was removed in that version. See [Dependencies and local tests](#dependencies-and-local-tests) for runtime packages.

## Default filesystem layout

| Purpose | Default path |
| --- | --- |
| Site configuration | `/etc/provmanager.conf` |
| Hosts | `/data/provisioning/hosts.yaml` |
| Installer catalog | `/data/provisioning/installers.yaml` |
| Ansible role catalog | `/data/provisioning/roles.yaml` |
| Template catalog | `/data/provisioning/templates.yaml` |
| Network catalog | `/data/provisioning/networks.yaml` |
| Boot and Kickstart template sources | `/data/provisioning/templates/` |
| Published Kickstart files | `/data/provisioning/kickstart/` |
| Ansible content | `/data/provisioning/ansible/` |
| Generated inventory | `/data/provisioning/ansible/inventory/hosts.yml` |
| Private configuration snapshots | `/data/provisioning/generated/` |
| Lock files | `/data/provisioning/locks/` |
| Backups | `/data/provisioning/backups/` |
| Per-user preferences | `/data/provisioning/user-config/` |
| Audit log | `/var/log/provmanager/audit.log` |
| EFI/TFTP root | `/var/lib/tftpboot/efi/` |
| Main DHCP configuration | `/etc/dhcp/dhcpd.conf` |
| DHCP reservations file | `/etc/dhcp/provmanager-hosts.conf` |

To use a custom banner, set `BANNER_FILE` to the image's browser URL, such as
`/images/provmanager-banner.png` on the same Apache site or a full HTTPS URL.
Set `BANNER_DIMENSIONS=750x50` for a 750 × 50 image. The custom image replaces
the default gradient and title in the banner area.

### Configure DHCP publishing

DHCP preview shows the reservations and the one-time include line for the
administrator to add at the end of the main ISC DHCP configuration. With the
default paths, the line is `include "/etc/dhcp/provmanager-hosts.conf";`.
Ensure the included file exists and is readable by DHCP before activating
that configuration. ProvManager's preview leaves both files untouched.

To enable DHCP updates, place the managed include in a
dedicated directory where the Apache account can create and rename files, and
point `DHCP_HOSTS_FILE` to it. Update the include line to match. Precreate the
include with ownership, mode, and security labeling that allow Apache to replace
it and ISC DHCP to read it. On SELinux systems, follow the
[DHCP include labeling instructions](#selinux-access-to-the-managed-dhcp-include).
Keep the main DHCP configuration in its administrator-owned directory.

Set `ENABLE_DHCP_APPLY=true` and set `DHCP_VALIDATOR_FILE` to the absolute
path of the installed ISC `dhcpd` executable. Configure the CSRF secret,
writable `LOCK_DIR`, and audit log as for host editing. The CGI account needs
permission to execute the validator and read the main DHCP configuration and
any other include files. On SELinux systems, check the CGI domain for AVC
denials if validation cannot run.

As a Provisioning Admin or Application Admin, select **Review DHCP reservations**
on Operations. Review the proposed include and select **Apply DHCP reservations**
if changes are needed. **Cancel** returns to the page that opened the review.
ProvManager checks the current proposal again before writing. It tests a
temporary copy of the full configuration with `dhcpd -t -cf`, substituting
the proposed reservations for the single standalone `DHCP_HOSTS_FILE` include
line. Use absolute paths for other includes so the test and service resolve
them consistently. If validation fails or times out, the managed include
stays in place. On success the previous include is backed up as
`dhcp-reservations-*.bak` under `LOCK_DIR`. Reload the service manually.
[ISC DHCP configuration test documentation](https://kb.isc.org/docs/isc-dhcp-44-manual-pages-dhcpd)

`PUBLISH_VERBOSE` defaults to `false`. Set it to `true` in the site
configuration to show the failed operation and operating-system error for
file saves, including catalog edits, audit writes, and publishing. For DHCP
validation failures, the error page also shows up to 8 KiB of combined
validator output and the command to rerun the test. A rejected configuration
and its proposed reservations are kept in a private `dhcp-validation-*`
directory under `LOCK_DIR`. They may contain configuration text. Remove
the specific diagnostic directory after use and set the option back to
`false`.

The review page shows the complete proposed include and summarizes additions,
changes, and removals when the current include uses ProvManager's output format.
If the contents already match, there is nothing to apply or back up.

Paths and supported settings are governed by the application requirements and optional `KEY=value` site configuration. Writable directories and privileged integration paths must be provisioned by an administrator; browser requests must not silently create arbitrary privileged directories.

### SELinux access to the managed DHCP include

On an SELinux-enforcing host, set up this policy before enabling
`ENABLE_DHCP_APPLY`. The CGI needs access to replace the managed include
and to read the DHCP configuration used by the validator. ISC DHCP needs
read access to the managed include. The example policy grants the named CGI
domain access to DHCP configuration labeled `dhcp_etc_t` and gives both
domains the appropriate access to the dedicated include type. Confirm
separately that the CGI can execute the configured `DHCP_VALIDATOR_FILE`.

Use a dedicated type for the managed include directory. ProvManager creates a
temporary file in that directory and renames it over the old include. Label
the directory and its contents so the replacement inherits the same type.
[Red Hat file labeling documentation](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/pdf/using_selinux/selinux-examples_getting-started-with-selinux)

This example uses `/var/lib/provmanager-dhcp`, the CGI domain
`httpd_sys_script_t`, and the ISC DHCP domain `dhcpd_t`. Confirm the domains
on your host using `ps -eZ` or the `scontext` in an AVC denial before installing
the [example policy](provmanager-dhcp-include.te.example).

Build and install the policy, then label the precreated include directory.
Use the same base name for the module and the compiler output file.

```bash
sudo dnf install checkpolicy selinux-policy-devel policycoreutils-python-utils
cp provmanager-dhcp-include.te.example provmanager_dhcp_include.te
checkmodule -M -m -o provmanager_dhcp_include.mod provmanager_dhcp_include.te
semodule_package -o provmanager_dhcp_include.pp -m provmanager_dhcp_include.mod
sudo semodule -i provmanager_dhcp_include.pp
sudo semanage fcontext -a -t provmanager_dhcp_include_t '/var/lib/provmanager-dhcp(/.*)?'
sudo restorecon -Rv /var/lib/provmanager-dhcp
```

Set `DHCP_HOSTS_FILE=/var/lib/provmanager-dhcp/provmanager-hosts.conf` and update
the include line in `dhcpd.conf` to match. Keep other files, including the main
DHCP configuration, outside this label rule. Set ordinary ownership and
permissions separately so Apache can replace the include and DHCP can read it.

After applying from the CGI, use `ls -Zd /var/lib/provmanager-dhcp
/var/lib/provmanager-dhcp/provmanager-hosts.conf` to check both labels. Reload
DHCP manually. If either service encounters a
denial, inspect `sudo ausearch -m AVC,USER_AVC -ts recent -i` for its source
domain, the target type, and the denied permission.

### Publish a per-host Kickstart file

Set `ENABLE_KICKSTART_PUBLISH=true` in the site configuration. Give the CGI
account permission to create, link, and rename files in `KICKSTART_ROOT`,
and to write to `LOCK_DIR`, the audit log, and a private `BACKUP_DIR` outside
the Kickstart root. On SELinux systems, verify that replacements inherit a
label that the file-serving process can read. New files use mode `0640`.

With Apply permission, open Host Details for an enabled **Ready** or
**Staged** host and select **Review Kickstart publishing**. Verify the proposed content, local target
`KICKSTART_ROOT/<short_hostname>.cfg`, and installer retrieval location, then
confirm. For HTTP(S) retrieval, configure the web server to serve the local
target at that URL. The installer retrieval setting controls what the
installer sees. The configured Kickstart root controls where ProvManager writes.

Publishing checks catalog readiness and template rendering. Full Anaconda
syntax validation and retrieval checks are outside this step. Replacements
save the previous file and a manifest under `BACKUP_DIR`. When a target
reaches `MAX_BACKUPS` (10 by default), delete selected backups through
[Operations → Backups](#manage-backups) before retrying.

### Publish a per-host UEFI GRUB configuration

Set `ENABLE_BOOT_PUBLISH=true` and give the CGI account permission to create,
link, and rename files in the boot output directory. Use a private `BACKUP_DIR` outside the
Kickstart and TFTP roots. On SELinux systems, install the
[TFTP publishing policy](#selinux-access-to-tftp-boot-files).
Set `BOOT_OUTPUT_SUBDIR` to publish host files in a subdirectory of
`TFTP_ROOT`. For example, if the TFTP service serves `/var/lib/tftpboot` and
EFI clients look for per-host GRUB files under `efi/`, use:

```ini
TFTP_ROOT=/var/lib/tftpboot/
BOOT_OUTPUT_SUBDIR=efi
BOOT_RETRIEVAL_SUBDIR=efi
```

Create the output directory before publishing. Installer asset paths still
resolve from `TFTP_ROOT`. For example, set `kernel_path: efi/rocky9/vmlinuz`
when the kernel is stored at `/var/lib/tftpboot/efi/rocky9/vmlinuz`. ProvManager
passes that relative path to the boot template. With `BOOT_OUTPUT_SUBDIR`
blank, host files are published directly under `TFTP_ROOT`. Set
`BOOT_RETRIEVAL_SUBDIR` separately if the path requested by clients differs
from the local subdirectory. A blank value follows `BOOT_OUTPUT_SUBDIR`,
and a dot means the client requests the filename directly from the served
root. Configure the TFTP service and boot loader so the reported client
path resolves to the local file. ProvManager shows both paths in the
publishing review.

New boot files use mode `0644`. Republishing an existing boot file adds
read permission for others if needed, even when the rendered content is
identical.

With Apply permission, open Host Details for an enabled **Ready** or
**Staged** host and select **Review UEFI boot publishing**. A host
whose provisioning interface has MAC address `bc:24:11:60:b4:cc` publishes
as `grub.cfg-01-bc-24-11-60-b4-cc` in the configured boot output directory. Review the target and rendered
content, then confirm. Existing files are backed up before replacement.

### Retire or restore catalog records

Each catalog list has a collapsed section below the regular table for its
retired records. Expand it to open a retired record.

Open an installer, Ansible role, or template and select **Retire** to archive
the record. Current host and template references, including references from
disabled records, must be resolved first. ProvManager also checks references
recorded for the latest published boot and Kickstart files that still match
what was published. The detail page shows these in **Published references**.

**Restore** makes the record editable and leaves it disabled until you
enable it. Retire and Restore preserve the record's ID and source files and
are recorded in the audit log.

### Save a host configuration snapshot

Open a host's details and select **Create snapshot** under
**Configuration snapshots**. The preview shows the rendered UEFI boot and
Kickstart files, the host's DHCP reservation, and its Ansible inventory entry
with group memberships. If all four outputs are available, users with
Generate permission can enter a name and optional description and select
**Save snapshot**.

When editing a host, users with Generate permission can enter a **Snapshot name**
to save the current configuration as a snapshot before the edit. Leave the
name blank to save the host edit without a snapshot. If a requested snapshot
cannot be saved, the host edit is blocked.

Open any saved set from **Snapshot history** on the host. Use **Rename snapshot**
to change its display name. Its ID, saved settings, and outputs are preserved.
The snapshot page shows the
saved outputs and host settings even after the current settings change. The
CGI account needs write access to the private `GENERATED_OUTPUT_DIR`, the
configured lock directory, and the audit log. Saving a snapshot leaves the
host catalog and published files untouched.

Users with Apply and host write permissions can apply a saved snapshot.
Select **Preview restore** first. The preview lists host fields and file destinations that would
change. It shows the full proposed DHCP reservations and Ansible inventory
using the saved settings for this host and the current settings for every
other host. Conflicts identify the value and the host that uses it. If
resolving a conflict requires different host settings, open the saved set
and select **Clone snapshot**. Edit the saved host settings in YAML, enter
a new name, and select **Preview cloned configuration**. Once the checks pass, select
**Save as new snapshot**. The new snapshot links back to its source.
The draft and save leave the original snapshot, host catalog, and
published files untouched. Restore preview is read-only.

Select **Apply snapshot** to restore the saved host settings and publish
the affected outputs. Enable publishing for each output that will change.
The CGI account needs permission to replace the host catalog and changed
outputs, and to write to `BACKUP_DIR`, `LOCK_DIR`, the generated-output
directory, and the audit log. ProvManager rechecks the preview, validates
changed DHCP reservations, and backs up each existing file it will replace.
If a write fails, it attempts to roll back all attempted file changes.
Reload the DHCP service manually after a reservation change. If the host
changes a boot or Kickstart destination, earlier files at other paths remain
available for an administrator to review.

If an apply is interrupted, **Operations** shows the destinations and backup
paths. Verify and reconcile the host catalog and published files before
removing `snapshot-restore-pending.json` from `GENERATED_OUTPUT_DIR`.
ProvManager blocks another snapshot apply while that record exists.


### Check provisioning status

After signing in, users with Operations access land on **Operations**.
Other users land on **Hosts**.

**Operations** puts items that need attention at the top. **Catalog validation**
shows each catalog's status and links to its findings. **Host readiness**
shows counts for Unconfigured, Ready, Disabled, Retired, and Has errors.
Enabled hosts recorded as Staged count as Ready when they pass validation.
Hosts recorded in execution states appear in a separate note when present.

With Apply permission, **Shared Configurations** compares DHCP reservations and the
full Ansible inventory on disk with the output ProvManager would publish.
Each reports **Current**, **Update required**, or **Unable to check**. Restart
the DHCP service manually after changing reservations. To enable restart
detection on a systemd host, set `DHCP_SYSTEMCTL_FILE=/usr/bin/systemctl`
(adjust to the local absolute path). Set `DHCP_SERVICE_UNIT` if the unit is
named differently from `dhcpd.service`. Operations shows **DHCP restart
needed** when the include file is newer than the running service. This check
reads service state and leaves restarts manual.

With SELinux enforcing, install or reinstall the DHCP include example module
using the commands in the DHCP Apply setup above. The example grants the CGI
domain read-only status access to the DHCP service unit:

```selinux
allow httpd_sys_script_t dhcpd_unit_file_t:service status;
```


**Recent snapshot activity** shows the last five successful restores and
flags interrupted snapshot applies.

Administrators with Apply permission can view **Published host files** on the
**Operations** page. The table shows Kickstart and UEFI boot files with a
publication record or an existing file at the expected output path. ProvManager
compares each file with the output rendered from the current host settings and
templates. The last-published timestamp is shown when a publication record exists.
Use the publishing review links on Operations or the host detail page to
publish output from the current settings and templates. A snapshot restore
preview compares against the saved snapshot.

To update several hosts after editing a Kickstart or UEFI boot template,
open its details and select **Republish host files**. Review the affected
hosts and use **Preview host** to inspect one rendered file. Confirm to
update all existing publications that need changes. Disabled hosts and
hosts outside Ready or Staged are skipped. Use the host’s publishing
review for a first publication.

If a template republish is interrupted, Operations links to the recovery
notice. Review `template-republish-pending.json` in `LOCK_DIR` to identify
the affected files and backups. Reconcile them before archiving the
recovery record and retrying.

Publication records are private JSON files under `LOCK_DIR`. When a file
already matches the proposed output, confirming the publishing review
records it without rewriting it. If a hostname or MAC change gives the file a new path, publishing
to the new path leaves the old file in place for the administrator to review.

### Publish the Ansible inventory

Set `ENABLE_INVENTORY_PUBLISH=true` and point `INVENTORY_OUTPUT_FILE` to a
dedicated inventory file under `ANSIBLE_ROOT`. Give the CGI account permission
to create, link, and rename files in that directory and to write to
`LOCK_DIR`, `BACKUP_DIR`, and the audit log. New inventory files use mode
`0640`. Existing file modes are preserved.

Select **Review Ansible inventory** on Operations or **Inventory preview**
on Ansible Roles. Review the complete YAML and select **Apply Ansible inventory**
if changes are needed. **Cancel** returns to the page that opened the review.
ProvManager checks the current proposal again before writing. Publishing blocks sensitive inventory
variables and enabled Ready or Staged hosts with validation errors. Each
replacement backs up the previous YAML with a manifest under `BACKUP_DIR`.
Publishing writes the inventory file and records the operation in the audit log.

### Manage backups

Open **Operations → Backups** to see the full paths of managed backups,
grouped by target. The section opens automatically when a target is full,
and **Needs attention** links to each full target. Check the backups you
want to remove and select
**Delete selected backups**. You need the permission used to create those
backups. Deleting a backup removes its saved copy and manifest. The
operation can be retried after freeing space.

Set `MAX_BACKUPS` in the site configuration or **Settings → Edit settings**
to change the per-target limit. The default is 10. When an operation reaches
the limit, it also shows the backups for the affected target. Direct DHCP apply backups under `LOCK_DIR` are
separate from this list.

### Recover an interrupted snapshot apply

Wait for any active Apply request to finish, then pause other publishing
operations while you investigate. Compare the live files with the previous
and proposed SHA-256 values in `snapshot-restore-pending.json`. To roll back, restore a
changed destination from its listed backup. For a destination that did not
previously exist, remove the new file only after verifying it matches the
recorded proposed checksum. Investigate any other difference before
overwriting it. Restore the recorded owner, group, and mode, and verify
SELinux labels. Once all destinations match the previous state, archive the
recovery record and preview the restore again.
Restart DHCP manually if the recovered reservations need to take effect.

### Browse the audit log

Application Admins and Application Auditors can open **Audit Log** to see
events newest first. Filter by UTC dates, actor, action, resource, or
outcome. To include successful and denied logons and explicit logoffs, use the
`GlobalLog` lines and authenticated logout handler from the Apache example.
Set `AUTH_AUDIT_LOG_FILE=/var/log/provmanager/auth-audit.log` and grant the
CGI account read access to that file, including under SELinux. Use the same
readable audit context documented under First-run setup. Apache owns and
writes this separate log. Check the Apache configuration and reload it to
activate the changes. The example distinguishes denied sign-ins from successful
sign-ins, including when Apache redirects the browser after a denial.

The CGI account needs read permission on `AUDIT_LOG_FILE` for this
page. Rotate the application and authentication logs as part of regular administration.

### View effective settings

Open **Settings** to see effective values, their descriptions, and whether
they came from the site configuration or built-in defaults. The page uses
your role to determine which settings to display. Application Admins can
select **Edit settings** to change the page size, description and template
limits, the per-target backup limit, or verbose file diagnostics. Other settings are managed directly
in the site configuration.

For web editing, use a dedicated site configuration directory and point
`PROVMANAGER_CONFIG` in the CGI environment to the existing configuration
file. The CGI account needs permission to replace that file in its parent
directory and write to `LOCK_DIR`, `BACKUP_DIR`, and the audit log. Backups
include a copy of the configuration. Keep the backup directory private.
Changes take effect on the next CGI request.

## Safety and reliability

The design requires:

- Safe YAML parsing, input validation, and constrained filesystem paths.
- Stable `fcntl` lock files, atomic replacement, and stale-edit detection for shared records.
- Read-only previews that never modify deployed service files.
- Source-revision checks and saved configuration snapshots.
- Backups before active configuration changes, with documented rollback handling.
- Explicit confirmation and role checks for publishing and snapshot restores.
- Allowlisted executables and argument-array subprocess invocation rather than shell-interpolated commands.
- Persistent audit events without passwords, secrets, or unnecessary sensitive output.
- Automated regression tests that use isolated temporary files and simulated system integrations—not production provisioning resources.

## Configuration and deployment

ProvManager runs as a Python CGI behind web-server authentication. The site
configuration uses `KEY=value` entries. The publishing options default to
disabled. Enable each one only after setting up its target paths and
permissions.

## Development and testing

The project maintains three complementary documents:

- [`requirements.md`](requirements.md) — authoritative application behavior, schemas, permissions, routes, and operational workflows.
- [`regression_testing_requirements.md`](regression_testing_requirements.md) — required test isolation, cases, and requirement-to-test traceability.
- [`AGENTS.md`](AGENTS.md) — guidance and guardrails for automated coding contributors.

The regression suite uses `pytest` and must run without Apache, root privileges, real provisioning operations, or production accounts and services. Test expectations are defined by the requirements rather than inferred solely from current code.

### Current implementation

ProvManager supports host management, catalog browsing and validation, and
opt-in publishing for DHCP reservations, Kickstart files, UEFI GRUB files, and
Ansible inventory. Use the published inventory to run Ansible outside
ProvManager. The execution setting cannot enable job submission in this release.

### Dependencies and local tests

ProvManager supports Python 3.9–3.12 and requires PyYAML 6.x for catalogs, Python-Markdown 3.x for description rendering, and Bleach 6.x for HTML sanitization. If the Markdown dependencies are unavailable, descriptions fall back to escaped plaintext. Development tests use pytest 7.x or 8.x. A local isolated environment can be prepared with:

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
.venv/bin/python -m py_compile provmanager.py provmanager.cgi
.venv/bin/python -m pytest -q
```

### First-run setup

1. **Install the CGI.** Use Python 3.9–3.12 and install the packages from
   `requirements.txt` for the interpreter the CGI will use. Install
   `provmanager.cgi` and `provmanager.py` together in the configured CGI
   directory. Make `provmanager.cgi` executable. Its default shebang uses
   `python3` from the CGI environment's search path. If using a virtual
   environment, point the installed CGI's shebang to that interpreter.

   On RHEL 9, RPMs can provide some of the Python dependencies. The EPEL 9
   packages used in a RHEL 9 installation were `python3-bleach`,
   `python3-html5lib`, `python3-html5lib+chardet`, and
   `python3-webencodings`. Ensure PyYAML and Python-Markdown are also
   available to the CGI interpreter. Use `requirements.txt` for any
   dependencies your RPM repositories do not provide.
2. **Configure paths and groups.** Copy `provmanager.conf.example` to
   `/etc/provmanager.conf` and set your site paths. If you use a different
   configuration file, set `PROVMANAGER_CONFIG` in the CGI environment.
   Create the groups in [Access control](#access-control) and assign users
   through the site's operating-system or NSS account service.
3. **Create the four YAML catalogs.** Initialize `HOSTS_FILE`,
   `INSTALLERS_FILE`, `ROLES_FILE`, and `TEMPLATES_FILE` with the following
   content, or use the [catalog examples](docs/catalog-schema.md). To configure
   managed networks, also initialize `NETWORKS_FILE` or create the first network
   through **Networks → Add network**.

   ```yaml
   schema_version: 1
   records: []
   ```

   Give the CGI account read access to the catalogs and configuration, and
   access to the source directories used in validation. Put boot and
   Kickstart template sources in `TEMPLATES_ROOT` outside the TFTP and
   Kickstart publishing directories.
4. **Configure authentication.** Adapt
   [the Apache form authentication example](provmanager-form-auth.conf.example)
   for your HTTPS site. It assumes Apache CGI support, PAM authentication,
   and the application groups. On RHEL 9, Apache form authentication is
   likely to need the `mod_session` and `mod_authnz_pam` RPMs. Both were
   installed from RHEL 9 installation media. Verify that Apache loads the
   form, session, session-cookie, and PAM modules listed in the example.
   Apache passes `REMOTE_USER` to ProvManager.
   For editing, snapshot creation, or publishing, generate a site secret
   with `openssl rand -hex 32`. Set it in the administrator-only Apache
   configuration, inside the `<Location>` for the CGI.

   ```apache
   SetEnv PROVMANAGER_CSRF_SECRET "paste-generated-value-here"
   ```

   On an SELinux-enforcing RHEL 9 host using Apache PAM authentication,
   enable the SELinux boolean that permits Apache to use PAM:

   ```sh
   sudo setsebool -P httpd_mod_auth_pam on
   ```

   The Apache example writes authentication events to
   `/var/log/provmanager/auth-audit.log`. Before loading it, create the log
   directory and log file. Give Apache write access and the CGI account read
   access. If you change the path, update all three `GlobalLog` directives
   and `AUTH_AUDIT_LOG_FILE` to match. On SELinux-enforcing RHEL 9, apply the
   audit-file context in step 5 to the authentication log as well.

   Keep the secret outside Git and the web root. Run
   `sudo apachectl configtest`, then reload Apache if the check passes.
5. **Provision write access for the features you use.** Give the CGI account
   write and search access to the parent directories of catalogs it will edit.
   Atomic replacement must preserve the catalog's owner, group, and mode.
   An example for a CGI running as `apache` is to own editable catalogs as
   `apache:apache` and keep their mode restricted to the intended users.
   Individual named ACL entries on replaced files are not copied. Use
   directory default ACLs where shared access is needed. Create a writable
   `LOCK_DIR` and a separate audit file at `AUDIT_LOG_FILE`. For example,
   an audit file owned by `root:apache` with mode `0660` permits CGI reads
   and appends. Keep lock files in place across saves.

   On SELinux-enforcing RHEL 9, label the ProvManager audit file
   `httpd_sys_ra_content_t` so the CGI can append events and read them on
   the **Audit Log** page. For the default `AUDIT_LOG_FILE`, run:

   ```sh
   sudo semanage fcontext -a -t httpd_sys_ra_content_t '/var/log/provmanager/audit\.log'
   sudo restorecon -v /var/log/provmanager/audit.log
   ```

   For the authentication log, repeat these commands with
   `'/var/log/provmanager/auth-audit\.log'` and `/var/log/provmanager/auth-audit.log`.
   If you configure a different log path, use it in the corresponding commands.
   Use `-m` in place of `-a` if a local file-context rule already exists
   for that exact path. Verify access by saving an edit and opening
   **Audit Log** as an Application Admin.

   For snapshots, create a private writable `GENERATED_OUTPUT_DIR`
   separate from source and publishing directories. Provision private
   `BACKUP_DIR` for publishing and restores, and private
   `PER_USER_CONFIG_DIR` for saved views and search history.
6. **Verify the installation.** Sign in, open **Validation**, and fix any
   catalog or file-access errors. On SELinux systems, use the
   [TFTP access instructions](#selinux-access-to-tftp-boot-files) if the CGI
   cannot read boot assets. If enabling DHCP Apply on an SELinux system,
   follow [SELinux access to the managed DHCP include](#selinux-access-to-the-managed-dhcp-include)
   before the first Apply. For publishing, follow the setup for
   [DHCP](#configure-dhcp-publishing),
   [Kickstart](#publish-a-per-host-kickstart-file),
   [UEFI boot](#publish-a-per-host-uefi-grub-configuration), and
   [Ansible inventory](#publish-the-ansible-inventory) before enabling those
   options. Review the resulting file destinations before the first Apply.

The optional site configuration is plain `KEY=value` data and must not be sourced as shell code. Unknown keys are ignored. Invalid values retain safe defaults and produce an administrative diagnostic.

File-backed installer sources should be constrained with a comma-separated list of approved absolute roots, for example:

```ini
INSTALLER_ROOTS=/mnt/installers,/srv/installers
```

With no configured installer root, readable installer paths remain available for read-only inspection but produce a validation warning.

### SELinux access to TFTP boot files

An inode has one SELinux type, so a boot file cannot be labeled as both
`tftpdir_rw_t` and `httpd_sys_rw_content_t`. Keep the TFTP label and grant the
confined ProvManager CGI domain access with the appropriate local policy. The
repository provides [`provmanager-tftp.te.example`](provmanager-tftp.te.example)
for validation and UEFI boot publishing. It uses the common
`httpd_sys_script_t` CGI domain. For validation-only use, omit the write
permissions from the allow rules in a site-owned copy. Limit ordinary
filesystem write permissions to the intended publishing directory.

First reproduce the denial and inspect its source and target contexts:

```sh
sudo ausearch -m AVC -ts recent
```

Confirm that the denial names `httpd_sys_script_t` as `scontext` and
`tftpdir_rw_t` as `tcontext`. If the source domain differs, review the local
web-server policy and replace `httpd_sys_script_t` in a site-owned copy of the
example. Do not install a policy for an assumed domain, and do not generate a
broad policy directly from unrelated AVC records.

Install the policy build tools, then compile and install the example:

```sh
sudo dnf install checkpolicy selinux-policy-devel policycoreutils-python-utils
cp provmanager-tftp.te.example provmanager_tftp.te
checkmodule -M -m -o provmanager_tftp.mod provmanager_tftp.te
semodule_package -o provmanager_tftp.pp -m provmanager_tftp.mod
sudo semodule -i provmanager_tftp.pp
```

Persist and apply the TFTP label to the configured default root:

```sh
sudo semanage fcontext -a -t tftpdir_rw_t '/var/lib/tftpboot/efi(/.*)?'
sudo restorecon -RFv /var/lib/tftpboot/efi
```

For a non-default `TFTP_ROOT`, substitute its escaped absolute path in the
`semanage fcontext` expression. Use `-m` instead of `-a` if an explicit local
mapping for that exact expression already exists.

Verify labels and check for new denials after loading the Validation page:

```sh
ls -ldZ /var/lib/tftpboot/efi
find /var/lib/tftpboot/efi -maxdepth 2 -exec ls -ldZ {} \;
sudo ausearch -m AVC -ts recent
```

To remove the local policy module:

```sh
sudo semodule -r provmanager_tftp
```

### Installer editing

Provisioning Admins and Application Admins can use **Installers → Add
installer** or open an installer and select **Edit installer**. For a Tree
or Network source, enter the path or URL in **Tree path or network URL**.
Use an absolute path for a Tree or ISO source, and enter an ISO in **ISO path**. Enter the kernel, initrd, and EFI paths
relative to `TFTP_ROOT`. The editor saves x86_64 and UEFI settings and
validates the record before writing it.

Use **Enabled** to disable or re-enable an installer. The edit page lists
referencing hosts and templates. Reassign any Ready or Staged hosts that
use the installer before disabling it.

The CGI account needs permission to replace the existing `INSTALLERS_FILE`
in its parent directory and to write to `LOCK_DIR` and the audit log.
Installer editing uses the same CSRF secret as host editing.

### Ansible role editing

Use **Ansible Roles → Add role** or **Edit role** on a role's detail page.
Enter the absolute path to a readable role directory under `ANSIBLE_ROOT`.
The edit page lists hosts and templates that reference the role. To disable
it, first remove it from Ready or Staged hosts and from templates they use.
The CGI account needs permission to replace `ROLES_FILE` in its parent
directory. The form uses the shared CSRF secret, lock directory, and audit log.

### Template catalog editing

Use **Templates → Add template** or **Edit template** on its detail page.
Create `TEMPLATES_ROOT` for boot and Kickstart source templates. It defaults
to `/data/provisioning/templates/` and must be separate from `TFTP_ROOT` and
`KICKSTART_ROOT`, which hold the published files. Ansible template sources
use `ANSIBLE_ROOT`. Give the CGI account read access to the source directories
and permission to replace files there if using the source editor.

Choose the template type and an existing source file under that type's
configured root. Select **No installer** to leave the optional catalog
association unset and reuse the template with any installer. If a selected
template specifies an installer, it must match the host’s installer. Boot
templates get their installer paths from the installer selected on the host. Enter optional and required variable names one per line. Declare each name once across both lists.
Enter variable defaults as one `key=value` pair per line. For example, use
`site_name=lab`, `mirror_count=2`, or `use_proxy=false`. Use double quotes
to keep a value such as `"false"` as text. ProvManager saves the pairs as
a mapping in the template catalog. Check the Ansible roles to assign and use the
arrows to order them. Changes write to `TEMPLATES_FILE`. The CGI account
needs permission to replace that file in its parent directory.

The catalog editor validates declarations against the existing source. To
change the file itself, select **Edit template source** on the detail page.
The source editor validates the proposed content against its declarations and
checks for new host validation errors before saving. It backs up the old source
under `BACKUP_DIR`. Published host files are updated through their own publishing
actions.

The CGI account needs permission to replace the source in its parent directory
and to write to `LOCK_DIR`, `BACKUP_DIR`, and the audit log. Keep backups outside
`KICKSTART_ROOT`, `TFTP_ROOT`, `TEMPLATES_ROOT`, and `ANSIBLE_ROOT`.

### Manage networks

Open **Networks → Add network** to set the display name, network key, and
optional default connection name. A network key such as `storage` is used
in a reference such as `networks.storage.ipv4_address`. The CGI creates
`NETWORKS_FILE` at the first save if it is missing. Give the CGI account
permission to create and replace the file in its parent directory.

Use **Allowed networks** on the Kickstart template editor to choose which
networks are available to hosts using that template. In **Add host**,
**Edit host**, or **Clone host**, use each interface’s **Networks** checkboxes
to select its networks. Each network can be assigned to one interface per
host. If the interface has no
connection name, ProvManager uses the first mapped network with a default.
Use `{{ interface_key }}`, `{{ interface_name }}`, or `{{ device_name }}`
in a default or explicitly entered connection name. For example,
`Storage {{ device_name }}` becomes `Storage eno2` for device `eno2`.
An explicit interface connection name takes precedence.

To validate static IPv4 assignments, enter the network address (for example,
`192.168.20.0`) and netmask (`255.255.255.0` or `/24`). Leave both fields
blank for a network without a defined subnet. On a mapped interface, enter
a usable address in the subnet. Leave the netmask or gateway blank to use
the network’s netmask or optional gateway. An entered netmask must match
the subnet, and an entered gateway must be on that subnet. Subnet changes that
would invalidate current host assignments are blocked.

RFC 1918 private subnets may overlap across managed networks. An enabled
host's private IPv4 address can be reused on a different managed network,
but a single host cannot connect to overlapping subnets, even with different
IP addresses. All other IPv4 subnets must be non-overlapping across the
catalog. The shared DHCP reservations file still requires distinct
provisioning IPs because it has no separate address spaces.

Use **Edit network** to change the display name, network key, connection
default, or subnet. The key change preview lists the affected host catalog, template
catalog, and sources. Apply creates backups before updating dependent
files. ProvManager retains published files and saved snapshots. A saved
snapshot with managed networks resolves each network's current network
key when previewing a restore. **Delete network** is available once its
host and template references have been removed.

If a key change is interrupted, inspect `network-change-pending.json` in
`LOCK_DIR`. It lists the destinations, prior and proposed checksums, and
backup paths. Reconcile those files before archiving the recovery record and
retrying.

### Filter and edit hosts

On **Hosts**, filter by enabled status, provisioning state, installer,
template, or Ansible role. Role filtering includes roles assigned directly
and those inherited from selected templates. Filters combine with search
and stay in effect when you sort or change pages. Paginated lists show the
visible range and total as **Showing X to Y of Z matches.**

Select **Save this view** below a catalog list to remember its filters and
sort order for your account. Opening that list again restores the saved
view. **Reset** shows the default view for the current visit. To replace
the saved view with the default, reset and save it. For this feature, give
the CGI account write access to private `PER_USER_CONFIG_DIR` and to
`LOCK_DIR`.

With the preferences directory configured, the catalog search box suggests
your recent searches. Each search you submit moves to the top of the list.
`SEARCH_HISTORY_LIMIT` controls how many distinct terms are remembered.
Use the magnifying glass inside the search box to open recent searches.
Select a term to search for it, use its trash icon to remove it, or choose
**Clear search history** at the bottom. Removing the active term clears
the search. **Manage search history** provides the same controls when
JavaScript is disabled.

Use **Add host** below the Hosts list to create a host. Enter its hostname,
first interface’s device name and MAC address. Use **Add another interface** to
enter more NICs before saving. New hosts start as `unconfigured` and
use the first NIC for provisioning unless you select another.

**Clone host** prefills the source host's interfaces, network names, and
provisioning-interface selection. Enter a new MAC for each interface and a
new IPV4 address for any interface that keeps its static network settings.


**Enabled for provisioning** controls whether the host can appear in future
DHCP and Ansible inventory outputs. Saving this setting leaves deployed
configuration untouched.
Use **Provisioning state** to move an existing host between **Unconfigured**
and **Ready**. Saving as Ready runs the readiness checks. Other lifecycle
states are not editable through this control.

Supply host-scoped values in **Template variables**, one `key=value` pair
per line. For example:

```text
site_name=lab
mirror_count=2
use_proxy=false
```

Use double quotes to keep a value such as `"false"` as text. Values are
shared by the selected host's templates. Readiness validation checks required values before saving
as Ready. The form preserves structured values and values whose names are
recognized as sensitive. Manage those in `hosts.yaml`.
The editor fills missing required values it can edit with
`"<REPLACE WITH A VALUE>"`. Replace each marker before saving. If a newly
selected template requires another value, the submission returns the form
with the missing value marked.

For hosts with an `interfaces` mapping, **Provisioning interface** selects
the NIC used by host views and provisioning previews. Assign managed networks
using the checkboxes for each interface. The selected Kickstart template
determines which networks are available.

Open **Add interface** and enter a device name and MAC address. The optional
interface key defaults to the device name and stays fixed after creation.
The editable interface name defaults to the key. You can edit the device
name, connection name, MAC address, IP settings, VLAN ID, and firewall zone.
Leave connection name, netmask, gateway, and firewall zone blank to use
the applicable network defaults. To use a network's default VLAN ID, select
**Use the selected network’s VLAN ID on save**.

To assign provisioning to a new NIC in the same save, select **Use as
provisioning interface**. Use **Remove interface** to discard an unsaved row
or **Remove this interface on save** to remove an existing NIC. Reassign the
provisioning selection and any networks you want to keep before removing a NIC.

The host editor changes hostname, description, tags, installer, templates,
and ordered Ansible roles. Enter tags one per line. Check roles to assign them
and use the up and down arrows to set their order. Catalog saves reserialize
the YAML. Comments and formatting are discarded.

### Build output

Run `./build.sh` for a development version such as `1.0.0-dev.N+GITID`, or `./build.sh --release` for `1.0.0+GITID`. Output is written to `build/` by default. Set `PROVMANAGER_BUILD_DIR` to select another application-owned output directory. The script stamps only the copied output and leaves the source version unchanged.

### Backup and restore

Back up the catalogs, site configuration, template sources, snapshot
directory, and application state using your site's backup procedures.
Preserve ownership, permissions, and security labels. ProvManager stores
backups of changed destinations during snapshot Apply in `BACKUP_DIR`.
Direct publishing and source editing also back up files before replacement.
Direct DHCP Apply stores its previous managed include under `LOCK_DIR`.
For a host rollback, use [snapshot restore](#save-a-host-configuration-snapshot).
For an interrupted Apply, use the
[snapshot recovery procedure](#recover-an-interrupted-snapshot-apply).

## Intended audience and scope

ProvManager is intended for administrators who need a practical, self-hosted interface for provisioning in small networks, labs, internal workgroups, or disconnected environments.

It is **not** intended to be an unrestricted remote shell, a general-purpose infrastructure orchestration platform, or a replacement for security controls already provided by the operating system and network.

## License

ProvManager is licensed under the **GNU Affero General Public License version 3 only (AGPL-3.0-only)**. See [`LICENSE`](LICENSE).
