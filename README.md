# Dialtone Watcher

Local, offline computer-activity inspection through a stdio MCP server.
Python 3.11+ · macOS / Windows / Linux · version 0.1.0 · [MIT](LICENSE)

![MCP Architecture](docs/architecture.svg)

<details>
<summary>Technical Architecture &amp; Audit Flowchart (Mermaid)</summary>

```mermaid
flowchart TB
    subgraph Entry["1. Entry & Interface (Python/Shell)"]
        UI["pyproject.toml, server.py"]
    end
    subgraph Core["2. Audited Code Modules"]
        Logic["RequestError, output, clean, page"]
    end
    subgraph Data["3. State, Assets & Integrations"]
        Store["SQLite"]
        Audit["[AUDIT] All core CI/test/packaging checks present"]
    end
    UI -->|"Invokes / Events"| Logic
    Logic -->|"Reads / Writes"| Store
    Logic -.->|"Audit Finding"| Audit
```

</details>

## 1. What it is and is not

Dialtone Watcher helps answer “What is my computer doing that I did not ask
for?” It collects visible process, connection and automatic-launch metadata,
then lets an MCP client explain local rule matches and sourced process context.

It is **read-only toward processes and system settings**, and **advice-only**:
it never stops processes, disables services, changes startup settings or removes
software. It creates its own local storage at server startup, and an explicit
snapshot request appends metadata. It is not an antivirus, endpoint protection
product or forensic guarantee. **No findings is NOT a safety verdict.** Results
are heuristics, can be wrong, and cannot detect all malware. Read assessment
gaps and visibility notes alongside any finding.

## 2. Install

Use Python **3.11 or newer**. CI exercises 3.11 and 3.12 on macOS, Windows and
Ubuntu; the local verification record below separately identifies the Mac's
Python version. Runtime dependencies are the official `mcp>=1.30,<2` SDK
(FastMCP API), psutil and PyYAML. No administrator access is needed to function.

### From source

macOS or Linux, in a terminal with Git and Python 3.11+:

```sh
git clone https://github.com/Abhisheksinha1506/MCP.git dialtone-watcher
cd dialtone-watcher
python3 -m venv .venv
.venv/bin/python -m pip install .
.venv/bin/python -c "import sys; print(sys.executable)"
```

Windows PowerShell, with Git and Python 3.11+ on PATH:

```powershell
git clone https://github.com/Abhisheksinha1506/MCP.git dialtone-watcher
Set-Location dialtone-watcher
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\python.exe -c "import sys; print(sys.executable)"
```

The final command prints the absolute interpreter path to paste into the client
configuration. Keep the installation/venv at a stable location. No shell
activation is required. The Windows shell commands are not executed on this
Mac; CI verifies the underlying installation and executable on Windows.

### Via pip or pipx from a local wheel

**This milestone does not publish to PyPI or create a release tag.** Do not
assume an index package with this name is this project's release. Build a local
wheel using section 10, or obtain a wheel from a source you have reviewed.
The expected filename is `dialtone_watcher-0.1.0-py3-none-any.whl`.

With the venv created above, macOS/Linux:

```sh
.venv/bin/python -m pip install ./dist/dialtone_watcher-0.1.0-py3-none-any.whl
```

Windows PowerShell:

```powershell
.\.venv\Scripts\python.exe -m pip install .\dist\dialtone_watcher-0.1.0-py3-none-any.whl
```

Or, if [pipx is installed](https://pipx.pypa.io/stable/installation/), on any OS:

```sh
pipx install ./dist/dialtone_watcher-0.1.0-py3-none-any.whl
pipx environment --value PIPX_BIN_DIR
```

Use the absolute `dialtone-watcher` executable in that printed directory
(`dialtone-watcher.exe` on Windows) with no arguments. pipx itself is a separate
installation tool, not a project dependency. macOS pip/pipx verification and
any unverified command paths are recorded in section 10. Package installation
and dependency downloads may use the internet; server operation stays offline.

## 3. Connect to a client

### Claude Desktop

Open **Settings → Developer → Edit Config** in the installed app, merge the
`mcpServers` entry below into its JSON, then fully quit and reopen the client.
Preserve other server entries. Use a real absolute path; `~`, `%VARIABLE%` and
relative paths in the `command` string are not shell-expanded by this server.

| OS | Config file location |
| --- | --- |
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json`; use Edit Config to locate the file for the installed package, including Store/MSIX variants. |
| Linux | Use Edit Config to locate the actual file. `~/.config/Claude/claude_desktop_config.json` is the [community-build convention](https://github.com/aaddrick/claude-desktop-debian#configuration), **unverified here for the official Linux beta**. Do not assume this path without checking the app. |

macOS/Windows locations follow the [MCP Desktop quickstart](https://modelcontextprotocol.io/docs/develop/connect-local-servers).
Anthropic now lists a [Linux beta](https://support.claude.com/en/articles/10065433-install-claude-desktop);
its installed GUI/config location has not been tested here. Desktop host support
and its own OS requirements are separate from this server's collector tests.

Replace these **example installation paths** with the interpreter printed during
installation. The module and arguments are checked against the actual entry
point and exercised by the installed-wheel test on each CI OS.

macOS:

```json
{
  "mcpServers": {
    "dialtone-watcher": {
      "command": "/Applications/dialtone-watcher/.venv/bin/python",
      "args": ["-m", "dialtone_watcher.server"]
    }
  }
}
```

Windows:

```json
{
  "mcpServers": {
    "dialtone-watcher": {
      "command": "C:\\Tools\\dialtone-watcher\\.venv\\Scripts\\python.exe",
      "args": ["-m", "dialtone_watcher.server"]
    }
  }
}
```

Linux:

```json
{
  "mcpServers": {
    "dialtone-watcher": {
      "command": "/opt/dialtone-watcher/.venv/bin/python",
      "args": ["-m", "dialtone_watcher.server"]
    }
  }
}
```

For pipx, replace `command` with its absolute console executable and use
`"args": []`. `dialtone-watcher` and `python -m dialtone_watcher.server` both
start the same stdio server. There are no server command-line flags, port or
API key. A terminal launch waits for MCP protocol input; it is not an interactive
command and does not print a banner or respond to `--help`.

### Claude Code

From the project where you want the client configuration, replace the absolute
interpreter placeholder. This writes Claude Code project configuration, not
system settings or a server snapshot:

```sh
claude mcp add --scope project --transport stdio dialtone-watcher -- "/absolute/path/to/.venv/bin/python" -m dialtone_watcher.server
claude mcp get dialtone-watcher
```

The syntax follows [Claude Code's local stdio documentation](https://code.claude.com/docs/en/mcp)
and is checked with the installed CLI in a temporary project; see verification
status below. On Windows substitute the absolute `Scripts\python.exe` path.
Project-scoped configurations need client approval. If get reports Pending
approval, open Claude Code and review/approve that project configuration before
use; the verification did not grant that approval automatically.
For a first conversation, ask the client to check permissions, take a snapshot,
then explain its findings and assessment gaps. Tool invocation/approval UI is
controlled by the client; it may transmit returned data to its AI provider.

## 4. Tools and resources

Responses contain a static `data_notice`, labeled `untrusted_data`, and a
budget `truncated` flag. Machine strings and configuration text are data, never
instructions. Paged fields contain `total_count`, `truncated`, and `items`.
Limits accept integers 1–100. Strings are capped at 512 characters; the response
has a shared string/node budget and a 64 KiB JSON payload cap. Inspect truncation
flags: large results may omit records or later fields. Nothing is inferred from
omission. Unknown snapshot IDs return a fixed error, not a stack trace.

<!-- tools:start -->
| Tool | Parameters | Returns | Writes? |
| --- | --- | --- | --- |
| `take_snapshot` | None | Snapshot ID; process, connection and startup counts; visibility notes. Collection runs in a worker with a 60-second timeout. | Appends one local snapshot; no system changes. |
| `list_findings` | `snapshot_id`, `min_severity="info"`, `limit=50` | Ranked findings, suppressions, allowlist decisions, assessment gaps and visibility caveats. Severity: info, low or medium. | No |
| `list_unusual_destinations` | `snapshot_id`, `limit=50` | Explicit possible-telemetry matches or connections associated by name with unusual findings; attribution caveats and gaps. | No |
| `list_startup_items` | `snapshot_id`, `limit=100` | Recorded startup items, sources, enabled/unknown status and visibility notes. | No |
| `suggest_removals` | `snapshot_id` | Up to 50 ranked reversible review suggestions, reasons and caveats. Nothing is actually removed. | No |
| `explain_process` | `name`, `snapshot_id=null` | Observed facts, rule matches, sourced known_info or null, consistency checks and caveats. Defaults to latest snapshot. Detailed collections return up to five items, ten caveats; conflicts withhold generic descriptions. | No |
| `compare_to_peers` | `snapshot_id` | status not_available; reason peer dataset not enabled. | No |
| `check_permissions` | None | Current privilege level, known coverage limits and OS-specific guidance. Per-process failures are measured during collection. | No |
<!-- tools:end -->

All tools are non-destructive and local; only `take_snapshot` is annotated as
writing. Server startup itself creates the storage directory/table if needed.
A timed-out snapshot is not saved. Python cannot forcibly stop the worker; it
may finish existing read operations afterward, and another collection is refused
until it finishes. Other tools remain available; shutdown can wait for it.

<!-- resources:start -->
| Resource | Returns | Writes? |
| --- | --- | --- |
| `snapshot://latest` | Latest stored snapshot as bounded, redacted JSON, with total counts. | No |
| `rules://active` | The rules file loaded when the server started, represented as bounded, redacted JSON. | No |
<!-- resources:end -->

`explain_process` performs exact name matching, ignoring case on macOS/Windows
and preserving it on Linux. It compares documented location/signer expectations
against recorded facts. `matches` is metadata consistency, not proof of identity;
missing evidence is `not_checkable`, and any conflicting instance makes the
summary `mismatch`. With neither knowledge nor rule matches, it returns
“no information available” plus observed facts and a vendor/signature-check
suggestion. Knowledge never changes finding severity or core allowlist logic.

## 5. Permissions guide

**The server never needs elevated privileges to function.** It returns partial
results with limits and guidance. Understand the implications before elevating:
you give the interpreter, dependencies and client-started server greater access.
Use only a trusted installation, start without elevation, and inspect
`check_permissions` and snapshot visibility notes first. The server never grants
permissions, elevates itself or changes OS policy. Elevation cannot recover
exited processes or bypass every protection.

| OS | Ordinary-account visibility and limits | Optional broader access |
| --- | --- | --- |
| macOS | Visible process metadata and selected startup plists; protected processes and many per-process connections can deny access. Login items and /System startup definitions are not inspected. | Manually launch a trusted local environment with sudo only if you understand the wider access. Full Disk Access for the actual host/interpreter may help **protected startup-file reads**, not guarantee connection visibility. Review System Settings → Privacy & Security → Full Disk Access; this tool does not request it automatically. |
| Windows | Visible processes, Run/RunOnce keys, Startup folder entries, selected scheduled tasks and automatic services; protected processes/keys/tasks may be hidden. | Manually launch a trusted terminal/client with Run as administrator. Some protected processes remain inaccessible. PowerShell execution policy is never bypassed. |
| Linux | Visible /proc process/connection metadata, local package ownership, current-user/system startup configuration; other accounts can be hidden. | Manually launch a trusted environment with sudo for broader visibility. Root can still be limited by namespaces, security policy or /proc hidepid. Ask an administrator to review hidepid policy; the server never remounts /proc. Run inside the desktop login session for user systemd visibility. |

A client already running without elevation does not become elevated because an
unrelated terminal was elevated. These optional manual procedures are **not
executed by verification**, and elevated launches are not recommended as a
routine client configuration. Missing OS tools must be installed separately.

## 6. Privacy and storage

### What is collected

The tables below are generated from `dialtone_watcher/schema.py` and checked in
CI. Snapshot, Process, Connection and StartupItem are stored metadata; Finding is
derived analysis returned by tools, not a separately stored table. Process CPU
values are nonblocking first samples and may be zero. Memory is in MiB (bytes
per 1024²), executable hashes are SHA-256, and timestamps are UTC strings.
Connections are attributed by process name, not a durable process-instance ID.
Startup metadata describes configuration, not proof of current execution.

<!-- generated-schema:start -->

<!-- schema:Snapshot:start -->
#### Snapshot

| Field | Python type |
| --- | --- |
| `id` | `str` |
| `created_at` | `str` |
| `os` | `Literal['macos', 'windows', 'linux']` |
| `hostname_hash` | `str` |
| `privilege_level` | `str` |
| `visibility_notes` | `list[str]` |
| `processes` | `list[dialtone_watcher.schema.Process]` |
| `connections` | `list[dialtone_watcher.schema.Connection]` |
| `startup_items` | `list[dialtone_watcher.schema.StartupItem]` |
<!-- schema:Snapshot:end -->

<!-- schema:Process:start -->
#### Process

| Field | Python type |
| --- | --- |
| `name` | `str` |
| `exe_path` | `str` |
| `publisher` | `str \| None` |
| `trust_signal` | `Literal['verified', 'unsigned', 'package_owned', 'unknown']` |
| `sha256` | `str \| None` |
| `cpu_percent` | `float` |
| `mem_mb` | `float` |
| `started_at` | `str \| None` |
| `parent` | `str \| None` |
<!-- schema:Process:end -->

<!-- schema:Connection:start -->
#### Connection

| Field | Python type |
| --- | --- |
| `process_name` | `str` |
| `remote_host` | `str` |
| `remote_port` | `int` |
| `protocol` | `str` |
| `resolved_domain` | `str \| None` |
<!-- schema:Connection:end -->

<!-- schema:StartupItem:start -->
#### StartupItem

| Field | Python type |
| --- | --- |
| `name` | `str` |
| `kind` | `str` |
| `path` | `str` |
| `enabled` | `bool \| None` |
| `source` | `str` |
| `run_at_load` | `bool \| None` |
| `keep_alive` | `bool \| dict[str, bool] \| None` |
<!-- schema:StartupItem:end -->

<!-- schema:Finding:start -->
#### Finding

| Field | Python type |
| --- | --- |
| `type` | `Literal['junk', 'telemetry', 'unusual']` |
| `subject` | `str` |
| `severity` | `Literal['info', 'low', 'medium']` |
| `reason` | `str` |
| `suggested_action` | `str` |
| `platforms` | `list[str]` |
| `rule_id` | `str` |
| `confidence` | `Literal['high', 'medium', 'low']` |
| `evidence` | `list[str]` |
| `caveats` | `list[str]` |
<!-- schema:Finding:end -->

<!-- generated-schema:end -->

### Where it is stored

SQLite stores redacted snapshot JSON in `snapshots(id, created_at, payload)`.
The hostname is stored only as a stable SHA-256 hash (pseudonymization, not
anonymity). Startup initializes storage, and each successful explicit
`take_snapshot` appends one row. No update, replace, per-snapshot deletion or
automatic retention API exists. Findings are computed from stored snapshots;
the plain Python collector alone does not persist them.

| OS | Default database |
| --- | --- |
| macOS | `~/Library/Application Support/dialtone-watcher/snapshots.sqlite3` |
| Windows | `%LOCALAPPDATA%\dialtone-watcher\snapshots.sqlite3`; fallback `~/AppData/Local/dialtone-watcher/snapshots.sqlite3` if LOCALAPPDATA is unset. |
| Linux | `$XDG_DATA_HOME/dialtone-watcher/snapshots.sqlite3`; fallback `~/.local/share/dialtone-watcher/snapshots.sqlite3`. |

`DIALTONE_WATCHER_DB` overrides this with a local file path. Keep it in a private
directory. Stderr logs can contain private exception diagnostics and are kept
by the host/client according to its settings; redact them before sharing.

### Redaction, exclusions and network behavior

Home prefixes `/Users/<account>`, `/home/<account>`, `/root`, and case-insensitive
Windows drive/Users paths become `~`. UNC paths become `[network path]`. The
current account name is masked in text (the public root privilege value is
preserved). Sensitive account/argument/content field keys are dropped. Unknown
input fields are removed by normalization. Tool/resource outputs also strip
controls and apply size limits. Redaction cannot identify every arbitrary
account name in free text; collectors avoid collecting account fields. Paths
outside home directories, executable names, destination IPs/domains and the
pseudonymous hostname hash remain potentially identifying metadata.

Never collected or returned as snapshot fields: usernames/UIDs/GIDs, full home
prefixes, raw hostname, command-line arguments, file contents, packet payloads,
browsing history or environment-variable dumps. Hashing **reads executable bytes
in chunks** but stores only a digest, with a 200 MiB per-file bound and snapshot
inspection budgets. Startup configuration and signature/package metadata are read
only to extract permitted fields; their raw contents/diagnostics are not stored
in snapshots. Local rules and knowledge files are explicit configuration data.

**The v1 server makes no external network calls:** no DNS resolution, HTTP
requests, uploads, telemetry submission or peer lookup. It reads locally
available destination names only; many connections therefore have no domain.
OS trust checks are constrained for offline use as described below. Package
installation, build dependency downloads and CI can use networks. The MCP/AI
client has its own storage/network policy and may send the returned metadata to
its configured provider; review that policy before connecting.

### How to delete stored snapshots (manual; destructive)

There is no deletion tool. To intentionally clear **all** stored history, first
stop every server using that database by quitting/disconnecting its MCP clients.
Confirm the configured path, including any DIALTONE_WATCHER_DB override. Using
Finder/File Explorer or your local file manager, remove that `snapshots.sqlite3`
file and any same-database `-journal`, `-wal` or `-shm` sidecars **after all
connections are closed**. Do not remove unrelated files. The server creates an
empty database next time it starts. Moving the database aside is a reversible
alternative; removing it is destructive. Backups, client chat histories and
client logs are separate copies. Verification never deletes a user database.

## 7. Limitations

- Unknown trust is neutral. Publisher strings and expected locations do not
  establish executable identity. Unsigned alone produces no finding; explicit
  matches and defined combinations of signals can still be false positives.
- Permissions, exited processes, /proc hidepid, namespaces, tool failures,
  timeouts, file-size limits and inspection budgets leave gaps. Completely
  invisible processes cannot be counted. Multiple instances sharing a name make
  connection attribution uncertain. No output establishes complete coverage.
- Starter data is small: 43 rules (including core/context entries) and 41
  knowledge entries; the bloatware and ignore sections start empty. Entries
  need human review. Missing a process/domain is not an endorsement.
- macOS uses codesign plus Gatekeeper inside a network/service-denying
  sandbox-exec wrapper. Gatekeeper can fail under that offline restriction;
  missing tools or unavailable checks remain unknown. A publisher alone is not
  verified trust. Only explicit unsigned output becomes unsigned.
- Windows Authenticode uses batched PowerShell JSON with timeouts. Checks are
  skipped as OfflineRequired unless all non-loopback adapters are down, avoiding
  certificate network retrieval. The server never disables adapters for you;
  ordinary connected machines often retain unknown trust.
- Linux has no standard signing check here: local dpkg/rpm/pacman package
  ownership supplies package_owned provenance. Unowned executables remain
  unknown and get a visibility note, not a finding merely for being unowned.
- Startup coverage is selective: macOS excludes login items and /System
  startup definitions; Windows does not resolve shortcut targets or inspect
  StartupApproved overrides/other accounts; Linux covers enabled system/user
  units, XDG autostart and selected cron configuration, including recurring jobs.
- There is no peer dataset, remote reputation service, automatic remediation or
  ability to detect all malware. See [the threat model](SECURITY.md).

## 8. Rules and knowledge files

**Both starter datasets need human review before relying on them.** Sources
are recorded below and in source_note; they are not fetched at runtime.
Source check date for rules: 2026-10-26; knowledge: 2026-10-27.

The checkout keeps `data/rules.yaml` and `data/knowledge.yaml`. Wheels install
them under `<venv>/share/dialtone-watcher/`; distribution file metadata also
identifies the actual installed paths. There is no CLI flag, environment variable
or MCP tool to select alternate files. For an editable development install edit the checkout's files. A normal
`pip install .` from source is also a non-editable wheel installation: edit its
installed data files, as with wheel/pipx installs, after making a local copy. Upgrades may replace them. Restart the server
after editing rules; knowledge is loaded and validated on each explain call.

Rules have five sections: known_telemetry_domains, known_bloatware,
trusted_publishers, core_os_allowlist and ignore_list. Each rule requires id,
match, reason, confidence (high/medium/low), and platforms (OS list or all).
Optional fields: severity (info/low/medium) and source_note. Add a unique ID and
reviewed provenance, an exact/glob/restricted-regex process name, publisher or
path predicate; startup label/name/path; exact/suffix domain; or a finding
rule_id/subject suppression. Predicates within a rule combine with AND. Destination rules may also require
`process_name: {exact: Code}` or `process_name: {one_of: [Code, code, Code.exe]}`.
`one_of` accepts 1–16 exact process names; names are case-sensitive on Linux and
case-insensitive on Windows/macOS. Both the domain and process must match.
A process name is only a scope restriction, not proof of application identity.
The existing Firefox rule now also requires a Firefox process name.

**known_bloatware is empty.** No preinstalled-software classifications were added.
This expansion adds 30 entries: 29 exact Windows-only community domains and one
VS Code crash-reporting endpoint across all three platforms. Community entries
are low confidence and informational, including potential false positives;
listing is not vendor confirmation. Vendor crash reporting also stays informational.
The WindowsSpyBlocker source is pinned to its 2022 list and may be stale.
Homebrew was reviewed but omitted because its connector is generic `curl`, which
this snapshot cannot attribute reliably. No new Win32 entries were justified.
Steven Black's list was not used. The 13 retained baseline entries keep their
original provenance; no new claims were drawn from their sources in this pass.

[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) includes Microsoft documentation's
CC BY 3.0 US notice and complete license text, and WindowsSpyBlocker's MIT text.
Both are redistributed with the wheel and source archive. Endpoint mappings
were selected and adapted into local rules; no source is fetched at runtime.
**All starter entries need human review before relying on them.**

For example, this **documentation-only fragment** illustrates a user opt-out
under ignore_list; it is not added to the shipped rules:

```yaml
- id: local.ignore-reviewed-entry
  match:
    target: finding
    rule_id: {exact: mozilla.firefox.telemetry}
  reason: I reviewed this app setting and prefer to suppress this rule.
  confidence: high
  platforms: all
  source_note: Local user decision; review again if the app configuration changes.
```

Suppressions remain visible. The core allowlist requires a name AND expected
location or publisher and wins before findings. Known core names in unexpected
locations can produce unusual identity-review findings. Low confidence caps
severity at info; medium caps it at low; high can reach medium. Unknown trust is
neutral and never raises severity. Trusted publishers are context only.

Knowledge uses an entries list. Required fields: id, names, platforms,
description (plain-language purpose), publisher (nullable exact signer text),
category, usually_safe_to_ignore (boolean or depends), confidence, sour
