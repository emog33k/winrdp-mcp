<!-- mcp-name: io.github.emog33k/winrdp-mcp -->

# winrdp-mcp

**A zero-config [MCP](https://modelcontextprotocol.io) server that provisions and fully administers any Windows RDP box — Windows 10/11 and Server 2016–2025 — for Claude and Claude Code.**

[![PyPI](https://img.shields.io/pypi/v/winrdp-mcp.svg)](https://pypi.org/project/winrdp-mcp/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Platform: Windows](https://img.shields.io/badge/Target-Windows%2010%2F11%20%7C%20Server%202016--2025-0078D6.svg)](#)
[![MCP: FastMCP](https://img.shields.io/badge/MCP-FastMCP-6E56CF.svg)](https://github.com/jlowin/fastmcp)

You give it a host and admin credentials. It makes the box remotely manageable *by itself* — turning on WinRM, opening the Windows firewall, and fixing local-admin token filtering — regardless of the box's starting state or Windows version. Claude then gets **188 tools**: shell, files, registry, services, processes, scheduled tasks, users, firewall, event logs, software, networking, live RDP control, screenshots, GUI automation, real UAC elevation, one-call health/security reports, on-demand tool staging, fast/HTTP/safe/resumable file transfer, behavior monitoring, state baselines, persistent shell sessions, fleet matrix runs, experiment reports with scoped cleanup, a Defender security-lab bundle, a redacted audit log, and output compaction — plus **6 guided workflows** (prompts) and **live host resources**. Linux/macOS hosts are administered over SSH (`run_sh`, `run_script(interpreter="sh")`).

**Nothing is pre-installed on the target.** The controller reaches boxes over WinRM / SSH / SMB from wherever Claude Code runs, and manages one box or a whole fleet from a single server.

### Why it's different

- **Zero-config provisioning.** `provision_host` climbs a ladder — WinRM → SSH → SMB/WMI cold-start → paste-once bootstrap — and makes a fresh, locked-down box manageable with no manual WinRM setup.
- **Real UAC / elevation, not "please run as admin."** Over WinRM a local admin gets a high-integrity full token and elevated ops run directly; a filtered token falls back to a one-shot `SYSTEM` Scheduled Task. `as_user=True` runs inside the interactive RDP desktop.
- **188 tools** (186 across 21 modules plus `batch` and `operation_status`), every one with `readOnlyHint` / `destructiveHint` safety annotations so MCP clients can gate destructive actions automatically. Narrow the surface with a **tool profile** (`WINRDP_PROFILE=admin|rdp|core|dynamic`) or the allow/deny lists, and measure context cost with `winrdp-mcp audit-tokens`.
- **Guided workflows & live context.** 6 MCP **prompts** (`provision_and_harden`, `diagnose_box`, `fix_connection`, `security_audit`, `setup_dev_box`, `open_service_locally`) turn a whole operation into one click, and **resources** (`winrdp://hosts`, `winrdp://host/{alias}/info`) hand the model the inventory and a live box summary without spending a tool call.
- **On-demand code execution.** `run_python` finds or installs Python, pip-installs deps, runs your code, and cleans up — same for Node, PowerShell, cmd, and batch. `stage_tool` pulls Sysinternals (or any URL/local file) onto the box mid-task.
- **Native GUI automation.** Drive the interactive RDP desktop — keystrokes, mouse, and UI Automation (find/click/read controls by name) — plus live screenshots, with no on-box agent.
- **One-call ops.** `health_report` (OS/CPU/RAM/disk/services/errors/updates/Defender in one read), `apply_baseline` (high-perf power plan, no sleep, long paths), `whoami_priv`, `failed_logons`, `list_open_ports`.
- **First-class RDP** and an **encrypted multi-host inventory** (Fernet) with tags and parallel fan-out across the fleet.

### Two modes, one package

| Mode | Command | Runs where | Reaches the box via |
|------|---------|-----------|---------------------|
| **Controller** (default) | `winrdp-mcp serve` | wherever Claude Code lives | WinRM / SSH / SMB+DCOM |
| **Agent** | `winrdp-mcp agent` | on the box itself | local PowerShell |

Both build the *same* server; `python -m winrdp_mcp serve` is equivalent to the console script.

---

## Table of contents

1. [Quick start](#quick-start)
2. [Tool groups](#tool-groups)
3. [Preparing a box](#preparing-a-box)
4. [Key capabilities](#key-capabilities)
5. [Configuration](#configuration)
6. [Security](#security)
7. [Documentation](#documentation)
8. [Architecture](#architecture)
9. [Attribution & license](#attribution--license)

---

## Quick start

### 1. Install

Python **3.10+** on the operator machine (Windows, macOS, or Linux). Targets are Windows.

```bash
pipx install winrdp-mcp              # isolated, recommended — gives you the `winrdp-mcp` command
uvx winrdp-mcp serve                 # zero-install run via uv
pip install winrdp-mcp               # plain pip
```

Optional extras and a local dev checkout:

```bash
pip install "winrdp-mcp[bootstrap]"  # + impacket, for SMB/WMI cold-start of boxes with WinRM AND SSH off
pip install "winrdp-mcp[agent-ui]"   # + on-box interactive-desktop UI agent (click/type/OCR)
pip install -e ".[dev]"              # from a checkout of this repo (tests + ruff)
```

**Claude Desktop, one click:** grab `winrdp-mcp.dxt` from [Releases](https://github.com/emog33k/winrdp-mcp/releases) and open it (Settings → Extensions → Install from file), or build it yourself with `pwsh dxt/build.ps1`.

### 2. Register with Claude Code

Drop a project `.mcp.json` at your repo root:

```json
{
  "mcpServers": {
    "winrdp": {
      "command": "winrdp-mcp",
      "args": ["serve"],
      "env": { "WINRDP_VAULT_KEY": "change-me", "WINRDP_PROFILE": "full" }
    }
  }
}
```

Or register from the CLI:

```bash
claude mcp add winrdp -- winrdp-mcp serve
```

Set `WINRDP_VAULT_KEY` to a strong passphrase — it encrypts stored credentials at rest (see [Configuration](#configuration)). Set `WINRDP_PROFILE` to `dynamic`, `admin`, `rdp`, or `core` to expose a focused tool set instead of all 188.

### 3. The 30-second flow

Ask Claude to run these tools (arguments shown inline). Every tool takes an optional `host=` alias; omit it to hit the **active** host.

```text
add_host  alias="vps1"  host="203.0.113.10"  username="Administrator"  password="…"
provision_host                        # climbs the ladder → box is now manageable
system_info                           # OS, build, CPU, RAM, disks, IPs
run_powershell  script="Get-Service | Where Status -eq Running"
run_python  code="import platform; print(platform.platform())"
```

If the box has only RDP open, `provision_host` returns a `bootstrap_oneliner` to paste once into an RDP session — or call `rdp_bootstrap`, which copies that command to your clipboard and opens mstsc so you just paste it once. See [Preparing a box](#preparing-a-box).

---

## Tool groups

**188 tools** (186 across 21 modules plus `batch` and `operation_status`). The full catalog — every signature, parameter, default, and safety class — is in **[docs/TOOLS.md](docs/TOOLS.md)**.

| Group | Module | # | What it covers |
|-------|--------|--:|----------------|
| **Hosts & Fleet** | `hosts.py` | 10 | `add_host` (proxy-aware), `list_hosts`, `use_host`, `remove_host`, `test_host`, `diagnose_host`, `transport_reset`, `provision_host`, `run_on_hosts` (parallel fan-out), `reboot_and_wait` |
| **Provisioning / UAC / Tooling** | `provisioning.py` | 11 | `enable_winrm`, `enable_ssh`, `run_elevated`, `uac_get`/`uac_set`, `stage_tool`, `stage_script`, `list_staged_tools`, `cleanup_staged`, `deploy_ui_agent`, `rdp_bootstrap` |
| **System** | `system.py` | 8 | `run_powershell`, `run_cmd`, `system_info`, `performance`, `event_log`, `screenshot`, `reboot`, `power_action` |
| **Scripting** | `scripting.py` | 7 | `run_python`, `run_python_file`, `pip_install`, `run_script` (auto-interpreter, incl. sh/bash on Linux), `run_node`, `run_sh`, `ensure_runtime` |
| **Files** | `files.py` | 23 | list/read/write/search/upload/download/delete, `write_encoded` (atomic decode+verify+execute), `make_dir`, copy/move, `file_hash`, zip/unzip, ACL, `download_file`/`fetch_url_to_file`, `tail_file`, `edit_file`, `sync_folder` (delta mode), `transfer_between_hosts` — fast SMB/SFTP, HTTP-pull, streaming WinRM, resumable verified transfers, safe encoded transfers |
| **Admin** | `admin.py` | 27 | registry, services (`service_control`/`service_info`/`service_create`/`service_delete`), processes (`list_processes`/`process_details`), scheduled tasks, users/groups, firewall, clipboard, event-log write/clear |
| **RDP** | `rdp.py` | 12 | `rdp_status`/`rdp_enable`/`rdp_disable`/`rdp_set_port`, sessions, disconnect/logoff, `rdp_connect_to_console` (tscon), `rdp_connection_file`, `rdp_open`, `install_rdp_wrapper`, `rdp_allow_multiple_sessions` |
| **Software** | `software.py` | 4 | `install_software` (winget/choco/MSI/EXE-url), `uninstall_software`, `list_installed_software`, `ensure_package_manager` |
| **Network** | `network.py` | 8 | `net_info`, `ping`, `port_check`, `net_connections`, `port_proxy_add`/`list`/`delete` (tunneling), `set_dns` |
| **Windows** | `windows.py` | 21 | `cim_query` (any WQL), `windows_features`, `windows_update`, `hotfixes`, Defender (`status`/`realtime`/`events`/`exclusions`/`exclusion_add`/`exclusions_set`/`exclusion_remove`/`quarantine`/`quarantine_restore`/`history_clear`/`scan`/`snapshot`/`wait_events`/`scan_file`), `env_get`/`env_set`, `list_startup` |
| **GUI** | `gui.py` | 17 | windows/keyboard/mouse (`send_keys`, `type_text`, `mouse_click`, `mouse_drag`), UI Automation (`ui_find`/`ui_invoke`/`ui_set_text`), `ocr_screen`, `find_and_click`, `wait_for_window`, `record_screen`, `gui_script`, `launch_as_user` (process/shell/explorer modes), `shell_execute` |
| **Waiters** | `waiters.py` | 4 | `wait_for_port`, `wait_for_service`, `wait_for_process`, `wait_for_file` — block until a condition holds |
| **Scheduling** | `scheduling.py` | 6 | `schedule_command`, `run_at_startup`, `persist_as_service` (NSSM auto-restart), `unpersist_service`, `task_status` (is a detached job alive / what did it exit with), `task_stop` |
| **Tunnel** | `tunnel.py` | 3 | `port_forward`, `port_forward_stop`, `port_forward_list` — SSH local-forward a box's service to your machine |
| **Ops** | `ops.py` | 6 | `health_report`, `apply_baseline`, `whoami_priv`, `failed_logons`, `list_open_ports`, `audit_log_tail` — one-call health, security & audit reads |
| **Monitor** | `monitor.py` | 2 | `run_and_monitor` / `monitor_process` — CIM-only process-tree, TCP/UDP connection, lifetime and file-change watch |
| **Baselines** | `baseline.py` | 4 | `baseline_save` / `baseline_list` / `baseline_diff` / `baseline_restore` — state snapshots with file backups and diff/restore |
| **Experiments** | `experiment.py` | 3 | `run_experiment` (one-call execution + evidence report), `cleanup_preview`, `cleanup_apply` — scoped artifact revert |
| **Matrix** | `matrix.py` | 1 | `run_matrix` — bounded-parallel fleet run with isolated timeouts and per-host report/diff |
| **Scenarios** | `scenarios.py` | 5 | Save, inspect and run named actions on selected hosts |
| **Sessions** | `sessions.py` | 4 | `session_open`, `session_run`, `session_close`, `session_list` — persistent PowerShell/POSIX shell state across calls |

Safety classification across all 188: **64 read-only**, **35 destructive**, **89 mutating**. Read-only tools are safe to auto-run; destructive tools carry `destructiveHint=True` so clients gate them behind confirmation.

### Prompts & resources

Beyond tools, the server exposes MCP **prompts** (user-invoked, one-click operations that steer the model through the right tool sequence) and **resources** (bounded read-only context the client can hand the model for free):

| Kind | Name | What it does |
|------|------|--------------|
| Prompt | `provision_and_harden(host, username, password, alias)` | Bring a new box under management and lock it down, step by step |
| Prompt | `diagnose_box(host)` | Gather health evidence and give a prioritized root-cause summary |
| Prompt | `fix_connection(host)` | Figure out why a box won't connect (via `diagnose_host`) and get it working |
| Prompt | `security_audit(host)` | Read-only posture review → risk-ranked findings + remediations |
| Prompt | `setup_dev_box(host, runtimes)` | Install runtimes/tools and verify a working dev environment |
| Prompt | `open_service_locally(host, remote_port, note)` | Reach a box's loopback service from your machine over an SSH tunnel |
| Resource | `winrdp://hosts` | The registered inventory (passwords redacted) + active host |
| Resource | `winrdp://host/{alias}/info` | A compact live summary of one box (OS, build, CPU/RAM, disks, uptime) |
| Resource | `winrdp://audit/recent` | Recent entries from the local redacted MCP action audit log |

### Tool profiles

`WINRDP_PROFILE` selects which modules to expose, so the model's tool list stays focused:

| Profile | Tools | Includes |
|---------|------:|----------|
| `full` (default) | 188 | everything |
| `dynamic` | 59 at start | lean core + `list_toolsets`/`enable_toolset`/`disable_toolset`; the model pulls in groups (rdp, gui, network, monitor, baseline, …) on demand |
| `admin` | 153 | systems administration (no GUI/RDP-desktop, no bare tunnel) |
| `rdp` | 121 | RDP + desktop/GUI focus |
| `core` | 111 | the essential subset (hosts, provisioning, system, scripting, files, admin, ops, waiters, experiments, matrix, sessions) |

**`dynamic` is the recommended profile for large/long sessions**: it follows the 2026 MCP
guidance on tool-list bloat. Only 59 tools load up front; the model calls `enable_toolset("rdp")` (etc.) to grow its tool list exactly when a
task needs it, and `disable_toolset(...)` to shrink it again. Everything is still reachable —
nothing is removed. `batch(calls=[...])` is also available in every profile to run several
tool calls in one MCP request.

---

## Saved actions and progress

In the dynamic profile, first call `enable_toolset("scenarios")`. Enable any other
toolsets used by your steps before saving or running the scenario.

```python
scenario_save(name="uptime", script="(Get-CimInstance Win32_OperatingSystem).LastBootUpTime")
scenario_run(name="uptime", host="web01")
scenario_save(name="check", calls=[
    {"tool": "system_info"},
    {"tool": "run_powershell", "args": {"script": "Get-Date", "timeout": 30}},
])
scenario_run(name="check", all_hosts=True, dry_run=True)
scenario_run(name="check", aliases="web01,web02")
scenario_run(name="check", tag="dev")
scenario_run(name="check", all_hosts=True, max_parallel=4)
```

Omit selectors to run on the active host. Steps run in order on each host independently.
By default a failed step stops that host. Use `continue_on_error=True` to keep going.
Each step is a separate call. Put commands that share PowerShell variables in one script.
Use `scenario_list()`, `scenario_show(name="check")`, `scenario_save(..., overwrite=True)`
and `scenario_delete(name="check")` to manage definitions. The controller encrypts
definitions with the vault key. Keep secrets out of commands and arguments.

Clients that request MCP progress receive periodic updates during long calls.
Use `operation_status()` from the same server process to see active calls, elapsed
time and per-host scenario steps. WinRM reports received byte counts when available.
A heartbeat only confirms that the controller is waiting. A silent command may still
be working. For long-running PowerShell jobs use `detach=True` with `task_status`
and `task_stop`. A receive timeout alone cannot guarantee remote process termination.

## Preparing a box

The controller needs the target reachable on **one** management transport. In the best case (WinRM already up) `provision_host` does everything. The only two things you may have to do by hand on a brand-new cloud box are:

1. **Open one management port inbound in the provider firewall / security group** (5985 for WinRM-HTTP, or 5986 for HTTPS) — this is *outside* Windows and winrdp-mcp cannot do it for you.
2. **Turn on a transport once** — either paste the enable-WinRM one-liner into an RDP session, or let the SMB/WMI cold-start do it.

Print the paste-once one-liner any time:

```bash
winrdp-mcp bootstrap        # prints the -EncodedCommand one-liner + the readable script
```

Full walkthrough — provider-firewall specifics (AWS/Azure/GCP/Hetzner/…), the cold-start rungs, RDP hardening, verification, and a "new box in 3 minutes" runbook — in **[docs/PREPARE-SERVER.md](docs/PREPARE-SERVER.md)**.

---

## Key capabilities

### Provisioning ladder

`provision_host` tries the best rung first and stops at the first that works ([`winrdp_mcp/provision.py`](winrdp_mcp/provision.py)):

1. **WinRM** (5985/5986) reachable → use it, re-run the idempotent enable script to harden.
2. **SSH** (22) reachable → use it, and turn WinRM on over the SSH channel for the richer path.
3. **SMB (445) + DCOM (135)** only → stage the enable script over `ADMIN$` and trigger it fire-and-forget over WMI (`[bootstrap]` extra), then switch to WinRM.
4. **Nothing but RDP** → return a `bootstrap_oneliner` to paste once; then everything is remote.

The enable script opens the WinRM firewall rule, flips a `Public` network profile to `Private`, and sets `LocalAccountTokenFilterPolicy=1` so a non-builtin local admin gets a full token over the network.

### Elevated & interactive execution

```text
run_powershell  script="Stop-Service W3SVC"  elevated=true     # full unfiltered token
run_powershell  script="Add-Type -AssemblyName System.Windows.Forms; …"  as_user=true   # interactive RDP desktop
```

Over WinRM a full-token admin runs `elevated=True` **directly** (fast path); a filtered token (SSH / non-elevated local) falls back to a one-shot `SYSTEM` Scheduled Task. `as_user=True` runs inside the visible desktop session — needed for GUI, clipboard, and screenshots.

### Run any script in one call

```text
run_python  code="import psutil; print(psutil.cpu_percent())"  pip="psutil"   # auto-installs Python + psutil
run_script  content=<any code>  interpreter="auto"                            # python | node | powershell | cmd | vbscript
run_node    code="console.log(process.version)"
ensure_runtime  runtime="python"                                             # or "node"
```

`run_python` with `ensure_python=True` (default) locates Python or installs it detached (winget → choco → python.org), resolving the concrete `python.exe` by glob so it works the same session. Long installs run as a Scheduled Task and poll a done-marker, so a mid-install WinRM disconnect doesn't fail them.

### Parallel fan-out across the fleet

```text
add_host  alias="web1"  host="10.20.0.11"  username="Administrator"  password="…"  tags="prod,web"
run_on_hosts  script="(Get-CimInstance Win32_OperatingSystem).LastBootUpTime"  tag="prod"
```

`run_on_hosts` runs one script across many boxes concurrently (default `max_parallel=8`) and returns per-host `{stdout, stderr, rc}` keyed by alias. Select by `aliases` (CSV), by `tag`, or omit both to hit every box.

### First-class RDP control

```text
rdp_status                            # enabled? NLA? port? firewall?
rdp_enable  nla=true
rdp_sessions                          # id / user / state via qwinsta
screenshot                            # live RDP desktop as a PNG
rdp_open                              # launch mstsc pre-authenticated (operator = Windows)
```

`rdp_connection_file` generates a `.rdp` and stores the password via `cmdkey` on the **operator** machine — it is never returned to the model or written into the `.rdp` file. `install_rdp_wrapper` enables concurrent sessions on client SKUs.

### Fast, verified, and safe file transfer

```text
file_upload   local_path="sample.bin"  remote_path="C:\lab\sample.bin"  channel="http"
write_encoded path="C:\lab\sample.exe"  content_base64="…"  encoding="gzip+xor"  execute=true
sync_folder   local_path="C:\proj"  remote_path="C:\app"  exclude=["node_modules", ".git"]  dry_run=true
```

`file_upload` picks a fast channel automatically (SMB/SFTP/local), or uses a one-shot
token-authenticated controller HTTP pull (`channel="http"`, Range resume + optional gzip) when
SMB/SFTP are blocked, or resumable gzip over WinRS stdin. Explicit `channel="chunked"`
skips SMB/SFTP discovery. The receiver streams decompression into a sibling temporary
file, checks SHA-256 and replaces the destination atomically. After a disconnect, repeat
the same upload to resume. Use `resume=False` for a fresh start or `cleanup_partial=True`
to discard partial data on failure when the host is reachable. To delete the destination
and its upload remnants together, use `file_delete(path=..., missing_ok=True, cleanup_partial=True)`.
For direct WinRM reads, `run_powershell(idempotent=True)` permits one reconnect retry.
Only enable this for scripts that are safe to run twice.
Every transfer is SHA-256 verified; sizes are guarded before bytes move (`max_mb`/`force`).
`safe_transfer=True` / `write_encoded` encode bytes (`xor`/`base64`/`gzip`/`gzip+xor`) and
atomically decode + verify + optionally execute on the box, so Defender RTP never sees the raw
payload on the wire or in a temp path before materialization. `file_download` is resumable and
conflict-safe (`<local>.part` + `.part.json` identity, SHA-256 verification, secure owner-only
partial files, `max_mb`/`force`, progress); `sync_folder(delta=True)` only uploads files whose
size/mtime/hash changed and removes stale remote files in mirror mode;
`download_file`/`fetch_url_to_file` pull a URL server-side with redirects, `.part` resume, and
size/hash verification.

### Proxy-aware transport, sessions, lab runs & fleet matrix

- **Proxies without breaking NTLM.** `add_host(..., proxy="auto")` (or `WINRDP_PROXY`) detects
  existing proxy env or common local SOCKS5 ports (Clash/mixed ports) and passes an explicit
  proxy URL to pywinrm; `"direct"` bypasses proxies, `winrm_auth="auto"` tries NTLM then
  HTTPS-only Basic fallback, `transport_reset` rebuilds cached connections, and `diagnose_host`
  reports which direct/proxy/auth combination works. Nothing modifies Clash or system proxy
  settings.
- **Persistent shell sessions.** `session_open` keeps PowerShell cwd/variables/functions/modules
  (or POSIX shell state over SSH) alive across `session_run` calls; timeouts stop the current
  pipeline without killing the session, output is capped/redacted, and `session_close` cleans
  the worker and staging directory. `idle_timeout` is enforced for both Windows and POSIX
  sessions (measured from command completion); `session_run` reports changed env and duration,
  and an exited/idle-expired worker is reported as `alive:false`/`status:"exited"` and cleaned
  up. **Remote Windows workers run as SYSTEM** via a detached
  Scheduled Task (not as the connected WinRM/SSH account — USERPROFILE/HKCU/ownership differ);
  `session_open`/`session_list` report `run_as` and a `context_warning`, while local transports
  run as the current user. Use `run_powershell(elevated=False)` for account-context commands.
- **`run_experiment`.** One call uploads+verifies a sample (or uses a remote path), runs it
  under monitoring, and returns a report: process tree/PID/exit code, outbound TCP attribution,
  Defender events in the run window (with PID/path attribution), file/task/service/startup/
  registry changes, optional screenshot, and cleanup preview/apply. Screenshots are saved to
  the private `<data dir>/outputs/` store (capped/pruned, honors `WINRDP_SAVE_FULL_OUTPUT=0`).
  `cleanup=True` automatically
  removes only attributed artifacts (uploaded file, temp dirs it created, tracked process tree);
  before/after diff additions (tasks/Run keys/firewall/services) are marked `unverified` and
  left for explicit `cleanup_apply(confirm=True)` after reviewing `cleanup_preview` — so
  unrelated concurrent host changes are not silently deleted. Preview is read-only, protected
  paths are refused, and apply is idempotent.
- **`run_matrix`.** Run one local file or inline script across aliases/tag with bounded
  `max_parallel`, isolated per-host timeouts, per-host status/rc/stdout/stderr/duration,
  summary and rc/stdout/stderr diff groups. Upload cleanup verifies removal of the uploaded
  file and the auto-created per-host parent directory, reporting `removed_upload`/`removed_dir`
  (and `rc`/`error` if removal cannot be verified).

### Defender security lab

`defender_snapshot` returns protection status, realtime preferences, exclusions, detections,
threats and recent events in one read. `defender_wait_events` polls with dedup and
threat/path/process filters (pass `since_time=run["window"]["start"]` to correlate with an
experiment). `defender_scan_file(path)` runs an elevated single-file `MpCmdRun -Scan
-ScanType 3`, returning fresh detections and scan-window events matched to the file.
`defender_realtime(enable=False)` refuses to disable protection without explicit
`confirm=True`. See `docs/TOOLS.md` and `docs/TROUBLESHOOTING.md`.

### Audit log, output compaction & secrets

Every MCP tool call is appended to a rotated local JSONL `audit.log` with recursively redacted
arguments and a compact result summary; `audit_log_tail` and `winrdp://audit/recent` expose it. Large command
streams are truncated to a preview with the full output saved to an owner-only redacted file
under `<data dir>/outputs/` (`stdout_full_path`/`stderr_full_path`). Oversized text tool
results are automatically compacted into a JSON envelope with preview + `full_output_path`
(`WINRDP_RESPONSE_MAX_CHARS`, default 60000). `screenshot`/`record_screen` avoid large base64
by default (native image block, else save locally and return the path); pass
`return_base64=True` to force inline base64.

### Behavior monitoring & state baselines

```text
run_and_monitor   command="C:\lab\sample.exe"  duration=30  watch_paths=["C:\Users\Public"]
monitor_process   name="sample.exe"  duration=10  include_udp=true
baseline_save     name="clean"  paths=["C:\ProgramData"]
baseline_diff     name="clean"
baseline_restore  name="clean"  dry_run=true
```

`run_and_monitor`/`monitor_process` poll CIM on the box (no helper pollution) and return the
process tree with command lines and lifetimes, owned TCP/UDP endpoints, and file changes under
the watched roots. Process and connection lists are capped (default 500 each;
`max_processes`/`max_connections` per call or `WINRDP_MONITOR_MAX_PROCESSES`/`WINRDP_MONITOR_MAX_CONNECTIONS`)
and report `processes_truncated`/`connections_truncated`. Baselines snapshot Defender exclusions, scheduled tasks, processes, files
(with optional local backups), services, users, firewall rules, and startup entries; `diff`
shows changes; `restore` can dry-run then re-add missing exclusions, delete added files/restore
modified ones from backups, and unregister added tasks.

### Output control & token auditing

Every script runner supports server-side output caps and encoding normalization
(`run_powershell`/`run_python`/`run_script` expose `max_output`/`plain_text`, `run_cmd` exposes
`max_output`, and `truncated`/`stdout_bytes`/`stderr_bytes` report what was clipped). Output is
capped by default at 50 000 characters (`WINRDP_DEFAULT_MAX_OUTPUT`; set `0` to disable), and a
single call can pass `max_output=-1` for unlimited or a positive value for an explicit cap.
Truncated streams keep a preview inline and, by default, save the full output to an owner-only
redacted file (`stdout_full_path`/`stderr_full_path`). Independently, any text tool result over
`WINRDP_RESPONSE_MAX_CHARS` (default 60 000) is compacted into a JSON envelope with a short
preview and `full_output_path`. Console decoding handles cp866/cp1251/UTF-8/BOM, stderr/CLIXML,
and lazy OEM code-page detection. Measure what the server advertises to the model and what calls
actually return:

```bash
winrdp-mcp audit-tokens --top 30                 # tokens per tool definition (name/desc/schema)
winrdp-mcp audit-tokens --profile dynamic        # compare profiles
winrdp-mcp audit-tokens --output baseline.json   # save; later: --baseline baseline.json
WINRDP_TOOL_METRICS=1 winrdp-mcp serve           # opt-in per-call metrics (sizes only, no args)
winrdp-mcp token-report                          # avg/p95/max output tokens, errors, duplicates
```

Tool definitions stay concise; annotation titles are omitted unless `WINRDP_TOOL_TITLES=1`;
`WINRDP_PROFILE=dynamic` is the lowest-cost tool surface.

### On-demand tooling

```text
stage_tool  source="psexec"                       # preset (Sysinternals), a URL, or a local file
stage_tool  source="https://example.com/tool.exe"
list_staged_tools
cleanup_staged
```

Presets: `psexec, handle, procdump, autoruns, tcpview, pslist, accesschk, sigcheck`. Everything caches under `C:\ProgramData\winrdp-mcp\tools`; URLs and presets download **on the box**, local files are uploaded.

---

## Configuration

All configuration is via environment variables (set them in the `env` block of your `.mcp.json`).

| Variable | Purpose |
|----------|---------|
| `WINRDP_VAULT_KEY` | Passphrase (or raw Fernet key) that encrypts stored passwords. A passphrase is SHA-256-derived into a key. If unset, a machine-local `vault.key` (owner-only) is generated. **Set it.** |
| `WINRDP_HOME` | Override the data directory holding `inventory.json` and `vault.key` (default `%APPDATA%\winrdp-mcp`). |
| `WINRDP_DEBUG` | `1`/`true`/`yes` → verbose DEBUG logging to **stderr** (equivalent to `--debug`). |
| `WINRDP_HEARTBEAT_SECONDS` | Seconds between MCP progress reminders (default 5, 0 disables reminders). |
| `WINRDP_PROFILE` | Tool profile to expose: `full` (default, 188), `dynamic` (59 + on-demand toolsets), `admin` (153), `rdp` (121), or `core` (111). |
| `WINRDP_PROXY` | Default operator-side proxy for hosts with empty `proxy`: `auto` (detect env/common local SOCKS5 ports), `direct`, or a URL such as `socks5h://127.0.0.1:7897`. Per-host override: `add_host(proxy=...)`. |
| `WINRDP_AUDIT_MAX_BYTES` / `WINRDP_AUDIT_BACKUPS` | Rotation size (default 2 MiB) and number of backups (default 3) for `audit.log`. |
| `WINRDP_DOWNLOAD_CHUNK` | Chunk size in bytes for resumable chunked downloads (default 32768; clamped 1024..262144). |
| `WINRDP_SESSION_IDLE_TIMEOUT` | Default idle timeout in seconds for persistent shell sessions (default 1800). |
| `WINRDP_RESPONSE_MAX_CHARS` | Max inline text tool-result characters before automatic compaction into a preview + saved full output (default 60000; `0` disables). |
| `WINRDP_COMPACT_PREVIEW_CHARS` | Preview characters kept in compacted oversized responses (default 4000). |
| `WINRDP_SAVE_FULL_OUTPUT` | `0` disables saving spilled full/binary outputs to `<data dir>/outputs/` (default on). |
| `WINRDP_OUTPUTS_MAX_FILE_BYTES` / `WINRDP_OUTPUTS_MAX_TOTAL_BYTES` / `WINRDP_OUTPUTS_MAX_FILES` / `WINRDP_OUTPUTS_MAX_AGE_DAYS` | Spilled-output retention: per-file cap (default 10 MiB), directory budget (50 MiB), file count (200), and max age (7 days; `0` disables a limit). |
| `WINRDP_ENABLED_TOOLS` | CSV allowlist — if set, **only** these tools are registered. |
| `WINRDP_DISABLED_TOOLS` | CSV blocklist — these tools are skipped (e.g. `reboot,file_delete`). |
| `WINRDP_WINRM_OP_TIMEOUT` | WinRM per-operation timeout in seconds (default `180`; read timeout is derived as `+30`). |
| `WINRDP_DEFAULT_WINRM_AUTH` | Default WinRM auth for hosts registered with empty `winrm_auth` (default `ntlm`; `basic` for proxy/VPN setups that break NTLM). |
| `WINRDP_DEFAULT_MAX_OUTPUT` | Default server-side stdout/stderr cap in characters for script/cmd runners and file execute (default `50000`; `0` disables; per-call `max_output=-1` = unlimited). |
| `WINRDP_MONITOR_MAX_PROCESSES` | Default cap on tracked processes returned by monitor tools (default `500`; `0` = unlimited). |
| `WINRDP_MONITOR_MAX_CONNECTIONS` | Default cap on tracked TCP/UDP endpoints returned by monitor tools (default `500`; `0` = unlimited). |
| `WINRDP_PLAIN_TEXT` | `1` makes script runners return stdout as a plain string by default (same as `plain_text=True`), avoiding nested JSON strings. |
| `WINRDP_CONSOLE_ENCODING` | Default output encoding when auto-detection guesses wrong (e.g. `cp866`/`cp1251`). Per-host override: `add_host(console_encoding=...)`. |
| `WINRDP_CONSOLE_ENCODING_FALLBACKS` | CSV of extra encodings tried after locale/OEM before the built-in fallbacks (`cp866,cp1251,cp1252`). |
| `WINRDP_UPLOAD_TTL_HOURS` | Reset stale partial data on the next upload to the same destination (default 24 hours, 0 disables expiry). |
| `WINRDP_UPLOAD_STDIN_KB` | WinRS stdin block in KiB (default 96, range 16?256). Use 256 only on hosts with a sufficiently large WSMan envelope, such as 500 KiB. |
| `WINRDP_UPLOAD_ENV_CHUNK` | Base64 bytes per WinRS env-var chunk for older clients (default `12000`, clamped 1024..28000). |
| `WINRDP_HTTP_TRANSFER_BIND` | Bind address for the controller's one-shot HTTP upload server (default auto = operator interface IP routed to the target; loopback for a local target; `0.0.0.0` only on explicit request). |
| `WINRDP_HTTP_TRANSFER_PORT` | Fixed port for that HTTP server (default `0` = ephemeral). |
| `WINRDP_HTTP_AUTO_MB` | File size (MB) above which `file_upload(channel="auto")` with no fast channel automatically tries HTTP first. |
| `WINRDP_MONITOR_WATCH_PATHS` | Semicolon- or comma-separated default file roots watched by `run_and_monitor`/`monitor_process` (default `%ProgramData%,%TEMP%,%APPDATA%,%USERPROFILE%\Desktop`). |
| `WINRDP_BASELINE_PATHS` | Semicolon- or comma-separated default file roots for the `files` baseline component when `paths` is omitted. |
| `WINRDP_BASELINE_COMPONENTS` | Default CSV of baseline components (default `defender_exclusions,tasks,processes,files`). |
| `WINRDP_TOOL_METRICS` | `1` enables per-call token/size metrics JSONL (no raw args/results); summarize with `winrdp-mcp token-report`. |
| `WINRDP_TOOL_METRICS_FILE` | Override the metrics JSONL path (default `<data dir>/tool_metrics.jsonl`). |
| `WINRDP_TOOL_TITLES` | `1` includes human titles in tool annotations (omitted by default to save ~6 tokens/tool). |
| `WINRDP_CONFIRM_DESTRUCTIVE` | `1` asks for MCP elicitation confirmation before destructive tools run. |
| `WINRDP_AUDIT_LOG` | `0` disables the per-call audit log (`audit.log` under the data dir). |

Logging goes to **stderr only** — on the stdio transport, stdout is the MCP JSON-RPC channel. Known secrets are redacted from logs by exact match plus structural patterns.

---

## Security

winrdp-mcp is admin tooling for boxes **you own or are authorized to manage**. It is a remote code-execution surface by design.

- **Permissive first contact.** Defaults favor zero-setup provisioning: `winrm_cert_validation="ignore"` and `ssh_host_key_policy="auto"` (trust-on-first-use). On an untrusted network this allows an on-path attacker to MITM. **For production**, register with `add_host(..., use_ssl=true, winrm_port=5986, winrm_cert_validation="validate", ssh_host_key_policy="reject")` and restrict the firewall to your operator IP.
- **NTLM encrypts the payload over HTTP 5985.** The default `winrm_auth="ntlm"` seals the message body even without TLS. The enable script deliberately does **not** turn on `Basic`/`AllowUnencrypted`/`TrustedHosts=*` (0.1.1+) — NTLM needs none of them, and they'd only weaken the box.
- **Secrets on the box are transient.** `user_create` / `service_create` stage the new password to an admin-only file read on the box (kept off the process command line / Event 4688); `cmdkey` stores the RDP password on the operator machine. None are ever returned to the model, and logs redact known secrets.
- **Least privilege.** Narrow the tool surface with `WINRDP_ENABLED_TOOLS` / `WINRDP_DISABLED_TOOLS`, and keep destructive-action confirmation on in your client.
- **Behind a proxy/VPN that breaks NTLM?** A rotating proxy (e.g. Clash in TUN mode) breaks connection-oriented NTLM — the multi-leg handshake needs one persistent TCP connection it won't preserve, so WinRM auth fails even with the right password (you'll see `InvalidCredentials` despite a valid login). `diagnose_host` probes direct and proxy-aware auth combinations and reports a working setting; per-host `proxy="auto"`/URL or `WINRDP_PROXY` hands an explicit SOCKS5/HTTP proxy to pywinrm (proxy userinfo is encrypted at rest as `proxy_enc` and redacted). `winrm_auth="auto"` tries NTLM then Basic fallback **only over HTTPS** — Basic is never auto-selected over plain HTTP. Alternatively enable stateless Basic explicitly: `rdp_bootstrap(enable_basic=True)` (or `enable_winrm(basic=True)`), then `add_host(..., winrm_auth="basic")`; scope WinRM to your operator IP. `transport_reset` drops cached connections after a route/proxy change.
- **Hardened artifacts and sessions.** Resumable download partial/meta files are created exclusively with owner-only permissions and `O_NOFOLLOW`, verified by inode before atomic replace. Persistent session staging directories live under the hardened `REMOTE_SECURE` root with per-session DACLs; POSIX session dirs/files use private permissions. Cleanup refuses protected system paths, and `cleanup_apply`/`defender_realtime(enable=False)` require explicit confirmation. Audit entries, spilled full outputs, and saved screenshots are redacted and owner-only under `WINRDP_HOME`.
- **Server-side confirmation (optional).** Set `WINRDP_CONFIRM_DESTRUCTIVE=1` to make the server itself ask you to confirm (via MCP elicitation) before any destructive tool runs — a safety net for clients that don't gate on `destructiveHint`. Clients without elicitation support fall back to that client-side gating.

Full threat model, credential-vault internals, log redaction, argument-injection defenses, and a hardening checklist: **[docs/SECURITY.md](docs/SECURITY.md)**.

---

## Documentation

| Doc | Contents |
|-----|----------|
| **[docs/PREPARE-SERVER.md](docs/PREPARE-SERVER.md)** | Taking a fresh cloud/VDS/dedicated box from locked-down to managed: provider firewalls, cold-start options, RDP hardening, verification, sizing. |
| **[docs/PRODUCTION.md](docs/PRODUCTION.md)** | Running safely at scale: install options, vault, transport hardening, allow/block lists, observability, reliability, fleet management, background-service setup, checklist. |
| **[docs/SECURITY.md](docs/SECURITY.md)** | Threat model, trust boundary, credential handling, transport/MITM, the enable-WinRM script, argument-injection defense, hardening checklist. |
| **[docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md)** | Symptom → cause → fix for the failure modes you actually hit (provision failures, proxy/NTLM auth, connection drops, slow elevation, Python/Node install, SSH banner, 5986 certs, output/monitor caps, file transfers, MCP registration). |
| **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** | Internal map for contributors: transports → PowerShell marshaling → provisioning → elevation → context → vault → tooling → transfer/monitoring/baselines/token auditing → server assembly. |
| **[docs/TOOLS.md](docs/TOOLS.md)** | The complete reference for all 188 tools — signatures, parameters, defaults, and safety class. |

---

## Architecture

winrdp-mcp is a [FastMCP](https://github.com/jlowin/fastmcp) server: tools call a shared `Context` that resolves the target host from an encrypted vault, hands the PowerShell body to a cached `Transport` (WinRM / SSH / Local / SMB+WMI), and marshals delimited JSON back — nothing above the transport layer knows *how* the command reached the box. Full internals in **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

---

## Attribution & license

Built on and gratefully crediting two MIT-licensed projects — see [NOTICE](NOTICE):

- **[winremote-mcp](https://github.com/dddabtc/winremote-mcp)** — basis for the on-box tool surface, the risk-tier model, and the optional `deploy_ui_agent` interactive-desktop path.
- **[windows-admin-mcp](https://github.com/Cosmicjedi/windows-admin-mcp)** — basis for the WinRM-primary / SSH-fallback administration approach.

winrdp-mcp's own additions: the zero-config provisioning ladder, real UAC/elevation via one-shot Scheduled Tasks, on-demand tool staging, the encrypted multi-host inventory, and first-class RDP control.

**MIT** — see [LICENSE](LICENSE) and [NOTICE](NOTICE).
