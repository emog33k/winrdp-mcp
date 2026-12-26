# Tool Reference

The complete catalog of every tool exposed by the `winrdp-mcp` FastMCP server. Each entry is taken directly from the tool's `@mcp.tool` definition in `winrdp_mcp/tools/*.py`; parameter lists, types, and defaults are the actual Python signatures.

**Most remote tools accept an optional `host=` argument** (except the four inventory tools whose target *is* the host: `add_host`, `list_hosts`, `use_host`, `remove_host`). When `host=` is omitted, the tool targets the **active host** (set with `use_host`, or the most recently added host). Pass an alias to hit a specific box. This lets you administer many boxes from one server.

## Contents

- [Saved scenarios and operation status](#saved-scenarios-and-operation-status)
- [Safety classification](#safety-classification)
- [Summary](#summary)
- [Hosts & Fleet](#hosts--fleet) — `winrdp_mcp/tools/hosts.py`
- [Provisioning / UAC / Tooling](#provisioning--uac--tooling) — `winrdp_mcp/tools/provisioning.py`
- [System](#system) — `winrdp_mcp/tools/system.py`
- [Scripting](#scripting) — `winrdp_mcp/tools/scripting.py`
- [Files](#files) — `winrdp_mcp/tools/files.py`
- [Admin](#admin) — `winrdp_mcp/tools/admin.py`
- [RDP](#rdp) — `winrdp_mcp/tools/rdp.py`
- [Software](#software) — `winrdp_mcp/tools/software.py`
- [Network](#network) — `winrdp_mcp/tools/network.py`
- [Windows](#windows) — `winrdp_mcp/tools/windows.py`
- [GUI](#gui-guipy--15-tools) — `winrdp_mcp/tools/gui.py`
- [Waiters](#waiters-waiterspy--4-tools) — `winrdp_mcp/tools/waiters.py`
- [Scheduling](#scheduling-schedulingpy--6-tools) — `winrdp_mcp/tools/scheduling.py`
- [Tunnel](#tunnel-tunnelpy--3-tools) — `winrdp_mcp/tools/tunnel.py`
- [Ops](#ops-opspy--5-tools) — `winrdp_mcp/tools/ops.py`
- [Behavior Monitoring](#behavior-monitoring-monitorpy--2-tools) — `winrdp_mcp/tools/monitor.py`
- [Baselines](#baselines-baselinepy--4-tools) — `winrdp_mcp/tools/baseline.py`
- [Experiments & Scoped Cleanup](#experiments--scoped-cleanup-experimentpy--3-tools) — `winrdp_mcp/tools/experiment.py`
- [Fleet Matrix](#fleet-matrix-matrixpy--1-tool) — `winrdp_mcp/tools/matrix.py`
- [Persistent Sessions](#persistent-sessions-sessionspy--4-tools) — `winrdp_mcp/tools/sessions.py`
- [Batch meta-tool](#batch-meta-tool) — `winrdp_mcp/server.py`
- [Prompts & resources](#prompts--resources)

## Saved scenarios and operation status

- `scenario_save(name, script="", calls=None, overwrite=False)` stores one script or a list of
  host-scoped tool steps with `tool` and optional `args`. Select targets when running.
  Nested scenarios, batch and destructive tools are excluded. Scripts can still change
  remote state. Review the saved commands before execution.
- `scenario_list()` lists names. `scenario_show(name)` returns the full definition.
- `scenario_run(name, host="", aliases="", tag="", all_hosts=False, dry_run=False, max_parallel=4, continue_on_error=False)`
  executes on the active host by default. Choose at most one selector. Use a comma-separated
  list for aliases. Preview commands and resolved hosts with `dry_run=True`.
- `scenario_delete(name)` removes the local definition.
- `operation_status()` lists active calls in this process, including elapsed seconds,
  current phase, per-host steps, progress counters and the age of the last report.

See [examples](../README.md#saved-actions-and-progress).

## Safety classification

Every tool carries an MCP `ToolAnnotations` safety hint, assigned from the `READONLY` and `DESTRUCTIVE` sets in `winrdp_mcp/server.py`. `openWorldHint` is `False` for tools whose reach stays inside the target box (`CLOSED_WORLD`) and `True` for everything else; `idempotentHint=True` is set for idempotent tools (`IDEMPOTENT`). Human-readable annotation titles are omitted by default to save schema tokens; set `WINRDP_TOOL_TITLES=1` to include them. MCP clients (Claude / Claude Code) use these hints to decide what to auto-run versus gate behind confirmation. The `full` profile has 61 read-only, 33 destructive, and 88 mutating tools (including `batch`).

| Class | Annotation | Meaning |
| --- | --- | --- |
| **read-only** | `readOnlyHint=True, destructiveHint=False` | Never mutates box state; safe to auto-run. |
| **destructive** | `readOnlyHint=False, destructiveHint=True` | Deletes data, kills processes, cuts access, or reboots. Clients should gate behind confirmation. |
| **mutating** | `readOnlyHint=False, destructiveHint=False` | Creates / sets / starts state, but is not destructive. |

Tool visibility can be narrowed at startup: `WINRDP_ENABLED_TOOLS` (CSV allow-list — only these register) and `WINRDP_DISABLED_TOOLS` (CSV block-list) are read by `_install_tool_wrapper`.

## Summary

| Group | Module | Tools | read-only | destructive | mutating |
| --- | --- | --: | --: | --: | --: |
| Hosts & Fleet | `hosts.py` | 10 | 3 | 2 | 5 |
| Provisioning / UAC / Tooling | `provisioning.py` | 11 | 2 | 2 | 7 |
| System | `system.py` | 8 | 4 | 2 | 2 |
| Scripting | `scripting.py` | 7 | 0 | 0 | 7 |
| Files | `files.py` | 23 | 6 | 1 | 16 |
| Admin | `admin.py` | 27 | 8 | 7 | 12 |
| RDP | `rdp.py` | 12 | 2 | 5 | 5 |
| Software | `software.py` | 4 | 1 | 1 | 2 |
| Network | `network.py` | 8 | 5 | 1 | 2 |
| Windows | `windows.py` | 21 | 10 | 6 | 5 |
| GUI | `gui.py` | 17 | 5 | 0 | 12 |
| Waiters | `waiters.py` | 4 | 4 | 0 | 0 |
| Scheduling | `scheduling.py` | 6 | 1 | 2 | 3 |
| Tunnel | `tunnel.py` | 3 | 1 | 0 | 2 |
| Ops | `ops.py` | 6 | 5 | 0 | 1 |
| Behavior Monitoring | `monitor.py` | 2 | 0 | 0 | 2 |
| Baselines | `baseline.py` | 4 | 2 | 1 | 1 |
| Experiments | `experiment.py` | 3 | 1 | 2 | 0 |
| Fleet Matrix | `matrix.py` | 1 | 0 | 0 | 1 |
| Persistent Sessions | `sessions.py` | 4 | 1 | 1 | 2 |
| Batch meta-tool | `server.py` | 1 | 0 | 0 | 1 |
| Scenarios | `scenarios.py` | 5 | 2 | 2 | 1 |
| Operation status | `progress.py` | 1 | 1 | 0 | 0 |
| **Total** | | **188** | **64** | **35** | **89** |

---

## Hosts & Fleet

Multi-host inventory: add / list / select / remove / test / provision / reset transport, plus parallel fan-out. Credentials and proxy credentials are stored encrypted at rest (`winrdp_mcp/vault.py`, Fernet).

#### `add_host` — mutating
Register a Windows box in the encrypted inventory (`transport`: `auto`/`winrm`/`ssh`/`local`; creds encrypted at rest).
```python
add_host(alias: str, host: str, username: str = "", password: str = "", domain: str = "",
         transport: str = "auto", use_ssl: bool = False, winrm_auth: str = "",
         winrm_port: int = 5985, ssh_port: int = 22, rdp_port: int = 3389,
         winrm_cert_validation: str = "ignore", ssh_host_key_policy: str = "auto",
         console_encoding: str = "", tags: str = "", make_active: bool = True,
         expected_name: str = "", proxy: str = "")
```

`winrm_auth` is `ntlm` (default), `basic`, `auto` (try NTLM then Basic fallback, the latter only over HTTPS), or empty to use `WINRDP_DEFAULT_WINRM_AUTH`. `proxy` selects the operator-side proxy: `""` keeps legacy pywinrm env handling (or `WINRDP_PROXY`), `auto` detects existing proxy env or common local SOCKS5 ports, `direct` bypasses proxies, or pass an explicit URL such as `socks5h://127.0.0.1:7897`; credentials in the URL are encrypted at rest (`proxy_enc`) and redacted. `console_encoding` overrides output decoding (e.g. `cp866`/`cp1251`) when a box's cmd.exe output is mojibake; empty auto-detects. `expected_name` is the expected `$env:COMPUTERNAME`; `test_host`/`provision_host` fail the identity step if the box reports a different name. `add_host` also warns when another alias already points at the same address.

#### `list_hosts` — read-only
List all registered boxes (passwords redacted) and which one is active.
```python
list_hosts()
```

#### `use_host` — mutating
Make a registered box the active target for subsequent tool calls.
```python
use_host(alias: str)
```

#### `remove_host` — destructive
Remove a box from the inventory.
```python
remove_host(alias: str)
```

#### `test_host` — read-only
Prove a box is actually healthy, not just that one command returned rc=0. Runs the full matrix (identity, principal, 64 KiB SHA-256 transfer, elevation, session, platform) and returns `{ok, failed_step, steps, capabilities}`. A failed probe invalidates the cached transport; the dead-IP control sets `ports_reliable: false` when an operator proxy makes every port look open. `expected_name` defaults to the registered value.
```python
test_host(host: Optional[str] = None, expected_name: Optional[str] = None)
```

#### `transport_reset` — mutating
Drop cached transport connections and reconnect on the next call without restarting the MCP server — useful after changing a host's proxy, auth, or network route. Omit `host` for the active host; pass `host="*"` to reset every registered host.
```python
transport_reset(host: Optional[str] = None)
```

`diagnose_host(host=None)` is a connectivity doctor: detects an intercepting proxy/VPN, lists WinRM auth schemes, tries direct and proxy-aware combinations, classifies the real error, probes SSH, and returns a verdict with concrete fixes.

#### `provision_host` — mutating
Zero-config provision: climb the WinRM → SSH → SMB/WMI → bootstrap ladder to make a box remotely manageable no matter its state.
```python
provision_host(host: Optional[str] = None, enable_ssh: bool = False,
               allow_wmi_bootstrap: bool = True)
```

#### `run_on_hosts` — mutating
Run one PowerShell script across many boxes in parallel and collect per-host `{stdout, stderr, rc}`. Select by `aliases` (CSV) or `tag`; omit both to hit every box.
```python
run_on_hosts(script: str, aliases: str = "", tag: str = "", elevated: bool = False,
             timeout: int = 120, max_parallel: int = 8)
```

#### `reboot_and_wait` — destructive
Reboot a box and block until it is reachable again (WinRM/SSH back up).
```python
reboot_and_wait(host: Optional[str] = None, timeout: int = 300, force: bool = True)
```

---

## Provisioning / UAC / Tooling

On-demand tooling staging, UAC/token policy, elevation, remoting enablement, and the interactive-desktop UI agent. Staged tools cache at `C:\ProgramData\winrdp-mcp\tools`.

#### `stage_tool` — mutating
Pull a helper tool onto a box on demand: a preset (`psexec`, `handle`, `procdump`, `autoruns`, `tcpview`, `pslist`, `accesschk`, `sigcheck`), an `http(s)` URL (downloaded on the box), or a local operator-machine file (uploaded).
```python
stage_tool(source: str, name: Optional[str] = None, host: Optional[str] = None)
```

#### `stage_script` — mutating
Write a script (PowerShell/batch/py/text) into the box's tool cache and return its remote path.
```python
stage_script(content: str, name: str, host: Optional[str] = None)
```

#### `list_staged_tools` — read-only
List tools/scripts staged on a box.
```python
list_staged_tools(host: Optional[str] = None)
```

#### `cleanup_staged` — destructive
Remove a staged tool by name, or wipe the whole tool cache if `name` is omitted. Returns the manifest it covered (`target`, `count`, `bytes`, `files`); `dry_run=True` reports what would be removed without deleting.
```python
cleanup_staged(name: Optional[str] = None, host: Optional[str] = None,
               dry_run: bool = False)
```

#### `run_elevated` — mutating
Run PowerShell with a full elevated token via a one-shot Scheduled Task (`run_as='SYSTEM'` needs no password). The real UAC-bypass path when a normal logon gets a filtered token.
```python
run_elevated(script: str, host: Optional[str] = None, run_as: str = "SYSTEM",
             timeout: int = 300, kill_on_timeout: bool = False)
```

Always uses a Scheduled Task (unlike `run_powershell(elevated=True)`, which runs directly if the session already holds a full admin token). On timeout the task is left for `task_status`/`task_stop` unless `kill_on_timeout=True` stops and kills its tree.

#### `uac_get` — read-only
Read the box's UAC policy (`EnableLUA`, admin prompt behaviour, token filter).
```python
uac_get(host: Optional[str] = None)
```

#### `uac_set` — destructive
Adjust UAC policy. `disable_token_filter=True` lets non-builtin local admins get a full token over the network (`LocalAccountTokenFilterPolicy=1`). `EnableLUA` changes need a reboot.
```python
uac_set(host: Optional[str] = None, enable_lua: Optional[bool] = None,
        disable_admin_prompt: bool = False, disable_token_filter: bool = False)
```

#### `enable_winrm` — mutating
(Re)run the WinRM enablement script on a box through the current transport.
```python
enable_winrm(host: Optional[str] = None)
```

#### `enable_ssh` — mutating
Install and start the Windows OpenSSH server on a box, open the firewall, and set PowerShell as the default SSH shell. On failure returns `diagnostics`, `hint`, and `next_steps` (access denied/token filtering, Windows Update/WSUS source unavailable, sshd/service issues), plus stdout/stderr/rc.
```python
enable_ssh(host: Optional[str] = None)
```

#### `deploy_ui_agent` — mutating
Deploy the interactive-desktop UI agent (`winremote-mcp`) onto a box for click/type/OCR control and start it as an HTTP MCP endpoint. Requires Python + pip on the box.
```python
deploy_ui_agent(host: Optional[str] = None, port: int = 8765,
                auth_key: Optional[str] = None)
```

---

## System

Shell execution, system facts, live performance, event log, live-desktop screenshot, and power control.

#### `run_powershell` — mutating
Run a PowerShell script on a box — the universal escape hatch. Runs **remotely**: on `host`, or on the active host (`use_host`) when omitted. `elevated=True` runs with a full unfiltered token (Scheduled Task); `as_user=True` runs inside the interactive RDP desktop session; `detach=True` launches it fire-and-forget in a Scheduled Task that survives the session close (returns the task + log paths — follow up with `task_status(task)` / `task_stop(task)`); `loopback=True` routes through a Scheduled Task so the script can reach `127.0.0.1`.

`kill_on_timeout=True` kills the remote process and its children when `timeout` expires. By default a timeout only abandons the request — the script **keeps running** on the box, holding its locks. Not available with `as_user=True` (use `task_stop` there).

The script runs with `$ErrorActionPreference='Stop'`, so a non-terminating error fails with rc=1. `session_id` picks an interactive session with `as_user=True`. `max_output` caps stdout/stderr server-side and sets `truncated`/`stdout_bytes`/`stderr_bytes`: `0` uses the server default (`WINRDP_DEFAULT_MAX_OUTPUT`, 50 000 chars), a positive number is an explicit cap, and `-1` means unlimited (set `WINRDP_DEFAULT_MAX_OUTPUT=0` to disable the default globally). When a stream is truncated, the full text is saved by default to an owner-only redacted file under `<data dir>/outputs/` and returned as `stdout_full_path`/`stderr_full_path`. `plain_text=True` (or `WINRDP_PLAIN_TEXT=1`) returns stdout as a plain string instead of a wrapper object. Output encoding is auto-normalized (UTF-8, UTF-16 BOM, locale/OEM heuristics for cp866/cp1251, or host `console_encoding` / `WINRDP_CONSOLE_ENCODING`).
```python
run_powershell(script: str, host: Optional[str] = None, elevated: bool = False,
               as_user: bool = False, detach: bool = False, loopback: bool = False,
               timeout: int = 120, kill_on_timeout: bool = False,
               session_id: Optional[int] = None, max_output: int = 0,
               plain_text: Optional[bool] = None)
```

#### `run_cmd` — mutating
Run a `cmd.exe` command line on a box. Returns `{stdout, stderr, rc, truncated, stdout_bytes, stderr_bytes}` plus `stdout_full_path`/`stderr_full_path` when a stream is spilled to disk; `max_output` caps each stream server-side (`0` = server default, `-1` = unlimited). Output decoding handles cp866/cp1251/UTF-8 and OEM code pages without mojibake.
```python
run_cmd(command: str, host: Optional[str] = None, timeout: int = 120, max_output: int = 0)
```

#### `system_info` — read-only
Comprehensive box facts: OS name/version/build/edition, hostname, domain, uptime, CPU, memory, disks, IPs, server-SKU flag.
```python
system_info(host: Optional[str] = None)
```

#### `performance` — read-only
Live CPU %, memory, per-disk free space, and the top processes by memory.
```python
performance(host: Optional[str] = None, top: int = 8)
```

#### `event_log` — read-only
Read recent Windows event-log entries. `log`: System|Application|Security|…; `level`: Error|Warning|Information|Critical.
```python
event_log(log: str = "System", count: int = 50, level: Optional[str] = None,
          source: Optional[str] = None, host: Optional[str] = None)
```

#### `screenshot` — read-only
Capture the interactive RDP desktop of a box and return it as a PNG image block when a connected RDP session exists. Large base64 is avoided by default: if native image blocks are unavailable, the PNG is saved locally (owner-only) and its path/metadata returned; pass `return_base64=True` for `{"image_base64": ...}`.
```python
screenshot(host: Optional[str] = None, monitor: int = 0,
           session_id: Optional[int] = None, return_base64: bool = False)
```

#### `reboot` — destructive
Reboot a box after a short delay.
```python
reboot(host: Optional[str] = None, delay_seconds: int = 5, force: bool = True)
```

#### `power_action` — destructive
Power control. `action`: shutdown | reboot | logoff | cancel.
```python
power_action(action: str = "shutdown", host: Optional[str] = None, delay_seconds: int = 5)
```

---

## Scripting

One-shot script execution: the runtime is located, installed on demand if missing, dependencies pip-installed, code staged and executed, and `stdout`/`stderr`/`rc` returned. All seven are mutating. On a POSIX SSH host, `run_sh` and `run_script(interpreter="sh"|"bash")` administer Linux/macOS.

#### `run_python` — mutating
Run inline Python code **on a remote box** — never on the operator machine. `host` names a registered box; omitting it targets the *active* host (`use_host`), so `host=None` still means remote. To execute on the operator machine, register it once with `add_host("local", "localhost", transport="local")` and pass `host="local"`. The result carries `host` (the box it ran on) and `python` (the interpreter path that ran it), so you can always tell where it executed.

`pip` installs packages first (on the box); `ensure_python=True` auto-installs Python (winget) if missing; `elevated`/`as_user` for full-token / interactive-desktop execution; `kill_on_timeout=True` kills the remote python process when `timeout` expires instead of leaving it running. `detach=True` launches the job fire-and-forget in a Scheduled Task (as SYSTEM; not compatible with `as_user`), returns `task`, `job_id`, and `stdout_log`/`stderr_log`, and survives the MCP client disconnecting — check with `task_status(task)`, cancel with `task_stop(task)`, read logs with `tail_file`. On POSIX it starts under `nohup` and returns `pid`, `job_id`, and logs. `max_output` caps each stream server-side (`0` = server default, `-1` = unlimited) and `plain_text=True` (or `WINRDP_PLAIN_TEXT=1`) returns stdout as a plain string; `truncated`/`stdout_bytes`/`stderr_bytes` report cap stats.
```python
run_python(code: str, host: Optional[str] = None, args: str = "", pip: str = "",
           ensure_python: bool = True, elevated: bool = False, as_user: bool = False,
           session_id: Optional[int] = None, timeout: int = 600,
           kill_on_timeout: bool = False, detach: bool = False,
           max_output: int = 0, plain_text: Optional[bool] = None)
```

#### `run_python_file` — mutating
Upload a `.py` file from the operator machine and run it on a box. Only the file is read locally; execution is remote (same host semantics as `run_python`).
```python
run_python_file(local_path: str, host: Optional[str] = None, args: str = "",
                pip: str = "", elevated: bool = False,
                session_id: Optional[int] = None, timeout: int = 600,
                kill_on_timeout: bool = False, detach: bool = False,
                max_output: int = 0, plain_text: Optional[bool] = None)
```

#### `pip_install` — mutating
pip-install one or more packages on a box (comma/space separated).
```python
pip_install(packages: str, host: Optional[str] = None, timeout: int = 600)
```

#### `run_script` — mutating
Run a script in any interpreter **on a remote box** (same host semantics as `run_python`). `interpreter`: auto | python | node | powershell | cmd | bat | vbscript (plus `sh`/`bash` on a POSIX SSH host). `auto` guesses from a shebang/syntax, defaulting to PowerShell. PowerShell content runs with `$ErrorActionPreference='Stop'`.
```python
run_script(content: str, interpreter: str = "auto", host: Optional[str] = None,
           args: str = "", elevated: bool = False, as_user: bool = False,
           session_id: Optional[int] = None, timeout: int = 600,
           kill_on_timeout: bool = False, max_output: int = 0,
           plain_text: Optional[bool] = None)
```

#### `run_sh` — mutating
Run a POSIX shell command on a Linux/macOS SSH host (`sh -lc`). Windows hosts return a clear error — use `run_powershell`/`run_cmd` there. Output is capped by the server default and returns `truncated`/`stdout_bytes`/`stderr_bytes`; use `run_script(interpreter="sh", max_output=..., plain_text=...)` for per-call overrides.
```python
run_sh(script: str, host: Optional[str] = None, timeout: int = 600)
```

#### `run_node` — mutating
Run inline Node.js code on a remote box (Node must be installed there).
```python
run_node(code: str, host: Optional[str] = None, args: str = "", timeout: int = 300,
         session_id: Optional[int] = None, kill_on_timeout: bool = False)
```

#### `ensure_runtime` — mutating
Ensure a language runtime is installed on a box. `runtime`: python | node. Installs via winget (falls back to choco); runs elevated.
```python
ensure_runtime(runtime: str = "python", host: Optional[str] = None, timeout: int = 900)
```

---

## Files

File-system operations on a box, plus ACL/ownership. Uploads/downloads move bytes between the operator machine and the box; copy/move/zip run server-side.

#### `file_list` — read-only
List a directory on a box (files and folders with size and mtime).
```python
file_list(path: str, host: Optional[str] = None)
```

#### `file_read` — read-only
Read a text file from a box (UTF-8). Truncates at `max_bytes`.
```python
file_read(path: str, host: Optional[str] = None, max_bytes: int = 1_000_000)
```

#### `file_write` — mutating
Write (or append) a file on a box. `binary=True` treats `content` as base64 and writes raw bytes; otherwise UTF-8 text. Non-append writes use the SMB/SFTP fast channel when available.
```python
file_write(path: str, content: str, host: Optional[str] = None, append: bool = False,
           binary: bool = False)
```

#### `file_search` — read-only
Find files by name pattern under a directory.
```python
file_search(path: str, pattern: str = "*", host: Optional[str] = None,
            recurse: bool = True, max_results: int = 200)
```

#### `file_upload` — mutating
Upload a local file to a box with SHA-256 verification. Channels: `auto` (fast SMB/SFTP/local, else chunked WinRM), `http` (box pulls from a one-shot token-authenticated controller HTTP endpoint with Range resume + optional gzip; `http_bind`/`http_port`/`http_host`, `allow_firewall=True` adds/removes a temporary operator inbound rule; bind defaults to auto = the operator interface IP routed to the box, loopback for a local target; set `WINRDP_HTTP_AUTO_MB` to auto-pick HTTP for large files with no fast channel), `chunked` (force gzip+resume WinRM chunks, using WinRS env-var chunks for ~7.5x fewer round-trips), or `smb`/`sftp`/`local` (require that channel). Set `compress=False` to skip gzip.

The size is checked **before any bytes move**: over chunked anything above 25 MB is refused with the measured size; over a fast channel the ceiling is 1 GB. Override with `max_mb` (`max_mb=0` disables) or `force=True`.

`safe_transfer=True` encodes the local bytes (`encoding`: `xor` default, `base64`, `gzip`, `gzip+xor`; `key` hex optional, random for xor) and uploads an opaque blob to `remote_path + '.enc'`. With `decode=True` the box atomically decodes → verifies SHA-256 → moves to `remote_path` (temp file + move), so Defender RTP never sees the raw file on the wire or before materialization. `decode=False` leaves only the encoded file and returns key/encoding. `execute=True` launches the decoded file (`wait=True` returns stdout/stderr/rc; `wait=False` returns pid); `cleanup_decoded=True` removes it after a waited run; `cleanup_encoded=True` removes the blob. `elevated`/`as_user`/`session_id` apply to `execute`.

Chunked resume is deterministic (gzip timestamp fixed), so a resumed upload reuses the existing partial state instead of silently restarting. `resume=False` discards leftover `.gz.b64`/`.gz.state` files first; `cleanup_partial=True` removes them on failure.

Returns `{ok, remote_path, bytes, channel, seconds, mbps, sha256, verified}` plus channel-specific fields (`compressed`, `downloaded_bytes`, `resumed`, `http_status`, `final_url` for HTTP; `encoding`, `key`, `encoded_bytes` for safe transfer; `exec` for execute).
```python
file_upload(local_path: str, remote_path: str, host: Optional[str] = None,
            max_mb: Optional[float] = None, force: bool = False,
            channel: str = "auto", compress: bool = True,
            safe_transfer: bool = False, encoding: str = "xor", key: str = "",
            decode: bool = True, cleanup_encoded: bool = True,
            execute: bool = False, args: str = "", cwd: str = "", wait: bool = True,
            cleanup_decoded: bool = False, elevated: bool = False,
            as_user: bool = False, session_id: Optional[int] = None,
            timeout: int = 900, resume: bool = True, http_bind: Optional[str] = None,
            http_port: Optional[int] = None, http_host: Optional[str] = None,
            allow_firewall: bool = False, cleanup_partial: bool = False)
```

#### `write_encoded` — mutating
Write encoded bytes to a box, then optionally atomically decode + verify + run. Designed for transferring test samples/PEs without Defender quarantining them between write and launch: `content` (UTF-8 text) or `content_base64` (raw binary) → `encoding` (`xor` default, `base64`, `gzip`, `gzip+xor`, `none`) with optional hex `key` → opaque blob uploaded to `encoded_path` (default `path + '.enc'` when decoding, else `path`) → with `decode=True` the box decodes to a temp file, checks the local SHA-256 (and `expected_sha256` if supplied), and atomically moves it to `path`; on mismatch the temp is removed and any existing `path` is untouched. `execute=True` runs `path` (`wait=True` captures stdout/stderr/rc; `wait=False` returns pid); `cleanup_decoded=True` removes the materialized file after a waited run; `cleanup_encoded` removes the blob. Returns `{ok, path, bytes, sha256, encoding, key, verified, decoded, ...}`.
```python
write_encoded(path: str, content: str = "", content_base64: str = "",
              host: Optional[str] = None, encoding: str = "xor", key: str = "",
              decode: bool = True, encoded_path: Optional[str] = None,
              expected_sha256: str = "", execute: bool = False, args: str = "",
              cwd: str = "", wait: bool = True, cleanup_decoded: bool = False,
              cleanup_encoded: bool = True, elevated: bool = False,
              as_user: bool = False, session_id: Optional[int] = None,
              timeout: int = 300)
```

#### `file_download` — mutating
Download a file from a box to the operator machine atomically (temp then rename) with resumable chunked transfer, SHA-256 verification, size guard and progress. Partial bytes live in `<local_path>.part` plus `.part.json` identity metadata (exclusive 0600 creation, `O_NOFOLLOW`, regular-file/inode checks before replace/hash); they resume across calls when `resume=True`, and a changed remote file or failed resumed hash restarts once from zero. `cleanup_partial=True` removes them on failure. `expected_sha256` mismatch fails with `{ok:false, bytes, sha256, expected_sha256}` without touching an existing destination; `overwrite=False` refuses to replace an existing local file. `max_mb` overrides the channel ceiling (default: 1 GB fast channel / 100 MB chunked WinRM) unless `force=True`. Returns `{ok, local_path, bytes, sha256, verified, resumed, resumed_from, attempts, channel, seconds, mbps}`.
```python
file_download(remote_path: str, local_path: str, host: Optional[str] = None,
              timeout: int = 300, expected_sha256: str = "",
              overwrite: bool = True, resume: bool = True,
              cleanup_partial: bool = False, max_mb: Optional[float] = None,
              force: bool = False, mcp_ctx: Context | None = None)
```

#### `file_delete` — destructive
Delete a file or directory on a box.
```python
file_delete(path: str, host: Optional[str] = None, recurse: bool = False)
```

#### `make_dir` — mutating
Create a directory (and parents) on a box.
```python
make_dir(path: str, host: Optional[str] = None)
```

#### `file_copy` — mutating
Copy a file or directory on a box (server-side, no round-trip through operator).
```python
file_copy(source: str, dest: str, host: Optional[str] = None, recurse: bool = True)
```

#### `file_move` — mutating
Move or rename a file/directory on a box.
```python
file_move(source: str, dest: str, host: Optional[str] = None)
```

#### `file_hash` — read-only
Compute a file hash on a box. `algorithm`: SHA256|SHA1|MD5|SHA384|SHA512.
```python
file_hash(path: str, host: Optional[str] = None, algorithm: str = "SHA256")
```

#### `zip_path` — mutating
Compress a file/folder into a `.zip` on a box.
```python
zip_path(source: str, dest_zip: str, host: Optional[str] = None)
```

#### `unzip_path` — mutating
Extract a `.zip` archive on a box.
```python
unzip_path(source_zip: str, dest_dir: str, host: Optional[str] = None)
```

#### `get_acl` — read-only
Read the owner and access rules (ACL) of a file/folder/registry path.
```python
get_acl(path: str, host: Optional[str] = None)
```

#### `grant_acl` — mutating
Grant a principal rights on a path via `icacls`. `rights`: F|M|RX|R|W or a word like FullControl. Runs elevated.
```python
grant_acl(path: str, principal: str, rights: str = "FullControl",
          host: Optional[str] = None, recurse: bool = False)
```

#### `take_own` — mutating
Take ownership of a file/folder via `takeown` (needed before changing a locked ACL). Runs elevated.
```python
take_own(path: str, host: Optional[str] = None, recurse: bool = False)
```

#### `download_file` — mutating
Download a URL directly onto a box (server-side) and save it to `dest`. Runs in a detached SYSTEM task polled with short calls so slow/large transfers survive WinRM session drops. TLS 1.2/1.3, follows redirects (`max_redirects`), resumes a partial `.part` when `resume=True`, optionally verifies `expected_sha256`/`expected_size` before atomically moving into place, and supports custom `headers`. Returns `{path, bytes, sha256, verified, resumed, final_url, seconds, mbps}`.
```python
download_file(url: str, dest: str, host: Optional[str] = None, timeout: int = 600,
              expected_sha256: str = "", expected_size: int = 0, resume: bool = True,
              headers: Optional[dict] = None, max_redirects: int = 8)
```

#### `fetch_url_to_file` — mutating
Alias of `download_file(url, path)` with the same verification/resume/redirect behavior.
```python
fetch_url_to_file(url: str, path: str, host: Optional[str] = None, timeout: int = 600,
                  expected_sha256: str = "", expected_size: int = 0,
                  resume: bool = True, headers: Optional[dict] = None,
                  max_redirects: int = 8)
```

#### `tail_file` — read-only
Return the last N lines of a text file on a box (snapshot). `max_bytes` caps the returned text (keeping the most recent bytes) so a noisy detached-job log can't blow up the token budget. Returns `{path, lines, truncated}`.
```python
tail_file(path: str, host: Optional[str] = None, lines: int = 50,
          max_bytes: int = 20000)
```

#### `edit_file` — mutating
Find/replace inside a text file on a box (literal by default, or `regex`). Returns the replacement count; `count_only` previews without writing.
```python
edit_file(path: str, find: str, replace: str, host: Optional[str] = None, regex: bool = False, count_only: bool = False)
```

#### `sync_folder` — mutating
Mirror a LOCAL operator folder to a box efficiently (scan → zip → upload → expand). `mirror=True` wipes the destination first. The folder is **scanned before anything moves**, so a sync is never blind:

* **`exclude`** — glob patterns to leave out. A pattern with no `/` matches the basename at any depth (`node_modules`, `*.bin`, `.git`); one with `/` matches the path relative to the sync root (`presets/**`, `build/out/*.bin`); a trailing `/` restricts it to directories. Matching a directory prunes the whole subtree, so a good exclude list also makes the scan itself fast.
* **size guard** — if what remains exceeds the ceiling the call is refused *before zipping* and returns the measured size plus `largest_entries` / `largest_files`, so you can see what to exclude. Default ceiling: 1 GB over a fast SMB/SFTP channel, 25 MB over chunked WinRM. Set `max_mb` (`max_mb=0` disables) or pass `force=True`.
* **`dry_run=True`** — return that manifest (file count, MB, largest entries, what the excludes dropped, `estimated_seconds`) and transfer nothing.

`verify=True` checks the uploaded archive's SHA-256 on the box before expanding; `safe_transfer=True` uploads an encoded archive and decodes it atomically on the box before expansion (same `encoding`/`key` options as `file_upload`/`write_encoded`), for sample folders Defender would otherwise quarantine. `delta=True` compares a remote size/mtime manifest (and hashes same-size files) so only changed/new files are uploaded, skips the transfer entirely when nothing changed, and in `mirror=True` mode deletes stale remote files instead of wiping and re-uploading everything.

On success returns the destination and file count plus `bytes_local`, `bytes_zip`, `compression`, `channel`, `upload_mbps`, `sha256`, `safe_transfer`, `verified`, a `delta` block (`enabled`, `unchanged`, `changed`, `deleted`, `scanned`, `remote_files`) and a per-phase `seconds` breakdown (`zip` / `upload` / `expand`). Progress notifications are emitted for each phase (scan → zip → upload → expand) for clients that display them.
```python
sync_folder(local_path: str, remote_path: str, host: Optional[str] = None, mirror: bool = False,
            exclude: Optional[list[str]] = None, max_mb: Optional[float] = None,
            force: bool = False, dry_run: bool = False, timeout: int = 900,
            safe_transfer: bool = False, encoding: str = "xor", key: str = "",
            verify: bool = True, delta: bool = False)
```
```python
# measure first, then sync what matters
sync_folder(r"C:\proj", r"C:\app", dry_run=True)
sync_folder(r"C:\proj", r"C:\app", exclude=["node_modules", ".git", "*.bin", "presets/**"])
```

#### `transfer_between_hosts` — mutating
Copy a file from one registered box to another, straight through the controller.
```python
transfer_between_hosts(src_host: str, src_path: str, dst_host: str, dst_path: str)
```

---

## Admin

Registry, services, processes, scheduled tasks, users/groups, firewall, clipboard, and event-log write/clear.

#### `reg_read` — read-only
Read a registry key (all values) or a single value. `path` like `HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion`.
```python
reg_read(path: str, name: Optional[str] = None, host: Optional[str] = None)
```

#### `reg_write` — mutating
Write a registry value. `type`: String|DWord|QWord|Binary|ExpandString|MultiString. Creates the key if missing.
```python
reg_write(path: str, name: str, value: str, host: Optional[str] = None, type: str = "String")
```

#### `reg_delete` — destructive
Delete a registry value (if `name` given) or an entire key.
```python
reg_delete(path: str, name: Optional[str] = None, host: Optional[str] = None)
```

#### `list_services` — read-only
List Windows services (name, display name, status, start mode).
```python
list_services(host: Optional[str] = None, filter: Optional[str] = None)
```

#### `service_info` — read-only
Everything about one service, including the NSSM registry `Parameters`: `AppDirectory`, `AppParameters`, `AppEnvironment`, `AppThrottle`, plus `ImagePath`, `ObjectName`, dependencies and PID — the fields `Get-Service`/`Win32_Service` do not expose.
```python
service_info(name: str, host: Optional[str] = None)
```

#### `service_control` — mutating
Control a service. `action`: start | stop | restart | enable | disable | manual | auto.
```python
service_control(name: str, action: str, host: Optional[str] = None)
```

#### `list_processes` — read-only
List running processes with pid, memory, and CPU seconds.
```python
list_processes(host: Optional[str] = None, name: Optional[str] = None, top: int = 100)
```

#### `process_details` — read-only
Detailed process view: parent, full command line, executable, owner, session, start time, threads/handles. `cwd`/`environment` are `null` (Win32_Process does not expose them); for a service use `service_info`.
```python
process_details(pid: Optional[int] = None, name: Optional[str] = None,
                host: Optional[str] = None, top: int = 10)
```

#### `kill_process` — destructive
Kill a process by pid or by name (all matching).
```python
kill_process(pid: Optional[int] = None, name: Optional[str] = None, host: Optional[str] = None)
```

#### `start_process` — mutating
Launch a program/command on a box. `elevated=True` for full token, `as_user=True` to launch in the interactive RDP desktop session; `session_id` picks a session on a multi-session host.
```python
start_process(command: str, host: Optional[str] = None, elevated: bool = False,
              as_user: bool = False, wait: bool = False, detach: bool = False,
              session_id: Optional[int] = None)
```

#### `list_tasks` — read-only
List scheduled tasks (name, path, state). `detailed=True` also fetches last-run time/result (slower, N+1 CIM calls).
```python
list_tasks(host: Optional[str] = None, folder: str = "\\", detailed: bool = False,
           top: int = 500)
```

#### `task_create` — mutating
Create a scheduled task. `schedule`: ONCE|DAILY|HOURLY|ONLOGON|ONSTART. `run_as` SYSTEM needs no password; `highest=True` runs with a full token.
```python
task_create(name: str, command: str, host: Optional[str] = None, schedule: str = "ONCE",
            start_time: str = "23:59", run_as: str = "SYSTEM", highest: bool = True)
```

#### `task_delete` — destructive
Delete a scheduled task by name.
```python
task_delete(name: str, host: Optional[str] = None)
```

#### `task_run` — mutating
Run a scheduled task now.
```python
task_run(name: str, host: Optional[str] = None)
```

#### `list_users` — read-only
List local user accounts (enabled state, last logon, admin membership).
```python
list_users(host: Optional[str] = None)
```

#### `user_create` — mutating
Create a local user; optionally add to Administrators and Remote Desktop Users. (The password is briefly placed on the target command line and scrubbed from debug logs.)
```python
user_create(username: str, password: str, host: Optional[str] = None,
            administrator: bool = False, rdp: bool = True, never_expires: bool = True)
```

#### `user_delete` — destructive
Delete a local user account.
```python
user_delete(username: str, host: Optional[str] = None)
```

#### `group_add_member` — mutating
Add a user to a local group (e.g. 'Administrators', 'Remote Desktop Users').
```python
group_add_member(group: str, member: str, host: Optional[str] = None)
```

#### `firewall_rules` — read-only
List firewall rules for a direction.
```python
firewall_rules(host: Optional[str] = None, direction: str = "Inbound",
               enabled_only: bool = True, top: int = 200)
```

#### `firewall_add` — mutating
Open (or block) a port in Windows Firewall.
```python
firewall_add(name: str, port: int, host: Optional[str] = None, protocol: str = "TCP",
             direction: str = "Inbound", action: str = "Allow")
```

#### `firewall_delete` — destructive
Delete firewall rule(s) by display name.
```python
firewall_delete(name: str, host: Optional[str] = None)
```

#### `service_create` — mutating
Create a Windows service. `start`: auto|demand|disabled. Optionally run under a specific account. Runs elevated.
```python
service_create(name: str, bin_path: str, host: Optional[str] = None,
               display_name: Optional[str] = None, start: str = "auto",
               run_as: Optional[str] = None, password: Optional[str] = None)
```

#### `service_delete` — destructive
Delete a Windows service (via `sc.exe delete`). Runs elevated.
```python
service_delete(name: str, host: Optional[str] = None)
```

#### `clipboard_get` — mutating
Read the clipboard text of the interactive session on a box.
```python
clipboard_get(host: Optional[str] = None)
```

#### `clipboard_set` — mutating
Set the clipboard text of the interactive session on a box.
```python
clipboard_set(text: str, host: Optional[str] = None)
```

#### `write_event` — mutating
Write an entry to a Windows event log (creates the source if needed). Runs elevated.
```python
write_event(message: str, host: Optional[str] = None, log: str = "Application",
            source: str = "winrdp-mcp", event_id: int = 1000, level: str = "Information")
```

#### `clear_event_log` — destructive
Clear a Windows event log. Runs elevated.
```python
clear_event_log(log: str, host: Optional[str] = None)
```

---

## RDP

First-class Remote Desktop control: enable/disable, NLA, port, sessions, `tscon` handoff, `.rdp` generation, `mstsc` launch, and concurrent-session enablement.

#### `rdp_status` — read-only
Report RDP configuration: enabled, NLA, port, max connections, firewall.
```python
rdp_status(host: Optional[str] = None)
```

#### `rdp_enable` — mutating
Enable RDP: allow connections, open the firewall group, set NLA. Idempotent.
```python
rdp_enable(host: Optional[str] = None, nla: bool = True)
```

#### `rdp_disable` — destructive
Disable incoming RDP connections.
```python
rdp_disable(host: Optional[str] = None)
```

#### `rdp_set_port` — destructive
Change the RDP listening port and (optionally) open it in the firewall. Takes effect after a reboot or TermService restart.
```python
rdp_set_port(port: int, host: Optional[str] = None, open_firewall: bool = True)
```

#### `rdp_sessions` — read-only
List RDP/console sessions (id, user, state) via `qwinsta`.
```python
rdp_sessions(host: Optional[str] = None)
```

#### `rdp_disconnect_session` — mutating
Disconnect an RDP session by id (keeps it running).
```python
rdp_disconnect_session(session_id: int, host: Optional[str] = None)
```

#### `rdp_logoff_session` — destructive
Log off an RDP session by id (ends it).
```python
rdp_logoff_session(session_id: int, host: Optional[str] = None)
```

#### `rdp_connect_to_console` — destructive
Redirect a session to the console with `tscon` (session steal/handoff). Requires SYSTEM; runs elevated.
```python
rdp_connect_to_console(session_id: int, host: Optional[str] = None, target: str = "console")
```

#### `rdp_connection_file` — mutating
Generate a ready-to-use `.rdp` file on the operator machine for a registered box. If `store_credentials` and the operator is Windows, the password is stored via `cmdkey` (never returned to the model).
```python
rdp_connection_file(host: Optional[str] = None, save_path: Optional[str] = None,
                    fullscreen: bool = True, multimon: bool = False,
                    store_credentials: bool = True)
```

#### `rdp_open` — mutating
Launch `mstsc` from the operator machine to a registered box, pre-storing the password with `cmdkey` so it connects without prompting. Operator must be Windows.
```python
rdp_open(host: Optional[str] = None)
```

#### `install_rdp_wrapper` — destructive
Install RDP Wrapper to allow concurrent RDP sessions on client SKUs (Win10/11). Provide `url` to a RDPWrap installer zip; without a url, flips the supported policy and returns guidance.
```python
install_rdp_wrapper(host: Optional[str] = None, url: Optional[str] = None, timeout: int = 600)
```

#### `rdp_allow_multiple_sessions` — mutating
Toggle the per-user single-session restriction (`fSingleSessionPerUser`) so several users can RDP at once.
```python
rdp_allow_multiple_sessions(host: Optional[str] = None, enable: bool = True)
```

---

## Software

Package management via winget / Chocolatey / direct MSI-EXE installers, plus uninstall and package-manager bootstrap. Installs run detached (scheduled task + poll) so a mid-install disconnect doesn't fail them.

#### `install_software` — mutating
Install a program on a box. Provide `name` (a winget id or choco package) or `url` to a `.msi`/`.exe` installer. `manager='auto'` prefers winget then choco.
```python
install_software(name: Optional[str] = None, url: Optional[str] = None,
                 host: Optional[str] = None, manager: str = "auto",
                 silent_args: str = "/S", timeout: int = 1200)
```

#### `uninstall_software` — destructive
Uninstall a program by display name or package id. Tries winget, then choco, then the registry uninstall string (silent). Runs elevated.
```python
uninstall_software(name: str, host: Optional[str] = None, timeout: int = 600)
```

#### `list_installed_software` — read-only
List installed programs (from the uninstall registry, 32/64-bit + per-user).
```python
list_installed_software(host: Optional[str] = None, filter: Optional[str] = None)
```

#### `ensure_package_manager` — mutating
Install a package manager on a box. `manager`: 'choco' (Chocolatey) or 'winget' (App Installer). Runs elevated.
```python
ensure_package_manager(host: Optional[str] = None, manager: str = "choco", timeout: int = 600)
```

---

## Network

Adapter/DNS info, ping, port checks, connection listing, `netsh` port-proxy (tunneling), and DNS configuration. Ping/port-check run *from the box*.

#### `net_info` — read-only
Network configuration of a box: adapters, IPv4, gateway, DNS servers, MAC.
```python
net_info(host: Optional[str] = None)
```

#### `ping` — read-only
Ping a target from the box.
```python
ping(target: str, host: Optional[str] = None, count: int = 4)
```

#### `port_check` — read-only
Test whether a TCP port on `target` is reachable *from the box*.
```python
port_check(target: str, port: int, host: Optional[str] = None)
```

#### `net_connections` — read-only
List TCP connections on a box. `state`: Listen|Established|* (all).
```python
net_connections(host: Optional[str] = None, state: str = "Listen", top: int = 200)
```

#### `port_proxy_add` — mutating
Add a `netsh` portproxy on a box (v4→v4) — tunnel RDP/other services through a reachable box to one behind NAT. Runs elevated.
```python
port_proxy_add(listen_port: int, connect_host: str, connect_port: int,
               host: Optional[str] = None, listen_address: str = "0.0.0.0",
               open_firewall: bool = True)
```

#### `port_proxy_list` — read-only
List active `netsh` portproxy rules on a box.
```python
port_proxy_list(host: Optional[str] = None)
```

#### `port_proxy_delete` — destructive
Delete a `netsh` portproxy rule by listen port. Runs elevated.
```python
port_proxy_delete(listen_port: int, host: Optional[str] = None,
                  listen_address: str = "0.0.0.0")
```

#### `set_dns` — mutating
Set DNS servers on an interface (`servers` comma-separated, e.g. `1.1.1.1,8.8.8.8`). Runs elevated.
```python
set_dns(interface: str, servers: str, host: Optional[str] = None)
```

---

## Windows

Deeper management: arbitrary CIM/WMI queries, features/roles, Windows Update (COM API), Defender, environment variables, and startup entries.

#### `cim_query` — read-only
Run an arbitrary CIM/WMI query — the escape hatch for any WMI data. Provide a WQL `query` or a `class_name`. (Values are flattened to strings.)
```python
cim_query(query: Optional[str] = None, class_name: Optional[str] = None,
          namespace: str = "root/cimv2", host: Optional[str] = None, top: int = 100)
```

#### `windows_features` — mutating
Manage Windows features/roles. `action`: list | install | remove. Auto-detects Server (`Install-WindowsFeature`) vs client (`Enable/Disable` optional feature). Install/remove run elevated.
```python
windows_features(action: str = "list", name: Optional[str] = None,
                 host: Optional[str] = None, timeout: int = 900)
```

#### `windows_update` — mutating
Windows Update via the built-in COM API. `action`: check (list pending) | install (download+install all). Runs elevated.
```python
windows_update(action: str = "check", host: Optional[str] = None, timeout: int = 1800)
```

#### `hotfixes` — read-only
List installed hotfixes/updates (KB, description, install date).
```python
hotfixes(host: Optional[str] = None, top: int = 40)
```

#### `defender_status` — read-only
Microsoft Defender status: realtime protection, signature age, last scan.
```python
defender_status(host: Optional[str] = None)
```

#### `defender_realtime` — destructive
Enable or disable Defender realtime protection. Runs elevated. Disabling is destructive and requires explicit `confirm=True`; without it the call returns `{ok:false, needs_confirmation:true, realtime_enabled:null}` and makes no remote change. (Tamper Protection may block disabling.)
```python
defender_realtime(enable: bool, host: Optional[str] = None, confirm: bool = False)
```

#### `defender_snapshot` — read-only
Convenience security-lab snapshot: protection status (`RealTimeProtectionEnabled`, tamper, signatures, last scans), realtime-preference flags, exclusions (paths/extensions/processes/ips), active threats, recent quarantine detections, and recent Defender operational events (`since_hours`/`event_ids`). Runs elevated; compact structured dict.
```python
defender_snapshot(host: Optional[str] = None, include_events: bool = True,
                   event_count: int = 20, since_hours: int = 24,
                   event_ids: Optional[list[int]] = None)
```

#### `defender_wait_events` — read-only
Wait for matching Defender operational events: polls up to `timeout` seconds (`poll_interval` 0.2..60), deduplicates events, and supports case-insensitive substring filters `threat_name`/`path`/`process`. New events are collected from `since_time` (ISO-8601; pass an experiment's `window.start` to correlate) or from now; `include_existing=True` with no `since_time` looks back 24 h. Returns `{ok, found, timed_out, elapsed_s, polls, window, event_ids, filters, events, count}` with progress updates.
```python
defender_wait_events(timeout: int = 120, poll_interval: float = 2.0,
                      count: int = 200, event_ids: Optional[list[int]] = None,
                      since_time: str = "", include_existing: bool = False,
                      threat_name: str = "", path: str = "", process: str = "",
                      host: Optional[str] = None)
```

#### `defender_events` — read-only
Recent Windows Defender operational events in compact structured form. Defaults to classic detection/action/config IDs `1116`, `1117`, `5007`; each entry has `{time, event_id, name, threat_id, path, process, action, user, severity, old_value, new_value, error}`; `include_raw=True` adds full EventData. Filter with `since_hours`, `count` (1..1000), `event_ids`; `oldest_first=True` returns chronological order. Runs elevated.
```python
defender_events(count: int = 50, since_hours: int = 0,
                event_ids: Optional[list[int]] = None, host: Optional[str] = None,
                include_raw: bool = False, oldest_first: bool = False)
```

#### `defender_exclusion_add` — mutating
Add a Defender exclusion. Supply one of `path`, `extension`, `process`, or `ip`. Runs elevated.
```python
defender_exclusion_add(path: Optional[str] = None, host: Optional[str] = None,
                        extension: Optional[str] = None, process: Optional[str] = None,
                        ip: Optional[str] = None)
```

#### `defender_exclusions_set` — destructive
Set Defender exclusions in bulk. Pass lists for `paths`/`extensions`/`processes`/`ips`; only categories passed (not `None`) are touched. `replace=True` clears existing values of each supplied category before adding the new list (e.g. restore a baseline). Runs elevated.
```python
defender_exclusions_set(paths: Optional[list[str]] = None,
                        extensions: Optional[list[str]] = None,
                        processes: Optional[list[str]] = None,
                        ips: Optional[list[str]] = None, replace: bool = False,
                        host: Optional[str] = None)
```

#### `defender_exclusions` — read-only
List Defender exclusions: paths, extensions, processes and IP addresses.
```python
defender_exclusions(host: Optional[str] = None)
```

#### `defender_exclusion_remove` — destructive
Remove a Defender exclusion by `path`, `extension` or `process`. Runs elevated.
```python
defender_exclusion_remove(path: Optional[str] = None, extension: Optional[str] = None,
                          process: Optional[str] = None, host: Optional[str] = None)
```

#### `defender_quarantine` — read-only
List Defender detections and threats (quarantine history): threat name, resources, detection time, action status.
```python
defender_quarantine(host: Optional[str] = None)
```

#### `defender_quarantine_restore` — destructive
Restore quarantined items via `MpCmdRun -Restore -Name <threat>` or `-All`. Runs elevated.
```python
defender_quarantine_restore(threat_name: str = "", host: Optional[str] = None,
                            all_items: bool = False)
```

#### `defender_history_clear` — destructive
Clear Defender threat history / quarantine (`Remove-MpThreat`). Checks `IsTamperProtected` first and returns a clear error instead of an opaque cmdlet failure.
```python
defender_history_clear(host: Optional[str] = None)
```

#### `defender_scan` — mutating
Run a Defender scan. `scan_type`: QuickScan | FullScan. Runs elevated.
```python
defender_scan(host: Optional[str] = None, scan_type: str = "QuickScan", timeout: int = 1800)
```

#### `defender_scan_file` — destructive
Single-file Defender custom scan-and-wait (`MpCmdRun -Scan -ScanType 3 -File`), elevated and bounded by `timeout`. Returns scan rc/output (capped at 4000 chars unless `include_raw_output=True`), fresh detections since the scan started, Defender events in the exact scan window (`1115/1116/1117/1006/2001/5007`, matching the file path flagged separately), and `clean`/`threats_found` flags. By default remediation is allowed (Defender may quarantine/delete the file).
```python
defender_scan_file(path: str, host: Optional[str] = None, timeout: int = 600,
                    include_events: bool = True, include_raw_output: bool = False)
```

#### `env_get` — read-only
Read environment variables. `scope`: Machine | User | Process.
```python
env_get(host: Optional[str] = None, scope: str = "Machine")
```

#### `env_set` — mutating
Set an environment variable. `scope`: Machine | User. Machine scope runs elevated.
```python
env_set(name: str, value: str, host: Optional[str] = None, scope: str = "Machine")
```

#### `list_startup` — read-only
List autostart entries (Run keys, Startup folders, WMI startup commands).
```python
list_startup(host: Optional[str] = None)
```

---

## GUI (`gui.py`) — 17 tools

Native GUI automation of the interactive RDP desktop (keyboard, mouse, UI Automation) with
no on-box agent. Every tool runs inside the logged-on user's session via `as_user`, so it
requires an **active/connected** interactive session (a disconnected RDP session has no
composed desktop) and carries the usual scheduled-task latency. For multi-step sequences,
prefer a single `gui_script` (or `run_powershell(as_user=True)`) call.

#### `list_windows` — read-only
List the top-level windows on the interactive desktop (title, process, pid, handle).
```python
list_windows(host: Optional[str] = None)
```

#### `focus_window`
Bring a window to the foreground by (partial) title so keystrokes land in it.
```python
focus_window(title: str, host: Optional[str] = None)
```

#### `send_keys`
Send keystrokes to the active window using SendKeys syntax (e.g. `^s`, `%{F4}`, `{ENTER}`).
```python
send_keys(keys: str, host: Optional[str] = None, window: Optional[str] = None)
```

#### `type_text`
Type literal text (SendKeys metacharacters auto-escaped); optional `window` focuses first.
```python
type_text(text: str, host: Optional[str] = None, window: Optional[str] = None)
```

#### `mouse_move`
Move the cursor to screen coordinates.
```python
mouse_move(x: int, y: int, host: Optional[str] = None)
```

#### `mouse_click`
Click at screen coordinates. `button`: left | right | middle; `double` for double-click.
```python
mouse_click(x: int, y: int, host: Optional[str] = None, button: str = "left", double: bool = False)
```

#### `ui_find` — read-only
Find UI elements via UI Automation, filtered by (partial) `name` and/or `control_type`
(Button, Edit, MenuItem, …). Returns name, type, automation id, and rect (with center x/y).
```python
ui_find(name: Optional[str] = None, control_type: Optional[str] = None, host: Optional[str] = None, top: int = 60)
```

#### `ui_invoke`
Find a control by (partial) name and activate it (Invoke → Toggle → click center) — press a
button without pixel math.
```python
ui_invoke(name: str, host: Optional[str] = None)
```

#### `ui_set_text`
Set the text of an input control found by (partial) name (UIA ValuePattern).
```python
ui_set_text(name: str, text: str, host: Optional[str] = None)
```

#### `gui_script`
Run a PowerShell block in the interactive session with GUI helpers pre-loaded
(System.Windows.Forms/SendKeys, the `[WinRDPMouse]` class, UIAutomationClient/Types) — the
one-call way to do a multi-step GUI sequence without per-action latency.
```python
gui_script(script: str, host: Optional[str] = None, timeout: int = 180)
```

#### `mouse_drag`
Press at (x1,y1), drag to (x2,y2), release. `button`: left | right | middle.
```python
mouse_drag(x1: int, y1: int, x2: int, y2: int, host: Optional[str] = None, button: str = "left", steps: int = 20)
```

#### `wait_for_window` — read-only
Wait until a window whose title contains `title` appears (polls in-session in one call).
```python
wait_for_window(title: str, host: Optional[str] = None, timeout: int = 60, interval: int = 2)
```

#### `ocr_screen` — read-only
Read text off the live desktop via the built-in Windows OCR engine (Win10+). Returns full text plus per-word screen coordinates.
```python
ocr_screen(host: Optional[str] = None, session_id: Optional[int] = None)
```

#### `find_and_click`
OCR the desktop, find on-screen `text`, and click its center — vision-lite clicking for UIs UI Automation can't see. `occurrence` picks the Nth match.
```python
find_and_click(text: str, host: Optional[str] = None, button: str = "left",
               double: bool = False, occurrence: int = 1,
               session_id: Optional[int] = None)
```

#### `launch_as_user` — mutating
Launch a program/file in the interactive RDP user's desktop session (the right way to reproduce "double-click/Open" behavior). `mode`: `process` (Start-Process directly), `shell` (ShellExecute-like via Start-Process `-Verb`, `verb` default `open`), `explorer` (Explorer with path selected via `/select,`). `wait=True` waits up to `timeout` seconds and reports `exit_code`; otherwise returns the pid. `env` adds process environment variables; `session_id` selects a multi-session host session.
```python
launch_as_user(path: str, args: str = "", cwd: str = "",
               host: Optional[str] = None, mode: str = "process", verb: str = "open",
               wait: bool = False, timeout: int = 30, hidden: bool = False,
               session_id: Optional[int] = None,
               env: Optional[dict] = None)
```

#### `shell_execute` — mutating
Open a file/URL/program in the interactive session like Explorer (ShellExecute); delegates to `launch_as_user(mode="shell", ...)`. UAC prompts are not clickable — use `run_powershell(elevated=True)` for admin work.
```python
shell_execute(path: str, args: str = "", cwd: str = "",
              host: Optional[str] = None, verb: str = "open", wait: bool = False,
              timeout: int = 30, session_id: Optional[int] = None,
              env: Optional[dict] = None)
```

#### `record_screen` — read-only
Record the desktop for a few seconds and return it as an animated GIF (frames downscaled to `max_width`). Keep it short. Large base64 is avoided by default: a native image block is returned when available, otherwise the GIF is saved locally (owner-only) and its path/metadata returned; pass `return_base64=True` to explicitly request `{"gif_base64": ...}`.
```python
record_screen(host: Optional[str] = None, seconds: int = 5, fps: int = 4,
              max_width: int = 960, session_id: Optional[int] = None,
              return_base64: bool = False)
```

---

## Waiters (`waiters.py`) — 4 tools

Block until a box reaches a target state. Polled controller-side with short calls (each survives a transient disconnect via the transport self-heal), so any timeout is safe. All read-only.

#### `wait_for_port` — read-only
Wait until a TCP `port` on `target` is reachable *from the box*. `state`: open | closed.
```python
wait_for_port(target: str, port: int, host: Optional[str] = None, state: str = "open", timeout: int = 120, interval: int = 3)
```

#### `wait_for_service` — read-only
Wait until a service reaches a status (Running | Stopped | Paused).
```python
wait_for_service(name: str, host: Optional[str] = None, status: str = "Running", timeout: int = 120, interval: int = 3)
```

#### `wait_for_process` — read-only
Wait until a process is present (`present=True`) or gone (`present=False`).
```python
wait_for_process(name: str, host: Optional[str] = None, present: bool = True, timeout: int = 120, interval: int = 3)
```

#### `wait_for_file` — read-only
Wait until a file/directory exists (`exists=True`) or disappears (`exists=False`).
```python
wait_for_file(path: str, host: Optional[str] = None, exists: bool = True, timeout: int = 120, interval: int = 3)
```

---

## Scheduling (`scheduling.py`) — 6 tools

Run commands on a schedule, at startup, or as a resilient auto-restarting service — and check on / cancel a detached job.

#### `task_status` — read-only
Check on a detached job: is it still running, did it succeed, what did it print. The counterpart to `run_powershell(detach=True)` / `start_process(detach=True)` / `schedule_command` — pass back the `task` name they returned and get the live state plus the tail of its stdout/stderr logs in one call.

Returns `{task, status, running, pids, state, last_run, exit_code, stdout, stderr, stdout_log, stderr_log}`. `status` is one of `running` | `finished` | `not_yet_run` | `finished_unregistered` | `not_found`. `exit_code` is the exit code of the last completed run (null while running); Task Scheduler's own `0x413xx` pseudo-results surface as `task_result` instead of being mistaken for an exit code. `stdout`/`stderr` are `{bytes, tail[]}` or null.
```python
task_status(name: str, host: Optional[str] = None, lines: int = 20, max_bytes: int = 4000)
```

#### `task_stop` — destructive
Stop a running scheduled task and kill its process tree — the clean way to cancel a detached job. Also kills any child processes the task spawned, then (by default) unregisters the task.
```python
task_stop(name: str, host: Optional[str] = None, unregister: bool = True)
```

#### `schedule_command`
Create a recurring scheduled task. `schedule`: MINUTE | HOURLY | DAILY | WEEKLY | ONLOGON | ONSTART; `every` is the interval modifier for MINUTE/HOURLY. Runs `run_as` (SYSTEM needs no password).
```python
schedule_command(name: str, command: str, host: Optional[str] = None, schedule: str = "DAILY",
                 start_time: str = "09:00", every: Optional[int] = None, run_as: str = "SYSTEM", highest: bool = True)
```

#### `run_at_startup`
Register a command to run automatically at boot (ONSTART) or logon (ONLOGON).
```python
run_at_startup(name: str, command: str, host: Optional[str] = None, at: str = "boot", run_as: str = "SYSTEM", highest: bool = True)
```

#### `persist_as_service`
Install a command as a resilient auto-restarting Windows service via NSSM (downloaded on first use). Runs elevated.
```python
persist_as_service(name: str, command: str, host: Optional[str] = None, display_name: Optional[str] = None,
                   autostart: bool = True, start_now: bool = True, timeout: int = 300)
```

#### `unpersist_service` — destructive
Stop and remove a service previously created with `persist_as_service`.
```python
unpersist_service(name: str, host: Optional[str] = None)
```

---

## Tunnel (`tunnel.py`) — 3 tools

Reach a service bound to a box's `127.0.0.1` from the operator machine over an SSH local tunnel. Processes launched over a WinRM network logon can't see the interactive user's loopback, so this is how you test "the box's localhost HTTP". Requires OpenSSH on the box (provisioning installs it when SMB isn't available).

#### `port_forward`
Open an SSH local tunnel: operator `127.0.0.1:<local_port>` → box's `<remote_host>:<remote_port>`. `local_port=0` picks a free port. Returns the `local_url`.
```python
port_forward(remote_port: int, host: Optional[str] = None, local_port: int = 0,
             remote_host: str = "127.0.0.1")
```

#### `port_forward_list` — read-only
List active SSH tunnels opened with `port_forward`.
```python
port_forward_list()
```

#### `port_forward_stop`
Close an SSH tunnel by its local port.
```python
port_forward_stop(local_port: int)
```

---

## Ops (`ops.py`) — 6 tools

High-level convenience reads/actions that compose what would otherwise be several manual calls: one-call health, a comfortable server baseline, quick security reads, and the local audit-log tail.

#### `health_report` — read-only
One-call box health: OS/uptime, CPU/RAM, per-disk free, top processes, stopped auto-start services, recent System/Application errors, pending Windows Updates, and Defender status.
```python
health_report(host: Optional[str] = None)
```

#### `apply_baseline`
Apply a pleasant server baseline — high-performance power plan, no sleep/hibernate, long-path support, hide Server Manager at logon, optional timezone. Runs elevated.
```python
apply_baseline(host: Optional[str] = None, timezone: Optional[str] = None,
               high_performance: bool = True, disable_sleep: bool = True,
               long_paths: bool = True, hide_server_manager: bool = True)
```

#### `whoami_priv` — read-only
Current session's user, groups, integrity level, and token privileges — the quick "what can this session actually do" check.
```python
whoami_priv(host: Optional[str] = None)
```

#### `failed_logons` — read-only
Recent failed logon attempts (Security event 4625) — account, source IP, logon type.
```python
failed_logons(host: Optional[str] = None, count: int = 25)
```

#### `list_open_ports` — read-only
Listening TCP ports with the owning process — the box's exposed attack surface.
```python
list_open_ports(host: Optional[str] = None, top: int = 100)
```

#### `audit_log_tail` — read-only
Tail/search the local append-only MCP action audit log (`audit.log`, JSONL, recursively redacted args + result summary, rotated). Filters: exact `tool`, host `alias`, `query` substring; `limit` 1..1000. Returns `{path, enabled, count, entries}` oldest→newest.
```python
audit_log_tail(limit: int = 50, tool: str = "", host: Optional[str] = None,
               query: str = "")
```

---

## Behavior Monitoring (`monitor.py`) — 2 tools

One-call on-box behavior watch using CIM only (no netstat/cmd helper pollution). Captures the process tree with command lines/executable/lifetimes/exit code, TCP connections owned by tracked pids, UDP endpoints optionally, and file changes under watch paths.

```
processes:   [{pid, ppid, command_line, executable, created, first_seen,
               last_seen, exited_at, alive, lifetime_s}]
connections: [{pid, protocol, local_address, local_port, remote_address,
               remote_port, state}]
files:       {watched_roots, new, modified, removed, truncated, max_files}
truncation:  processes_truncated, connections_truncated (booleans)
```
Default `watch_paths`: `%ProgramData%`, `%TEMP%`, `%APPDATA%`, `%USERPROFILE%\Desktop` (override with `WINRDP_MONITOR_WATCH_PATHS`). Process and connection lists default to 500 items each (`WINRDP_MONITOR_MAX_PROCESSES` / `WINRDP_MONITOR_MAX_CONNECTIONS`); pass `max_processes=0` / `max_connections=0` for unlimited, or a positive cap per call. Truncation is reported explicitly via `processes_truncated` / `connections_truncated`.

#### `run_and_monitor` — mutating
Launch a command (`mode`: `process` direct Start-Process, `shell` Explorer-like, `cmd` via cmd.exe /c) and poll on-box for `duration` seconds (`interval` poll step; `stop_when_exit=True` ends after the root and tracked children exit, with `exit_grace`; `kill_on_end=True` kills the tracked tree). `include_udp`/`include_modified`/`include_removed` broaden capture; `max_depth`/`max_files` cap file scanning and `max_processes`/`max_connections` cap the returned process tree/endpoints (None = env defaults of 500; 0 = unlimited). `elevated=True` runs launcher+monitor as SYSTEM via Scheduled Task, `as_user=True` in the interactive desktop session. `timeout=0` auto-sizes to `duration + 120`; watches longer than ~150 s over plain WinRM automatically run through a scheduled task.
```python
run_and_monitor(command: str, args: str = "", host: Optional[str] = None,
                cwd: str = "", mode: str = "process", duration: int = 30,
                interval: float = 0.5, watch_paths: Optional[list[str]] = None,
                max_depth: int = 3, max_files: int = 5000,
                max_processes: Optional[int] = None,
                max_connections: Optional[int] = None,
                include_network: bool = True, include_udp: bool = False,
                include_modified: bool = False, include_removed: bool = False,
                stop_when_exit: bool = True, exit_grace: float = 1.0,
                kill_on_end: bool = False, elevated: bool = False,
                as_user: bool = False, session_id: Optional[int] = None,
                timeout: int = 0)
```

#### `monitor_process` — mutating
Observe an existing process for `duration` seconds; select by `pid` or image `name` (all matches become roots). Same CIM poller/capture as `run_and_monitor`, including `watch_paths`, `max_processes`/`max_connections` caps, and optional `kill_on_end=True`. `session_id` supported.
```python
monitor_process(pid: Optional[int] = None, name: Optional[str] = None,
                host: Optional[str] = None, duration: int = 10, interval: float = 0.5,
                watch_paths: Optional[list[str]] = None, max_depth: int = 3,
                max_files: int = 5000, max_processes: Optional[int] = None,
                max_connections: Optional[int] = None, include_network: bool = True,
                include_udp: bool = False, include_modified: bool = False,
                include_removed: bool = False, stop_when_exit: bool = True,
                exit_grace: float = 1.0, kill_on_end: bool = False,
                session_id: Optional[int] = None, timeout: int = 0)
```

---

## Baselines (`baseline.py`) — 4 tools

Snapshot/diff/restore a box's state on the controller under `baselines/` inside the data directory (`WINRDP_HOME`), keyed per host alias. Components: `defender_exclusions`, `tasks`, `processes`, `files`, `services`, `users`, `firewall`, `startup` (restorable: `defender_exclusions`, `files`, `tasks`). The `files` component requires explicit `paths` (or `WINRDP_BASELINE_PATHS`); `backup_files=True` downloads small files locally (bounded by `backup_max_files`, `backup_max_mb`, `backup_total_mb`) so modified files can be restored.

#### `baseline_save` — mutating
Collect and save a baseline snapshot locally; returns `{ok, name, host, path, saved_at, components, counts, files_roots, files_truncated, backup_summary?}`. Default components: `defender_exclusions`, `tasks`, `processes`, `files` (or `WINRDP_BASELINE_COMPONENTS`).
```python
baseline_save(name: str = "default", host: Optional[str] = None,
              components: Optional[list[str]] = None, paths: Optional[list[str]] = None,
              recursive: bool = True, max_depth: int = 0, max_files: int = 20000,
              max_firewall: int = 5000, backup_files: bool = True,
              backup_max_files: int = 200, backup_max_mb: float = 25.0,
              backup_total_mb: float = 100.0)
```

#### `baseline_list` — read-only
List saved baseline snapshots for a host alias (`name`, `saved_at`, components).
```python
baseline_list(host: Optional[str] = None)
```

#### `baseline_diff` — read-only
Compare current box state against a saved snapshot; returns per-component added/removed/modified sections and summary counts. Processes match by name/exe/cmdline; services ignore volatile state/pid; files report size/mtime changes. Scan options default to those stored with the snapshot.
```python
baseline_diff(name: str = "default", host: Optional[str] = None,
              components: Optional[list[str]] = None, paths: Optional[list[str]] = None,
              recursive: Optional[bool] = None, max_depth: Optional[int] = None,
              max_files: Optional[int] = None, max_firewall: Optional[int] = None)
```

#### `baseline_restore` — destructive
Restore selected restorable components: `defender_exclusions` (add missing; `exact_exclusions=True` also removes added), `files` (delete added files under snapshot roots when `delete_added_files=True`, restore modified files from local backups when `restore_modified_files=True`, reporting `unrestored_modified`), `tasks` (unregister tasks added since snapshot; baseline tasks missing/modified are reported, not recreated). Other components are diff-only. `dry_run=True` returns the plan without changing anything; `max_changes` caps destructive actions per call.
```python
baseline_restore(name: str = "default", host: Optional[str] = None,
                 components: Optional[list[str]] = None, paths: Optional[list[str]] = None,
                 dry_run: bool = False, exact_exclusions: bool = True,
                 delete_added_files: bool = True, restore_modified_files: bool = True,
                 unregister_added_tasks: bool = True, max_changes: int = 500)
```

---

## Experiments & Scoped Cleanup (`experiment.py`) — 3 tools

One-call lab execution with an evidence report and scoped artifact revert. Run manifests are stored under `<WINRDP_HOME>/runs/`; cleanup refuses protected system paths and is idempotent.

#### `run_experiment` — destructive
Uploads `local_path` to `remote_path` with SHA-256 verification (or uses an existing `remote_path` when `local_path` is empty), launches `command`/`args` (default: `remote_path`) under monitoring, then reports:
`upload`, `command`, `process` (root PID/PIDs, exit code, alive/exited/timed_out, duration, process tree, truncation), `network` (`tcp_outbound` connections attributed to tracked PIDs), `defender` (events `1115/1116/1117/1006/2001` in the exact run window with `attribution={pids, remote_path_match}`, `attributed_count`, `tracked_pids`), `changes` (files/tasks/services/startup/registry Run keys), `files`, optional `screenshot`, `window` (`start`/`end` ISO timestamps) and `cleanup`. `cleanup=True` automatically removes attributed artifacts (uploaded file, temp dirs it created, tracked process tree) but does **not** delete before/after diff-derived tasks/Run keys/firewall rules/services (marked `unverified`; listed under `unverified_not_applied`) — review `cleanup_preview` and call `cleanup_apply(run_id=..., confirm=True)` to apply those explicitly. `cleanup=False` leaves everything and returns `run_id`. `elevated` and `as_user` are mutually exclusive; `session_id` only with `as_user`. `tag` groups runs. Screenshot capture failures are reported in `screenshot` without aborting the report/manifest/cleanup; a successful screenshot is saved to the private `<data dir>/outputs/` spill store (owner-only, capped/pruned, disabled by `WINRDP_SAVE_FULL_OUTPUT=0`).

```python
run_experiment(local_path: str = "", remote_path: str = "", command: str = "",
               args: str = "", host: Optional[str] = None, cwd: str = "",
               wait_timeout: int = 60, elevated: bool = False, as_user: bool = False,
               session_id: Optional[int] = None, cleanup: bool = True,
               watch_paths: Optional[list[str]] = None, poll_interval: float = 0.5,
               max_depth: int = 3, max_files: int = 5000,
               include_screenshot: bool = False, tag: str = "")
```

#### `cleanup_preview` — read-only
Preview artifacts an experiment created on a host (uploaded files, temp dirs, scheduled tasks, registry Run keys, firewall rules, services, processes). Select by `run_id` or by `tag`/`session`; `host` filters by alias. Never mutates the box; protected system paths are listed under `refused` instead of actions. Diff-derived entries (not attributable to the tracked process/upload) carry `unverified: true` and are counted in `unverified_total`; automatic `run_experiment(cleanup=True)` skips them.
```python
cleanup_preview(run_id: str = "", host: Optional[str] = None,
                tag: str = "", session: str = "")
```

#### `cleanup_apply` — destructive
Apply cleanup for one run (`run_id`) or every run matching `tag`/`session`. Requires explicit `confirm=True`; without it returns `{ok:false, needs_confirmation:true, preview}` and makes no changes. Stops recorded processes (matching PID+name), unregisters added tasks, removes added firewall rules/services/Run-key values (including `unverified` diff-derived ones after explicit confirmation), and deletes uploaded files/temp dirs. Protected system paths are refused. Idempotent: already-cleaned items report `changed=false`.
```python
cleanup_apply(run_id: str = "", host: Optional[str] = None,
              tag: str = "", session: str = "", confirm: bool = False)
```

---

## Fleet Matrix (`matrix.py`) — 1 tool

#### `run_matrix` — mutating
Run the same local file or inline PowerShell across hosts selected by `aliases` (CSV) or `tag` with bounded parallelism (`max_parallel` 1..64) and isolated per-host timeouts (`timeout` 1..3600). Provide exactly one of `local_path` (uploaded to a unique remote path with SHA-256 verification, then run with `command`/`args`; default command is the uploaded path) or `script` (inline PowerShell). Returns `{ok, matrix_id, targets, summary, results, diff}` where `results` is keyed by alias with `ok`/`status` (`passed|failed|timeout|error`)/`rc`/`stdout`/`stderr`/`duration_s`/`upload`/`cleanup`/truncation bytes; `summary` counts passed/failed/timed_out/errors and timing; `diff` groups rc/stdout/stderr between hosts. `cleanup=True` removes the uploaded file after each host and, when the path was auto-generated, the per-host parent directory; cleanup reports `removed_upload`/`removed_dir` from an actual post-delete check (plus `rc`/`error` if verification fails). `max_output` caps each stream (`0` = server default, `-1` = unlimited). `elevated`/`as_user` are mutually exclusive. Progress updates count completed hosts.
```python
run_matrix(aliases: str = "", tag: str = "", local_path: str = "",
           script: str = "", remote_path: str = "", args: str = "",
           command: str = "", timeout: int = 120, max_parallel: int = 8,
           elevated: bool = False, as_user: bool = False, cleanup: bool = True,
           max_output: int = 0)
```

---

## Persistent Sessions (`sessions.py`) — 4 tools

Keep shell state alive between calls: Windows hosts use a detached PowerShell runspace worker (survives WinRM reconnects, runs from a per-session private directory under the hardened `REMOTE_SECURE` root), POSIX SSH hosts use an interactive shell. `idle_timeout` is enforced for both backends (counted from command completion); an exited or idle-expired worker is detected, reported as `alive:false`/`status:"exited"`, and its task/staging directory is cleaned up. Sessions close cleanly on `session_close` and are also cleaned when the server `Context` closes.

#### `session_open` — mutating
Open a persistent session. State (cwd, variables, functions, modules, process env) persists across `session_run` calls. `idle_timeout` seconds idle before the worker exits, measured from command completion (0 = `WINRDP_SESSION_IDLE_TIMEOUT`, default 1800). **Remote Windows workers run as SYSTEM** via a detached Scheduled Task, not as the connected WinRM/SSH account (USERPROFILE/HKCU/file ownership differ); local transports run as the current user. Returns `session_id`, `host`, `shell`, `run_as`, `context_warning` (remote Windows), `cwd`, `created_at`, `idle_timeout`.
```python
session_open(host: Optional[str] = None, cwd: str = "",
             idle_timeout: int = 0)
```

#### `session_run` — mutating
Run PowerShell (or POSIX shell) code in an existing session. Returns `ok`, `status` (`ok|error|timeout|cancelled|exited`), `rc`, `stdout`, `stderr`, `truncated`, `cwd`, `env` (changed process env; secrets masked/redacted; POSIX sessions diff the shell environment before/after each command), `duration_s`. On timeout the worker stops the pipeline (`status=timeout`, `rc=124`) and the session stays usable; a POSIX shell that closes mid-command raises a distinct error instead of being reported as a timeout. `max_output` caps output (`0` = server default, `-1` = unlimited); known secrets are redacted.
```python
session_run(session_id: str, script: str, timeout: int = 120,
            max_output: int = 0)
```

#### `session_close` — destructive
Close a session: stops the worker process tree, unregisters its task and removes its remote session staging directory. Safe on an already-closed/unknown id.
```python
session_close(session_id: str)
```

#### `session_list` — read-only
List open sessions with `session_id`, `host`, `shell`, state/alive, `run_as` (`SYSTEM` for remote Windows workers, `current user` for local), `context_warning`, `cwd`, changed `env` (secrets masked), timestamps and `idle_timeout`.
```python
session_list()
```

---

## Batch meta-tool

#### `batch` — mutating
Run multiple winrdp-mcp tool calls sequentially in a single MCP request — useful for clients that otherwise spawn a fresh MCP client per call. `calls` is a list of `{"tool": "<name>", "args": {...}}` (aliases `"name"`/`"arguments"`). Optional `host` fills in `args.host` for any inner tool that accepts a host and did not set one. Results: `{"results": [{"index", "tool", "ok", "result"|"error"}], "count", "errors"}`. `continue_on_error=False` stops at the first exception or `ok=false`; `max_calls` defaults to 100 (1..500). Nested `batch` is rejected, and **destructive tools are always rejected inside `batch`** (call them directly so client `destructiveHint` gating and `WINRDP_CONFIRM_DESTRUCTIVE` elicitation apply).
```python
batch(calls: list[dict], continue_on_error: bool = True,
      host: Optional[str] = None, max_calls: int = 100)
```

---

## Prompts & resources

Beyond tools, the server exposes MCP **prompts** (user-invoked workflows) and **resources** (bounded read-only context). Prompts are defined in `winrdp_mcp/prompts.py`, resources in `winrdp_mcp/resources.py`.

### Prompts

| Name | Arguments | Purpose |
| --- | --- | --- |
| `provision_and_harden` | `host, username="Administrator", password="", alias=""` | Bring a new box under management and lock it down, step by step. |
| `diagnose_box` | `host=""` | Gather health evidence and give a prioritized root-cause summary. |
| `fix_connection` | `host=""` | Figure out why a box won't connect (proxy/VPN, auth scheme, firewall) via `diagnose_host` and get it working. |
| `security_audit` | `host=""` | Read-only posture review → risk-ranked findings with remediations. |
| `setup_dev_box` | `host="", runtimes="python,node,git"` | Install runtimes/tools and verify a working dev environment. |
| `open_service_locally` | `host, remote_port, note=""` | Reach a box's loopback service from your machine over an SSH tunnel. |

### Resources

| URI | Kind | Contents |
| --- | --- | --- |
| `winrdp://hosts` | static | The registered inventory (passwords redacted) and which host is active. |
| `winrdp://host/{alias}/info` | template | A compact live summary of one box (OS, build, CPU/RAM, disks, uptime). |
| `winrdp://audit/recent` | static | Recent entries from the local redacted MCP action audit log. |
