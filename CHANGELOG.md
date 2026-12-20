# Changelog

All notable changes to winrdp-mcp are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); this project uses semantic versioning.

## [0.3.0] — 2026-12-20

Efficiency and reliability release: proxy-aware transport and auto-fallback, persistent
shell sessions, one-call experiment/evidence reports with scoped cleanup, bounded fleet
matrix runs, hardened encoding and resumable transfers, a Defender security-lab bundle, a
redacted local audit log, and output spill/compaction. 182 tools (181 across 20 modules +
the `batch` meta-tool); profiles: `full` 182, `dynamic` 58, `admin` 147, `rdp` 115,
`core` 105.

### Fixed (final review pass)
- **Persistent sessions:** Windows worker idle timeout now counts from command completion
  (a command longer than `idle_timeout` no longer makes the worker exit immediately after its
  result); `session_open`/`session_list` now return `run_as` plus a `context_warning` stating
  remote Windows workers run as SYSTEM via the Scheduled Task, and docs say so prominently.
- **Diagnostics:** the direct WinRM/HTTP attempt now forces `proxy=None`/`trust_env=False` (so
  HTTP(S)_PROXY env vars cannot make a proxied success look direct), auto-probes a local
  SOCKS candidate when interception is detected even if the host proxy is unset, and only
  recommends `winrm_auth='auto'` for HTTPS hosts.
- **Dependencies:** `PySocks>=1.7.1` is now a declared dependency so `socks5h://`/`proxy="auto"`
  works on clean installs.
- **Compaction middleware:** oversized list-returning tool results now preserve FastMCP's
  wrapped `{"result": [...]}` structured-content shape instead of violating the tool's
  output schema.
- **Downloads:** SSH/SFTP and Local transports regain a one-shot fast read (no per-32-KiB
  SFTP session/file reopen) and chunked fallback fsyncs once per file; partial resume and
  secure placement are unchanged.
- **`run_experiment`:** screenshot capture errors are reported in `screenshot` without
  aborting report/manifest/cleanup; automatic `cleanup=True` no longer deletes before/after
  diff-derived tasks/Run keys/firewall rules/services (marked `unverified`, listed under
  `unverified_not_applied`, removed only by explicit reviewed `cleanup_apply(confirm=True)`).

### Fixed (minor polish pass)
- **Experiment screenshots:** `run_experiment(include_screenshot=True)` now stores PNGs through
  the private, capped, pruned `<data dir>/outputs/` spill store (owner-only, honoring
  `WINRDP_SAVE_FULL_OUTPUT=0`) instead of an unmanaged `experiments/<run_id>/screenshot.png`.
- **Remote Windows sessions:** `session_list`/`session_run` detect a worker that exited on
  idle timeout (`closed.json`), report it as `alive:false`/`status:"exited"` and clean up its
  task/staging directory; result/command files are deleted after each `session_run`.
- **POSIX SSH sessions:** `idle_timeout` is now enforced (expired sessions are closed and
  cleaned up), `duration_s` is measured, changed environment variables are returned, and a
  closed/exited shell raises a distinct transport error instead of looking like a timeout.
- **`run_matrix` cleanup:** verifies removal of the uploaded file and (only when
  auto-created) its per-host parent directory, reports `removed_upload`/`removed_dir` from
  the actual check, and includes `rc`/`error` when cleanup cannot be verified.
- **Defender lab:** `defender_snapshot`/`defender_scan_file` keep their primary results if
  the auxiliary event query raises (error reported under `events_error`/`events.error`);
  `defender_realtime` confirmation text no longer claims an environment variable auto-applies.
- **Error redaction:** exception text returned by new session, experiment, matrix, Defender
  and transfer error paths passes through `log.redact`, so registered secrets are scrubbed.
- **Packaging/docs:** `server.json` top-level version matches `0.3.0`; packaging metadata and
  docs agree on 182 tools and the packaged `session-worker.ps1` path.

### Added
- **Proxy-aware WinRM transport** (`proxy.py`, `Host.proxy`, `WINRDP_PROXY`): `""` keeps
  legacy pywinrm env handling, `auto` detects existing proxy env or common local SOCKS5
  ports, `direct` bypasses proxies, or pass an explicit URL (bare `host:port`/port becomes
  `socks5h://127.0.0.1:...`). `winrm_auth="auto"` tries NTLM then Basic fallback only over
  HTTPS (never Basic over plain HTTP); explicit `ntlm`/`basic` is respected. `transport_reset`
  rebuilds cached connections after route/proxy changes; `diagnose_host` probes direct and
  proxy-aware combinations and reports the working transport/auth/proxy. Proxy userinfo is
  encrypted at rest (`proxy_enc`) and masked in logs/redacted host views.
- **Persistent shell sessions** (`session_open`/`session_run`/`session_close`/`session_list`):
  Windows PowerShell state persists across calls via a detached worker (runspace loop on a
  per-session secure directory under `REMOTE_SECURE`, worker exits after idle timeout);
  POSIX SSH uses an interactive shell. Per-call timeouts stop the pipeline while keeping the
  session usable, output is capped, changed env is returned with secrets masked, and closing
  stops the worker tree/task and removes remote staging. Sessions are cleaned on `close`.
- **`run_experiment`**: one-call lab execution + evidence report. Uploads with SHA-256
  verification (or uses an existing remote path), runs under monitoring, and reports the
  process tree/PID/exit status, outbound TCP connections attributed to tracked PIDs, Defender
  events `1115/1116/1117/1006/2001` in the exact run window with PID/path attribution, file/
  task/service/startup/Run-key changes, optional screenshot, and a cleanup preview/apply.
  `cleanup=False` leaves artifacts and returns `run_id`; manifests live under `<data dir>/runs`.
- **`cleanup_preview` / `cleanup_apply`**: scoped artifact revert by `run_id` or
  `tag`/`session` (uploaded files, temp dirs, added tasks/Run keys/firewall rules/services,
  recorded processes). Preview is read-only; apply requires explicit `confirm=True`,
  refuses protected system paths, and is idempotent (`changed=false` for absent items).
- **`run_matrix`**: run one local file or inline PowerShell across aliases/tag with bounded
  parallelism (`max_parallel`) and isolated per-host timeouts. Per-host results keyed by
  alias (`passed`/`failed`/`timeout`/`error`, rc/stdout/stderr/duration/cleanup/upload),
  summary counts, simple diff groups for rc/stdout/stderr, progress, and optional upload
  cleanup.
- **Output encoding hardening** (`ps.py`, `transports.py`): console decoding understands
  cp866/cp1251/other code pages, BOM, strict UTF-8, scored fallback heuristics, stderr/CLIXML
  cleanup, lazy remote OEM code-page detection, and safe handling of binary/non-text output.
  `$OutputEncoding` is forced to UTF-8 in wrapped scripts.
- **Resilient transfers**: `file_upload` gains deterministic gzip resume (`mtime=0`) and
  `cleanup_partial`; `file_download` adds resumable chunked downloads (`<local_path>.part` +
  `.part.json` identity, secure O_NOFOLLOW/0600 partial/meta handling, inode checks before
  atomic replace), `resume`, `cleanup_partial`, `max_mb`/`force`, progress, throughput, and
  explicit verification failures (`DownloadVerificationError`). `sync_folder(delta=True)`
  compares remote size/mtime plus hashes same-size files, uploads only changed/new files,
  and deletes stale remote files in mirror+delta mode; `verify` reports SHA-256 status.
- **Defender/security lab bundle**: `defender_snapshot` (status/preferences/exclusions/
  detections/threats/recent events), `defender_wait_events` (polling with dedup, time window
  and threat/path/process filters), `defender_scan_file` (MpCmdRun single-file scan-and-wait
  with fresh detections and scan-window events), and `defender_realtime(confirm=True)`
  (disabling requires explicit confirmation and makes no call without it).
- **Local audit log** (`audit.py`): per-call JSONL (`audit.log`, rotated by
  `WINRDP_AUDIT_MAX_BYTES`/`WINRDP_AUDIT_BACKUPS`) with recursive secret redaction,
  truncated arguments and a compact result summary; `audit_log_tail` tool and
  `winrdp://audit/recent` resource.
- **Token/output efficiency** (`compact.py`): large command streams spill full output to an
  owner-only redacted file under `<data dir>/outputs/` and return a preview plus
  `stdout_full_path`/`stderr_full_path`; server middleware compacts oversized text results
  (`WINRDP_RESPONSE_MAX_CHARS`, default 60000) into a compact JSON envelope with
  `full_output_path` and preview; `screenshot`/`record_screen` avoid large base64 by default
  (native image block, else save locally and return the path) with `return_base64=True`
  opt-in.

### Security
- **Downloads**: partial/meta files use exclusive 0600 creation, `O_NOFOLLOW`, regular-file
  and inode/device checks, and atomic replace, preventing symlink/pre-existing-file attacks.
- **Sessions**: Windows session staging directories are created only under the hardened
  `REMOTE_SECURE` root (admin-only DACL, require_admin), with per-session DACLs and fresh
  creation; POSIX dirs/files use `umask 077`/`mktemp`-style private permissions; worker
  start directory is passed as a parameterized argument (no string interpolation).
- **Experiment/cleanup**: artifact names and task paths are validated, paths canonicalized,
  and protected system locations refused by cleanup.
- **Proxy credentials** encrypted at rest and redacted; Basic fallback never used over plain
  HTTP; `defender_scan_file`/`cleanup_apply`/`run_experiment`/`session_close` annotated
  destructive where appropriate; `session_open`/`session_run` excluded from `CLOSED_WORLD`.
- **Audit/spilled outputs** are key-aware redacted (including JSON payloads) before writing;
  saved outputs are owner-only, per-file capped, and the outputs directory is pruned by
  age/count/total bytes; `WINRDP_SAVE_FULL_OUTPUT=0` applies to text and binary spills alike.

### Tests
- New suites for encoding, session security, resilient transfers, Defender lab, output
  compaction, plus expanded proxy/experiment/matrix/audit/session/feature tests; PowerShell
  syntax parse check for new tool bodies.

## [0.2.1] — 2026-12-20

Security patch after 0.2.0.

### Fixed
- **`batch` authorization**: destructive tools (`DESTRUCTIVE` set) are now rejected inside
  `batch` with a per-call error; they must be called directly so client `destructiveHint`
  gating and server-side `WINRDP_CONFIRM_DESTRUCTIVE` elicitation always apply. `batch`
  still rejects itself as a nested call.
- **Secret upload fails closed**: the base `Transport.upload_sensitive` now raises
  `TransportError` instead of delegating to the command-line base64 chunk upload. SSH and
  Local explicitly implement the safe path; WinRM continues to stage secrets via WinRS
  environment-variable blocks with a static `-EncodedCommand`. Prevents a future transport
  from leaking secrets in remote process command lines.
- Regression tests cover batch destructive-tool rejection (with and without
  `WINRDP_CONFIRM_DESTRUCTIVE`) and the fail-closed base sensitive upload.

### Documentation
- Refreshed the 0.2.0 guides: architecture (new transfer/monitor/baseline/token-audit
  subsystems, output caps, middleware), production (profiles, audit/metrics, HTTP pull
  server, baselines), security (HTTP transfer bind, `safe_transfer` caveats, annotations),
  troubleshooting (proxy/NTLM, output limits, transfer channels), tool reference
  (`fix_connection`, `openWorldHint` semantics), and README configuration.
- `batch` docs now state that destructive inner calls are rejected rather than merely
  warning that they bypass confirmation.

## [0.2.0] — 2026-12-20

Large feature and hardening release after 0.1.11: fast/HTTP/safe file transfer, process and
network behavior monitoring, snapshot/diff/restore baselines, token auditing, detached Python
jobs, server-side output limits, and the AI security scan fixes. 169 tools (168 across 17
modules + the `batch` meta-tool).

### Added
- **Transfer channels** (`file_upload`): `channel` = `auto` | `smb` | `sftp` | `local` | `http` |
  `chunked`. `http` serves the file on a one-shot token-authenticated controller endpoint
  (Range resume, optional gzip, SHA-256/size verification, optional temporary firewall rule;
  binds the routed operator interface by default). Chunked WinRM uploads use gzip + resume and
  WinRS env-var chunks (~7.5x fewer round-trips). `safe_transfer=True` and `write_encoded`
  encode bytes (`xor`/`base64`/`gzip`/`gzip+xor`), upload an opaque blob, then atomically
  decode + verify SHA-256 (+ optional execute/cleanup).
- **Reliable downloads and folder sync**: `file_download` writes atomically and verifies
  SHA-256/overwrite; `download_file`/`fetch_url_to_file` run server-side with redirects,
  `.part` resume, custom headers, expected SHA-256/size; `sync_folder` adds archive
  verification and safe encoded upload; `file_write(binary=True)`.
- **Execution UX**: script runners accept `max_output`/`plain_text` and return
  `truncated`/`stdout_bytes`/`stderr_bytes`; `run_python`/`run_python_file` `detach=True`
  (Windows Scheduled Task or POSIX `nohup`) returns `job_id`; timeout errors explain detached
  recovery; `enable_ssh` returns diagnostics and next steps on failure; `launch_as_user`
  (process/shell/explorer) and `shell_execute`; `batch` meta-tool for sequential multi-call
  requests.
- **Behavior monitoring**: `run_and_monitor`/`monitor_process` poll CIM only
  (`Win32_Process`, `Get-NetTCPConnection`/`Get-NetUDPEndpoint`), returning the process tree
  with command lines/lifetimes, TCP/UDP endpoints, file changes, and optional kill tree.
  Caps: `max_processes`/`max_connections` (default 500) with `processes_truncated` /
  `connections_truncated`.
- **Baselines**: `baseline_save`/`baseline_list`/`baseline_diff`/`baseline_restore` for
  Defender exclusions, tasks, processes, files (with optional local backups), services,
  users, firewall, startup; restore supports dry-run, exact exclusions, file restore, and
  added-task cleanup.
- **Defender triage**: `defender_events` compact event parser (1116/1117/5007 etc.),
  `defender_exclusions_set` bulk set/replace, `defender_exclusion_add`
  path/extension/process/ip.
- **Token auditing**: `winrdp-mcp audit-tokens` measures definitions per tool/profile with
  baseline compare; opt-in `WINRDP_TOOL_METRICS=1` + `winrdp-mcp token-report` aggregates
  call counts, output token avg/p95/max, errors, duplicates (sizes/hashes only). Tool
  descriptions trimmed and annotation titles opt-in (`WINRDP_TOOL_TITLES=1`); `dynamic`
  profile starts at 48 tools (~8k schema tokens).

### Changed
- **Server-side output cap**: `WINRDP_DEFAULT_MAX_OUTPUT` defaults to 50,000 chars for
  `run_powershell`, `run_python`, `run_python_file`, `run_script`, `run_cmd`, `run_sh`, and
  waited file executions. `max_output=0` uses the server default, `-1` = unlimited, positive
  = explicit cap (previously 0 meant unlimited). `truncated`/`stdout_bytes`/`stderr_bytes`
  report clipping.
- HTTP pull bind defaults to the operator interface IP routed to the target (loopback for
  local targets) instead of `0.0.0.0`; explicit `http_bind`/`http_host` still override.
- `task_status` includes `job_id`; `run_elevated` retries cleanup once on a dropped link;
  `winrdp-mcp` now exposes 169 tools (56 read-only, 29 destructive, 84 mutating).
- `dynamic` profile core is hosts/provisioning/system/scripting/ops/waiters (48 start tools
  including discovery + batch); docs/catalog updated.

### Fixed
- **VDS smoke-test findings (Windows 10 / PowerShell 5.1)**: WinRS env-var chunked upload
  now writes base64 text to `.gz.b64` instead of decoded gzip bytes (was producing 0-byte
  remote files and elevated-wrapper timeouts); upload/decode snippets fail fast on errors via
  `$ErrorActionPreference='Stop'`; XOR C# helper avoids an `i % n` loop that triggered
  `BadImageFormatException` on some PS 5.1 hosts, fixing `xor`/`gzip+xor` decode and
  `safe_transfer`.
- Transfer/health/timeout diagnostics, `enable_ssh` failure guidance, and `launch_as_user`
  session behavior hardened.

### Security
- AI security scan findings #1–#16: loopback/token-guarded HTTP transport mode, no TLS
  downgrade or Basic-over-HTTP diagnostic fallback, Unicode smart-quote escaping, persisted
  SSH host keys and policy propagation, Administrators-owned hardened staging dirs, per-run
  user-session dir with env-passed auth key, fail-closed secret staging, WinRS env secret
  upload, NSSM hash pin, owner-only sync zip, pip spec validation, updated read-only
  annotations.
- HTTP transfer endpoint defaults to a routed interface instead of wildcard; upload/decode
  scripts fail loudly; output caps and monitor list limits prevent context flooding.

## [0.1.11] — 2026-11-07

Health checks that tell the truth, safe timeouts, full Defender/quarantine
management, service/process detail, and Linux/macOS over SSH.

### Added
- **Real health matrix** (`health.py`): identity (expected computer name), principal
  (High/System integrity + LocalAccountTokenFilterPolicy read back), a 64 KiB
  SHA-256 transfer (chunked is a warning, not success), the same one-shot Scheduled
  Task path as `run_powershell(elevated=True)`, session availability and platform.
  `test_host` returns `ok`/`failed_step`/`steps`/`capabilities`, flags an
  intercepting operator proxy with the dead-IP control (`ports_reliable`), and
  invalidates a failed cached transport.
- `expected_name` on `add_host` / `Host`; a mismatched computer name fails identity.
- `process_details` (parent, full command line, executable, owner, session, start
  time) and `service_info` (NSSM `AppDirectory`/`AppParameters`/`AppEnvironment`,
  `ImagePath`, dependencies).
- Defender: `defender_exclusions`, `defender_exclusion_remove`,
  `defender_quarantine` (detections + threats), `defender_quarantine_restore`
  (`MpCmdRun -Restore`), `defender_history_clear` with an explicit Tamper
  Protection check.
- `run_sh`, `run_script(interpreter=sh|bash)`, POSIX shebang detection, and
  POSIX health. `SSHTransport` detects a POSIX shell, so a Linux/macOS host no
  longer reports "No working transport"; `run_python`/`pip_install` use python3
  (with optional `sudo -n`).
- `session_id` on PowerShell/Python/script/process/GUI tools to pick a specific
  interactive session on a multi-session host.
- Per-call audit log (JSONL in the data dir; `WINRDP_AUDIT_LOG=0` disables).
- `cleanup_staged(dry_run=True)` returns the manifest it would remove.
- `run_powershell(max_output=N)` caps output server-side and reports `truncated`.

### Changed
- `add_host` warns when another alias already points at the same address;
  `list_hosts` exposes `duplicate_hosts`.
- `provision_host.success` now requires principal + hardening + transfer; a partial
  success no longer persists `resolved_transport` as a health claim. `HARDEN_PS`
  reads `LocalAccountTokenFilterPolicy` back and exits 1 on mismatch. The SFTP fast
  channel is verified by a real write, not just a connection.

### Fixed
- `run_ps` no longer retries a mutating script by default: a recoverable timeout
  used to re-run it (two hung `powershell.exe`). Reads opt in explicitly.
- `run_powershell` / `run_script(powershell)` apply `$ErrorActionPreference='Stop'`,
  so a non-terminating error fails with rc=1 instead of rc=0.
- Chunked uploads resume after a drop (digest-bound state + temp length), and
  `file_upload` verifies the remote SHA-256 before reporting success.

## [0.1.10] — 2026-10-23

Six fixes from an agent's field report: the long-running file tools were opaque and
unstoppable, and a detached job was a dead end once it was launched.

### Added
- **`sync_folder(exclude=[...])` — glob excludes.** There was no way to leave
  `node_modules/`, `*.bin` or `presets/` out of a sync. A pattern with no `/` matches the
  basename at any depth; one with `/` matches the path relative to the sync root
  (`presets/**`, `build/out/*.bin`); a trailing `/` restricts it to directories. Matching a
  directory **prunes the subtree**, so a good exclude list also makes the scan itself fast.
  Matching is case-insensitive and accepts `\` or `/`.
- **`sync_folder` size guard + `dry_run`.** `sync_folder` used to zip a folder blind: a
  100 MB+ tree was minutes of silence. It now SCANS FIRST, and if what remains is over the
  ceiling it refuses *before zipping*, returning the measured size with `largest_entries` /
  `largest_files` so you can see what to exclude. The ceiling defaults to 1 GB over a fast
  SMB/SFTP channel and 25 MB over the slow chunked-WinRM fallback; override with `max_mb`
  (`max_mb=0` disables) or `force=True`. `dry_run=True` returns the manifest and transfers
  nothing.
- **`file_upload` size guard.** Same preflight for a single file: over the chunked fallback
  anything above 25 MB is refused with the size and a time estimate instead of 50 MB of
  silence. `max_mb` / `force` as above; the hint points at `download_file` for big fetches.
- **`task_status(name)` — check on a detached job.** After `run_powershell(detach=True)`
  there was no way to reach the result. Pass back the `task` name and get the live state,
  whether its process tree is still alive, the last run's **exit code**, and the tail of
  both logs in one call. Task Scheduler's `0x413xx` pseudo-results surface as `task_result`
  rather than being mistaken for an exit code.
- **`kill_on_timeout=True` on `run_powershell` / `run_python` / `run_python_file` /
  `run_script` / `run_node`.** A timeout only abandoned the request — the remote process
  kept running and kept its locks. With this flag the process tree is killed. It works by
  staging the script at a unique marker path and launching it as a child
  `powershell -File`, so the marker identifies exactly that run's tree on the box (the
  WinRM-spawned parent's command line is base64 `-EncodedCommand` and cannot be matched);
  the kill runs on a fresh session, since the timed-out one still has its operation pending.

### Changed
- **An elevated/long op that times out is no longer orphaned.** `run_elevated` (behind
  `elevated=True`, `install_software`, `ensure_runtime`, …) used to unregister its scheduled
  task on timeout while the task kept running — leaving nothing to poll or stop. It now
  leaves the task and its logs in place and names them in the error, pointing at
  `task_status` / `task_stop`; `kill_on_timeout=True` stops and kills it instead.
- **`sync_folder` and `file_upload` report what they did.** `channel`
  (`smb`/`sftp`/`local`/`chunked`), elapsed seconds and throughput — plus, for
  `sync_folder`, `bytes_local` / `bytes_zip` / `compression` and a per-phase `seconds`
  breakdown (zip / upload / expand). A slow transfer is now explainable after the fact.
  Progress notifications now also cover the scan and zip phases, not just the upload.
- **`run_python` / `run_script` say where they run.** It was not obvious that they always
  execute on the remote box and that `host=None` means *the active host*, not "locally".
  The descriptions say so explicitly (and how to target the operator machine:
  `add_host("local", "localhost", transport="local")`), and the result now carries the
  `host` it ran on alongside the interpreter path.

### Fixed
- `sync_folder` no longer silently succeeds with an empty destination when every file was
  excluded — it returns an error with the manifest.

## [0.1.9] — 2026-10-14

### Fixed
- **Honest fast-transfer detection.** `provision_host` reported `fast-transfer=SMB` based on
  the (proxy-foolable) port scan, so behind an operator-side proxy/VPN that doesn't tunnel
  SMB/SSH it claimed a fast channel that `file_upload` then couldn't use (silently falling
  back to slow chunked base64 over WinRM). It now VERIFIES the channel with a real probe and
  reports `fast-transfer=SMB/SFTP (verified)` or `fast-transfer=chunked (SMB/SFTP not
  reachable — blocked by proxy/VPN)`, so you can see why an upload is slow. (For fast uploads
  behind such a proxy, route the box IPs DIRECT so SMB/SFTP work, or use `download_file` to
  fetch straight onto the box.)

## [0.1.8] — 2026-10-14

### Changed
- **FastMCP 4.x support** — relaxed the pin to `fastmcp>=2.11.0,<5` (was `<4`). The code now
  works on both the 3.x and 4.x lines; the test suite runs green on 3.4.x and 4.1.x.
- **Destructive-confirmation elicitation is version-robust.** `ctx.elicit` now passes an
  explicit `response_type=bool` (FastMCP 4 requires it). On MCP 2026-07-28 *stateless*
  connections (FastMCP 4's default) server-initiated elicitation is unavailable, so
  `WINRDP_CONFIRM_DESTRUCTIVE=1` safely falls back to the client's `destructiveHint` gating
  instead of erroring — the call proceeds rather than breaking.
- CI workflow actions bumped to the Node-24 majors (checkout v7, setup-python v7,
  upload-artifact v7, download-artifact v8).

## [0.1.7] — 2026-10-14

### Fixed
- **Server failed to start on Python 3.10 / 3.11** (regression in 0.1.6). The `ExecResult`
  typed return used `typing.TypedDict`, which pydantic (via FastMCP's output-schema build)
  rejects on Python < 3.12 (`PydanticUserError: use typing_extensions.TypedDict`). Switched
  to `typing_extensions.TypedDict` and added `typing_extensions` as an explicit dependency.
  0.1.6 is affected on 3.10/3.11; upgrade to 0.1.7 (or run on 3.12+).
- **Pinned `fastmcp<4`.** FastMCP 4.0 is a new major with breaking changes to the
  elicitation middleware and annotation fields; the server is tested against the 3.x line.

## [0.1.6] — 2026-10-14

MCP 2026-spec alignment (dynamic discovery, structured output, progress, elicitation),
provisioning reliability fixes, and file-transfer/ops improvements. **147 tools, 6 prompts,
3 resources.** No tool signatures removed.

### Fixed
- **`download_file` now survives slow/large downloads.** It ran the fetch in a single WinRM
  request, so a transfer taking longer than the operation timeout dropped the session
  mid-download (Connection closed). It now runs in a detached SYSTEM task polled with short
  calls (like installs), tries WebClient then falls back to Invoke-WebRequest, negotiates
  TLS 1.2/1.3, and returns `{path, bytes, sha256}` only once the file is complete.
- **`file_upload` reports progress and prefers the fast channel.** The slow chunked-over-WinRM
  path now emits byte-level progress notifications (a 7–8 MB upload no longer looks hung), and
  SMB/SFTP is used in one shot whenever 445/22 is reachable (set up by `provision_host`).
- **`tail_file` gained `max_bytes` (default 20000).** Caps the returned text to the most
  recent bytes on the box, so a detached job's log full of a progress bar or stray binary
  output can't blow up the token budget; returns a `truncated` flag.
- **Provisioning no longer drops the RDP session.** The enable-WinRM script switched the
  network profile Public→Private (`Set-NetConnectionProfile`), which forces Windows to
  re-apply its per-profile firewall rules — on a fresh cloud box that dropped the live RDP
  connection and blocked reconnects for a while. The switch was also redundant
  (`Enable-PSRemoting -Force -SkipNetworkProfileCheck` already handles a Public network). It
  is removed, and the script now keeps RDP explicitly enabled (`fDenyTSConnections=0` + the
  Remote Desktop firewall group) before and after touching the firewall. This fixes both
  `provision_host` over an existing channel and the paste-once `bootstrap_oneliner`.
- **`provision_host`'s failure guidance no longer trusts the raw port scan.** A transparent
  proxy / VPN on the operator side can make a TCP connect succeed for every port, so the
  port scan can read all-open even when nothing is actually reachable. The Rung-4 message now
  derives from what actually happened (real transport probe / cold-start outcomes) instead of
  `reachable_ports`, so it recommends the right next step regardless of a misleading scan.

### Added
- **`WINRDP_DEFAULT_WINRM_AUTH` + `provision_host(enable_basic=…)` + `fix_connection` prompt.**
  Three conveniences for operators behind an NTLM-breaking proxy: set
  `WINRDP_DEFAULT_WINRM_AUTH=basic` so every `add_host` defaults to Basic without passing it
  each time; `provision_host(enable_basic=True)` turns Basic on across the whole ladder (SSH
  rung, WMI cold-start, harden, and the bootstrap one-liner) and connects via Basic; and the
  new `fix_connection` prompt walks `diagnose_host` → the right fix.
- **`diagnose_host` — a connectivity doctor.** Where `test_host` only says "No working
  transport", `diagnose_host` explains *why* and *what to do*: it detects an intercepting
  proxy/VPN on the operator side (a TCP connect to a guaranteed-dead IP that "succeeds"),
  reports which auth schemes the WinRM listener advertises, actually tries each transport and
  classifies the real error (credentials-rejected vs timeout vs proxy-mangled NTLM), probes
  SSH, and returns a verdict plus concrete fixes (e.g. "re-register with winrm_auth='basic'",
  "enable Basic", "open 5985 at the provider firewall"). Encodes the whole manual debugging
  session this came out of into one call.
- **Quieter SSH probing.** paramiko logged a full stack trace to stderr on every failed SSH
  probe (a closed port, a proxy mangling the banner — normal during transport selection); it's
  now silenced to CRITICAL unless `WINRDP_DEBUG` is set.
- **Opt-in Basic auth for proxy/VPN operators (`enable_basic`).** When the operator machine
  is behind a proxy/VPN that breaks connection-oriented NTLM (a rotating proxy: the multi-leg
  NTLM/Negotiate handshake needs one persistent TCP connection it doesn't preserve, so WinRM
  auth fails even with a correct password), `enable_winrm(basic=True)` and
  `rdp_bootstrap(enable_basic=True)` turn on WinRM Basic auth + AllowUnencrypted on the box
  (AllowUnencrypted via the policy registry key, so it works on a Public network profile
  without the `winrm set` firewall error). Register the host with `winrm_auth="basic"` and the
  stateless Basic scheme survives the proxy. Off by default (security tradeoff: over HTTP the
  password travels near-cleartext — scope WinRM to your operator IP at the provider firewall).
- **`winrdp://toolsets` resource** exposing the tool profiles and the on-demand toolset
  catalog, so a client can see the structure (and how `enable_toolset` works) without a call.
- **Bounded list tools.** `file_list` (`limit`, default 1000), `list_services` and
  `list_installed_software` (`limit`, default 500) now cap their output on the box so a huge
  directory / service list / software inventory can't flood the context. (`firewall_rules`,
  `list_tasks`, `list_processes`, `net_connections`, `event_log`, etc. already had caps.)
- **`task_stop(name)` — cancel a detached job cleanly.** Stops a scheduled task and kills
  its process tree (the `task` returned by `run_powershell(detach=True)` / `start_process`),
  then unregisters it. Previously the only option was `kill_process` by name, which is
  imprecise. `run_powershell(detach=True)`'s note now points at `task_stop`.
- **Progress notifications (MCP 2026 progress) across every long-running tool** — so nothing
  ever looks hung. `provision_host` reports each ladder rung; the `wait_for_*` family and
  `reboot_and_wait` report each poll with elapsed/timeout; and start/finish (or per-phase)
  progress on `install_software`, `windows_update`, `download_file`, `file_upload`,
  `sync_folder` + `transfer_between_hosts` (byte-level during the transfer), `pip_install`,
  `ensure_runtime`, `ensure_package_manager`, `enable_ssh`, `deploy_ui_agent`,
  `persist_as_service`, `install_rdp_wrapper`, `windows_features`, and `defender_scan` (21
  tools total). Implemented via an injected FastMCP `Context` (`winrdp_mcp/progress.py`) that
  is hidden from the tool input schema and bridges the async `report_progress` call from the
  sync tool's worker thread; it is a no-op when the client sends no progress token, so nothing
  breaks.
- **Heartbeat during long single-operations** — so even a multi-minute install/scan never
  looks idle between "start" and "finish". The detached scheduled-task poll loop
  (`run_elevated`/`run_long`) now invokes a progress callback on every poll (~1.5s), emitting
  "…— Ns elapsed". Wired into `install_software`, `download_file`, `ensure_runtime` (Python),
  `windows_update`, `defender_scan`, `windows_features`, `ensure_package_manager`,
  `persist_as_service`, and `install_rdp_wrapper` (the last four now take the detached poll
  path via the new `run_long_json`, so the heartbeat works even on an already-elevated
  session).
- **`rdp_bootstrap` tool for RDP-only boxes.** When a fresh box exposes only RDP (3389) and
  no WinRM/SSH/SMB, there is no remote-exec channel, so one manual paste is unavoidable.
  `rdp_bootstrap` makes it near one-click: it copies the enable command to the operator's
  local clipboard and launches mstsc with the saved credentials (clipboard redirection on),
  so you paste once in an elevated PowerShell on the box, then re-run `provision_host`.
  `provision_host`'s failure message now distinguishes "only RDP reachable" (→ `rdp_bootstrap`)
  from "SMB+DCOM open but impacket not installed" (→ `pip install 'winrdp-mcp[bootstrap]'`).
- **`dynamic` tool profile — load-on-demand tool discovery.** Set `WINRDP_PROFILE=dynamic`
  to start with a lean ~41-tool core plus three meta-tools (`list_toolsets`,
  `enable_toolset`, `disable_toolset`). The model pulls in a group (`rdp`, `gui`, `network`,
  `files`, `admin`, …) only when a task needs it, keeping the up-front tool list small per
  the 2026 MCP guidance on context bloat. FastMCP emits `tools/list_changed` so clients
  re-fetch automatically. Nothing is removed from the product — every tool is still
  reachable.
- **Structured output (`outputSchema`) for command results.** The seven tools that return a
  server-constructed `{stdout, stderr, rc}` now advertise a precise JSON Schema via the
  `ExecResult` type (`run_cmd`, `run_elevated`, `service_delete`, `grant_acl`, `take_own`,
  `gui_script`, `rdp_connect_to_console`). Live-data tools (`system_info`, `performance`,
  `rdp_status`, `ping`, `port_check`, `event_log`, `cim_query`, …) intentionally keep a loose
  `dict`/`list` return: FastMCP validates every response against the schema, and CIM/registry
  values vary per box and can be null, so a fixed per-field schema would reject otherwise-valid
  responses.
- **Optional server-side confirmation for destructive tools (`WINRDP_CONFIRM_DESTRUCTIVE=1`).**
  Uses MCP elicitation to ask the operator before a destructive tool runs — a safety net on
  top of client-side `destructiveHint` gating. Clients without elicitation support fall back
  to that gating (the call proceeds), so it never breaks automation.

### Changed
- **Richer tool annotations.** `idempotentHint` is now set on idempotent writers (so a
  client can safely retry after a dropped connection), the `title` is a human-readable
  display name (e.g. "Run PowerShell" instead of `run_powershell`), and `openWorldHint` is
  `false` for tools that stay inside the target box. Completes the four-hint set the 2026
  spec recommends.
- **Bumped minimum FastMCP to `>=2.11.0`** to guarantee structured-output support.
- Synced the version across `pyproject.toml`, `server.json`, and `dxt/manifest.json`.

## [0.1.5] — 2026-09-23

### Fixed
- **`screenshot` / `as_user` / every interactive GUI op works again (`qwinsta` parse).**
  Session discovery sliced the `USERNAME` column up to `STATE`, but the `ID` column sits
  between them, so a short username kept the trailing session-id digits (e.g. `admin` became
  `"admin                     1"`). That value failed the name-to-SID lookup in
  `Register-ScheduledTask` (`ERROR_NONE_MAPPED`), breaking `screenshot`,
  `start_process(as_user=True)`, `run_powershell(as_user=True)`, mouse/keys, UI Automation
  and OCR. The slice now stops at the `ID` column, which also skips blank-username rows
  (services/listeners) and preserves local usernames that contain spaces. (#1)
- **Interactive-session task no longer flashes a console window.** The scheduled task that
  runs GUI / `as_user` work in the desktop session launched `powershell.exe` without
  `-WindowStyle Hidden`, briefly showing a console on the target desktop. Added it. The two
  `SYSTEM` tasks run in session 0 and never render a window, so they are unchanged. (#2)

### Added
- **Windows Home interactive sessions.** When `qwinsta.exe` is missing (as on some Windows 11
  Home boxes), session discovery and `rdp_sessions()` fall back to the console user reported
  by `Win32_ComputerSystem`, confirmed live by that user's `explorer.exe`, instead of
  reporting no interactive session. Full editions keep the `qwinsta` path. (#3, thanks
  @karas1999)

## [0.1.4] — 2026-08-10

### Fixed
- **Base64 WinRM upload fallback is robust and faster.** This path only runs when a box
  exposes *only* WinRM (both SMB/445 and SSH/22 unreachable, so the fast SMB/SFTP channels
  can't be used). Two fixes:
  - Chunks are written with `[IO.File]::AppendAllText` (opens→appends→closes atomically per
    call) instead of `Add-Content`, which could fail *"Stream was not readable"* when a prior
    handle wasn't released.
  - The payload is **gzip-compressed** before chunking — a staged `.ps1` (the usual payload)
    compresses several-fold, cutting the number of round-trips proportionally. The box
    decompresses on finalize.
  - Chunk size stays well under the real limit: pywinrm ships each write as `powershell
    -EncodedCommand <utf16le-base64>` (~2.67× expansion), so the command line for a full
    chunk is ~4.9k — comfortably under ~8192. Locked in by a regression test.

  (Reachable SSH still uses SFTP directly, and reachable SMB uses the admin share — both
  single-shot; the chunked path is only the last resort for WinRM-only boxes.)

## [0.1.3] — 2026-08-10

### Added
- Listed on the official **MCP Registry** (`io.github.emog33k/winrdp-mcp`). Requires an
  `mcp-name:` ownership marker in the package README, added here; `server.json` moved to the
  current 2025-12-11 schema.

## [0.1.2] — 2026-08-10

### Fixed
- **SMB fast-channel probe now fails fast.** `smbprotocol` defaults to a 60s connection
  timeout, so a box with 445 open at the TCP layer but SMB filtered (common on cloud VDS)
  would hang the first upload for a minute before falling back to SFTP/base64. Bounded to 8s.
- **DXT build (`dxt/build.ps1`) now produces a valid bundle.** Two Windows PowerShell 5.1
  bugs fixed: pip's stderr advisory no longer aborts the vendoring step, and the archive is
  written with forward-slash entry paths (Compress-Archive emitted backslashes, violating the
  ZIP spec and breaking the extension loader). Verified: 23 MB self-contained `.dxt`.

### Added
- Regression test suite (`tests/test_security_fixes.py`) locking in every 0.1.1 fix: the
  chunk-write inline invariant + non-staging routing (recursion guard), injection validation,
  provisioning omits the weakening settings, secrets stay out of the script body, log
  redaction of `%s` args, and scrypt KDF + legacy-ciphertext migration.

### Changed
- Graceful shutdown: `serve` / `agent` close cached transports on exit, and open SSH tunnels
  are torn down via an `atexit` hook.

## [0.1.1] — 2026-08-10

Security & reliability hardening from a full-code audit. No tool signatures removed;
one behavioral change (provisioning no longer enables Basic/AllowUnencrypted — see below).

### Fixed — reliability
- **Chunked upload could recurse forever** over a WinRM-only box with no SMB/SSH fast channel
  (`_CHUNK` == `_MAX_INLINE_PS`): a chunk write crossed the staging threshold and re-entered
  the uploader. Chunk writes now use a non-staging inline path with headroom (`_CHUNK=1600`).
- **pywinrm session was shared across threads** (fan-out to a duplicate alias, or a waiter
  polling while another call runs) → HTTP 400 cascade. Each transport now serializes its own
  use with a reentrant lock; cross-host parallelism is unaffected. `run_on_hosts` dedups aliases.
- **Reconnect-retry no longer double-executes non-idempotent calls** (a lost response after a
  command ran would re-run it). Retry is limited to idempotent reads.
- **Per-call `timeout` is now honored on WinRM** (a wedged connection no longer blocks for the
  full read-timeout regardless of the caller's budget).
- Session/leak fixes: `close()` now tears down the SMB fast channel (not just SFTP); a failed
  fast channel is closed before falling back; `port_forward` no longer leaks the SSH client on
  a bind failure and honors the host's `ssh_port`; elevated-task cleanup can't mask the result.
- `Vault` mutations/saves are now locked and use a unique temp file (no torn inventory under
  fan-out).

### Fixed — security
- **PowerShell injection in `write_event` (`level`) that ran as SYSTEM** — now validated.
  Also validated `file_hash` (`algorithm`) and `ui_find` (`control_type`).
- **`deploy_ui_agent` bound the desktop-control agent to `0.0.0.0` with an optional auth key.**
  Now binds `127.0.0.1` by default (reach it via `port_forward`); a non-loopback bind requires
  a validated `auth_key`.
- **New-user / service-account passwords no longer land on the target's process command line**
  (Event 4688). They are staged to an admin-only file and read on the box (`exec_json(secrets=)`).
- **Provisioning no longer enables Basic auth, `AllowUnencrypted`, or `TrustedHosts=*`** — the
  default NTLM transport encrypts the payload without them, so they only weakened the box.
- **Vault passphrase KDF is now scrypt + a persisted per-install salt** (was unsalted single-pass
  SHA-256). Old inventories still decrypt and re-encrypt to the strong key on next save.
- Owner-only ACLs: the vault key is hardened before its bytes are written (no open window);
  the encrypted inventory gets an owner-only DACL; on-box secret files live in a SYSTEM+Admins
  locked directory.
- Log redaction now scrubs the **rendered** message (secrets passed as `%s` args were leaking);
  `TransportError` text handed to the model is redacted.

## [0.1.0] — 2026-08-10

Initial release. A zero-config MCP server that provisions and fully administers Windows
RDP boxes (Win10/11, Server 2016–2025) for Claude & Claude Code.

### Added
- **144 tools** across 15 groups: hosts/fleet, provisioning & UAC, system, scripting,
  files, admin, RDP, software, network, deeper Windows management, native GUI automation,
  wait-for-condition helpers, scheduling/persistence, SSH tunneling, and high-level ops.
- **MCP prompts** (`prompts.py`) — 5 user-invoked workflows: `provision_and_harden`,
  `diagnose_box`, `security_audit`, `setup_dev_box`, `open_service_locally`.
- **MCP resources** (`resources.py`) — `winrdp://hosts` (inventory) and
  `winrdp://host/{alias}/info` (compact live box summary).
- **Tool profiles** — `WINRDP_PROFILE=full|admin|rdp|core` exposes a curated tool set.
- **Ops tools** (`ops.py`) — `health_report`, `apply_baseline`, `whoami_priv`,
  `failed_logons`, `list_open_ports`.
- **SSH tunneling** (`tunnel.py`) — `port_forward`/`port_forward_list`/`port_forward_stop`
  to reach a box's loopback service from the operator machine.
- **Packaging** — installable from PyPI (`pipx install winrdp-mcp`), with manifests for
  Smithery (`smithery.yaml`), the MCP registry (`server.json`), and a Claude Desktop
  extension (`dxt/`), plus CI + trusted-publishing GitHub Actions.
- **Native GUI automation** (`gui.py`) — drive the interactive RDP desktop with no on-box
  agent: `send_keys`, `type_text`, `mouse_move`/`mouse_click`/`mouse_drag`, `list_windows`,
  `focus_window`, UI Automation (`ui_find`/`ui_invoke`/`ui_set_text`), built-in OCR
  (`ocr_screen`/`find_and_click`), `wait_for_window`, `record_screen` (animated GIF), and
  `gui_script` (a single-call multi-step sequence with mouse/UIA helpers pre-loaded).
- **Wait-for-condition helpers** (`waiters.py`) — `wait_for_port`, `wait_for_service`,
  `wait_for_process`, `wait_for_file`; polled controller-side so any timeout is safe.
- **File convenience** — `download_file`, `tail_file`, `edit_file` (find/replace),
  `sync_folder` (zip→upload→expand a local folder), `transfer_between_hosts`.
- **Scheduling & persistence** (`scheduling.py`) — `schedule_command`, `run_at_startup`,
  and `persist_as_service` (a resilient auto-restarting service via NSSM) / `unpersist_service`.
- **Zero-config provisioning ladder** — `provision_host` climbs WinRM → SSH → SMB/WMI
  cold-start → paste-once bootstrap, enabling WinRM, opening the firewall, and fixing
  local-admin token filtering on any Windows version.
- **Real elevation** — full-token execution over WinRM detected via `is_elevated` (direct,
  fast) with a one-shot SYSTEM Scheduled Task fallback for filtered tokens; `as_user` runs
  inside the interactive RDP desktop.
- **On-demand scripting** — `run_python` (auto-installs Python + pip deps), `run_script`
  (auto interpreter), `run_node`, `pip_install`, `ensure_runtime`.
- **On-demand tooling** — `stage_tool` (Sysinternals presets / URL / local file),
  `stage_script`, staged-tool cache management.
- **First-class RDP** — enable/disable, NLA, custom port, session list/disconnect/logoff,
  `tscon` handoff, multi-session, `.rdp` generation, `mstsc` launch, RDP Wrapper, live
  desktop screenshot.
- **Encrypted multi-host inventory** (Fernet) with tags, active-host targeting, parallel
  `run_on_hosts` fan-out, and `reboot_and_wait`.
- **Safety annotations** (`readOnlyHint`/`destructiveHint`) on every tool and a tool
  allowlist (`WINRDP_ENABLED_TOOLS` / `WINRDP_DISABLED_TOOLS`).
- Hybrid deployment: `serve` (controller over stdio) and `agent` (on the box); a CLI with
  `bootstrap`, `add-host`, `list-hosts`, `provision`.
- Encrypted-at-rest credentials, stderr logging with secret redaction, per-host transport
  security knobs (`winrm_cert_validation`, `ssh_host_key_policy`).

### Hardened (from an adversarial code review + a live end-to-end run against a real VDS)
- Removed a thread-based WinRM timeout watchdog that corrupted the non-thread-safe pywinrm
  session and cascaded HTTP 400s across all subsequent calls.
- Added transport **self-heal**: reconnect + retry once on a dropped/wedged WinRM
  connection (`RemoteDisconnected` / HTTP 400).
- Long installs now run **detached** (`run_long` → scheduled task + poll) so a mid-install
  disconnect on a small/busy box doesn't fail them.
- `list_tasks` made lightweight (the per-task `Get-ScheduledTaskInfo` N+1 could hang and
  drop the connection); details available via `detailed=True`.
- HTTP-first WinRM ordering (NTLM-encrypted, faster; HTTPS only when `use_ssl`).
- Argument validation/quoting across all tools; `rdp_connection_file` no longer returns the
  plaintext password; robust `qwinsta` session parsing; BOM-free file appends.
- Large-script / large-file handling: a `run_ps` script over ~6 KB is staged to a temp
  `.ps1` and run via `-File` (avoids the WSMan/cmd command-line length limit that pywinrm's
  `-EncodedCommand` packing hits, on all transports); the upload chunk was cut to a size
  that stays under that limit after re-encoding.
- Fast file channel: WinRM uploads/downloads of any size now transparently use a cached
  **SMB** (`ADMIN$`, no install) channel when 445 is reachable, else **SFTP** over SSH,
  falling back to chunked base64 only when neither is available — instant transfers instead
  of many round-trips. `provision_host(fast_transfer=True)` (default) ensures the channel:
  it uses SMB when 445 is open, otherwise installs OpenSSH so SFTP is available.

### From production-use feedback
- `run_powershell`/`run_ps` staging threshold lowered to 2.4 KB so scripts stay under the
  worst-case command-line limit some boxes enforce (staging is cheap over the fast channel).
- `file_write(binary=True)` writes decoded base64 bytes for arbitrary binary files.
- `start_process(wait=False)` redirects the background process's stdout/stderr to log files
  (returned as `stdout_log`/`stderr_log`) so silent background failures are diagnosable.
- `as_user`/GUI ops now detect a Disconnected session and fail with an actionable message
  (reconnect RDP or `rdp_connect_to_console`) instead of running on a non-composed desktop.
- New `port_forward` / `port_forward_list` / `port_forward_stop`: SSH local tunnels to reach
  a service bound to a box's 127.0.0.1 (which WinRM-launched processes cannot).
- `run_powershell(detach=True)` / `start_process(detach=True)`: launch a background process
  in a Scheduled Task so it runs OUTSIDE the WinRM Job Object and survives the session close
  (a normal launch dies with the shell — that's why a background server only lived ~1 min).
- `run_powershell(loopback=True)`: route through a Scheduled Task so the script can reach
  127.0.0.1 — the WinRM network-logon token blocks outbound loopback, the task's logon does
  not. (`file_write` already streams over SFTP/SMB, bypassing the WinRM command channel.)
- Fixed three latent PowerShell brace-balance / output bugs surfaced by a brace-balance
  audit and live runs: `ensure_remote_dirs` (broke all tool-staging), `tail_file` (returned
  megabytes of provider metadata), and `find_and_click`.

- Readable output: PowerShell serializes its progress/information streams into stderr as
  a CLIXML blob. Results are now tidied on every call — real Error/Warning text stays in
  stderr, `Write-Host`/Information output is recovered into stdout (no duplication, no
  loss), and only the progress-bar noise is dropped.

### Attribution
Builds on the MIT-licensed [winremote-mcp](https://github.com/dddabtc/winremote-mcp) and
[windows-admin-mcp](https://github.com/Cosmicjedi/windows-admin-mcp) — see `NOTICE`.
