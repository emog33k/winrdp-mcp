"""Persistent shell sessions (Windows PowerShell + POSIX SSH).

Windows sessions run a long-lived PowerShell worker process on the target that owns one
PowerShell Runspace. Commands are queued as JSON files in a per-session directory; the
worker executes them in that same Runspace, so variables, functions, modules, the current
location and process environment persist between calls. The worker is launched through a
detached Scheduled Task (like ``elevation.run_detached``) so it survives WinRM connection
drops/reconnects; for a local transport it is a direct child process.

POSIX SSH sessions keep an interactive shell channel open and source each command in that
shell so cd/exports persist.

Timeouts are enforced inside the worker: a slow pipeline is stopped (runspace ``Stop()``)
while the session stays alive. ``session_close`` writes a stop file and kills the worker
process tree; idle sessions exit on their own after ``idle_timeout`` seconds. The MCP
shutdown path (``Context.close``) closes all sessions for clean process/remote cleanup.
"""

from __future__ import annotations

import base64
import json
import os
import re
import shlex
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional

from . import config, elevation, log, ps
from .config import REMOTE_SECURE
from .transports import TransportError

_log = log.get("sessions")

_WORKER_NAME = "session-worker.ps1"
_RESULT_GRACE = 5.0
_POLL = 0.15
_REMOTE_POLL = 0.5


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _worker_source() -> str:
    p = config.scripts_dir() / _WORKER_NAME
    return p.read_text(encoding="utf-8")


def _sanitize_env(raw: Any) -> dict:
    out: dict[str, str] = {}
    if not isinstance(raw, dict):
        return out
    for k, v in list(raw.items())[:100]:
        key = str(k)
        val = str(v)
        if re.search(r"(?i)(pass|secret|token|key|cred|auth)", key):
            out[key] = "***"
        else:
            out[key] = log.redact(val)[:500]
    return out


def _result_payload(res: dict, timeout: int) -> dict:
    return {
        "status": res.get("status") or "error",
        "rc": res.get("rc"),
        "stdout": res.get("stdout") or "",
        "stderr": res.get("stderr") or "",
        "cwd": res.get("cwd") or "",
        "env": res.get("env") if isinstance(res.get("env"), dict) else {},
        "duration_s": res.get("duration_s", float(timeout)),
        "timed_out": bool(res.get("timed_out")),
    }


def _timeout_result(timeout: int) -> dict:
    return {
        "status": "timeout", "rc": 124, "stdout": "",
        "stderr": f"command timed out after {int(timeout)} s",
        "cwd": "", "env": {}, "duration_s": float(timeout), "timed_out": True,
    }


# ---------------------------------------------------------------------------
# Local Windows worker (direct child process, same file protocol)
# ---------------------------------------------------------------------------
class LocalWindowsBackend:
    kind = "powershell"
    run_as = "current user"

    def __init__(self, session_id: str, base_dir, idle_timeout: int,
                 start_dir: str = "") -> None:
        self.base_dir = base_dir
        self.proc: Optional[subprocess.Popen] = None
        self._logf = None
        self.initial_cwd = start_dir or ""
        (base_dir / "cmd").mkdir(parents=True, exist_ok=True)
        (base_dir / "out").mkdir(parents=True, exist_ok=True)
        worker = str(config.scripts_dir() / _WORKER_NAME)
        cmd = [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
            "-File", worker, "-Dir", str(base_dir), "-IdleTimeout", str(int(idle_timeout)),
        ]
        if start_dir:
            cmd += ["-StartDir", start_dir]
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        log_path = base_dir / "worker.log"
        self._logf = open(log_path, "wb")
        try:
            self.proc = subprocess.Popen(
                cmd, stdin=subprocess.DEVNULL, stdout=self._logf,
                stderr=subprocess.STDOUT, creationflags=flags,
            )
        except Exception:
            try:
                self._logf.close()
            except Exception:
                pass
            raise
        try:
            self._wait_ready(20.0)
        except Exception:
            self.close()
            raise

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.time() + timeout
        ready = self.base_dir / "ready.json"
        closed = self.base_dir / "closed.json"
        while time.time() < deadline:
            if ready.exists():
                try:
                    info = json.loads(ready.read_text(encoding="utf-8"))
                    if isinstance(info, dict) and info.get("cwd"):
                        self.initial_cwd = str(info["cwd"])
                except Exception:  # noqa: BLE001
                    pass
                return
            if closed.exists():
                raise TransportError(f"session worker exited early: {closed.read_text('utf-8', 'replace')[:300]}")
            if self.proc is not None and self.proc.poll() is not None:
                raise TransportError(f"session worker exited early (rc={self.proc.returncode})")
            time.sleep(0.05)
        raise TransportError("session worker did not become ready in time")

    def send(self, cid: str, spec: dict, timeout: int) -> dict:
        cmd_dir = self.base_dir / "cmd"
        tmp = cmd_dir / f"{cid}.tmp"
        dst = cmd_dir / f"{cid}.json"
        payload = json.dumps(spec, ensure_ascii=False)
        tmp.write_text(payload, encoding="utf-8")
        os.replace(tmp, dst)
        out = self.base_dir / "out" / f"{cid}.json"
        closed = self.base_dir / "closed.json"
        cancel = cmd_dir / f"{cid}.cancel"
        deadline = time.time() + float(timeout) + _RESULT_GRACE
        while time.time() < deadline:
            if out.exists():
                try:
                    data = json.loads(out.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001 — partially written? retry briefly
                    data = None
                if isinstance(data, dict):
                    try:
                        out.unlink()
                    except OSError:
                        pass
                    return _result_payload(data, timeout)
            if closed.exists():
                raise TransportError(
                    f"session worker is no longer running: {closed.read_text('utf-8', 'replace')[:300]}")
            time.sleep(0.03)
        try:
            cancel.write_text("1", encoding="utf-8")
        except OSError:
            pass
        return _timeout_result(timeout)

    def is_alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def close(self) -> None:
        try:
            (self.base_dir / "stop").write_text("1", encoding="utf-8")
        except OSError:
            pass
        if self.proc is not None:
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                if os.name == "nt":
                    try:
                        subprocess.run(["taskkill", "/PID", str(self.proc.pid), "/T", "/F"],
                                       capture_output=True, timeout=15)
                    except Exception:  # noqa: BLE001
                        pass
                else:
                    try:
                        self.proc.kill()
                    except Exception:  # noqa: BLE001
                        pass
                try:
                    self.proc.wait(timeout=5)
                except Exception:  # noqa: BLE001
                    pass
        if self._logf is not None:
            try:
                self._logf.close()
            except Exception:  # noqa: BLE001
                pass
            self._logf = None
        shutil.rmtree(self.base_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Remote Windows worker (detached Scheduled Task + WinRM/py PowerShell)
# ---------------------------------------------------------------------------
class RemoteWindowsBackend:
    kind = "powershell"
    # The worker is launched via a Scheduled Task with the default SYSTEM principal
    # (elevation.run_detached). Callers must know the session runs elevated/SYSTEM rather
    # than as the connected WinRM/SSH account (different USERPROFILE, HKCU, ownership).
    run_as = "SYSTEM"
    context_warning = (
        "Windows session workers run as SYSTEM via a detached Scheduled Task, not as the "
        "connected account (USERPROFILE/HKCU/ownership differ). Use run_powershell/"
        "run_powershell(elevated=False) for commands that must run as the configured user."
    )

    def __init__(self, transport, session_id: str, idle_timeout: int,
                 start_dir: str = "") -> None:
        self.t = transport
        self.task = ""
        self.marker = ""
        self.initial_cwd = start_dir or ""
        self._closed = False
        self._dead = False
        self._dead_reason = ""
        self._cleaned = False
        # Harden the shared staging roots BEFORE creating/uploading anything, then create a
        # fresh per-session directory under the SYSTEM/Administrators-only secure root and
        # lock its DACL itself. The worker runs as SYSTEM via a scheduled task, so an
        # attacker-writable directory here would be a SYSTEM privilege-escalation vector.
        self.base = f"{REMOTE_SECURE}\\winrdp_sess_{session_id}"
        try:
            self.t.run_ps(ps.ensure_remote_dirs(require_admin=True), timeout=60).raise_for_status(
                "prepare secure remote dirs")
            self.t.run_ps(
                f"$d={ps.ps_string(self.base)};"
                "if(Test-Path -LiteralPath $d){throw 'session directory already exists'};"
                "New-Item -ItemType Directory -Path $d -Force|Out-Null;"
                + ps._harden_dir_statement(),
                timeout=60,
            ).raise_for_status("create secure session dir")
        except Exception as e:  # noqa: BLE001
            self.close()
            raise TransportError(
                f"could not prepare secure session directory: {type(e).__name__}: {e}") from e
        worker_path = f"{self.base}\\worker.ps1"
        try:
            self.t.upload(_worker_source().encode("utf-8-sig"), worker_path, timeout=60)
        except Exception as e:  # noqa: BLE001
            self.close()
            raise TransportError(f"session worker upload failed: {type(e).__name__}: {e}") from e
        argv = ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                "-File", worker_path, "-Dir", self.base, "-IdleTimeout", str(int(idle_timeout))]
        if start_dir:
            argv += ["-StartDir", start_dir]
        invocation = "& " + " ".join(ps.ps_string(x) for x in argv)
        try:
            info = elevation.run_detached(self.t, invocation)
            self.task = info["task"]
            self.marker = f"{REMOTE_SECURE}\\{self.task}.ps1"
            self._wait_ready(30.0)
        except Exception as e:  # noqa: BLE001
            self.close()
            if isinstance(e, TransportError):
                raise
            raise TransportError(
                "could not start detached session worker (administrator / Scheduled Task "
                f"rights required): {type(e).__name__}: {e}") from e

    def _read_remote_b64(self, path: str) -> Optional[bytes]:
        script = (
            f"$p={ps.ps_string(path)};"
            "if(Test-Path -LiteralPath $p){'WINRDP_B64:'+[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))}"
            "else{'WINRDP_ABSENT'}"
        )
        r = self.t.run_ps(script, timeout=30, idempotent=True)
        for line in (r.stdout or "").splitlines():
            if line.startswith("WINRDP_B64:"):
                try:
                    return base64.b64decode(line[len("WINRDP_B64:"):].strip())
                except Exception:  # noqa: BLE001
                    return None
            if "WINRDP_ABSENT" in line:
                return None
        return None

    def _wait_ready(self, timeout: float) -> None:
        deadline = time.time() + timeout
        ready_path = f"{self.base}\\ready.json"
        closed_path = f"{self.base}\\closed.json"
        while time.time() < deadline:
            raw = self._read_remote_b64(ready_path)
            if raw is not None:
                try:
                    info = json.loads(raw.decode("utf-8"))
                    if isinstance(info, dict) and info.get("cwd"):
                        self.initial_cwd = str(info["cwd"])
                except Exception:  # noqa: BLE001
                    pass
                return
            closed = self._read_remote_b64(closed_path)
            if closed is not None:
                raise TransportError(
                    f"session worker exited early: {closed.decode('utf-8', 'replace')[:300]}")
            time.sleep(0.4)
        raise TransportError("session worker did not become ready in time (Scheduled Task "
                             "may be blocked; check task status/admin rights)")

    def send(self, cid: str, spec: dict, timeout: int) -> dict:
        if self._closed or self._dead:
            raise TransportError(self._dead_reason or "session worker is no longer running")
        cmd_dir = f"{self.base}\\cmd"
        tmp = f"{cmd_dir}\\{cid}.tmp"
        dst = f"{cmd_dir}\\{cid}.json"
        payload = json.dumps(spec, ensure_ascii=False).encode("utf-8")
        try:
            self.t.upload(payload, tmp, timeout=60)
            self.t.run_ps(
                f"$ErrorActionPreference='Stop';Move-Item -LiteralPath {ps.ps_string(tmp)} "
                f"-Destination {ps.ps_string(dst)} -Force", timeout=60,
            ).raise_for_status("queue session command")
        except Exception as e:  # noqa: BLE001
            raise TransportError(f"could not queue session command: {type(e).__name__}: {e}") from e
        out_path = f"{self.base}\\out\\{cid}.json"
        closed_path = f"{self.base}\\closed.json"
        cancel_path = f"{cmd_dir}\\{cid}.cancel"
        poll_body = (
            f"$p={ps.ps_string(out_path)};$c={ps.ps_string(closed_path)};"
            "if(Test-Path -LiteralPath $p){'WINRDP_RESULT:'+[Convert]::ToBase64String([IO.File]::ReadAllBytes($p))}"
            "elseif(Test-Path -LiteralPath $c){'WINRDP_CLOSED:'+[Convert]::ToBase64String([IO.File]::ReadAllBytes($c))}"
            "else{'WINRDP_PENDING'}"
        )
        deadline = time.time() + float(timeout) + _RESULT_GRACE
        while time.time() < deadline:
            r = self.t.run_ps(poll_body, timeout=30, idempotent=True)
            txt = r.stdout or ""
            for line in txt.splitlines():
                if line.startswith("WINRDP_RESULT:"):
                    raw = base64.b64decode(line[len("WINRDP_RESULT:"):].strip())
                    data = json.loads(raw.decode("utf-8"))
                    if isinstance(data, dict):
                        try:
                            self.t.run_ps(
                                f"Remove-Item -LiteralPath {ps.ps_string(out_path)},"
                                f"{ps.ps_string(dst)} -Force -ErrorAction SilentlyContinue",
                                timeout=15, idempotent=True)
                        except Exception:  # noqa: BLE001 — result already read
                            pass
                        return _result_payload(data, timeout)
                if line.startswith("WINRDP_CLOSED:"):
                    raw = base64.b64decode(line[len("WINRDP_CLOSED:"):].strip())
                    reason = ("session worker is no longer running: "
                              + raw.decode("utf-8", "replace")[:300])
                    self._mark_dead(reason)
                    raise TransportError(reason)
            time.sleep(_REMOTE_POLL)
        try:
            self.t.run_ps(
                f"Set-Content -LiteralPath {ps.ps_string(cancel_path)} -Value '1' "
                "-Encoding ascii -ErrorAction SilentlyContinue", timeout=15, idempotent=True)
        except Exception:  # noqa: BLE001
            pass
        return _timeout_result(timeout)

    def is_alive(self) -> bool:
        if self._closed or self._dead:
            return False
        try:
            closed = self._read_remote_b64(f"{self.base}\\closed.json")
        except Exception:  # noqa: BLE001 — transient transport failure is not proof of exit
            return True
        if closed is not None:
            self._mark_dead("session worker is no longer running: "
                            + closed.decode("utf-8", "replace")[:300])
            return False
        return True

    def _mark_dead(self, reason: str) -> None:
        if self._dead:
            return
        self._dead = True
        self._dead_reason = reason
        _log.debug("remote session %s dead: %s", self.base, reason)
        try:
            self.close()
        except Exception:  # noqa: BLE001
            pass

    def close(self) -> None:
        self._closed = True
        if self._cleaned:
            return
        self._cleaned = True
        try:
            stop_path = self.base + "\\stop"
            self.t.run_ps(
                f"Set-Content -LiteralPath {ps.ps_string(stop_path)} "
                "-Value '1' -Encoding ascii -ErrorAction SilentlyContinue", timeout=15)
        except Exception:  # noqa: BLE001
            pass
        if self.task:
            try:
                elevation.kill_task(self.t, self.task, self.marker)
            except Exception:  # noqa: BLE001
                pass
        try:
            extras = f"{REMOTE_SECURE}\\{self.task}" if self.task else ""
            cleanup = (f"Remove-Item -LiteralPath {ps.ps_string(self.base)} -Recurse -Force "
                       "-ErrorAction SilentlyContinue;")
            if extras:
                cleanup += (f"Remove-Item -LiteralPath {ps.ps_string(extras + '.ps1')},"
                            f"{ps.ps_string(extras + '.out')},{ps.ps_string(extras + '.err')} "
                            "-Force -ErrorAction SilentlyContinue")
            self.t.run_ps(cleanup, timeout=60)
        except Exception:  # noqa: BLE001
            pass



# ---------------------------------------------------------------------------
# POSIX SSH interactive shell
# ---------------------------------------------------------------------------
class PosixSSHBackend:
    kind = "sh"

    def __init__(self, transport, session_id: str, idle_timeout: int,
                 start_dir: str = "") -> None:
        self.t = transport
        self.id = session_id
        self.base = f"/tmp/winrdp_sess_{session_id}"
        self.initial_cwd = start_dir or ""
        self.idle_timeout = int(idle_timeout or 0)
        self._last_activity = time.monotonic()
        self._closed = False
        self._dead = False
        self._dead_reason = ""
        client = getattr(transport, "_client", None)
        if client is None:
            raise TransportError("SSH transport does not expose a client for an interactive shell")
        # Private per-session directory: atomic mkdir (fails if a symlink/dir already exists
        # at the predictable path) with umask 077 and mode 700, so queued commands/outputs
        # are readable only by the SSH account, not other local users on the host.
        q = shlex.quote
        r = transport.run_sh(
            f"umask 077; mkdir -m 700 {q(self.base)} && "
            f"mkdir -m 700 {q(self.base + '/cmd')} {q(self.base + '/out')}",
            timeout=30)
        if not r.ok:
            self.close()
            raise TransportError(f"could not create session dir: {r.stderr[:200]}")
        self.chan = client.invoke_shell(term="dumb", width=240, height=50)
        self.chan.settimeout(0.2)
        self._drain(0.2)
        marker = f"WINRDP_READY_{session_id}"
        cmd = "umask 077; "
        if start_dir:
            cmd += f"cd {shlex.quote(start_dir)} 2>/dev/null || true; "
        cmd += "printf 'WINRDP_READY_%s\\n' " + shlex.quote(session_id) + "\n"
        self.chan.send(cmd)
        got, ended = self._read_until(marker, 10.0)
        if marker not in got:
            self.close()
            raise TransportError("interactive POSIX shell did not become ready in time"
                                 + (" (channel closed)" if ended else ""))

    def _drain(self, wait: float) -> None:
        deadline = time.time() + wait
        while time.time() < deadline:
            try:
                data = self.chan.recv(65535)
                if not data:
                    time.sleep(0.05)
            except Exception:  # noqa: BLE001 — socket timeout/closed
                pass

    def _chan_dead(self) -> bool:
        if getattr(self.chan, "closed", False):
            return True
        try:
            return bool(getattr(self.chan, "exit_status_ready", lambda: False)())
        except Exception:  # noqa: BLE001
            return False

    def _idle_expired(self) -> bool:
        return (self.idle_timeout > 0
                and (time.monotonic() - self._last_activity) >= self.idle_timeout)

    def _read_until(self, marker: str, timeout: float) -> tuple[str, bool]:
        deadline = time.time() + timeout
        buf = ""
        while time.time() < deadline:
            try:
                data = self.chan.recv(65535)
            except Exception:  # noqa: BLE001 — timeout poll
                if marker in buf:
                    return buf, False
                if getattr(self.chan, "closed", False):
                    return buf, True
                continue
            if not data:
                if marker in buf:
                    return buf, False
                if self._chan_dead():
                    return buf, True
                time.sleep(0.05)
                continue
            buf += data.decode("utf-8", "replace")
            if marker in buf:
                return buf, False
        return buf, False

    def send(self, cid: str, spec: dict, timeout: int) -> dict:
        if self._closed or self._dead:
            raise TransportError(self._dead_reason or "POSIX session shell is no longer running")
        if self._idle_expired():
            self._dead = True
            self._dead_reason = "POSIX session idle timeout expired"
            self.close()
            raise TransportError(self._dead_reason)
        script = str(spec.get("script") or "")
        cmd_path = f"{self.base}/cmd/{cid}.sh"
        out_path = f"{self.base}/out/{cid}.out"
        err_path = f"{self.base}/out/{cid}.err"
        rc_path = f"{self.base}/out/{cid}.rc"
        cwd_path = f"{self.base}/out/{cid}.cwd"
        env_before_path = f"{self.base}/out/{cid}.env0"
        env_after_path = f"{self.base}/out/{cid}.env1"
        self.t.upload(script.encode("utf-8"), cmd_path, timeout=60)
        q = shlex.quote
        try:
            self.t.run_sh(f"chmod 600 {q(cmd_path)}", timeout=30)
        except Exception:  # noqa: BLE001
            pass
        marker = f"WINRDP_DONE_{cid}"
        line = (
            f"env > {q(env_before_path)} 2>/dev/null; "
            f"{{ . {q(cmd_path)} ; }} > {q(out_path)} 2> {q(err_path)}; "
            f"echo $? > {q(rc_path)}; pwd > {q(cwd_path)}; "
            f"env > {q(env_after_path)} 2>/dev/null; "
            f"printf 'WINRDP_DONE_%s\\n' {q(cid)}\n"
        )
        started = time.monotonic()
        try:
            self.chan.send(line)
        except Exception as e:  # noqa: BLE001
            self._dead = True
            self._dead_reason = f"POSIX session shell send failed: {type(e).__name__}"
            self.close()
            raise TransportError(self._dead_reason) from e
        got, ended = self._read_until(marker, float(timeout))
        files = (f"{q(cmd_path)} {q(out_path)} {q(err_path)} {q(rc_path)} "
                 f"{q(cwd_path)} {q(env_before_path)} {q(env_after_path)}")
        if marker not in got:
            if ended or self._chan_dead():
                self._dead = True
                self._dead_reason = (
                    "POSIX session shell exited or channel closed before the command completed")
                self.close()
                raise TransportError(self._dead_reason)
            try:
                self.chan.send("\x03")
            except Exception:  # noqa: BLE001
                pass
            self._drain(0.5)
            try:
                self.t.run_sh(f"rm -f {files}", timeout=30)
            except Exception:  # noqa: BLE001
                pass
            self._last_activity = time.monotonic()
            res = _timeout_result(timeout)
            res["duration_s"] = round(time.monotonic() - started, 3)
            return res

        def _read(path: str) -> str:
            try:
                return self.t.run_sh(f"cat {q(path)} 2>/dev/null", timeout=30).stdout
            except Exception:  # noqa: BLE001
                return ""

        def _parse_env(text: str) -> dict[str, str]:
            parsed: dict[str, str] = {}
            for ln in text.splitlines():
                if "=" in ln:
                    k, v = ln.split("=", 1)
                    if k and k != "_":
                        parsed[k] = v
            return parsed

        rc_raw = _read(rc_path).strip().splitlines()
        try:
            rc = int(rc_raw[-1]) if rc_raw else 1
        except ValueError:
            rc = 1
        out = _read(out_path)
        err = _read(err_path)
        cwd = _read(cwd_path).strip()
        before_env = _parse_env(_read(env_before_path))
        after_env = _parse_env(_read(env_after_path))
        env_delta = {k: v for k, v in after_env.items() if before_env.get(k) != v}
        try:
            self.t.run_sh(f"rm -f {files}", timeout=30)
        except Exception:  # noqa: BLE001
            pass
        self._last_activity = time.monotonic()
        return {
            "status": "ok" if rc == 0 else "error", "rc": rc,
            "stdout": out, "stderr": err, "cwd": cwd, "env": env_delta,
            "duration_s": round(time.monotonic() - started, 3), "timed_out": False,
        }

    def is_alive(self) -> bool:
        if self._closed or self._dead:
            return False
        if self._idle_expired():
            self._dead = True
            self._dead_reason = "POSIX session idle timeout expired"
            self.close()
            return False
        if self._chan_dead():
            self._dead = True
            self._dead_reason = "POSIX session shell exited or channel closed"
            self.close()
            return False
        return True

    def close(self) -> None:
        self._closed = True
        try:
            self.chan.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.t.run_sh(f"rm -rf {shlex.quote(self.base)}", timeout=30)
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------------------
# Session manager
# ---------------------------------------------------------------------------
@dataclass
class ShellSession:
    id: str
    host: str
    shell: str
    backend: Any
    created_at: str
    idle_timeout: int
    lock: threading.RLock = field(default_factory=threading.RLock)
    cwd: str = ""
    env: dict = field(default_factory=dict)
    last_used: str = ""
    state: str = "ready"
    closed: bool = False
    seq: int = 0


class SessionManager:
    def __init__(self, ctx) -> None:
        self.ctx = ctx
        self._lock = threading.RLock()
        self._sessions: dict[str, ShellSession] = {}

    def _info(self, s: ShellSession, *, alive: Optional[bool] = None) -> dict:
        if alive is None:
            try:
                alive = bool(s.backend.is_alive()) if not s.closed else False
            except Exception:  # noqa: BLE001
                alive = not s.closed
        out = {
            "session_id": s.id, "host": s.host, "shell": s.shell,
            "state": s.state if alive else "exited", "alive": bool(alive),
            "run_as": getattr(s.backend, "run_as", ""),
            "cwd": s.cwd, "env": dict(s.env),
            "created_at": s.created_at, "last_used": s.last_used,
            "idle_timeout": s.idle_timeout,
        }
        warning = getattr(s.backend, "context_warning", "")
        if warning:
            out["context_warning"] = warning
        return out

    def get(self, session_id: str) -> ShellSession:
        with self._lock:
            s = self._sessions.get(session_id)
        if s is None:
            raise KeyError(f"unknown session_id '{session_id}'. Use session_list.")
        return s

    def open(self, host: Optional[str] = None, cwd: str = "", idle_timeout: int = 0) -> dict:
        alias = self.ctx.resolve(host).alias
        idle = int(idle_timeout or config.env_int("WINRDP_SESSION_IDLE_TIMEOUT", 1800))
        if not (1 <= idle <= 86400):
            raise ValueError("idle_timeout must be between 1 and 86400 seconds")
        t = self.ctx.transport_for(alias)
        sid = f"s_{time.strftime('%Y%m%d_%H%M%S')}_{os.urandom(4).hex()}"
        if t.name == "local":
            if os.name != "nt":
                raise TransportError("local persistent sessions require Windows PowerShell")
            base = config.data_dir() / "sessions" / sid
            backend: Any = LocalWindowsBackend(sid, base, idle, cwd)
            shell = "powershell"
        elif t.name == "ssh" and getattr(t, "is_posix", lambda: False)():
            backend = PosixSSHBackend(t, sid, idle, cwd)
            shell = "sh"
        else:
            backend = RemoteWindowsBackend(t, sid, idle, cwd)
            shell = "powershell"
        s = ShellSession(
            id=sid, host=alias, shell=shell, backend=backend,
            created_at=_utc_now(), idle_timeout=idle,
            cwd=(cwd or getattr(backend, "initial_cwd", "")),
        )
        with self._lock:
            self._sessions[sid] = s
        return self._info(s, alive=True)

    def run(self, session_id: str, script: str, *, timeout: int = 120,
            max_output: Optional[int] = None) -> dict:
        if not (1 <= int(timeout) <= 3600):
            return {"ok": False, "error": "timeout must be between 1 and 3600 seconds"}
        if not script or not script.strip():
            return {"ok": False, "error": "script/command must not be empty"}
        try:
            s = self.get(session_id)
        except KeyError as e:
            return {"ok": False, "error": str(e)}
        with s.lock:
            if s.closed:
                return {"ok": False, "session_id": s.id, "host": s.host,
                        "error": "session is closed"}
            try:
                alive = bool(s.backend.is_alive())
            except Exception:  # noqa: BLE001 — let send() report the real failure
                alive = True
            if not alive:
                s.state = "exited"
                return {"ok": False, "session_id": s.id, "host": s.host,
                        "status": "exited",
                        "error": ("session is no longer running (worker exited or idle "
                                  "timeout); open a new session")}
            cid = f"{s.seq:06d}"
            s.seq += 1
            started = time.time()
            try:
                res = s.backend.send(cid, {"script": script, "timeout_s": int(timeout)}, int(timeout))
            except Exception as e:  # noqa: BLE001
                s.state = "error"
                return {"ok": False, "session_id": s.id, "host": s.host, "status": "error",
                        "error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}"),
                        "duration_s": round(time.time() - started, 3)}
            raw_out = log.redact(str(res.get("stdout") or ""))
            raw_err = log.redact(str(res.get("stderr") or ""))
            limit = config.resolve_max_output(max_output)
            out, cut_out, out_bytes = ps.cap_output(raw_out, limit)
            err, cut_err, err_bytes = ps.cap_output(raw_err, limit)
            if res.get("cwd"):
                s.cwd = str(res["cwd"])
            env_delta = _sanitize_env(res.get("env"))
            if env_delta:
                s.env.update(env_delta)
            s.last_used = _utc_now()
            status = str(res.get("status") or "error")
            rc = res.get("rc")
            s.state = "ready"
            return {
                "ok": status == "ok" and rc == 0,
                "session_id": s.id, "host": s.host, "status": status,
                "rc": rc, "stdout": out, "stderr": err,
                "truncated": bool(cut_out or cut_err),
                "stdout_bytes": out_bytes, "stderr_bytes": err_bytes,
                "cwd": s.cwd, "env": env_delta,
                "duration_s": res.get("duration_s", round(time.time() - started, 3)),
            }

    def list(self) -> list[dict]:
        with self._lock:
            sessions = list(self._sessions.values())
        return [self._info(s) for s in sessions]

    def close(self, session_id: str) -> dict:
        with self._lock:
            s = self._sessions.pop(session_id, None)
        if s is None:
            return {"session_id": session_id, "closed": False,
                    "note": "unknown session_id (already closed?)"}
        with s.lock:
            s.closed = True
            s.state = "closed"
            err = None
            try:
                s.backend.close()
            except Exception as e:  # noqa: BLE001
                err = log.redact(f"{type(e).__name__}: {str(e)[:1000]}")
        out = {"session_id": session_id, "host": s.host, "closed": True}
        if err:
            out["error"] = err
        return out

    def close_all(self) -> list[dict]:
        with self._lock:
            ids = list(self._sessions)
        out = []
        for sid in ids:
            try:
                out.append(self.close(sid))
            except Exception as e:  # noqa: BLE001
                out.append({"session_id": sid, "closed": False,
                            "error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")})
        return out
