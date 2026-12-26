"""Execution context shared by every tool.

Holds the vault, resolves which host a call targets, caches open transports, and exposes
the three primitives tools actually use:

    exec_ps(body, host=, elevated=, as_user=)     -> raw ExecResult
    exec_json(body, host=, elevated=)             -> parsed JSON (dict/list/scalar)
    transport_for(host=)                          -> the live Transport

`host` is optional everywhere: omit it to target the *active* host (set with use_host).
"""

from __future__ import annotations

import base64
import binascii
import os
import threading
import time
from typing import Any, Optional

from . import elevation, log, ps
from .config import REMOTE_SECURE, REMOTE_TMP
from .provision import open_transport, provision
from .transports import ExecResult, Transport, TransportError
from .vault import Host, Vault

_log = log.get("context")


class Context:
    def __init__(self, vault: Optional[Vault] = None, *, default_local: bool = False) -> None:
        self.vault = vault or Vault()
        self._transports: dict[str, Transport] = {}
        self._lock = threading.RLock()
        if default_local and self.vault.active is None:
            self.vault.add(Host(alias="local", host="localhost", transport="local"))

    # ---- host resolution -------------------------------------------------
    def resolve(self, host: Optional[str]) -> Host:
        if host:
            h = self.vault.get(host)
            if not h:
                raise KeyError(f"unknown host alias '{host}'. Use list_hosts / add_host.")
            return h
        h = self.vault.active
        if not h:
            raise KeyError("no active host. Add one with add_host and select it with use_host.")
        return h

    # ---- transport cache -------------------------------------------------
    def transport_for(self, host: Optional[str] = None) -> Transport:
        h = self.resolve(host)
        with self._lock:
            t = self._transports.get(h.alias)
            if t is not None:
                return t
        # Open outside the lock so concurrent first-connects (run_on_hosts fan-out) to
        # different boxes actually run in parallel instead of serializing.
        opened = open_transport(h)
        with self._lock:
            existing = self._transports.get(h.alias)
            if existing is not None:  # another thread won the race; keep theirs
                try:
                    opened.close()
                except Exception:
                    pass
                return existing
            self._transports[h.alias] = opened
            self.vault.update(h)  # persist resolved_transport
            return opened

    def invalidate(self, alias: str) -> None:
        with self._lock:
            t = self._transports.pop(alias, None)
        if t:
            try:
                t.close()
            except Exception:
                pass

    def provision(self, host: Optional[str] = None, *, progress_cb=None, **kw) -> dict:
        h = self.resolve(host)
        self.invalidate(h.alias)
        rep = provision(h, progress_cb=progress_cb, **kw)
        self.vault.update(h)
        return rep.to_dict()

    # ---- execution primitives -------------------------------------------
    def run_detached(self, script: str, *, host: Optional[str] = None) -> dict:
        """Launch a script fire-and-forget via a Scheduled Task — survives session close
        (outside the WinRM Job Object) and has loopback access. Returns task + log paths."""
        return elevation.run_detached(self.transport_for(host), script)

    def exec_ps(
        self,
        body_or_script: str,
        *,
        host: Optional[str] = None,
        wrap: bool = False,
        elevated: bool = False,
        as_user: bool = False,
        session_id: Optional[int] = None,
        loopback: bool = False,
        timeout: int = 120,
        progress=None,
        kill_on_timeout: bool = False,
        idempotent: bool = False,
    ) -> ExecResult:
        h = self.resolve(host)
        from .progress import phase

        phase(f"opening transport for {h.alias}")
        script = ps.wrap_plain(body_or_script) if wrap else body_or_script
        mode = "as_user" if as_user else ("elevated" if elevated else "normal")
        # Validate argument combinations BEFORE opening a transport: an invalid call must
        # fail the same way on every OS (a POSIX local transport cannot even probe).
        if kill_on_timeout and as_user:
            raise ValueError("kill_on_timeout is not supported with as_user=True; cancel an "
                             "interactive-session job with task_stop instead")
        if session_id is not None and not as_user:
            raise ValueError("session_id only applies with as_user=True (it selects the "
                             "interactive session to run in)")
        t = self.transport_for(host)
        phase(f"waiting for PowerShell on {h.alias}")
        start = time.time()
        try:
            if as_user:
                r = elevation.run_in_user_session(t, script, timeout=timeout,
                                                  session_id=session_id)
                return r
            # loopback=True forces the Scheduled Task path even when the WinRM session is
            # already elevated: the network-logon token blocks outbound 127.0.0.1, but the
            # task's service/batch logon does not.
            if loopback or (elevated and not t.is_elevated()):
                er = elevation.run_elevated(t, script, timeout=timeout, run_as="SYSTEM",
                                            progress=progress,
                                            kill_on_timeout=kill_on_timeout)
                return ExecResult(er.stdout, er.stderr, er.rc)
            # Either not elevated, or the session already holds a full admin token — run
            # directly (over WinRM this is the fast, common case).
            if kill_on_timeout:
                return self._run_killable(h, t, script, timeout)
            if idempotent:
                return t.run_ps(script, timeout=timeout, idempotent=True)
            return t.run_ps(script, timeout=timeout)
        except Exception as e:
            _log.warning("exec failed on %s [%s] after %.1fs", h.alias, mode, time.time() - start)
            # Local/transport timeouts are ambiguous: the remote command may still be
            # running. Make that explicit and point at the supervised detach flow.
            msg = str(e).lower()
            if not isinstance(e, TransportError) and (
                    type(e).__name__ in ("TimeoutExpired", "Timeout", "ReadTimeout")
                    or "timed out" in msg or "timeout" in msg):
                raise TransportError(
                    f"command timed out on {h.alias} after {timeout}s; the remote command may "
                    "still be running on the box (a local timeout does not stop it). Use "
                    "detach=True and task_status()/task_stop() to supervise long jobs."
                ) from e
            raise
        finally:
            _log.debug("exec %s [%s via %s] %.1fs", h.alias, mode, t.name, time.time() - start)

    def _run_killable(self, h: Host, t: Transport, script: str, timeout: int) -> ExecResult:
        """Run ``script`` so that a timeout can actually KILL the remote process.

        Two things make this work, and both are necessary:

        1. **A marker the remote tree can be found by.** The script is staged at a path
           containing a unique marker and launched as a CHILD
           ``powershell -File <marker>.ps1``, so the marker appears on that child's command
           line. That is the only reliable handle on exactly this run's processes — the
           WinRM-spawned parent's command line is base64 ``-EncodedCommand``.
        2. **A watchdog that fires ON the deadline, not after the call unblocks.** Killing
           from the exception handler is too late: the transport's own timeout handling can
           itself block until the remote work finishes (a local ``subprocess`` waits for the
           inherited stdout pipe to close, i.e. until the grandchild exits), so the process
           we meant to kill has already run to completion by the time we look for it. A
           timer thread kills the tree at ``timeout``, which is also what unblocks the main
           thread.
        """
        marker = f"winrdp_kot_{binascii.hexlify(os.urandom(5)).decode()}"
        remote = f"{REMOTE_TMP}\\{marker}.ps1"
        t.run_ps(ps.ensure_remote_dirs(), timeout=60)
        t.upload(script.encode("utf-8-sig"), remote)  # BOM: PS 5.1 + 7 both read -File right

        fired = threading.Event()
        killed: dict[str, list] = {}

        def watchdog() -> None:
            fired.set()  # set BEFORE killing: the main thread may unblock the instant we do
            killed["pids"] = self._kill_marker(h, marker)

        timer = threading.Timer(max(timeout, 1), watchdog)
        timer.daemon = True
        timer.start()

        def timed_out(cause: Optional[Exception]) -> TransportError:
            timer.join(60)  # let the kill finish so the pid list is accurate
            pids = killed.get("pids") or []
            return TransportError(
                f"command did not finish within {timeout}s on {h.alias}; killed "
                f"{len(pids)} remote process(es) it had started (kill_on_timeout=True): "
                f"{pids}" + (f" [{cause}]" if cause else ""))

        try:
            # The transport timeout is only a backstop: the watchdog is what bounds this
            # call, and it needs room to kill the tree before the transport gives up.
            r = t.run_ps(
                "& powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass "
                f"-File {ps.ps_string(remote)}",
                timeout=timeout + 60,
            )
            if fired.is_set():
                raise timed_out(None)
            return r
        except TransportError:
            raise
        except Exception as e:  # noqa: BLE001 — transport timeout or dropped session
            if fired.is_set():
                raise timed_out(e) from e
            raise
        finally:
            timer.cancel()
            try:
                self.transport_for(h.alias).run_ps(
                    f"Remove-Item -LiteralPath {ps.ps_string(remote)} -Force -ErrorAction SilentlyContinue",
                    timeout=30)
            except Exception:  # noqa: BLE001
                pass

    def _kill_marker(self, host: Host, marker: str) -> list:
        """Kill every process on the box whose command line mentions ``marker``.

        Opens a DEDICATED short-lived session rather than using the cached transport: this
        runs from a watchdog thread while the main thread is still mid-request on that
        transport, and on WinRM a second operation on the same shell (or one whose previous
        operation is still pending) returns HTTP 400."""
        body = (
            f"$m={ps.ps_string(marker)};$killed=@();"
            "try{$procs=@(Get-CimInstance Win32_Process -Filter \"CommandLine LIKE '%$m%'\" "
            "-ErrorAction SilentlyContinue);foreach($p in $procs){"
            "try{& taskkill /PID $($p.ProcessId) /T /F 2>$null|Out-Null;$killed+=$p.ProcessId}catch{}}}catch{};"
            "$result=@{killed=@($killed)}"
        )
        t = None
        try:
            t = open_transport(host)
            data = ps.parse_json(t.run_ps(ps.wrap_json(body), timeout=90).stdout)
            k = data.get("killed") if isinstance(data, dict) else None
            if isinstance(k, int):  # ConvertTo-Json unwraps a single element
                return [k]
            return list(k or [])
        except Exception as e:  # noqa: BLE001 — the kill is best-effort
            _log.warning("kill_on_timeout: could not kill marker %s on %s: %s",
                         marker, host.alias, e)
            return []
        finally:
            if t is not None:
                try:
                    t.close()
                except Exception:  # noqa: BLE001
                    pass

    def _stage_secrets(self, t: Transport, secrets: dict) -> tuple[str, list[str]]:
        """Upload each secret to an admin-only temp file on the box and return a PS prelude
        that reads it back into a variable, plus the file paths to delete afterward.

        This keeps a plaintext secret (a new account password) OUT of the script body — and
        therefore off the target's process command line / Event 4688, where an inline
        ``ConvertTo-SecureString '<pw>'`` would otherwise persist. The file lives in
        REMOTE_SECURE (owner Administrators, locked to SYSTEM+Administrators by
        ensure_remote_dirs) and is deleted in a finally. upload_sensitive avoids putting
        base64 chunks on the command line even on the pure-WinRM chunked fallback.
        """
        # Fail closed: ensure REMOTE_SECURE exists with the restrictive owner + DACL before
        # any secret is uploaded. A warning-and-continue here was a local information leak.
        r = t.run_ps(ps.ensure_remote_dirs(require_admin=True), timeout=60)
        r.raise_for_status("prepare secure dir")
        prelude: list[str] = []
        paths: list[str] = []
        try:
            for name, value in secrets.items():
                log.register_secret(str(value))
                rid = binascii.hexlify(os.urandom(6)).decode()
                p = f"{REMOTE_SECURE}\\winrdp_sec_{rid}.b64"
                b64 = base64.b64encode(str(value).encode("utf-8")).decode("ascii")
                paths.append(p)  # record before upload so a partial failure gets cleaned up
                t.upload_sensitive(b64.encode("ascii"), p)
                prelude.append(
                    f"${name}=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("
                    f"(Get-Content -LiteralPath {ps.ps_string(p)} -Raw)));"
                )
        except Exception:
            self._cleanup_paths(t, paths)
            raise
        return "".join(prelude), paths

    def _cleanup_paths(self, t: Transport, paths: list[str]) -> None:
        if not paths:
            return
        lits = ",".join(ps.ps_string(p) for p in paths)
        try:
            t.run_ps(f"Remove-Item -LiteralPath {lits} -Force -ErrorAction SilentlyContinue", timeout=30)
        except Exception:  # noqa: BLE001
            pass

    def exec_json(
        self,
        body: str,
        *,
        host: Optional[str] = None,
        elevated: bool = False,
        depth: int = 6,
        timeout: int = 120,
        secrets: Optional[dict] = None,
        progress=None,
    ) -> Any:
        """Run a JSON-emitting body (assigns ``$result``) and return parsed data.

        ``secrets`` (name -> plaintext) are staged to admin-only temp files on the box and
        exposed to the body as ``$name`` variables, so a password never appears inline in the
        script / command line. They are deleted after the run.
        """
        if secrets:
            t = self.transport_for(host)
            prelude, paths = self._stage_secrets(t, secrets)
            try:
                return self._exec_json(prelude + body, host=host, elevated=elevated,
                                       depth=depth, timeout=timeout, progress=progress)
            finally:
                self._cleanup_paths(t, paths)
        return self._exec_json(body, host=host, elevated=elevated, depth=depth,
                               timeout=timeout, progress=progress)

    def _exec_json(self, body: str, *, host: Optional[str], elevated: bool, depth: int,
                   timeout: int, progress=None) -> Any:
        script = ps.wrap_json(body, depth=depth)
        if elevated and not self.transport_for(host).is_elevated():
            t = self.transport_for(host)
            r = elevation.run_elevated(t, script, timeout=timeout, progress=progress)
            return ps.parse_json(r.stdout)
        # already-elevated session (or elevated not needed): run directly
        r = self.exec_ps(script, host=host, timeout=timeout, progress=progress)
        return ps.parse_json(r.stdout)

    def run_long(self, script: str, *, host: Optional[str] = None, timeout: int = 1800,
                 progress=None, kill_on_timeout: bool = False) -> ExecResult:
        """Run a long (minutes-scale) command detached, then poll for completion.

        A multi-minute command (a package install, a Windows Update) cannot be held open
        on a single WinRM request — a busy/small box drops the connection. This runs it in
        an independent one-shot Scheduled Task (SYSTEM) and polls a done-marker with short
        calls that survive a mid-install disconnect (the transport self-heals). Use for
        software installs and other long operations instead of a plain elevated exec.

        progress: optional ``callable(elapsed_seconds)`` invoked on each poll, so a caller can
        emit a heartbeat and the op never looks hung.

        kill_on_timeout: stop the task and kill its process tree when the poll deadline
        expires. Off by default — a long install that overran its timeout is usually still
        making progress, so the task and its logs are left for ``task_status`` /
        ``task_stop`` instead (the timeout message names the task).
        """
        t = self.transport_for(host)
        er = elevation.run_elevated(t, script, timeout=timeout, run_as="SYSTEM",
                                    progress=progress, kill_on_timeout=kill_on_timeout)
        return ExecResult(er.stdout, er.stderr, er.rc)

    def run_long_json(self, body: str, *, host: Optional[str] = None, timeout: int = 1800,
                      depth: int = 6, progress=None, kill_on_timeout: bool = False) -> Any:
        """Like :meth:`run_long` but for a JSON-emitting body (assigns ``$result``): always
        takes the detached poll path (so a heartbeat works even on an already-elevated
        session) and returns parsed data. Runs as SYSTEM — use only where that is fine."""
        r = self.run_long(ps.wrap_json(body, depth=depth), host=host, timeout=timeout,
                          progress=progress, kill_on_timeout=kill_on_timeout)
        return ps.parse_json(r.stdout)

    def close(self) -> None:
        # Close persistent shell sessions first (they need the transport to stop remote
        # workers / remove session dirs cleanly) before tearing down transports.
        mgr = getattr(self, "_shell_sessions", None)
        if mgr is not None:
            try:
                mgr.close_all()
            except Exception:  # noqa: BLE001 — shutdown must proceed even if cleanup fails
                pass
        with self._lock:
            for t in self._transports.values():
                try:
                    t.close()
                except Exception:
                    pass
            self._transports.clear()
