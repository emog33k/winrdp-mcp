"""Persistent shell session tools: session_open / session_run / session_close / session_list."""

from __future__ import annotations

from typing import Optional

from ..sessions import SessionManager


def _manager(ctx) -> SessionManager:
    mgr = getattr(ctx, "_shell_sessions", None)
    if mgr is None:
        mgr = SessionManager(ctx)
        try:
            ctx._shell_sessions = mgr
        except Exception:  # noqa: BLE001 — slot-based ctx? keep working without cache
            pass
    return mgr


def register(mcp, ctx) -> None:
    @mcp.tool
    def session_open(host: Optional[str] = None, cwd: str = "",
                     idle_timeout: int = 0) -> dict:
        """Open a persistent PowerShell session on a box (POSIX SSH uses an interactive sh). State — cwd, variables, functions, modules and process env — persists across session_run calls. The Windows worker runs detached (Scheduled Task; survives WinRM reconnects) and exits after idle_timeout seconds idle (default WINRDP_SESSION_IDLE_TIMEOUT=1800). IMPORTANT: remote Windows workers run as SYSTEM (the Scheduled Task principal), not the connected WinRM/SSH account — USERPROFILE, HKCU and file ownership differ; local transports run as the current user (see run_as/context_warning in the response). Returns session_id, host, shell, run_as, context_warning (remote Windows), cwd, created_at, idle_timeout."""
        try:
            return _manager(ctx).open(host=host, cwd=cwd, idle_timeout=idle_timeout)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"{type(e).__name__}: {e}"}

    @mcp.tool
    def session_run(session_id: str, script: str, timeout: int = 120,
                    max_output: int = 0) -> dict:
        """Run PowerShell (or POSIX shell) code in an existing persistent session. Returns ok, status (ok|error|timeout|cancelled), rc, stdout, stderr, truncated, cwd, env (changed process env, secrets masked/redacted), duration_s. On timeout the worker stops the pipeline (status=timeout, rc=124) and the session stays usable; output is capped by max_output (0=server default, -1=unlimited) and known secrets are redacted."""
        try:
            return _manager(ctx).run(session_id, script, timeout=timeout, max_output=max_output)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "session_id": session_id,
                    "error": f"{type(e).__name__}: {e}"}

    @mcp.tool
    def session_close(session_id: str) -> dict:
        """Close a persistent session: stops the worker process tree, unregisters its task and removes its remote session directory (uploaded file/result queues). Safe to call on an already-closed/unknown id."""
        try:
            return _manager(ctx).close(session_id)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "session_id": session_id,
                    "error": f"{type(e).__name__}: {e}"}

    @mcp.tool
    def session_list() -> list:
        """List open persistent sessions with session_id, host, shell, state/alive, run_as (SYSTEM for remote Windows workers, current user for local), context_warning, cwd, env (changed variables, secrets masked), created_at, last_used and idle_timeout."""
        try:
            return _manager(ctx).list()
        except Exception as e:  # noqa: BLE001
            return [{"error": f"{type(e).__name__}: {e}"}]
