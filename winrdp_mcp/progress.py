"""Progress-notification helper (MCP 2026 progress).

A tool declares an optional ``mcp_ctx: Context | None = None`` parameter — FastMCP injects
the live request Context there and hides it from the tool's input schema. Wrap it in
:class:`Progress` and call ``.report(...)`` at each milestone of a long operation.

Everything here is best-effort and safe to call unconditionally:
  * no Context (older FastMCP, or the client sent no progressToken) -> no-op;
  * ``report_progress`` is async and a sync tool runs in a worker thread, so we bridge the
    call back onto the event loop with ``anyio.from_thread.run``; if we're not in such a
    thread (or the bridge fails), we swallow it rather than break the tool.
"""

from __future__ import annotations

import asyncio
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from time import monotonic
from typing import Optional
from uuid import uuid4

import anyio

from . import config

try:  # the live request context type FastMCP injects
    from fastmcp import Context
except Exception:  # pragma: no cover
    Context = None  # type: ignore[assignment]


class Progress:
    """Best-effort progress reporter wrapping an injected FastMCP Context."""

    def __init__(self, mcp_ctx: Optional["Context"] = None, total: Optional[float] = None) -> None:
        self._ctx = mcp_ctx
        self.total = total

    @property
    def active(self) -> bool:
        return self._ctx is not None

    def report(self, progress: float, message: Optional[str] = None,
               total: Optional[float] = None) -> None:
        activity = _current.get()
        if activity and not _step.get():
            activity.last = (progress, self.total if total is None else total, monotonic())
        if self._ctx is None:
            return
        t = total if total is not None else self.total
        try:
            anyio.from_thread.run(self._ctx.report_progress, float(progress), t, message)
        except Exception:  # noqa: BLE001 — not in a worker-thread portal, or client has no token
            pass

    def heartbeat(self, message: str, start: float = 5.0, cap: float = 95.0):
        """Return a ``callback(elapsed_seconds)`` for a poll loop, so a long single blocking
        operation keeps emitting "still running — Ns" instead of looking hung. The reported
        value climbs ~1%/s from ``start`` and sticks at ``cap`` until the final report(100)."""
        def cb(elapsed: float) -> None:
            self.report(min(cap, start + elapsed), f"{message} — {int(elapsed)}s elapsed")
        return cb

# The object is shared with worker threads via AnyIO's context propagation.
# Only the request task owns the registry. Never put script text or output in it.
@dataclass
class Activity:
    tool: str
    host: str
    timeout: int | None
    started: float = field(default_factory=monotonic)
    phase: str = "waiting for result"
    last: tuple = (0, None, 0.0)
    steps: dict = field(default_factory=dict)
    changed: float = field(default_factory=monotonic)

    def snapshot(self):
        elapsed = round(monotonic() - self.started, 1)
        n, total, updated = self.last
        return dict(tool=self.tool, host=self.host, phase=self.phase, elapsed_s=elapsed,
                    active_steps=self.steps.copy(), phase_age_s=round(monotonic() - self.changed, 1),
                    timeout_s=self.timeout, progress=n, total=total,
                    last_progress_s_ago=round(monotonic() - updated, 1) if updated else None)


_current: ContextVar[Activity | None] = ContextVar("winrdp_activity", default=None)


_step: ContextVar[str] = ContextVar("winrdp_step", default="")


@contextmanager
def step(label):
    activity = _current.get()
    token = _step.set(label)
    try:
        phase("started")
        yield
    finally:
        if activity:
            activity.steps.pop(label, None)
        _step.reset(token)


def phase(message: str) -> None:
    activity = _current.get()
    if activity:
        activity.changed = monotonic()
        if _step.get():
            activity.steps[_step.get()] = message
        else:
            activity.phase = message


def install(mcp):
    """Report elapsed wait independently of remote activity and any actual counters."""
    try:
        from fastmcp.server.middleware import Middleware
    except ImportError:
        return

    running = {}

    @mcp.tool
    async def operation_status() -> dict:
        """List in-flight calls in this MCP process. Elapsed time is not proof of remote progress."""
        return {"running": {key: op.snapshot() for key, op in running.items()}}

    class ActivityMiddleware(Middleware):
        async def on_call_tool(self, context, call_next):
            name = context.message.name
            if name == "operation_status":
                return await call_next(context)
            args = context.message.arguments or {}
            timeout = args.get("timeout", 120 if name in ("run_powershell", "run_cmd") else None)
            op = Activity(name, str(args.get("host") or ""), timeout)
            key = uuid4().hex[:12]
            token = _current.set(op)
            running[key] = op
            interval = max(0, config.env_int("WINRDP_HEARTBEAT_SECONDS", 5))
            fctx = context.fastmcp_context

            async def heartbeat():
                while True:
                    await anyio.sleep(interval)
                    n, total, updated = op.last
                    elapsed = int(monotonic() - op.started)
                    states = list(op.steps.copy().items())
                    detail = ", ".join(f"{k} {v}" for k, v in states[:4]) or op.phase
                    msg = f"{name} {op.host} [{key}] {detail}, {elapsed}s elapsed"
                    if isinstance(timeout, int) and timeout > 0:
                        msg += f", timeout setting {timeout}s"
                        if elapsed >= timeout:
                            msg += ", still awaiting response"
                    if updated:
                        msg += f", last progress report {int(monotonic() - updated)}s ago"
                    try:
                        with anyio.move_on_after(2):
                            await fctx.report_progress(n, total, msg)
                    except Exception:
                        return

            try:
                if not interval or fctx is None:
                    return await call_next(context)
                task = asyncio.create_task(heartbeat())
                try:
                    return await call_next(context)
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            finally:
                running.pop(key, None)
                _current.reset(token)

    mcp.add_middleware(ActivityMiddleware())


async def milestone(ctx, done, total, label):
    phase(label)
    op = _current.get()
    if op:
        op.last = (done, total, monotonic())
    if ctx:
        try:
            await ctx.report_progress(done, total, label)
        except Exception:
            pass
