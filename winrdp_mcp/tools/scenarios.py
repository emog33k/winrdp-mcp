"""Named controller-side actions with explicit per-run target selection."""
from __future__ import annotations

import asyncio
import inspect
import json
import re
import sqlite3
import time
from contextlib import closing

from .. import config, progress
from ..progress import Context
from .hosts import _select


def _check_name(name):
    if not re.fullmatch(r"[\w.-]{1,80}", name) or name in (".", ".."):
        raise ValueError("use 1-80 letters, digits, dots, underscores or hyphens")


def _db():
    db = sqlite3.connect(config.data_dir() / "scenarios.sqlite3", isolation_level=None)
    db.execute("CREATE TABLE IF NOT EXISTS scenarios(name TEXT PRIMARY KEY, body BLOB NOT NULL)")
    return db


def _targets(ctx, host, aliases, tag, all_hosts):
    if sum(map(bool, (host, aliases, tag, all_hosts))) > 1:
        raise ValueError("choose one of host, aliases, tag or all_hosts")
    if aliases:
        names = [a.strip() for a in aliases.split(",") if a.strip()]
        targets = list(dict.fromkeys(ctx.resolve(a).alias for a in names))
    elif all_hosts or tag:
        targets = _select(ctx, "", tag)
    else:
        targets = [ctx.resolve(host).alias]
    if not targets:
        raise ValueError("no matching hosts")
    return targets


def register(mcp, ctx):
    from ..server import DESTRUCTIVE, _jsonable

    registry = getattr(mcp, "_winrdp_tool_registry", {})

    def validate(calls):
        if not isinstance(calls, list) or not 1 <= len(calls) <= 100:
            raise ValueError("provide 1-100 steps")
        for step in calls:
            if not isinstance(step, dict) or set(step) - {"tool", "args"}:
                raise ValueError("expected {tool, args} steps")
            tool, args = step.get("tool"), step.get("args", {})
            fn = registry.get(tool)
            if (not fn or tool in DESTRUCTIVE or tool in ("batch", "add_host") or tool.startswith("scenario_")
                    or "host" not in inspect.signature(fn).parameters):
                raise ValueError(f"unavailable or unsupported scenario tool: {tool}")
            if not isinstance(args, dict) or {"host", "mcp_ctx"} & args.keys():
                raise ValueError("select hosts at run time, outside step args")
            inspect.signature(fn).bind(host="target", **args)

    @mcp.tool
    def scenario_save(name: str, script: str = "", calls: list[dict] | None = None,
                      overwrite: bool = False) -> dict:
        """Save a PowerShell command or ordered host-scoped batch steps [{tool,args}].
        Stored locally using the vault key. Do not embed secrets. No commands run on save."""
        _check_name(name)
        if bool(script.strip()) == (calls is not None):
            raise ValueError("provide exactly one of script or calls")
        if calls is None:
            calls = [{"tool": "run_powershell", "args": {"script": script}}]
        validate(calls)
        payload = ctx.vault._fernet.encrypt(json.dumps({"name": name, "calls": calls}).encode())
        with closing(_db()) as db:
            try:
                db.execute("INSERT OR REPLACE INTO scenarios VALUES (?,?)" if overwrite else
                           "INSERT INTO scenarios VALUES (?,?)", (name, payload))
            except sqlite3.IntegrityError as e:
                raise ValueError("scenario exists, use overwrite=True to replace") from e
        return {"name": name, "steps": len(calls)}

    @mcp.tool
    def scenario_list() -> dict:
        """List saved scenario names without exposing commands."""
        with closing(_db()) as db:
            return {"scenarios": [r[0] for r in db.execute("SELECT name FROM scenarios ORDER BY name")]}

    def load(name):
        _check_name(name)
        with closing(_db()) as db:
            row = db.execute("SELECT body FROM scenarios WHERE name=?", (name,)).fetchone()
        if not row:
            raise ValueError("unknown scenario")
        data = json.loads(ctx.vault._fernet.decrypt(row[0]))
        if data["name"] != name:
            raise ValueError("scenario name mismatch")
        return data

    @mcp.tool
    def scenario_show(name: str) -> dict:
        """Inspect saved commands and arguments without running them."""
        return load(name)

    @mcp.tool
    def scenario_delete(name: str) -> dict:
        """Delete a saved scenario from this controller."""
        _check_name(name)
        with closing(_db()) as db:
            return {"deleted": bool(db.execute("DELETE FROM scenarios WHERE name=?", (name,)).rowcount)}

    @mcp.tool
    async def scenario_run(name: str, host: str = "", aliases: str = "", tag: str = "",
                           all_hosts: bool = False, dry_run: bool = False,
                           max_parallel: int = 4, continue_on_error: bool = False,
                           mcp_ctx: Context | None = None) -> dict:
        """Run saved steps on the active host or choose host, aliases CSV, tag or all_hosts=True.
        dry_run previews resolved targets and commands. Stop each host on failure by default."""
        if not 1 <= max_parallel <= 32:
            raise ValueError("max_parallel must be 1-32")
        calls = load(name)["calls"]
        validate(calls)
        targets = _targets(ctx, host, aliases, tag, all_hosts)
        if dry_run:
            return {"name": name, "hosts": targets, "calls": calls, "dry_run": True}
        gate = asyncio.Semaphore(max_parallel)
        total = len(targets) * len(calls)
        completed = 0

        async def run(alias):
            nonlocal completed
            results = []
            async with gate:
                for i, step in enumerate(calls, 1):
                    tool = step["tool"]
                    label = f"{alias} step {i}/{len(calls)} {tool}"
                    await progress.milestone(mcp_ctx, completed, total, label)
                    started = time.monotonic()
                    try:
                        fn = registry[tool]
                        args = dict(step.get("args", {}), host=alias)
                        if "plain_text" in inspect.signature(fn).parameters:
                            args["plain_text"] = False  # keep the exit code for failure handling
                        with progress.step(label):
                            if inspect.iscoroutinefunction(fn):
                                value = await fn(**args)
                            else:
                                value = await asyncio.to_thread(fn, **args)
                        out = _jsonable(value)
                        ok = not (isinstance(out, dict) and (out.get("error") or
                                  out.get("ok") is False or out.get("rc") not in (0, None)))
                        item = {"ok": ok, "result": out}
                    except Exception as exc:
                        item = {"ok": False, "error": str(exc)}
                    item.update(tool=tool, elapsed_s=round(time.monotonic() - started, 3))
                    results.append(item)
                    completed += 1
                    await progress.milestone(mcp_ctx, completed, total, label + " finished")
                    if not item["ok"] and not continue_on_error:
                        break
            return {"ok": all(r["ok"] for r in results), "steps": results,
                    "skipped": len(calls) - len(results)}

        rows = await asyncio.gather(*(run(alias) for alias in targets))
        return {"name": name, "ok": all(row["ok"] for row in rows),
                "hosts": targets, "results": dict(zip(targets, rows))}
