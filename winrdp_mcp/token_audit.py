"""Token-use audit: offline schema/description sizing + runtime per-call metrics.

Two complementary views of where context tokens go:

1. :func:`tool_token_report` measures every registered MCP tool's advertised definition
   (name + description + input schema + annotations) the way a client would receive it.
   Run it from the CLI::

       python -m winrdp_mcp audit-tokens --top 30
       python -m winrdp_mcp audit-tokens --output tokens-baseline.json
       python -m winrdp_mcp audit-tokens --baseline tokens-baseline.json

   Uses ``tiktoken`` when available (optional); otherwise a deterministic ~chars/4
   approximation that is accurate enough for ranking bloated tools and comparing versions.

2. Optional runtime metrics (``WINRDP_TOOL_METRICS=1``) append one JSONL record per tool
   call with the result's character/token size, duration, error flag, and a hash of the
   arguments (never the arguments themselves). ``python -m winrdp_mcp token-report``
   aggregates it per tool: call_count, avg/p95/max output tokens, total, error_rate,
   duplicate_calls — showing which calls actually flood the model context.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import statistics
import threading
import time
from typing import Any, Optional

from . import config, log

_log = log.get("tokens")
_metrics_lock = threading.Lock()

_ENCODERS: dict[str, Any] = {}
_PROVIDER_USED = "approx"


def count_tokens(text: str, provider: str = "auto", encoding: str = "cl100k_base") -> int:
    """Count tokens in ``text``. provider: auto|tiktoken|approx.

    Falls back to a deterministic approximation (~4 chars/token, with a small penalty for
    long runs and non-ASCII) when tiktoken is not installed or fails to load.
    """
    global _PROVIDER_USED
    if not text:
        return 0
    if provider in ("auto", "tiktoken"):
        try:
            import tiktoken  # type: ignore

            enc = _ENCODERS.get(encoding)
            if enc is None:
                enc = tiktoken.get_encoding(encoding)
                _ENCODERS[encoding] = enc
            _PROVIDER_USED = f"tiktoken:{encoding}"
            return len(enc.encode(text, disallowed_special=()))
        except Exception:  # noqa: BLE001 — optional dependency / offline cache missing
            if provider == "tiktoken":
                _log.debug("tiktoken unavailable; falling back to approximation")
    _PROVIDER_USED = "approx"
    # Deterministic heuristic: ASCII ~4 chars/token; CJK/Cyrillic ~2 chars/token.
    ascii_chars = sum(1 for ch in text if ord(ch) < 128)
    other_chars = len(text) - ascii_chars
    # JSON/code punctuation tokenizes a bit worse than prose; 3.7 is a decent middle.
    return max(1, int(math.ceil(ascii_chars / 3.7 + other_chars / 2.2)))


def _schema_of(tool: Any) -> dict:
    params = getattr(tool, "parameters", None)
    if isinstance(params, dict):
        return params
    if params is not None:
        try:
            return params.model_dump(exclude_none=True)
        except Exception:  # noqa: BLE001
            return {}
    # Older FastMCP/MCP Tool uses inputSchema
    for attr in ("inputSchema", "input_schema"):
        v = getattr(tool, attr, None)
        if isinstance(v, dict):
            return v
    return {}


def _annotations_of(tool: Any) -> dict:
    ann = getattr(tool, "annotations", None)
    if ann is None:
        return {}
    if isinstance(ann, dict):
        return ann
    try:
        return ann.model_dump(exclude_none=True)
    except Exception:  # noqa: BLE001
        try:
            return {k: v for k, v in vars(ann).items() if v is not None}
        except Exception:  # noqa: BLE001
            return {}


def _dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def measure_tool(tool: Any, provider: str = "auto") -> dict:
    """Measure one tool definition's token cost breakdown."""
    name = str(getattr(tool, "name", "") or "")
    desc = str(getattr(tool, "description", "") or "")
    schema = _schema_of(tool)
    ann = _annotations_of(tool)
    schema_json = _dump(schema)
    ann_json = _dump(ann) if ann else ""
    name_json = _dump(name)
    desc_json = _dump(desc)
    whole = _dump({"name": name, "description": desc, "inputSchema": schema,
                   **({"annotations": ann} if ann else {})})
    return {
        "name": name,
        "total_tokens": count_tokens(whole, provider),
        "description_tokens": count_tokens(desc_json, provider),
        "schema_tokens": count_tokens(schema_json, provider),
        "name_tokens": count_tokens(name_json, provider),
        "annotations_tokens": count_tokens(ann_json, provider),
        "description_chars": len(desc),
        "schema_chars": len(schema_json),
        "parameters": len(schema.get("properties") or {}) if isinstance(schema, dict) else 0,
        "required": len(schema.get("required") or []) if isinstance(schema, dict) else 0,
    }


def measure_tool_list(tools: list, provider: str = "auto") -> dict:
    """Build a report from a list of FastMCP/MCP tool objects."""
    rows = [measure_tool(t, provider) for t in tools]
    rows.sort(key=lambda r: r["total_tokens"], reverse=True)
    total = sum(r["total_tokens"] for r in rows)
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "provider": _PROVIDER_USED,
        "tool_count": len(rows),
        "total_tokens": total,
        "description_tokens": sum(r["description_tokens"] for r in rows),
        "schema_tokens": sum(r["schema_tokens"] for r in rows),
        "tools": rows,
    }


async def async_tool_token_report(mcp, provider: str = "auto") -> dict:
    tools = await mcp.list_tools()
    return measure_tool_list(list(tools), provider)


def tool_token_report(profile: Optional[str] = None, provider: str = "auto") -> dict:
    """Build the server and measure its advertised tool definitions."""
    import asyncio

    from .server import build_server

    old_profile = os.environ.get("WINRDP_PROFILE")
    old_enabled = os.environ.get("WINRDP_ENABLED_TOOLS")
    old_disabled = os.environ.get("WINRDP_DISABLED_TOOLS")
    try:
        if profile:
            os.environ["WINRDP_PROFILE"] = profile
        mcp, ctx = build_server()
        try:
            report = asyncio.run(async_tool_token_report(mcp, provider))
        finally:
            ctx.close()
    finally:
        for key, old in (("WINRDP_PROFILE", old_profile), ("WINRDP_ENABLED_TOOLS", old_enabled),
                         ("WINRDP_DISABLED_TOOLS", old_disabled)):
            if old is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = old
    report["profile"] = profile or old_profile or "full"
    return report


def compare_reports(baseline: dict, current: dict, threshold_percent: float = 5.0) -> dict:
    """Diff two token reports by tool name; list added/removed/changed beyond threshold."""
    base = {r["name"]: r for r in baseline.get("tools", [])}
    cur = {r["name"]: r for r in current.get("tools", [])}
    added = [cur[n] for n in sorted(set(cur) - set(base))]
    removed = [base[n] for n in sorted(set(base) - set(cur))]
    changed = []
    for n in sorted(set(base) & set(cur)):
        b, c = base[n]["total_tokens"], cur[n]["total_tokens"]
        pct = ((c - b) / b * 100.0) if b else (100.0 if c else 0.0)
        if abs(pct) >= threshold_percent or c != b and threshold_percent <= 0:
            changed.append({"name": n, "before": b, "after": c, "delta": c - b,
                            "percent": round(pct, 1)})
    changed.sort(key=lambda x: abs(x["delta"]), reverse=True)
    total_before = int(baseline.get("total_tokens") or 0)
    total_after = int(current.get("total_tokens") or 0)
    total_pct = ((total_after - total_before) / total_before * 100.0) if total_before else 0.0
    return {
        "total_before": total_before,
        "total_after": total_after,
        "total_delta": total_after - total_before,
        "total_percent": round(total_pct, 1),
        "tools_before": len(base),
        "tools_after": len(cur),
        "added": added,
        "removed": removed,
        "changed": changed,
        "threshold_percent": threshold_percent,
    }


def render_report(report: dict, top: int = 25) -> str:
    """Human-readable table for audit-tokens."""
    rows = report.get("tools", [])
    shown = rows[:top] if top and top > 0 else rows
    lines = [
        f"Tools: {report.get('tool_count')}  Total schema tokens: {report.get('total_tokens')} "
        f"(provider={report.get('provider')}, profile={report.get('profile', '?')})",
        f"Breakdown: descriptions={report.get('description_tokens')} "
        f"schemas={report.get('schema_tokens')} "
        f"other={int(report.get('total_tokens', 0)) - int(report.get('description_tokens', 0)) - int(report.get('schema_tokens', 0))}",
        "",
        f"{'tokens':>8} {'desc':>7} {'schema':>7} {'name':>5}  tool",
    ]
    for r in shown:
        lines.append(f"{r['total_tokens']:>8} {r['description_tokens']:>7} "
                     f"{r['schema_tokens']:>7} {r['name_tokens']:>5}  {r['name']}")
    if top and top > 0 and len(rows) > top:
        rest = rows[top:]
        lines.append(f"... +{len(rest)} more tools ({sum(r['total_tokens'] for r in rest)} tokens); "
                     "use --top 0 for all")
    return "\n".join(lines)


def render_compare(cmp: dict) -> str:
    lines = [
        f"Total tokens: {cmp['total_before']} -> {cmp['total_after']} "
        f"({cmp['total_delta']:+d}, {cmp['total_percent']:+.1f}%)  "
        f"tools: {cmp['tools_before']} -> {cmp['tools_after']}",
    ]
    if cmp.get("added"):
        lines.append(f"Added tools ({len(cmp['added'])}): " +
                     ", ".join(f"{r['name']}({r['total_tokens']})" for r in cmp["added"][:30]))
    if cmp.get("removed"):
        lines.append(f"Removed tools ({len(cmp['removed'])}): " +
                     ", ".join(f"{r['name']}({r['total_tokens']})" for r in cmp["removed"][:30]))
    if cmp.get("changed"):
        lines.append(f"Changed beyond {cmp['threshold_percent']}%:")
        for c in cmp["changed"][:30]:
            lines.append(f"  {c['name']}: {c['before']} -> {c['after']} "
                         f"({c['delta']:+d}, {c['percent']:+.1f}%)")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Runtime per-call metrics
# ---------------------------------------------------------------------------
def metrics_path() -> str:
    override = os.environ.get("WINRDP_TOOL_METRICS_FILE")
    if override:
        return override
    return str(config.data_dir() / "tool_metrics.jsonl")


def metrics_enabled() -> bool:
    return config.env_bool("WINRDP_TOOL_METRICS", False)


def record_call_metric(tool: str, args: Any, ok: bool, duration_ms: float,
                       result: Any, error: Optional[str] = None) -> None:
    """Append one compact JSONL metric record (no raw args/results — sizes + hashes only)."""
    try:
        out_text = result if isinstance(result, str) else json.dumps(
            result, ensure_ascii=False, default=str)
        args_json = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
        line = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool": tool,
            "ok": bool(ok),
            "duration_ms": round(duration_ms, 1),
            "output_chars": len(out_text),
            "output_tokens": count_tokens(out_text, "approx"),
            "args_tokens": count_tokens(args_json, "approx"),
            "args_hash": hashlib.sha1(args_json.encode("utf-8", "replace")).hexdigest()[:12],
            "error": (log.redact(error)[:300] if error else None),
        }
        p = metrics_path()
        os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
        with _metrics_lock:
            with open(p, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False) + "\n")
    except Exception as e:  # noqa: BLE001 — metrics must never break tool calls
        _log.debug("token metric write failed: %s", e)


def summarize_metrics(path: Optional[str] = None) -> dict:
    """Aggregate tool_metrics.jsonl into per-tool token/call statistics."""
    p = path or metrics_path()
    rows: list[dict] = []
    if os.path.isfile(p):
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    continue
    by_tool: dict[str, list[dict]] = {}
    arg_counts: dict[tuple[str, str], int] = {}
    for r in rows:
        name = str(r.get("tool") or "?")
        by_tool.setdefault(name, []).append(r)
        key = (name, str(r.get("args_hash") or ""))
        arg_counts[key] = arg_counts.get(key, 0) + 1
    stats = []
    for name, items in by_tool.items():
        out_tokens = [int(i.get("output_tokens") or 0) for i in items]
        in_tokens = [int(i.get("args_tokens") or 0) for i in items]
        durations = [float(i.get("duration_ms") or 0) for i in items]
        errors = sum(1 for i in items if not i.get("ok"))
        err_tokens = sum(int(i.get("output_tokens") or 0) for i in items if not i.get("ok"))
        out_sorted = sorted(out_tokens)

        def p95(vals: list[int]) -> int:
            if not vals:
                return 0
            k = max(0, min(len(vals) - 1, int(math.ceil(len(vals) * 0.95)) - 1))
            return vals[k]

        dup = sum(1 for (t, _), c in arg_counts.items() if t == name and c > 1)
        stats.append({
            "tool": name,
            "call_count": len(items),
            "input_tokens_total": sum(in_tokens),
            "output_tokens_total": sum(out_tokens),
            "total_tokens": sum(in_tokens) + sum(out_tokens),
            "avg_output_tokens": round(statistics.fmean(out_tokens), 1) if out_tokens else 0,
            "p95_output_tokens": p95(out_sorted),
            "max_output_tokens": max(out_tokens) if out_tokens else 0,
            "avg_duration_ms": round(statistics.fmean(durations), 1) if durations else 0,
            "error_count": errors,
            "error_rate": round(errors / len(items), 3) if items else 0,
            "error_output_tokens": err_tokens,
            "duplicate_calls": dup,
        })
    stats.sort(key=lambda r: r["total_tokens"], reverse=True)
    return {
        "source": p,
        "records": len(rows),
        "tools": len(stats),
        "total_tokens": sum(s["total_tokens"] for s in stats),
        "total_output_tokens": sum(s["output_tokens_total"] for s in stats),
        "stats": stats,
    }


def render_metrics(summary: dict, top: int = 30) -> str:
    rows = summary.get("stats", [])
    shown = rows[:top] if top and top > 0 else rows
    lines = [
        f"Records: {summary.get('records')}  Tools: {summary.get('tools')}  "
        f"Estimated tokens: {summary.get('total_tokens')} "
        f"(output={summary.get('total_output_tokens')}; approx chars-based)",
        "",
        f"{'total':>9} {'calls':>5} {'avg_out':>7} {'p95':>7} {'max':>7} "
        f"{'err%':>5} {'dups':>4}  tool",
    ]
    for r in shown:
        lines.append(
            f"{r['total_tokens']:>9} {r['call_count']:>5} {r['avg_output_tokens']:>7} "
            f"{r['p95_output_tokens']:>7} {r['max_output_tokens']:>7} "
            f"{r['error_rate'] * 100:>5.0f} {r['duplicate_calls']:>4}  {r['tool']}")
    if top and top > 0 and len(rows) > top:
        lines.append(f"... +{len(rows) - top} more tools")
    return "\n".join(lines)
