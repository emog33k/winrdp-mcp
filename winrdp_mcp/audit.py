"""Append-only local JSONL audit log of MCP tool calls (redacted, rotated)."""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any, Optional

from . import config, log

_log = log.get("audit")
_lock = threading.Lock()
_MAX_ARG_CHARS = 2000
_DEFAULT_MAX_BYTES = 2 * 1024 * 1024
_DEFAULT_BACKUPS = 3

_SENSITIVE_SUBSTRINGS = (
    "password", "passwd", "secret", "token", "authorization", "cookie",
    "credential", "private_key", "api_key", "apikey", "access_key", "auth_key",
)


def enabled() -> bool:
    raw = os.environ.get("WINRDP_AUDIT_LOG", "").strip().lower()
    return raw not in ("0", "false", "off", "no")


def path():
    return config.data_dir() / "audit.log"


def max_bytes() -> int:
    return max(1024, config.env_int("WINRDP_AUDIT_MAX_BYTES", _DEFAULT_MAX_BYTES))


def backups() -> int:
    return max(0, min(50, config.env_int("WINRDP_AUDIT_BACKUPS", _DEFAULT_BACKUPS)))


def _is_sensitive_key(key: Any) -> bool:
    low = str(key or "").lower().replace("-", "_")
    if low in ("key", "pwd", "pass"):
        return True
    return any(tok in low for tok in _SENSITIVE_SUBSTRINGS)


def redact_value(value: Any, *, key: Optional[str] = None, _depth: int = 0) -> Any:
    """Recursively redact secrets and cap long strings for audit storage."""
    if key is not None and _is_sensitive_key(key):
        if value not in (None, ""):
            return "***"
    if _depth > 8:
        return "[max depth]"
    if isinstance(value, str):
        scrubbed = log.redact(value)
        if len(scrubbed) > _MAX_ARG_CHARS:
            return scrubbed[:_MAX_ARG_CHARS] + (
                f"... [truncated {len(scrubbed) - _MAX_ARG_CHARS} chars]")
        return scrubbed
    if isinstance(value, dict):
        return {str(k): redact_value(v, key=str(k), _depth=_depth + 1)
                for k, v in list(value.items())[:200]}
    if isinstance(value, (list, tuple)):
        return [redact_value(v, _depth=_depth + 1) for v in list(value)[:200]]
    if isinstance(value, (bytes, bytearray)):
        return f"<{len(value)} bytes>"
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    return redact_value(str(value), _depth=_depth + 1)


def redact_args(args: Any) -> Any:
    if args is None:
        return {}
    return redact_value(args)


def summarize_result(result: Any) -> dict:
    data = None
    if isinstance(result, dict):
        data = result
    else:
        for attr in ("structured_content", "data"):
            try:
                v = getattr(result, attr, None)
            except Exception:  # noqa: BLE001
                v = None
            if isinstance(v, dict):
                data = v
                break
    if not isinstance(data, dict):
        return {}
    out: dict = {}
    for k in ("rc", "ok", "status", "closed", "count", "truncated", "bytes"):
        v = data.get(k)
        if isinstance(v, (bool, int, float)) or (isinstance(v, str) and len(v) <= 200):
            out[k] = v
    if data.get("error"):
        out["error"] = log.redact(str(data["error"]))[:300]
    return out


def _rotate(p) -> None:
    keep = backups()
    if keep <= 0:
        try:
            p.unlink()
        except OSError:
            pass
        return
    for i in range(keep, 0, -1):
        src = p.with_name(f"{p.name}.{i}")
        dst = p.with_name(f"{p.name}.{i + 1}") if i < keep else None
        if src.exists():
            try:
                if dst is None:
                    src.unlink()
                else:
                    os.replace(src, dst)
            except OSError:
                pass
    try:
        os.replace(p, p.with_name(f"{p.name}.1"))
    except OSError:
        try:
            p.unlink()
        except OSError:
            pass


def record(tool: str, host, ok: bool, ms: float, error: Optional[str],
           args: Any = None, summary: Optional[dict] = None) -> None:
    """Append one redacted JSONL record. Never raises (auditing must not break tools)."""
    if not enabled():
        return
    try:
        line: dict = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "tool": tool,
            "host": str(host) if host else None,
            "ok": bool(ok),
            "duration_ms": round(float(ms), 1),
        }
        red_args = redact_args(args)
        if red_args:
            line["args"] = red_args
        if isinstance(summary, dict) and summary:
            line["summary"] = redact_value(summary)
            for k in ("rc", "status"):
                if k in summary and k not in line:
                    line[k] = summary[k]
        if error:
            line["error"] = log.redact(str(error))
        p = path()
        p.parent.mkdir(parents=True, exist_ok=True)
        with _lock:
            try:
                if p.exists() and p.stat().st_size >= max_bytes():
                    _rotate(p)
            except OSError:
                pass
            with open(p, "a", encoding="utf-8") as f:
                f.write(json.dumps(line, ensure_ascii=False, default=str) + "\n")
            if os.name != "nt":
                try:
                    os.chmod(p, 0o600)
                except OSError:
                    pass
    except Exception as e:  # noqa: BLE001 — auditing must never break a tool call
        _log.debug("audit write failed: %s", e)


def tail(limit: int = 50, *, tool: str = "", host: str = "", query: str = "",
         include_rotated: bool = False) -> list[dict]:
    """Return the last matching audit entries (oldest→newest within the returned slice)."""
    p = path()
    files = [p]
    if include_rotated:
        for i in range(1, backups() + 1):
            b = p.with_name(f"{p.name}.{i}")
            if b.exists():
                files.append(b)
    lines: list[str] = []
    for f in reversed(files):  # oldest rotation first
        if not f.exists():
            continue
        try:
            lines.extend(f.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
    tlow = (tool or "").strip().lower()
    hlow = (host or "").strip().lower()
    qlow = (query or "").strip().lower()
    out: list[dict] = []
    for raw in lines:
        if not raw.strip():
            continue
        try:
            rec = json.loads(raw)
        except json.JSONDecodeError:
            continue
        if not isinstance(rec, dict):
            continue
        if tlow and str(rec.get("tool") or "").lower() != tlow:
            continue
        if hlow and str(rec.get("host") or "").lower() != hlow:
            continue
        if qlow and qlow not in raw.lower():
            continue
        out.append(rec)
    n = max(1, int(limit))
    if len(out) > n:
        out = out[-n:]
    return out
