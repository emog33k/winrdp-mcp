"""Token/output efficiency helpers: spill large outputs to disk + compact payloads.

Two layers work together:

* Tool-level truncation (:func:`spill_text`) for command runners (`run_powershell`,
  `run_cmd`, `run_python`, `run_script`): when a stream exceeds its character cap, the
  inline preview keeps the existing "truncated" marker and gains a reference to the
  saved full output under ``<data_dir>/outputs/`` (owner-only, redacted).
* Server-level automatic compaction (:func:`compact_payload`, wired as FastMCP middleware
  in :mod:`winrdp_mcp.server`): any text tool result larger than
  ``WINRDP_RESPONSE_MAX_CHARS`` (default 60,000 chars; ``0`` disables) is replaced by a
  compact JSON envelope with a short preview plus ``full_output_path`` metadata. This
  catches noisy list/report tools and base64 JSON fallbacks without changing schemas of
  normal-sized responses. Binary ``ImageContent`` blocks are left untouched.

Environment:
  WINRDP_RESPONSE_MAX_CHARS      max inline text result chars (default 60000; 0 disables)
  WINRDP_COMPACT_PREVIEW_CHARS   preview chars kept in the compact envelope (default 4000)
  WINRDP_SAVE_FULL_OUTPUT        0 disables writing spilled full outputs (default 1)
"""
from __future__ import annotations

import json
import os
import re
import time

from . import config, log

DEFAULT_RESPONSE_MAX_CHARS = 60_000
DEFAULT_PREVIEW_CHARS = 4_000

_SAFE_TOOL = re.compile(r"[^A-Za-z0-9_.-]+")


def save_full_output_enabled() -> bool:
    return config.env_bool("WINRDP_SAVE_FULL_OUTPUT", True)


def response_limit() -> int:
    """Max inline text tool-result characters before automatic compaction (0 = off)."""
    return max(0, config.env_int("WINRDP_RESPONSE_MAX_CHARS", DEFAULT_RESPONSE_MAX_CHARS))


def preview_limit() -> int:
    return max(0, config.env_int("WINRDP_COMPACT_PREVIEW_CHARS", DEFAULT_PREVIEW_CHARS))


def outputs_dir():
    """Per-user owner-only directory for spilled full outputs."""
    d = config.data_dir() / "outputs"
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    return d


def _safe_name(tool: str) -> str:
    name = _SAFE_TOOL.sub("_", str(tool or "tool")).strip("._")[:60]
    return name or "tool"


def _write_private(tool: str, data: bytes, suffix: str) -> str:
    name = f"{time.strftime('%Y%m%d_%H%M%S')}_{_safe_name(tool)}_{os.urandom(4).hex()}.{suffix}"
    path = outputs_dir() / name
    flags = (os.O_WRONLY | os.O_CREAT | os.O_EXCL
             | getattr(os, "O_NOFOLLOW", 0))
    fd = os.open(path, flags, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as f:
            fd = -1
            f.write(data)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
    return str(path)


def save_full_output(tool: str, text: str, *, suffix: str = "txt",
                     redact: bool = True) -> dict:
    """Write full text output to a private file (redacted by default); never raises."""
    raw = text if isinstance(text, str) else str(text)
    if not save_full_output_enabled():
        return {"path": "", "bytes": 0, "chars": len(raw), "redacted": False,
                "saved": False, "error": "disabled by WINRDP_SAVE_FULL_OUTPUT"}
    body = log.redact(raw) if redact else raw
    data = body.encode("utf-8", "replace")
    try:
        path = _write_private(tool, data, suffix)
        return {"path": path, "bytes": len(data), "chars": len(body),
                "redacted": bool(redact), "saved": True, "error": None}
    except OSError as e:
        log.get("compact").debug("save_full_output failed: %s", e)
        return {"path": "", "bytes": len(data), "chars": len(body),
                "redacted": bool(redact), "saved": False, "error": str(e)}


def save_binary_output(tool: str, data: bytes, suffix: str = "bin") -> dict:
    """Write binary output (screenshot/GIF) to a private file; never raises."""
    try:
        path = _write_private(tool, data, suffix)
        return {"path": path, "bytes": len(data), "saved": True, "error": None}
    except OSError as e:
        return {"path": "", "bytes": len(data), "saved": False, "error": str(e)}


def _note(removed: int, total_bytes: int, path: str, full: bool = True) -> str:
    extra = ""
    if path:
        extra = f"; full output saved: {path}"
    if full:
        hint = "pass max_output=-1 for inline full output"
    else:
        hint = "rerun with narrower filters or read full_output_path"
    return (f"\n... [truncated {removed} chars; {total_bytes} bytes total{extra}; "
            f"{hint}]")


def spill_text(text: str, limit: int, *, tool: str, stream: str = "output",
               suffix: str = "txt") -> tuple[str, bool, int, str]:
    """Cap a text stream; when truncated, save the full text and reference it.

    Returns ``(preview, truncated, original_bytes, full_output_path)``. Mirrors
    :func:`winrdp_mcp.ps.cap_output` semantics (``limit <= 0`` = unlimited) but keeps the
    complete stream on disk for follow-up reads.
    """
    raw = text or ""
    nbytes = len(raw.encode("utf-8", "replace"))
    if limit <= 0 or len(raw) <= limit:
        return raw, False, nbytes, ""
    saved = save_full_output(f"{tool}.{stream}", raw, suffix=suffix)
    path = saved.get("path") or ""
    preview = raw[:limit] + _note(len(raw) - limit, nbytes, path, full=True)
    if not path and saved.get("error"):
        preview += f" (save failed: {saved['error']})"
    return preview, True, nbytes, path


def compact_payload(tool: str, text: str, limit: int = 0,
                    preview_chars: int | None = None) -> tuple[str, dict]:
    """Build a compact JSON envelope for an oversized tool result and spill the full text."""
    raw = text or ""
    limit = int(limit or response_limit())
    if preview_chars is None:
        preview_chars = preview_limit()
    preview_n = max(0, min(int(preview_chars), max(limit, 0) if limit else int(preview_chars)))
    if limit and preview_n > limit:
        preview_n = limit
    saved = save_full_output(tool, raw, suffix="txt")
    saved_ok = bool(saved.get("path"))
    preview = raw[:preview_n]
    meta = {
        "_compact": True,
        "tool": tool,
        "truncated": True,
        "original_chars": len(raw),
        "original_bytes": len(raw.encode("utf-8", "replace")),
        "limit_chars": int(limit),
        "preview_chars": len(preview),
        "full_output_path": saved.get("path") or "",
        "full_output_bytes": int(saved.get("bytes") or 0),
        "full_output_redacted": bool(saved.get("redacted")),
        "full_output_saved": saved_ok,
        "note": (f"output exceeded {int(limit)} chars and was compacted; full output saved "
                 f"locally at {saved.get('path')} (read it directly or rerun with narrower "
                 "filters/limits)."
                 if saved_ok else
                 f"output exceeded {int(limit)} chars and was compacted; full output could "
                 "not be saved, rerun with narrower filters/limits."),
    }
    if not saved_ok and saved.get("error"):
        meta["save_error"] = str(saved["error"])
    envelope = dict(meta)
    envelope["preview"] = preview
    return json.dumps(envelope, ensure_ascii=False), envelope
