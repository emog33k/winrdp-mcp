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
  WINRDP_RESPONSE_MAX_CHARS       max inline text result chars (default 60000; 0 disables)
  WINRDP_COMPACT_PREVIEW_CHARS    preview chars kept in the compact envelope (default 4000)
  WINRDP_SAVE_FULL_OUTPUT         0 disables writing spilled full/binary outputs (default 1)
  WINRDP_OUTPUTS_MAX_FILE_BYTES   per-file spill cap in bytes (default 10485760)
  WINRDP_OUTPUTS_MAX_TOTAL_BYTES  total outputs dir budget in bytes (default 52428800)
  WINRDP_OUTPUTS_MAX_FILES        max files kept in outputs dir (default 200)
  WINRDP_OUTPUTS_MAX_AGE_DAYS     prune spilled files older than N days (default 7; 0 disables)
"""
from __future__ import annotations

import json
import os
import re
import time

from . import config, log

DEFAULT_RESPONSE_MAX_CHARS = 60_000
DEFAULT_PREVIEW_CHARS = 4_000
_DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024
_DEFAULT_MAX_TOTAL_BYTES = 50 * 1024 * 1024
_DEFAULT_MAX_FILES = 200
_DEFAULT_MAX_AGE_DAYS = 7

_SAFE_TOOL = re.compile(r"[^A-Za-z0-9_.-]+")
_SENSITIVE_KEY_PARTS = (
    "password", "passwd", "secret", "token", "authorization", "cookie",
    "credential", "private_key", "api_key", "apikey", "access_key", "auth_key",
)


def save_full_output_enabled() -> bool:
    return config.env_bool("WINRDP_SAVE_FULL_OUTPUT", True)


def _max_file_bytes() -> int:
    return max(0, config.env_int("WINRDP_OUTPUTS_MAX_FILE_BYTES", _DEFAULT_MAX_FILE_BYTES))


def _max_total_bytes() -> int:
    return max(0, config.env_int("WINRDP_OUTPUTS_MAX_TOTAL_BYTES", _DEFAULT_MAX_TOTAL_BYTES))


def _max_files() -> int:
    return max(0, config.env_int("WINRDP_OUTPUTS_MAX_FILES", _DEFAULT_MAX_FILES))


def _max_age_days() -> int:
    return max(0, config.env_int("WINRDP_OUTPUTS_MAX_AGE_DAYS", _DEFAULT_MAX_AGE_DAYS))


def _sensitive_key(key) -> bool:
    low = str(key or "").lower().replace("-", "_")
    if low in ("key", "pwd", "pass"):
        return True
    return any(tok in low for tok in _SENSITIVE_KEY_PARTS)


def _redact_json(obj):
    """Recursively redact sensitive keys and string secrets in a parsed JSON payload."""
    changed = False
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if _sensitive_key(k) and v not in (None, ""):
                out[k] = "***"
                changed = True
            else:
                nv, ch = _redact_json(v)
                out[k] = nv
                changed = changed or ch
        return out, changed
    if isinstance(obj, list):
        items = []
        for v in obj:
            nv, ch = _redact_json(v)
            items.append(nv)
            changed = changed or ch
        return items, changed
    if isinstance(obj, str):
        scrubbed = log.redact(obj)
        return (scrubbed, True) if scrubbed != obj else (obj, False)
    return obj, False


def redact_output_text(text: str) -> str:
    """Key-aware redaction for spilled/previewed output (JSON payloads and free text)."""
    raw = text if isinstance(text, str) else str(text)
    stripped = raw.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError):
            parsed = None
            parsed_ok = False
        else:
            parsed_ok = True
        if parsed_ok:
            cleaned, changed = _redact_json(parsed)
            if not changed:
                return raw
            try:
                return json.dumps(cleaned, ensure_ascii=False)
            except (TypeError, ValueError):
                pass
    return log.redact(raw)


def _prune_outputs(keep: str = "") -> None:
    """Enforce outputs-dir retention: age, file count, and total bytes (best-effort)."""
    try:
        directory = outputs_dir()
        entries = []
        with os.scandir(directory) as it:
            for e in it:
                try:
                    if e.is_symlink() or not e.is_file(follow_symlinks=False):
                        continue
                    st = e.stat(follow_symlinks=False)
                    entries.append([st.st_mtime, e.path, st.st_size])
                except OSError:
                    continue
        entries.sort(key=lambda x: x[0])
        keep_abs = os.path.abspath(keep) if keep else ""
        now = time.time()
        max_age = _max_age_days()
        max_files = _max_files()
        max_total = _max_total_bytes()
        keep_abs = os.path.abspath(keep) if keep else ""
        survivors = []
        for item in entries:
            mtime, path, size = item
            if (max_age and now - mtime > max_age * 86400
                    and os.path.abspath(path) != keep_abs):
                try:
                    os.remove(path)
                    continue
                except OSError:
                    pass
            survivors.append(item)
        total = sum(x[2] for x in survivors)
        while survivors and (
                (max_files and len(survivors) > max_files)
                or (max_total and total > max_total)):
            target = next(
                (i for i, x in enumerate(survivors)
                 if os.path.abspath(x[1]) != keep_abs),
                None)
            if target is None:
                break
            _, path, size = survivors.pop(target)
            try:
                os.remove(path)
                total -= size
            except OSError:
                pass
    except OSError:
        return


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
    _prune_outputs(keep=str(path))
    return str(path)


def save_full_output(tool: str, text: str, *, suffix: str = "txt",
                     redact: bool = True) -> dict:
    """Write full text output to a private file (redacted by default); never raises."""
    raw = text if isinstance(text, str) else str(text)
    if not save_full_output_enabled():
        return {"path": "", "bytes": 0, "chars": len(raw), "redacted": False,
                "saved": False, "error": "disabled by WINRDP_SAVE_FULL_OUTPUT"}
    body = redact_output_text(raw) if redact else raw
    data = body.encode("utf-8", "replace")
    disk_truncated = False
    cap = _max_file_bytes()
    if cap and len(data) > cap:
        marker = (f"\n... [saved copy truncated on disk: {len(data)} bytes total; "
                  f"limit {cap} bytes]").encode("utf-8")
        cut = max(0, cap - len(marker))
        data = data[:cut].decode("utf-8", "ignore").encode("utf-8") + marker
        disk_truncated = True
    try:
        path = _write_private(tool, data, suffix)
        return {"path": path, "bytes": len(data), "chars": len(body),
                "redacted": bool(redact), "saved": True,
                "disk_truncated": disk_truncated, "error": None}
    except OSError as e:
        log.get("compact").debug("save_full_output failed: %s", e)
        return {"path": "", "bytes": len(data), "chars": len(body),
                "redacted": bool(redact), "saved": False,
                "disk_truncated": disk_truncated, "error": str(e)}


def save_binary_output(tool: str, data: bytes, suffix: str = "bin") -> dict:
    """Write binary output (screenshot/GIF) to a private file; never raises."""
    if not save_full_output_enabled():
        return {"path": "", "bytes": len(data), "saved": False,
                "error": "disabled by WINRDP_SAVE_FULL_OUTPUT"}
    cap = _max_file_bytes()
    if cap and len(data) > cap:
        return {"path": "", "bytes": len(data), "saved": False,
                "error": f"output exceeds max spilled file size ({cap} bytes)"}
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
    safe = redact_output_text(raw)
    preview = safe[:limit] + _note(len(raw) - limit, nbytes, path, full=True)
    if not path and saved.get("error"):
        preview += f" (save failed: {saved['error']})"
    elif saved.get("disk_truncated"):
        preview += f" (saved copy truncated at {saved.get('bytes')} bytes)"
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
    safe = redact_output_text(raw)
    preview = safe[:preview_n]
    disk_note = (f" saved copy was truncated on disk at {saved.get('bytes')} bytes;"
                 if saved.get("disk_truncated") else "")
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
        "full_output_truncated": bool(saved.get("disk_truncated")),
        "full_output_saved": saved_ok,
        "note": (f"output exceeded {int(limit)} chars and was compacted; full output saved "
                 f"locally at {saved.get('path')} (read it directly or rerun with narrower "
                 f"filters/limits).{disk_note}"
                 if saved_ok else
                 f"output exceeded {int(limit)} chars and was compacted; full output could "
                 "not be saved, rerun with narrower filters/limits."),
    }
    if not saved_ok and saved.get("error"):
        meta["save_error"] = str(saved["error"])
    envelope = dict(meta)
    envelope["preview"] = preview
    return json.dumps(envelope, ensure_ascii=False), envelope
