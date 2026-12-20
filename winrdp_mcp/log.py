"""Logging that is safe for an stdio MCP server.

All logs go to **stderr** — stdout is the MCP protocol channel and must not be polluted.
`WINRDP_DEBUG=1` (or `--debug`) raises the level to DEBUG. Passwords are never logged;
:func:`redact` scrubs anything that looks like a credential before it hits a record.
"""

from __future__ import annotations

import logging
import os
import re
import sys

_CONFIGURED = False

# Exact secret values registered at runtime (the vault knows the real passwords). This is
# the strong redaction path — pattern matching alone misses passwords with spaces/quotes.
_SECRETS: set[str] = set()

# Structural fallback for secrets we did not capture (best-effort).
_REDACT_PATTERNS = [
    re.compile(r"(/pass:)\S+", re.IGNORECASE),
    re.compile(r"(/RP\s+\")[^\"]*(\")", re.IGNORECASE),
    re.compile(r"((?:password|passwd|pwd)\s*[=:]\s*['\"]?)[^\s'\";&]+", re.IGNORECASE),
    re.compile(r"((?:access_token|refresh_token|api[_-]?key|apikey|token)\s*[=:]\s*['\"]?)"
               r"[^\s'\";&]+", re.IGNORECASE),
    # JSON-style quoted keys/values: "password": "value" / 'token': 'value'
    re.compile(r'((?:["\']?(?:password|passwd|pwd|secret|client_secret|access_token|'
               r'refresh_token|api[_-]?key|apikey|private_key|token)["\']?\s*[=:]\s*)")(?:'
               r'\\.|[^"\\])*(")', re.IGNORECASE),
    re.compile(r"((?:[\"']?(?:password|passwd|pwd|secret|client_secret|access_token|"
               r"refresh_token|api[_-]?key|apikey|private_key|token)['\"]?\s*[=:]\s*)')(?:"
               r"\\.|[^'\\])*(')", re.IGNORECASE),
    re.compile(r"((?:Proxy-)?Authorization\s*:\s*(?:Bearer|Basic)\s+)\S+", re.IGNORECASE),
    re.compile(r"(Bearer\s+)\S+", re.IGNORECASE),
    re.compile(r"(ConvertTo-SecureString\s+')[^']*(')", re.IGNORECASE),
    re.compile(r"(ConvertTo-SecureString\s+\")[^\"]*(\")", re.IGNORECASE),
    # PowerShell/CIM connection strings: Password=...; or ConnectionString="..."
    re.compile(r"((?:ConnectionString|Server\s*=\s*[^;]*;\s*)?(?:Password|Pwd)\s*=\s*)"
               r"[^;'\"]+", re.IGNORECASE),
    # proxy URLs may carry user:pass in the authority — mask it structurally
    re.compile(r"(://)[^/\s@]+(@)"),
]


def register_secret(value: str) -> None:
    """Register a plaintext secret so it is scrubbed by exact match from every log line."""
    if value and len(value) >= 3:
        _SECRETS.add(value)


def redact(text: str) -> str:
    if not text:
        return text
    out = text
    for secret in _SECRETS:
        if secret in out:
            out = out.replace(secret, "***")
    for pat in _REDACT_PATTERNS:
        out = pat.sub(lambda m: m.group(1) + "***" + (m.group(2) if m.lastindex and m.lastindex >= 2 else ""), out)
    return out


class _RedactFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:  # noqa: A003
        # Redact the RENDERED message, not just the format template: secrets arrive as lazy
        # `%s` args (record.args), so scrubbing record.msg alone left them in the output.
        try:
            rendered = record.getMessage()
        except Exception:  # noqa: BLE001 — never let logging raise
            return True
        scrubbed = redact(rendered)
        if scrubbed != rendered:
            record.msg = scrubbed
            record.args = ()
        return True


def setup(debug: bool | None = None) -> None:
    global _CONFIGURED
    if _CONFIGURED:
        if debug:
            logging.getLogger("winrdp").setLevel(logging.DEBUG)
        return
    level = logging.DEBUG if (debug or os.environ.get("WINRDP_DEBUG", "").lower() in ("1", "true", "yes")) else logging.INFO
    handler = logging.StreamHandler(stream=sys.stderr)
    handler.setFormatter(logging.Formatter("%(asctime)s winrdp [%(levelname)s] %(name)s: %(message)s", "%H:%M:%S"))
    handler.addFilter(_RedactFilter())
    root = logging.getLogger("winrdp")
    root.setLevel(level)
    root.addHandler(handler)
    root.propagate = False
    # paramiko logs a full traceback to stderr on every failed SSH probe (a dead/closed port,
    # a proxy that mangles the banner) — which is normal, expected flow for transport probing.
    # Quiet it to CRITICAL unless we're debugging, so routine probes don't spew stack traces.
    if level > logging.DEBUG:
        logging.getLogger("paramiko").setLevel(logging.CRITICAL)
    _CONFIGURED = True


def get(name: str = "winrdp") -> logging.Logger:
    if not _CONFIGURED:
        setup()
    return logging.getLogger(name if name.startswith("winrdp") else f"winrdp.{name}")
