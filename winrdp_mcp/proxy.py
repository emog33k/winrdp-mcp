"""Proxy resolution for operator-side transports (WinRM, HTTP helpers).

Goal: work on networks with a transparent/rotating proxy (e.g. Clash Verge TUN)
without requiring manual environment variables. A host may carry an explicit
``proxy`` value; otherwise ``WINRDP_PROXY`` is consulted; ``"auto"`` probes the
common local SOCKS5/mixed endpoints (or honours existing HTTP(S)_PROXY env).
Nothing here ever modifies proxy/Clash configuration — it only picks a proxy
URL to hand to the underlying client library.

Values accepted for a host's ``proxy`` field / ``WINRDP_PROXY``:

* ``""``            — legacy behaviour: let pywinrm read the environment
                      (``legacy_requests``); no forced proxy.
* ``"auto"``        — detect: existing HTTP(S)/ALL_PROXY env first, then a
                      quick TCP probe of common local SOCKS5 ports.
* ``"direct"`` / ``"none"`` / ``"off"`` — explicitly bypass all proxies.
* ``"socks5://host:port"`` / ``"socks5h://host:port"`` / ``"host:port"`` /
  ``"port"`` — explicit proxy (bare forms are treated as local SOCKS5h).
* ``"http://user:pass@host:port"`` and any other URL — passed through.

``resolve_proxy`` returns a string for pywinrm's ``proxy=`` argument:
``"legacy_requests"`` preserves pywinrm's default env handling, an explicit URL
string enables that proxy, and ``None`` disables proxies (pywinrm treats
``proxy=None`` as direct).
"""

from __future__ import annotations

import os
import socket
from typing import Optional
from urllib.parse import unquote, urlsplit, urlunsplit

from . import log

_log = log.get("proxy")

# Mixed/SOCKS listeners commonly opened by Clash Verge, Clash, v2ray, etc.
COMMON_SOCKS_PORTS = (7897, 7890, 1080, 10808, 7891, 2080)

_DIRECT_VALUES = {"none", "direct", "off", "false", "0", "no"}
_LEGACY = "legacy_requests"


def _port_open(host: str, port: int, timeout: float = 0.2) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def normalize_proxy(value: str) -> Optional[str]:
    """Normalize a proxy spec to a URL requests/pywinrm understand (or None)."""
    v = (value or "").strip()
    if not v:
        return None
    low = v.lower()
    if low in _DIRECT_VALUES:
        return None
    if low == "auto":
        return None  # handled by resolve_proxy/detect_proxy
    if "://" not in v:
        if v.isdigit():
            return f"socks5h://127.0.0.1:{v}"
        # bare host:port (or host) — assume SOCKS5h, the common mixed-port mode
        return f"socks5h://{v}"
    # requests/pywinrm need socks5h for remote DNS; socks5h is a superset of socks5
    if low.startswith("socks5://"):
        return "socks5h://" + v[len("socks5://"):]
    return v


def is_local_target(target_host: str) -> bool:
    h = (target_host or "").strip().lower().strip("[]")
    return h in ("localhost", "127.0.0.1", "::1", "0.0.0.0") or h.startswith("127.")


def _no_proxy_match(target_host: str) -> bool:
    raw = os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or ""
    if not raw.strip():
        return False
    host = (target_host or "").strip().lower()
    for part in raw.split(","):
        p = part.strip().lower()
        if not p:
            continue
        if p == "*":
            return True
        p = p.lstrip(".")
        if host == p or host.endswith("." + p):
            return True
    return False


def bypasses_proxy(target_host: str) -> bool:
    """True when the target should never be sent through a proxy (localhost/NO_PROXY)."""
    return is_local_target(target_host) or _no_proxy_match(target_host)


def _env_proxy_url() -> str:
    for key in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy",
                "ALL_PROXY", "all_proxy"):
        raw = os.environ.get(key, "").strip()
        if raw:
            norm = normalize_proxy(raw)
            if norm:
                return norm
    return ""


def detect_proxy(target_host: str = "") -> Optional[str]:
    """Auto-detect a proxy: existing env first, then common local SOCKS ports."""
    if bypasses_proxy(target_host):
        return _LEGACY
    env = _env_proxy_url()
    if env:
        return _register_proxy_secrets(env)
    for port in COMMON_SOCKS_PORTS:
        if _port_open("127.0.0.1", port):
            url = f"socks5h://127.0.0.1:{port}"
            _log.info("auto-detected local SOCKS5 proxy at %s", url)
            return _register_proxy_secrets(url)
    return None


def resolve_proxy(host_proxy: str = "", target_host: str = "") -> Optional[str]:
    """Resolve the proxy argument for a target host/box.

    Returns ``"legacy_requests"`` (pywinrm default/env), an explicit proxy URL,
    or ``None`` (direct, no proxy).
    """
    if bypasses_proxy(target_host):
        # Local targets stay direct; pywinrm's legacy path already honours NO_PROXY
        # for localhost, and an explicit env proxy must not be forced onto loopback.
        return _LEGACY
    raw = (host_proxy or "").strip()
    low = raw.lower()
    if low in _DIRECT_VALUES:
        return None
    if low == "auto":
        return detect_proxy(target_host)
    if raw:
        return _register_proxy_secrets(normalize_proxy(raw))
    env = (os.environ.get("WINRDP_PROXY") or "").strip()
    if env:
        elow = env.lower()
        if elow in _DIRECT_VALUES:
            return None
        if elow == "auto":
            return detect_proxy(target_host)
        return _register_proxy_secrets(normalize_proxy(env))
    return _LEGACY


def proxy_candidate(host_proxy: str = "", target_host: str = "") -> Optional[str]:
    """Return the concrete proxy URL to test/use (None for direct/legacy)."""
    resolved = resolve_proxy(host_proxy, target_host)
    if resolved in (None, _LEGACY):
        return None
    return resolved


def requests_proxies(proxy_url: Optional[str]) -> Optional[dict]:
    """requests-style proxies dict for a resolved proxy URL (None = leave default)."""
    if not proxy_url or proxy_url in (_LEGACY, "none", "direct"):
        return None
    return {"http": proxy_url, "https": proxy_url}


def _split_userinfo(value: str):
    """Return (scheme, userinfo, hostport, path, query, fragment) or None.

    Detection runs on the normalized form so a bare ``user:pass@host:port`` cannot slip
    past credential encryption/redaction just because it lacks a scheme.
    """
    raw = str(value or "").strip()
    if not raw or raw == _LEGACY or raw.lower() in _DIRECT_VALUES or raw.lower() == "auto":
        return None
    form = raw if "://" in raw else (normalize_proxy(raw) or "")
    if not form or "://" not in form:
        return None
    try:
        p = urlsplit(form)
        netloc = p.netloc
        if "@" not in netloc:
            return None
        userinfo, hostport = netloc.rsplit("@", 1)
        return p.scheme, userinfo, hostport, p.path, p.query, p.fragment
    except Exception:  # noqa: BLE001
        return None


def proxy_secrets(value: str) -> list[str]:
    """Userinfo components from a proxy URL that should be registered as log secrets."""
    parts = _split_userinfo(value)
    if not parts:
        return []
    userinfo = parts[1]
    user, _, password = userinfo.partition(":")
    out = []
    for raw in (user, password):
        if not raw:
            continue
        out.append(raw)
        dec = unquote(raw)
        if dec != raw:
            out.append(dec)
    return out


def has_proxy_credentials(value: str) -> bool:
    return bool(_split_userinfo(value))


def redact_proxy_url(value: Optional[str]) -> Optional[str]:
    """Mask ``user:pass@`` in a proxy URL before it goes into logs/reports/inventory views."""
    if not isinstance(value, str) or not value:
        return value
    parts = _split_userinfo(value)
    if not parts:
        return value
    scheme, _userinfo, hostport, path, query, fragment = parts
    return urlunsplit((scheme, f"***@{hostport}", path, query, fragment))


def _register_proxy_secrets(url: Optional[str]) -> Optional[str]:
    if url:
        for sec in proxy_secrets(url):
            log.register_secret(sec)
    return url
