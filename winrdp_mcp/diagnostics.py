"""Connectivity doctor — explain *why* a box won't connect, and what to do about it.

`test_host` only says "No working transport". This runs the checks a human would otherwise
do by hand (the ones that took a whole debugging session once): detect an intercepting
proxy/VPN on the operator side, see which auth schemes the box offers, actually try each
transport and classify the real error (bad credentials vs unreachable vs proxy-mangled NTLM),
then give a concrete recommendation.
"""

from __future__ import annotations

from typing import Any, Optional

from . import config, log
from . import proxy as proxy_mod
from .transports import SSHTransport, port_open
from .vault import Host

_log = log.get("diag")

# RFC 5737 TEST-NET-1 — guaranteed non-routable. A successful TCP connect here means the
# operator's network accepts connects for ANY address (a transparent proxy / VPN), which
# makes port scans meaningless and commonly breaks connection-oriented NTLM.
_DEAD_IP = "192.0.2.1"


_UNSET = object()


def _www_authenticate(host: str, port: int, timeout: float = 6.0,
                      proxy: Optional[str] = None) -> Optional[str]:
    """Return the WinRM endpoint's advertised auth schemes (the 401 WWW-Authenticate), or None.

    Direct probes use a Session with ``trust_env=False`` so HTTP(S)_PROXY/ALL_PROXY env
    vars cannot silently make a "direct" result go through a proxy.
    """
    try:
        import requests
        s = requests.Session()
        proxies = proxy_mod.requests_proxies(proxy) if proxy else None
        if proxies:
            r = s.post(
                f"http://{host}:{port}/wsman", data="", timeout=timeout,
                proxies=proxies,
            )
        else:
            s.trust_env = False
            r = s.post(f"http://{host}:{port}/wsman", data="", timeout=timeout)
        return r.headers.get("WWW-Authenticate")
    except Exception as e:  # noqa: BLE001
        return f"(no response: {type(e).__name__})"


def _try_winrm_auth(h: Host, auth: str, timeout: float = 15.0,
                    proxy: Any = _UNSET) -> dict:
    """Attempt a real WinRM call with a specific auth scheme; classify the outcome.

    ``proxy`` semantics: omitted/``_UNSET`` = pywinrm default (legacy env handling),
    explicit ``None`` = force direct (no env proxy), or a proxy URL string.
    """
    try:
        import winrm
        scheme = "https" if h.use_ssl else "http"
        port = h.winrm_https_port if h.use_ssl else h.winrm_port
        user = f"{h.domain}\\{h.username}" if h.domain else h.username
        kwargs = dict(
            auth=(user, h.password), transport=auth,
            # Honor the host's configured TLS posture instead of always disabling validation.
            server_cert_validation=getattr(h, "winrm_cert_validation", "ignore"),
        )
        if proxy is not _UNSET:
            kwargs["proxy"] = proxy
        s = winrm.Session(f"{scheme}://{h.host}:{port}/wsman", **kwargs)
        r = s.run_ps("$env:COMPUTERNAME")
        out = {"auth": auth, "ok": r.status_code == 0}
        if proxy is not _UNSET and proxy is not None:
            out["proxy"] = proxy_mod.redact_proxy_url(proxy)
        if r.status_code == 0:
            out["computername"] = r.std_out.decode(errors="replace").strip()
        else:
            out["error"] = r.std_err.decode(errors="replace")[:200]
        return out
    except Exception as e:  # noqa: BLE001
        msg = str(e)
        low = msg.lower()
        if "invalidcredentials" in low or "rejected" in low:
            kind = "credentials-rejected"
        elif "timed out" in low or "timeout" in low:
            kind = "timeout"
        elif "refused" in low or "actively refused" in low:
            kind = "connection-refused"
        elif "basic" in low and "unencrypted" in low:
            kind = "basic-needs-allowunencrypted"
        else:
            kind = "error"
        out = {"auth": auth, "ok": False, "kind": kind, "error": msg[:200]}
        if proxy is not _UNSET and proxy is not None:
            out["proxy"] = proxy_mod.redact_proxy_url(proxy)
        return out


def diagnose(h: Host) -> dict:
    """Run the connectivity checks and return a structured report with a verdict + fixes."""
    rep: dict = {"alias": h.alias, "host": h.host, "checks": [], "recommendations": []}

    # 1) Operator-side interception (the thing that fooled us for a whole session).
    try:
        intercepts = port_open(_DEAD_IP, config.WINRM_HTTP_PORT, timeout=2)
    except Exception:  # noqa: BLE001
        intercepts = False
    rep["operator_network"] = "intercepting-proxy-or-vpn" if intercepts else "direct"
    if intercepts:
        rep["checks"].append("A TCP connect to a guaranteed-dead IP succeeded → the operator "
                             "network accepts connects for any address (transparent proxy/VPN, "
                             "e.g. Clash TUN). Port scans are therefore unreliable here.")
        rep["recommendations"].append(
            "Operator network intercepts connections. This commonly breaks NTLM (its multi-leg "
            "handshake needs one persistent TCP connection a rotating proxy won't preserve). Fix: "
            "route the box IP DIRECT in your proxy, OR enable Basic auth on the box "
            "(enable_winrm(basic=True) / rdp_bootstrap(enable_basic=True)) and register with "
            "winrm_auth='basic'.")

    # 2) Raw port reachability (advisory — unreliable when intercepts is true).
    ports = {
        "winrm_http": port_open(h.host, h.winrm_port, timeout=3),
        "winrm_https": port_open(h.host, h.winrm_https_port, timeout=3),
        "ssh": port_open(h.host, h.ssh_port, timeout=3),
        "rdp": port_open(h.host, h.rdp_port, timeout=3),
        "smb": port_open(h.host, config.SMB_PORT, timeout=3),
    }
    rep["reachable_ports"] = ports
    rep["reachable_ports_note"] = ("unreliable — operator proxy accepts any connect"
                                   if intercepts else "raw TCP connect results")

    # 3) What auth schemes does the WinRM listener advertise?
    host_proxy = getattr(h, "proxy", "") or ""
    proxy_cand = proxy_mod.proxy_candidate(host_proxy, h.host)
    if not proxy_cand and intercepts:
        # No explicit proxy configured (or "direct"): still probe an auto-detected local
        # SOCKS/env proxy so diagnostics can report a working route through TUN/proxy.
        detected = proxy_mod.detect_proxy(h.host)
        if detected not in (None, "legacy_requests"):
            proxy_cand = detected
    safe_proxy = proxy_mod.redact_proxy_url(proxy_cand) if proxy_cand else None
    rep["proxy_candidate"] = safe_proxy
    offered = _www_authenticate(h.host, h.winrm_port)
    if (not offered or str(offered).startswith("(no response")) and proxy_cand:
        offered = _www_authenticate(h.host, h.winrm_port, proxy=proxy_cand)
    rep["winrm_offers"] = offered
    offers_basic = bool(offered and "Basic" in offered)

    # 4) Actually try to authenticate. Try the configured scheme, then the other, so we can
    #    say which one WOULD work. For each scheme test direct first, then through the
    #    resolved proxy (if one applies) — a transparent/rotating proxy commonly breaks
    #    connection-oriented NTLM while a SOCKS5h proxy preserves it.
    attempts = []
    configured_auth = (h.winrm_auth or "ntlm").lower()
    primary = "ntlm" if configured_auth == "auto" else configured_auth
    order = [primary]
    if configured_auth == "auto":
        # auto opts into Basic fallback only over HTTPS; never probe Basic over plain HTTP.
        order = ["ntlm"] + (["basic"] if h.use_ssl else [])
    else:
        for a in ("ntlm", "basic"):
            if a == primary:
                continue
            # Never probe Basic as a fallback over plain HTTP: Basic sends the password in a
            # reversible header, and an on-path attacker could force the primary NTLM attempt
            # to fail just to capture it. Over HTTPS, or if the operator explicitly configured
            # winrm_auth='basic', probing it is fine.
            if a == "basic" and not h.use_ssl:
                continue
            order.append(a)
    winrm_ok = False
    working = None
    for auth in order:
        combos = [None] + ([proxy_cand] if proxy_cand else [])
        for px in combos:
            # Pass proxy=None explicitly for the direct attempt so pywinrm does not fall
            # back to legacy env-proxy handling and mislabel a proxied success as direct.
            res = _try_winrm_auth(h, auth, proxy=px)
            attempts.append(res)
            if res.get("ok"):
                winrm_ok = True
                working = {"transport": "winrm", "auth": auth,
                           "proxy": (proxy_mod.redact_proxy_url(px) if px is not None
                                     else "direct")}
                break
        if winrm_ok:
            break
    rep["winrm_attempts"] = attempts
    rep["working"] = working

    # 5) SSH reachability (real banner/handshake).
    try:
        s = SSHTransport(h.host, h.username, h.password, port=h.ssh_port,
                         host_key_policy=getattr(h, "ssh_host_key_policy", "auto"),
                         console_encoding=getattr(h, "console_encoding", ""))
        rep["ssh"] = {"ok": bool(s.probe())}
        try:
            s.close()
        except Exception:  # noqa: BLE001
            pass
    except Exception as e:  # noqa: BLE001
        rep["ssh"] = {"ok": False, "error": f"{type(e).__name__}: {str(e)[:120]}"}

    # 6) Verdict + targeted recommendation.
    if winrm_ok:
        good = working or {}
        auth_used = good.get("auth")
        proxy_used = good.get("proxy", "direct")
        if proxy_used == "direct":
            rep["verdict"] = f"WinRM works with auth='{auth_used}' (direct)."
            if configured_auth == "auto" and auth_used != "ntlm":
                rep["recommendations"].append(
                    f"Re-register the host with winrm_auth='{auth_used}' (add_host ... "
                    f"winrm_auth='{auth_used}').")
        else:
            rep["verdict"] = (f"WinRM works with auth='{auth_used}' through proxy {proxy_used}. "
                              "The direct route is broken by the operator network/proxy.")
            auth_note = (
                "If the box offers Basic and NTLM stays flaky through the proxy, use "
                "winrm_auth='auto' (HTTPS only fallback) or winrm_auth='basic'."
                if h.use_ssl else
                "On plain HTTP winrm_auth='auto' will not fall back to Basic; use an explicit "
                "winrm_auth='basic' only if you accept its cleartext risk, or prefer HTTPS."
            )
            rep["recommendations"].append(
                f"Register the host with proxy='{proxy_used}' (add_host ... proxy='{proxy_used}') "
                f"or set WINRDP_PROXY={proxy_used}; then call transport_reset(). {auth_note}")
            if auth_used != primary:
                rep["recommendations"].append(
                    f"Also re-register with winrm_auth='{auth_used}' (add_host ... "
                    f"winrm_auth='{auth_used}').")
    else:
        rejected = [a for a in attempts if a.get("kind") == "credentials-rejected"]
        ntlm_rej = any(a["auth"] == "ntlm" and a.get("kind") == "credentials-rejected" for a in attempts)
        if ntlm_rej and intercepts:
            rep["verdict"] = ("WinRM rejects NTLM while the operator network intercepts "
                              "connections — the proxy is almost certainly breaking the NTLM "
                              "handshake (the password itself may be fine).")
            rec = ("Register the host with a working proxy (add_host ... proxy='auto' or "
                   "proxy='socks5h://127.0.0.1:7897') so NTLM travels over SOCKS5h, or ")
            if not offers_basic:
                rep["recommendations"].append(
                    rec + "enable Basic on the box: enable_winrm(basic=True) (or paste "
                    "rdp_bootstrap(enable_basic=True)'s command), then add_host(winrm_auth='basic').")
            else:
                rep["recommendations"].append(
                    rec + ("re-register with winrm_auth='basic' (or winrm_auth='auto')."
                           if h.use_ssl else
                           "re-register with winrm_auth='basic' (explicit; auto never falls "
                           "back over plain HTTP)."))
        elif rejected:
            rep["verdict"] = "Credentials were rejected by the box (check username/password)."
            rep["recommendations"].append(
                "Verify the password; on the box: a ValidateCredentials check / `net user <name>` "
                "(watch for lockout from repeated failed logons / brute force).")
        elif all(a.get("kind") in ("timeout", "connection-refused") for a in attempts):
            rep["verdict"] = "WinRM is not reachable (timeout/refused)."
            rep["recommendations"].append(
                "Open 5985 (WinRM) inbound at the provider firewall / security group, and make "
                "sure WinRM is enabled on the box (provision_host / the bootstrap one-liner).")
        else:
            rep["verdict"] = "WinRM did not authenticate; see winrm_attempts for the raw errors."
    return rep
