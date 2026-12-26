"""Proxy-aware WinRM transport, auto-fallback, reconnect and diagnostics."""

from __future__ import annotations

import json
import sys
import types

import pytest

from winrdp_mcp import diagnostics, transports
from winrdp_mcp import provision as provisioning
from winrdp_mcp import proxy as proxy_mod
from winrdp_mcp.context import Context
from winrdp_mcp.tools import hosts
from winrdp_mcp.vault import Host, Vault


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


# ------------------------------------------------------------------ host field
def test_host_proxy_roundtrips_and_old_inventory_loads(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    # legacy inventory without a proxy key still loads
    inv = tmp_path / "inventory.json"
    inv.write_text(json.dumps({"active": "old", "hosts": [
        {"alias": "old", "host": "10.0.0.1", "username": "u"}
    ]}), encoding="utf-8")
    v = Vault()
    assert v.get("old").proxy == ""
    v.add(Host(alias="new", host="10.0.0.2", proxy="socks5h://127.0.0.1:7897"))
    v2 = Vault()
    assert v2.get("new").proxy == "socks5h://127.0.0.1:7897"


def test_add_host_accepts_proxy_and_lists_it():
    ctx = Context()
    m = _FakeMCP()
    hosts.register(m, ctx)
    try:
        m.fns["add_host"]("_px_host", "10.0.0.9", proxy="socks5h://127.0.0.1:7897")
        listed = m.fns["list_hosts"]()
        row = next(h for h in listed["hosts"] if h["alias"] == "_px_host")
        assert row["proxy"] == "socks5h://127.0.0.1:7897"
    finally:
        ctx.vault.remove("_px_host")
        ctx.close()


# ------------------------------------------------------------------ resolution
def test_resolve_proxy_explicit_and_direct(monkeypatch):
    monkeypatch.delenv("WINRDP_PROXY", raising=False)
    assert proxy_mod.resolve_proxy("socks5h://127.0.0.1:7897", "10.0.0.1") == "socks5h://127.0.0.1:7897"
    assert proxy_mod.resolve_proxy("socks5://127.0.0.1:7897", "10.0.0.1") == "socks5h://127.0.0.1:7897"
    assert proxy_mod.resolve_proxy("7897", "10.0.0.1") == "socks5h://127.0.0.1:7897"
    assert proxy_mod.resolve_proxy("direct", "10.0.0.1") is None
    assert proxy_mod.resolve_proxy("none", "10.0.0.1") is None
    # legacy default lets pywinrm read env proxies as before
    assert proxy_mod.resolve_proxy("", "10.0.0.1") == "legacy_requests"


def test_resolve_proxy_env_fallback_and_localhost_bypass(monkeypatch):
    monkeypatch.setenv("WINRDP_PROXY", "socks5h://127.0.0.1:7897")
    assert proxy_mod.resolve_proxy("", "10.0.0.1") == "socks5h://127.0.0.1:7897"
    # localhost targets bypass the proxy
    assert proxy_mod.resolve_proxy("", "127.0.0.1") in ("legacy_requests", None)
    assert proxy_mod.resolve_proxy("socks5h://127.0.0.1:7897", "localhost") == "legacy_requests"


def test_resolve_proxy_auto_respects_env_then_probes(monkeypatch):
    monkeypatch.delenv("HTTP_PROXY", raising=False)
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    monkeypatch.delenv("ALL_PROXY", raising=False)
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:7890")
    assert proxy_mod.resolve_proxy("auto", "10.0.0.1") == "http://127.0.0.1:7890"
    # no env -> probe common local ports
    monkeypatch.delenv("HTTP_PROXY")
    monkeypatch.setattr(proxy_mod, "_port_open", lambda host, port, timeout=0.2: port == 7897)
    assert proxy_mod.resolve_proxy("auto", "10.0.0.1") == "socks5h://127.0.0.1:7897"
    monkeypatch.setattr(proxy_mod, "_port_open", lambda *a, **k: False)
    assert proxy_mod.resolve_proxy("auto", "10.0.0.1") is None


# ------------------------------------------------------------------ transport
def test_winrm_transport_passes_proxy_to_session(monkeypatch):
    captured = {}

    class FakeSession:
        def __init__(self, endpoint, auth, transport, server_cert_validation,
                     operation_timeout_sec, read_timeout_sec, proxy=None):
            captured["proxy"] = proxy
            self.protocol = types.SimpleNamespace(
                operation_timeout_sec=0,
                transport=types.SimpleNamespace(read_timeout_sec=0))

    mod = types.ModuleType("winrm")
    mod.Session = FakeSession
    monkeypatch.setitem(sys.modules, "winrm", mod)
    t = transports.WinRMTransport("10.0.0.1", "u", "p", proxy="socks5h://127.0.0.1:7897")
    try:
        assert captured["proxy"] == "socks5h://127.0.0.1:7897"
    finally:
        t.close()


class _FakeWinRMTransport:
    attempts: list = []

    def __init__(self, host, username, password, **kw):
        self.host = host
        self.kw = kw
        self.name = "winrm"
        self._ok = False
        if kw.get("auth") == "basic":
            self._ok = True
        _FakeWinRMTransport.attempts.append(kw)

    def probe(self):
        return self._ok

    def close(self):
        pass


def test_open_transport_passes_proxy_and_auto_fallback(monkeypatch):
    _FakeWinRMTransport.attempts = []
    monkeypatch.setattr(provisioning, "WinRMTransport", _FakeWinRMTransport)
    monkeypatch.setattr(provisioning, "port_open", lambda *a, **k: False)
    h = Host(alias="a", host="10.0.0.5", username="u", password="p", transport="winrm",
             winrm_auth="auto", use_ssl=True, proxy="socks5h://127.0.0.1:7897")
    t = provisioning.open_transport(h)
    assert t is not None
    assert [a["auth"] for a in _FakeWinRMTransport.attempts] == ["ntlm", "basic"]
    assert all(a.get("proxy") == "socks5h://127.0.0.1:7897" for a in _FakeWinRMTransport.attempts)


def test_auto_auth_never_falls_back_to_basic_over_plain_http(monkeypatch):
    _FakeWinRMTransport.attempts = []
    monkeypatch.setattr(provisioning, "WinRMTransport", _FakeWinRMTransport)
    monkeypatch.setenv("WINRDP_AUTO_FALLBACK_BASIC", "1")
    h = Host(alias="a", host="10.0.0.5", username="u", password="p", transport="winrm",
             winrm_auth="ntlm", proxy="socks5h://127.0.0.1:7897")
    assert provisioning._try_winrm(h, False) is None
    assert [a["auth"] for a in _FakeWinRMTransport.attempts] == ["ntlm"]
    _FakeWinRMTransport.attempts = []
    h2 = Host(alias="a", host="10.0.0.5", username="u", password="p", transport="winrm",
              winrm_auth="auto", proxy="socks5h://127.0.0.1:7897")
    assert provisioning._try_winrm(h2, False) is None
    assert [a["auth"] for a in _FakeWinRMTransport.attempts] == ["ntlm"]


def test_diagnose_auto_never_probes_basic_over_plain_http(monkeypatch):
    tried: list[str] = []
    monkeypatch.setattr(diagnostics, "_www_authenticate", lambda *a, **k: "Basic")
    monkeypatch.setattr(diagnostics, "port_open", lambda *a, **k: False)
    monkeypatch.setattr(diagnostics, "_try_winrm_auth",
                        lambda h, auth, timeout=15.0, proxy=None: (
                            tried.append(auth) or {"auth": auth, "ok": False,
                                                   "kind": "credentials-rejected"}))
    monkeypatch.setattr(diagnostics, "SSHTransport", _FakeSSHClass)
    h = Host(alias="a", host="box", username="u", password="p", winrm_auth="auto")
    diagnostics.diagnose(h)
    assert tried == ["ntlm"]


def test_proxy_credentials_are_encrypted_redacted_and_registered(tmp_path, monkeypatch):
    from winrdp_mcp import log
    from winrdp_mcp.vault import Vault

    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    url = "socks5h://alice:SuperSecretProxy@127.0.0.1:7897"
    v = Vault()
    v.add(Host(alias="px", host="10.0.0.1", proxy=url))
    raw = (tmp_path / "inventory.json").read_text(encoding="utf-8")
    assert "SuperSecretProxy" not in raw and "alice" not in raw
    assert "proxy_enc" in raw
    v2 = Vault()
    assert v2.get("px").proxy == url
    red = v2.get("px").redacted()["proxy"]
    assert "SuperSecretProxy" not in red and red == "socks5h://***@127.0.0.1:7897"
    assert proxy_mod.redact_proxy_url(url) == "socks5h://***@127.0.0.1:7897"
    assert "SuperSecretProxy" not in log.redact(f"proxy error {url}")
    # scheme-less userinfo is still detected/redacted/masked structurally in logs
    bare = "alice:SuperSecretProxy@127.0.0.1:7897"
    assert proxy_mod.has_proxy_credentials(bare) is True
    assert "SuperSecretProxy" in proxy_mod.proxy_secrets(bare)
    assert proxy_mod.redact_proxy_url(bare) == "socks5h://***@127.0.0.1:7897"
    assert "SuperSecretProxy" not in log.redact(f"bare {bare}")
    v2.remove("px")


def test_open_transport_keeps_explicit_auth(monkeypatch):
    _FakeWinRMTransport.attempts = []
    monkeypatch.setattr(provisioning, "WinRMTransport", _FakeWinRMTransport)
    monkeypatch.setattr(provisioning, "port_open", lambda *a, **k: False)
    h = Host(alias="a", host="10.0.0.5", username="u", password="p", transport="winrm",
             winrm_auth="ntlm", proxy="socks5h://127.0.0.1:7897")
    with pytest.raises(transports.TransportError):
        provisioning.open_transport(h)
    assert {a["auth"] for a in _FakeWinRMTransport.attempts} == {"ntlm"}


def test_transport_reset_invalidates_cached_transport(monkeypatch, tmp_path):
    from unittest.mock import Mock

    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setattr("winrdp_mcp.context.open_transport", lambda host: Mock())
    ctx = Context()
    m = _FakeMCP()
    hosts.register(m, ctx)
    try:
        ctx.vault.add(Host(alias="_rst_host", host="localhost", transport="local"))
        t = ctx.transport_for("_rst_host")
        assert ctx.transport_for("_rst_host") is t
        r = m.fns["transport_reset"](host="_rst_host")
        assert r["reset"] == ["_rst_host"]
        t.close.assert_called_once_with()
        assert ctx.transport_for("_rst_host") is not t
    finally:
        ctx.vault.remove("_rst_host")
        ctx.close()


# ------------------------------------------------------------------ diagnostics
def test_diagnose_tests_direct_proxy_and_reports_working(monkeypatch):
    calls = []

    def fake_try(h, auth, timeout=15.0, proxy=None):
        calls.append((auth, proxy))
        ok = auth == "ntlm" and proxy == "socks5h://127.0.0.1:7897"
        return {"auth": auth, "ok": ok, **({"proxy": proxy} if proxy else {})}

    monkeypatch.setattr(diagnostics, "_www_authenticate", lambda *a, **k: "Negotiate, Basic")
    monkeypatch.setattr(diagnostics, "port_open", lambda *a, **k: False)
    monkeypatch.setattr(diagnostics, "_try_winrm_auth", fake_try)
    monkeypatch.setattr(diagnostics, "SSHTransport", _FakeSSHClass)
    h = Host(alias="a", host="10.0.0.1", username="u", password="p",
             winrm_auth="ntlm", proxy="socks5h://127.0.0.1:7897")
    rep = diagnostics.diagnose(h)
    assert ("ntlm", None) in calls
    assert ("ntlm", "socks5h://127.0.0.1:7897") in calls
    assert rep["working"] == {"transport": "winrm", "auth": "ntlm",
                              "proxy": "socks5h://127.0.0.1:7897"}
    assert "socks5h://127.0.0.1:7897" in " ".join(rep["recommendations"])
    assert rep["proxy_candidate"] == "socks5h://127.0.0.1:7897"


def test_direct_diagnostic_forces_proxy_none_even_with_env_proxy(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "socks5h://127.0.0.1:7897")
    captured = {}

    class FakeSession:
        def __init__(self, endpoint, **kwargs):
            captured.update(kwargs)
            self.protocol = types.SimpleNamespace(
                operation_timeout_sec=0,
                transport=types.SimpleNamespace(read_timeout_sec=0))

        def run_ps(self, script):
            return types.SimpleNamespace(status_code=0, std_out=b"box",
                                         std_err=b"")

    mod = types.ModuleType("winrm")
    mod.Session = FakeSession
    monkeypatch.setitem(sys.modules, "winrm", mod)
    h = Host(alias="a", host="10.0.0.1", username="u", password="p")
    res = diagnostics._try_winrm_auth(h, "ntlm", proxy=None)
    assert res["ok"] is True and res["auth"] == "ntlm"
    assert "proxy" in captured and captured["proxy"] is None


def test_www_authenticate_direct_disables_env_trust(monkeypatch):
    seen = {}

    class FakeSession:
        trust_env = True

        def post(self, url, **kwargs):
            seen["trust_env"] = self.trust_env
            seen["kwargs"] = kwargs
            return types.SimpleNamespace(headers={"WWW-Authenticate": "Negotiate"})

    fake_requests = types.ModuleType("requests")
    fake_requests.Session = FakeSession
    monkeypatch.setitem(sys.modules, "requests", fake_requests)
    out = diagnostics._www_authenticate("10.0.0.1", 5985)
    assert out == "Negotiate"
    assert seen["trust_env"] is False and "proxies" not in seen["kwargs"]


def test_diagnose_probes_auto_socks_candidate_when_proxy_unset(monkeypatch):
    log_calls = []
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                "https_proxy", "all_proxy", "WINRDP_PROXY"):
        monkeypatch.delenv(var, raising=False)

    def fake_try(h, auth, timeout=15.0, proxy=None):
        log_calls.append((auth, proxy))
        ok = auth == "ntlm" and proxy == "socks5h://127.0.0.1:7897"
        return {"auth": auth, "ok": ok}

    monkeypatch.setattr(diagnostics, "_www_authenticate", lambda *a, **k: "Negotiate")
    monkeypatch.setattr(diagnostics, "port_open",
                        lambda host, port, timeout=0: host == diagnostics._DEAD_IP)
    monkeypatch.setattr(proxy_mod, "_port_open", lambda host, port, timeout=0.2: port == 7897)
    monkeypatch.setattr(diagnostics, "_try_winrm_auth", fake_try)
    monkeypatch.setattr(diagnostics, "SSHTransport", _FakeSSHClass)
    h = Host(alias="a", host="10.0.0.1", username="u", password="p",
             winrm_auth="ntlm", proxy="")
    rep = diagnostics.diagnose(h)
    assert rep["operator_network"] == "intercepting-proxy-or-vpn"
    assert rep["proxy_candidate"] == "socks5h://127.0.0.1:7897"
    assert ("ntlm", None) in log_calls
    assert ("ntlm", "socks5h://127.0.0.1:7897") in log_calls
    assert rep["working"] == {"transport": "winrm", "auth": "ntlm",
                              "proxy": "socks5h://127.0.0.1:7897"}


def test_pysocks_dependency_declared():
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert "PySocks>=1.7.1" in text


class _FakeSSHClass:
    def __init__(self, *a, **k):
        pass

    def probe(self):
        return False

    def close(self):
        pass
