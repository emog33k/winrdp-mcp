"""Local audit log: redaction, rotation, middleware entries, opt-out, tail/search."""

from __future__ import annotations

import asyncio
import json

from winrdp_mcp import audit, log


def test_audit_redacts_nested_args_and_secrets():
    log.register_secret("VaultPassword123")
    args = {
        "host": "box",
        "password": "P@ssw0rd!",
        "script": "Write-Output VaultPassword123; $token='abc'",
        "headers": {"Authorization": "Bearer super-token"},
        "key": "deadbeef",
        "nested": [{"api_token": "zzz"}, "ok"],
    }
    red = audit.redact_args(args)
    text = json.dumps(red)
    assert "P@ssw0rd!" not in text and "VaultPassword123" not in text
    assert "super-token" not in text and "deadbeef" not in text and "zzz" not in text
    assert red["password"] == "***" and red["headers"]["Authorization"] == "***"
    assert red["host"] == "box" and red["nested"][1] == "ok"
    assert len(red["script"]) < 120


def test_log_redacts_authorization_tokens_and_connection_strings():
    samples = [
        ("Authorization: Bearer abc.def-123", "abc.def-123"),
        ("Proxy-Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("token=topsecret123", "topsecret123"),
        ("api_key: k123456", "k123456"),
        ("Server=db;Password=Sup3rPass;Uid=sa", "Sup3rPass"),
        ("ConvertTo-SecureString \"dq-secret\" -AsPlainText", "dq-secret"),
        ("socks5h://u:ProxySecret@127.0.0.1:7897", "ProxySecret"),
    ]
    for text, secret in samples:
        out = log.redact(text)
        assert secret not in out, (text, out)
        assert "***" in out


def test_rotation_keeps_bounded_backups(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_AUDIT_MAX_BYTES", "1024")
    monkeypatch.setenv("WINRDP_AUDIT_BACKUPS", "2")
    for i in range(80):
        audit.record("list_hosts", "box", True, 1.0, None, args={"i": i, "pad": "x" * 100})
    p = audit.path()
    assert p.exists() and p.with_name("audit.log.1").exists()
    assert not p.with_name("audit.log.3").exists()
    # every line in current + rotations is valid JSON and bounded
    for f in [p, p.with_name("audit.log.1"), p.with_name("audit.log.2")]:
        for line in f.read_text(encoding="utf-8").splitlines():
            rec = json.loads(line)
            assert rec["tool"] == "list_hosts" and rec["host"] == "box"
    entries = audit.tail(5)
    assert [e["args"]["i"] for e in entries] == [75, 76, 77, 78, 79]
    assert len(audit.tail(5, tool="other")) == 0
    assert len(audit.tail(5, query='"i": 79')) == 1


def test_audit_opt_out(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    assert audit.enabled() is False
    audit.record("list_hosts", None, True, 1.0, None, args={})
    assert not audit.path().exists()


def test_middleware_writes_redacted_entry_and_tool_tails_it(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.delenv("WINRDP_AUDIT_LOG", raising=False)
    from winrdp_mcp.server import build_server

    mcp, ctx = build_server()
    try:
        from fastmcp import Client

        async def go():
            async with Client(mcp) as c:
                await c.call_tool("add_host", {
                    "alias": "_audit_tmp", "host": "10.9.9.9",
                    "username": "u", "password": "MiddlewareSecret999",
                })
                res = await c.call_tool("audit_log_tail", {"tool": "add_host", "limit": 5})
                return res.data

        data = asyncio.run(go())
    finally:
        try:
            ctx.vault.remove("_audit_tmp")
        except Exception:
            pass
        ctx.close()
    raw = audit.path().read_text(encoding="utf-8")
    assert "MiddlewareSecret999" not in raw
    rec = json.loads(raw.splitlines()[-2]) if len(raw.splitlines()) >= 2 else json.loads(raw.splitlines()[-1])
    host_rec = next(json.loads(ln) for ln in raw.splitlines() if '"tool": "add_host"' in ln)
    assert host_rec["args"]["password"] == "***"
    assert host_rec["args"]["alias"] == "_audit_tmp"
    assert data["count"] >= 1
    assert data["entries"][-1]["tool"] == "add_host"
    assert "MiddlewareSecret999" not in json.dumps(data)
    assert rec["host"] is not None
