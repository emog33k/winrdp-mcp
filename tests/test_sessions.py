"""Persistent shell sessions: state persistence, timeout, secrets, cleanup."""

from __future__ import annotations

import os
import time
import types

import pytest

from winrdp_mcp import log
from winrdp_mcp.context import Context
from winrdp_mcp.sessions import RemoteWindowsBackend, SessionManager, ShellSession
from winrdp_mcp.tools import sessions as session_tools
from winrdp_mcp.transports import LocalTransport
from winrdp_mcp.vault import Host

needs_windows = pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _LocalCtx:
    def resolve(self, host):
        return types.SimpleNamespace(alias=host or "local")

    def transport_for(self, host=None):
        return LocalTransport()


@needs_windows
def test_local_session_preserves_cwd_vars_env_before_timeout_and_cleanup(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    m = _FakeMCP()
    ctx = _LocalCtx()
    session_tools.register(m, ctx)
    opened = m.fns["session_open"](host="local", cwd=str(tmp_path), idle_timeout=30)
    sid = opened["session_id"]
    assert opened["shell"] == "powershell" and opened["host"] == "local"
    assert opened["run_as"] == "current user" and "context_warning" not in opened
    assert opened["idle_timeout"] == 30 and opened["session_id"]
    try:
        r1 = m.fns["session_run"](
            sid,
            "Set-Location C:\\Windows; $XVAR=41; $env:W_TEST='abc'; "
            "function Get-Answer { 7 }; Write-Output 'привет'")
        assert r1["ok"] is True and r1["status"] == "ok" and r1["rc"] == 0
        assert "привет" in r1["stdout"]  # UTF-8 preserved (no mojibake)
        assert r1["env"].get("W_TEST") == "abc"

        r2 = m.fns["session_run"](sid, "Write-Output $XVAR; (Get-Location).Path; "
                                       "Write-Output (Get-Answer); Write-Output $env:W_TEST")
        lines = r2["stdout"].splitlines()
        assert "41" in lines and "C:\\Windows" in lines and "7" in lines and "abc" in lines
        assert r2["cwd"].lower() == "c:\\windows"

        listed = m.fns["session_list"]()
        row = next(x for x in listed if x["session_id"] == sid)
        assert row["state"] == "ready" and row["alive"] is True
        assert row["cwd"].lower() == "c:\\windows"
        assert row["env"].get("W_TEST") == "abc"
        assert row["created_at"] and row["last_used"] and row["idle_timeout"] == 30

        # timeout stops the pipeline, reports rc=124, and leaves the session usable
        r3 = m.fns["session_run"](sid, "Start-Sleep -Seconds 5; Write-Output 'never'", timeout=1)
        assert r3["ok"] is False and r3["status"] == "timeout" and r3["rc"] == 124
        assert r3["duration_s"] < 4
        r4 = m.fns["session_run"](sid, "Write-Output 'still-alive'", timeout=10)
        assert r4["ok"] is True and "still-alive" in r4["stdout"]
    finally:
        closed = m.fns["session_close"](sid)
    assert closed["closed"] is True
    assert m.fns["session_list"]() == []
    assert not (tmp_path / "sessions" / sid).exists()
    assert m.fns["session_close"](sid)["closed"] is False


@needs_windows
def test_session_output_and_env_secrets_are_redacted(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    log.register_secret("SuperSecretSessionValue")
    m = _FakeMCP()
    session_tools.register(m, _LocalCtx())
    opened = m.fns["session_open"](host="local", cwd=str(tmp_path), idle_timeout=30)
    sid = opened["session_id"]
    try:
        r = m.fns["session_run"](
            sid, "Write-Output 'SuperSecretSessionValue'; "
                 "$env:MY_TOKEN='SuperSecretSessionValue'; $env:PLAIN_VAR='ok'")
        assert "SuperSecretSessionValue" not in r["stdout"]
        assert "***" in r["stdout"]
        assert r["env"]["MY_TOKEN"] == "***"
        assert r["env"]["PLAIN_VAR"] == "ok"
    finally:
        m.fns["session_close"](sid)


@needs_windows
def test_context_close_cleans_up_open_sessions(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    ctx = Context()
    m = _FakeMCP()
    session_tools.register(m, ctx)
    try:
        ctx.vault.add(Host(alias="_sess_ctx", host="localhost", transport="local"))
        opened = m.fns["session_open"](host="_sess_ctx", idle_timeout=30)
        sid = opened["session_id"]
        sid_dir = tmp_path / "sessions" / sid
        assert sid_dir.exists()
        ctx.close()
        assert not sid_dir.exists()
        assert m.fns["session_list"]() == []
    finally:
        ctx.vault.remove("_sess_ctx")


@needs_windows
def test_idle_timeout_counts_from_command_completion(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    m = _FakeMCP()
    session_tools.register(m, _LocalCtx())
    opened = m.fns["session_open"](host="local", cwd=str(tmp_path), idle_timeout=1)
    sid = opened["session_id"]
    try:
        # Command runs longer than idle_timeout: worker must NOT exit immediately after it.
        r1 = m.fns["session_run"](sid, "Start-Sleep -Seconds 2; Write-Output 'slow-done'",
                                  timeout=10)
        assert r1["ok"] is True and "slow-done" in r1["stdout"]
        time.sleep(0.3)
        r2 = m.fns["session_run"](sid, "Write-Output 'still-here'", timeout=5)
        assert r2["ok"] is True and "still-here" in r2["stdout"]
    finally:
        m.fns["session_close"](sid)


def test_remote_windows_session_info_warns_system_context():
    class _Backend:
        run_as = RemoteWindowsBackend.run_as
        context_warning = RemoteWindowsBackend.context_warning

        def is_alive(self):
            return True

    mgr = SessionManager(ctx=None)
    sess = ShellSession(id="s_x", host="box", shell="powershell", backend=_Backend(),
                        created_at="t", idle_timeout=60)
    info = mgr._info(sess)
    assert info["run_as"] == "SYSTEM"
    assert "SYSTEM" in info["context_warning"]
    assert "run_powershell" in info["context_warning"]


def test_session_validation_errors():
    m = _FakeMCP()
    session_tools.register(m, _LocalCtx())
    assert m.fns["session_run"]("nope", "x")["ok"] is False
    assert m.fns["session_run"]("nope", "   ")["ok"] is False
    assert m.fns["session_close"]("nope")["closed"] is False
