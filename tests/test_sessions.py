"""Persistent shell sessions: state persistence, timeout, secrets, cleanup."""

from __future__ import annotations

import base64
import json
import os
import re
import socket
import time
import types

import pytest

from winrdp_mcp import elevation, log
from winrdp_mcp.context import Context
from winrdp_mcp.sessions import PosixSSHBackend, RemoteWindowsBackend, SessionManager, ShellSession
from winrdp_mcp.tools import sessions as session_tools
from winrdp_mcp.transports import ExecResult, LocalTransport, TransportError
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


class _FakeRemoteTransport:
    """In-memory model of the remote session file protocol."""

    def __init__(self, base):
        self.base = base
        self.files = {f"{base}\\ready.json": b'{"cwd":"C:\\\\work"}'}
        self.calls = []

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.calls.append(("upload", remote_path))
        self.files[remote_path] = data

    def run_ps(self, script, timeout=120, idempotent=False):
        self.calls.append(("run_ps", script))
        if "Move-Item -LiteralPath" in script:
            m = re.search(r"Move-Item -LiteralPath '([^']+)' -Destination '([^']+)'", script)
            assert m
            self.files[m.group(2)] = self.files.pop(m.group(1))
            return ExecResult("", "", 0)
        if "WINRDP_RESULT:" in script:
            m = re.search(r"\$p='([^']+)';", script)
            c = re.search(r"\$c='([^']+)';", script)
            assert m and c
            if m.group(1) in self.files:
                raw = base64.b64encode(self.files[m.group(1)]).decode()
                return ExecResult(f"WINRDP_RESULT:{raw}", "", 0)
            if c.group(1) in self.files:
                raw = base64.b64encode(self.files[c.group(1)]).decode()
                return ExecResult(f"WINRDP_CLOSED:{raw}", "", 0)
            return ExecResult("WINRDP_PENDING", "", 0)
        if "WINRDP_B64:" in script:
            m = re.search(r"\$p='([^']+)';", script)
            assert m
            if m.group(1) in self.files:
                raw = base64.b64encode(self.files[m.group(1)]).decode()
                return ExecResult(f"WINRDP_B64:{raw}", "", 0)
            return ExecResult("WINRDP_ABSENT", "", 0)
        if "Remove-Item -LiteralPath" in script and "," in script:
            for p in re.findall(r"Remove-Item -LiteralPath ([^;]+)", script):
                for quoted in re.findall(r"'([^']+)'", p):
                    self.files.pop(quoted, None)
        if "Remove-Item -LiteralPath" in script and "-Recurse" in script:
            m = re.search(r"Remove-Item -LiteralPath '([^']+)'", script)
            if m:
                prefix = m.group(1)
                for k in list(self.files):
                    if k.startswith(prefix):
                        del self.files[k]
        return ExecResult("", "", 0)


def _make_remote_backend(monkeypatch, session_id="s1"):
    base = f"C:\\ProgramData\\winrdp-mcp\\secure\\winrdp_sess_{session_id}"
    t = _FakeRemoteTransport(base)
    killed = []
    monkeypatch.setattr(elevation, "run_detached",
                        lambda transport, invocation: {"task": f"winrdp_bg_{session_id}"})
    monkeypatch.setattr(elevation, "kill_task",
                        lambda transport, task, marker: killed.append((task, marker)) or [])
    backend = RemoteWindowsBackend(t, session_id, idle_timeout=30)
    return backend, t, base, killed


def test_remote_backend_send_deletes_result_files_and_detects_closed_worker(monkeypatch):
    backend, t, base, killed = _make_remote_backend(monkeypatch)
    assert backend.initial_cwd == "C:\\work"
    out_path = f"{base}\\out\\c1.json"
    t.files[out_path] = json.dumps({
        "status": "ok", "rc": 0, "stdout": "hi", "stderr": "", "cwd": "C:\\work",
        "env": {"X": "1"}, "duration_s": 0.1, "timed_out": False,
    }).encode()
    res = backend.send("c1", {"script": "Write-Output hi"}, timeout=5)
    assert res["stdout"] == "hi" and res["rc"] == 0 and res["env"] == {"X": "1"}
    assert out_path not in t.files  # result file removed after reading
    assert f"{base}\\cmd\\c1.json" not in t.files  # queued command removed too

    t.files[f"{base}\\closed.json"] = b"idle timeout reached"
    assert backend.is_alive() is False
    assert killed and killed[0][0] == "winrdp_bg_s1"
    assert any("Remove-Item" in s and base in s for k, s in t.calls if k == "run_ps")
    with pytest.raises(TransportError, match="no longer running"):
        backend.send("c2", {"script": "x"}, timeout=1)


def test_remote_backend_closed_during_poll_raises_and_cleans_up(monkeypatch):
    backend, t, base, killed = _make_remote_backend(monkeypatch, "s2")
    t.files[f"{base}\\closed.json"] = b"worker exited"
    with pytest.raises(TransportError, match="no longer running: worker exited"):
        backend.send("c1", {"script": "x"}, timeout=1)
    assert backend.is_alive() is False
    assert killed and killed[0][0] == "winrdp_bg_s2"


def test_session_run_reports_exited_for_dead_backend():
    class _DeadBackend:
        def is_alive(self):
            return False

        def send(self, *a, **k):
            raise AssertionError("send must not be called for a dead session")

    mgr = SessionManager(ctx=None)
    sess = ShellSession(id="s_dead", host="box", shell="sh", backend=_DeadBackend(),
                        created_at="t", idle_timeout=60)
    mgr._sessions["s_dead"] = sess
    res = mgr.run("s_dead", "echo hi")
    assert res["ok"] is False and res["status"] == "exited"
    assert sess.state == "exited"
    assert mgr.list()[0]["alive"] is False


class _FakePosixChannel:
    def __init__(self, behavior="ok"):
        self.closed = False
        self.behavior = behavior
        self.sent: list[str] = []
        self._pending: bytes | None = None

    def settimeout(self, timeout):
        pass

    def send(self, text: str):
        self.sent.append(text)
        if "WINRDP_READY_" in text:
            m = re.search(r"WINRDP_READY_%s\\n' '?([^'\s]+)'?", text)
            sid = m.group(1) if m else "sidp"
            self._pending = f"WINRDP_READY_{sid}\n".encode()
        elif "WINRDP_DONE_" in text:
            m = re.search(r"WINRDP_DONE_%s\\n' '?([^'\s]+)'?", text)
            cid = m.group(1) if m else "c1"
            if self.behavior == "ok":
                self._pending = f"WINRDP_DONE_{cid}\n".encode()
            elif self.behavior == "closed":
                self.closed = True
            # "timeout": no response, channel stays open

    def recv(self, n: int) -> bytes:
        if self._pending is not None:
            data, self._pending = self._pending, None
            return data
        raise socket.timeout()

    def close(self):
        self.closed = True


class _FakePosixTransport:
    def __init__(self, behavior="ok"):
        self.commands: list[str] = []
        self.uploads: list[tuple[bytes, str]] = []
        self._client = types.SimpleNamespace(chan=_FakePosixChannel(behavior))
        self._client.invoke_shell = lambda **kw: self._client.chan

    def run_sh(self, script: str, timeout: int = 120):
        self.commands.append(script)
        m = re.search(r"cat (?:'([^']+)'|(\S+))", script)
        if m:
            path = m.group(1) or m.group(2)
            mapping = {
                "/out/c1.out": "hello\n",
                "/out/c1.err": "",
                "/out/c1.rc": "0\n",
                "/out/c1.cwd": "/work\n",
                "/out/c1.env0": "A=1\nB=2\n_=old\n",
                "/out/c1.env1": "A=1\nB=3\nC=4\n_=new\n",
            }
            for suffix, value in mapping.items():
                if path.endswith(suffix):
                    return ExecResult(value, "", 0)
            return ExecResult("", "", 0)
        return ExecResult("", "", 0)

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None):
        self.uploads.append((data, remote_path))


def test_posix_backend_reports_duration_env_and_cleans_up_files():
    fake = _FakePosixTransport("ok")
    b = PosixSSHBackend(fake, "sidp", 30)
    try:
        res = b.send("c1", {"script": "export B=3; echo hello"}, timeout=5)
        assert res["status"] == "ok" and res["rc"] == 0
        assert res["stdout"] == "hello\n" and res["cwd"] == "/work"
        assert res["env"] == {"B": "3", "C": "4"}  # only changed env, no shell noise
        assert res["duration_s"] >= 0 and res["timed_out"] is False
        line = fake._client.chan.sent[-1]
        assert "env >" in line and ". " in line
        assert any("rm -f" in c and ".env0" in c for c in fake.commands)
        assert b.is_alive() is True
    finally:
        b.close()
    assert any("rm -rf" in c and "/tmp/winrdp_sess_sidp" in c for c in fake.commands)


def test_posix_backend_timeout_is_distinct_from_shell_exit():
    fake = _FakePosixTransport("timeout")
    b = PosixSSHBackend(fake, "sidt", 30)
    try:
        res = b.send("c1", {"script": "sleep 100"}, timeout=0.15)
        assert res["timed_out"] is True and res["status"] == "timeout"
        assert res["duration_s"] >= 0.1
        assert b.is_alive() is True
        assert any("\x03" in s for s in fake._client.chan.sent)
    finally:
        b.close()

    fake2 = _FakePosixTransport("closed")
    b2 = PosixSSHBackend(fake2, "sidc", 30)
    with pytest.raises(TransportError, match="exited or channel closed"):
        b2.send("c1", {"script": "exit"}, timeout=1)
    assert b2.is_alive() is False
    assert any("rm -rf" in c and "/tmp/winrdp_sess_sidc" in c for c in fake2.commands)


def test_posix_backend_idle_timeout_expires_and_cleans_up():
    fake = _FakePosixTransport("ok")
    b = PosixSSHBackend(fake, "sidi", idle_timeout=1)
    b._last_activity = time.monotonic() - 5
    assert b.is_alive() is False
    assert any("rm -rf" in c and "/tmp/winrdp_sess_sidi" in c for c in fake.commands)
    with pytest.raises(TransportError, match="idle timeout"):
        b.send("c1", {"script": "x"}, timeout=1)


def test_session_manager_redacts_backend_errors():
    log.register_secret("SessionErrSecret")

    class _BoomBackend:
        def is_alive(self):
            return True

        def send(self, *a, **k):
            raise RuntimeError("send failed: SessionErrSecret")

        def close(self):
            raise RuntimeError("close failed: SessionErrSecret")

    mgr = SessionManager(ctx=None)
    sess = ShellSession(id="s_err", host="box", shell="sh", backend=_BoomBackend(),
                        created_at="t", idle_timeout=60)
    mgr._sessions["s_err"] = sess
    res = mgr.run("s_err", "echo hi")
    assert res["ok"] is False and "send failed" in res["error"]
    assert "SessionErrSecret" not in res["error"]
    closed = mgr.close("s_err")
    assert closed["closed"] is True and "close failed" in closed["error"]
    assert "SessionErrSecret" not in closed["error"]


def test_session_validation_errors():
    m = _FakeMCP()
    session_tools.register(m, _LocalCtx())
    assert m.fns["session_run"]("nope", "x")["ok"] is False
    assert m.fns["session_run"]("nope", "   ")["ok"] is False
    assert m.fns["session_close"]("nope")["closed"] is False
