"""Security regressions for persistent sessions (hardened staging, quotes, annotations)."""

from __future__ import annotations

import os
import socket
import types

import pytest

from winrdp_mcp import config, elevation, ps, server, sessions
from winrdp_mcp.tools import sessions as session_tools
from winrdp_mcp.transports import ExecResult, LocalTransport, TransportError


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


def test_session_annotations_do_not_claim_closed_world():
    assert "session_run" not in server.CLOSED_WORLD
    assert "session_open" not in server.CLOSED_WORLD
    assert "session_list" in server.CLOSED_WORLD
    assert "session_close" in server.CLOSED_WORLD


class _FakeChannel:
    def __init__(self):
        self.closed = False
        self.sent: list[str] = []
        self._pending: bytes | None = None

    def settimeout(self, timeout):
        pass

    def send(self, text: str):
        self.sent.append(text)
        if "WINRDP_DONE_" in text:
            self._pending = b"WINRDP_DONE_c1\n"
        else:
            self._pending = b"WINRDP_READY_sid1\n"

    def recv(self, n: int) -> bytes:
        if self._pending is not None:
            data, self._pending = self._pending, None
            return data
        raise socket.timeout()

    def close(self):
        self.closed = True


class _FakeClient:
    def __init__(self):
        self.chan = _FakeChannel()

    def invoke_shell(self, **kwargs):
        return self.chan


class _FakeSSHTransport:
    def __init__(self):
        self.commands: list[str] = []
        self.uploads: list[tuple[bytes, str]] = []
        self._client = _FakeClient()

    def run_sh(self, script: str, timeout: int = 120):
        self.commands.append(script)
        return ExecResult("", "", 0)

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None):
        self.uploads.append((data, remote_path))


def test_posix_backend_creates_private_dirs_and_chan():
    fake = _FakeSSHTransport()
    b = sessions.PosixSSHBackend(fake, "sid1", 30)
    try:
        assert any("umask 077" in c and "mkdir -m 700" in c for c in fake.commands)
        assert fake._client.chan.sent[0].startswith("umask 077;")
        b.send("c1", {"script": "echo hi"}, timeout=5)
        assert any("chmod 600" in c for c in fake.commands)
        # Command file path lives under the per-session private dir.
        assert fake.uploads and "/tmp/winrdp_sess_sid1/cmd/c1.sh" in fake.uploads[-1][1]
    finally:
        b.close()


class _RecordingTransport:
    name = "winrm"

    def __init__(self):
        self.calls: list[tuple[str, str]] = []

    def run_ps(self, script: str, timeout: int = 120, idempotent: bool = False):
        self.calls.append(("run_ps", script))
        return ExecResult("", "", 0)

    def upload(self, data: bytes, remote_path: str, timeout: int = 300, progress=None):
        self.calls.append(("upload", remote_path))


def test_remote_backend_hardens_dirs_before_upload(monkeypatch):
    fake = _RecordingTransport()

    def stop_detached(*args, **kwargs):
        raise TransportError("stop here")

    monkeypatch.setattr(elevation, "run_detached", stop_detached)
    with pytest.raises(TransportError):
        sessions.RemoteWindowsBackend(fake, "sid1", 30)
    kinds = [k for k, _ in fake.calls]
    first_upload = kinds.index("upload")
    assert first_upload >= 2
    # ensure_remote_dirs(require_admin=True) hardens shared roots before staging.
    joined = "\n".join(v for k, v in fake.calls[:first_upload] if k == "run_ps")
    assert ps.ensure_remote_dirs(require_admin=True) in joined
    # Per-session directory is created and DACL-hardened under REMOTE_SECURE.
    assert config.REMOTE_SECURE in fake.calls[first_upload][1]
    assert "icacls $d /setowner" in joined or "Set-Acl" in joined
    assert "Remove-Item" in fake.calls[-1][1]  # close cleans up on failure


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
def test_local_worker_start_dir_cannot_inject_unicode_quote(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    marker = tmp_path / "pwned.txt"
    malicious_cwd = f"C:\\\u2018; Set-Content -LiteralPath '{marker}' -Value pwned; #"
    m = _FakeMCP()
    session_tools.register(m, _LocalCtx())
    opened = m.fns["session_open"](host="local", cwd=malicious_cwd, idle_timeout=30)
    sid = opened["session_id"]
    try:
        r = m.fns["session_run"](sid, "Write-Output 'ok'", timeout=20)
        assert r["ok"] is True
        assert not marker.exists()
    finally:
        m.fns["session_close"](sid)
    assert not marker.exists()
