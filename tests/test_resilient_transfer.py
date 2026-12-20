"""Resilient transfer tests: resumable downloads, hash verification, delta sync."""

from __future__ import annotations

import hashlib
import json
import os
import stat

import pytest

from winrdp_mcp.context import Context
from winrdp_mcp.tools import files
from winrdp_mcp.transports import (
    DownloadVerificationError,
    LocalTransport,
    Transport,
    TransportError,
)
from winrdp_mcp.vault import Host

needs_windows = pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _FlakyLocal(LocalTransport):
    """LocalTransport that can fail after N remote read chunks (simulated drop)."""

    def __init__(self, fail_after=None):
        super().__init__()
        self.fail_after = fail_after
        self.reads = 0

    def _try_fast_download(self, remote_path, timeout):
        return None  # force the chunked/resume path for these tests

    def read_remote_chunk(self, remote_path, offset, length, timeout=120):
        if self.fail_after is not None and self.reads >= self.fail_after:
            raise OSError("simulated network drop")
        self.reads += 1
        return super().read_remote_chunk(remote_path, offset, length, timeout=timeout)


def test_resumable_download_resumes_after_interruption(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_DOWNLOAD_CHUNK", "1024")
    payload = os.urandom(5000)
    src = tmp_path / "remote.bin"
    dst = tmp_path / "local.bin"
    src.write_bytes(payload)
    sha = hashlib.sha256(payload).hexdigest()

    with pytest.raises(OSError):
        _FlakyLocal(fail_after=2).download_to_file(
            str(src), str(dst), expected_sha256=sha, progress=None)
    assert not dst.exists()
    part = tmp_path / "local.bin.part"
    meta = tmp_path / "local.bin.part.json"
    assert part.exists() and meta.exists()
    assert 0 < part.stat().st_size < len(payload)
    if os.name == "posix":
        assert stat.S_IMODE(os.lstat(part).st_mode) & 0o077 == 0
        assert stat.S_IMODE(os.lstat(meta).st_mode) & 0o077 == 0

    events: list[tuple[int, int]] = []
    res = _FlakyLocal().download_to_file(
        str(src), str(dst), expected_sha256=sha,
        progress=lambda done, total: events.append((done, total)))
    assert res["ok"] and res["resumed"] is True
    assert 0 < res["resumed_from"] < len(payload)
    assert res["bytes"] == len(payload) and res["verified"] is True
    assert dst.read_bytes() == payload
    assert not part.exists() and not meta.exists()
    assert events and events[-1] == (len(payload), len(payload))
    assert events[0][0] > 0  # started from the resumed offset


def test_local_download_uses_one_shot_fast_path_not_chunk_loop(tmp_path):
    payload = os.urandom(70000)  # larger than the 32 KiB chunk size
    src = tmp_path / "remote.bin"
    dst = tmp_path / "local.bin"
    src.write_bytes(payload)

    class _NoChunks(LocalTransport):
        def read_remote_chunk(self, *a, **k):
            raise AssertionError("fast path should not read chunks")

    res = _NoChunks().download_to_file(str(src), str(dst),
                                        expected_sha256=hashlib.sha256(payload).hexdigest())
    assert res["ok"] and res["verified"] and res["channel"] == "local"
    assert dst.read_bytes() == payload


def test_ssh_fast_download_uses_single_sftp_session():
    import threading

    from winrdp_mcp import transports

    events = []

    class _FakeSFTP:
        def getfo(self, path, buf):
            events.append(("getfo", path))
            buf.write(b"ssh-file-data")

        def close(self):
            events.append(("close", None))

    class _FakeClient:
        def open_sftp(self):
            return _FakeSFTP()

    t = transports.SSHTransport.__new__(transports.SSHTransport)
    t._oplock = threading.RLock()
    t._client = _FakeClient()
    assert t._try_fast_download("C:\\lab\\x.bin", 30) == b"ssh-file-data"
    assert events == [("getfo", "C:/lab/x.bin"), ("close", None)]


def test_download_cleanup_partial_on_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_DOWNLOAD_CHUNK", "1024")
    src = tmp_path / "remote.bin"
    src.write_bytes(os.urandom(4000))
    dst = tmp_path / "local.bin"
    with pytest.raises((OSError, TransportError)):
        _FlakyLocal(fail_after=1).download_to_file(
            str(src), str(dst), cleanup_partial=True)
    assert not dst.exists()
    assert not (tmp_path / "local.bin.part").exists()
    assert not (tmp_path / "local.bin.part.json").exists()


def test_download_hash_mismatch_keeps_destination_and_cleans_partial(tmp_path):
    src = tmp_path / "remote.bin"
    src.write_bytes(b"download-me")
    dst = tmp_path / "local.bin"
    dst.write_bytes(b"keep")
    with pytest.raises(DownloadVerificationError) as ei:
        LocalTransport().download_to_file(
            str(src), str(dst), expected_sha256="0" * 64)
    assert "download verification failed" in str(ei.value)
    assert ei.value.expected == "0" * 64 and len(ei.value.sha256) == 64
    assert dst.read_bytes() == b"keep"
    assert not (tmp_path / "local.bin.part").exists()
    assert not (tmp_path / "local.bin.part.json").exists()


def test_resumed_partial_hash_mismatch_restarts_once_and_succeeds(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_DOWNLOAD_CHUNK", "1024")
    payload = os.urandom(5000)
    src = tmp_path / "remote.bin"
    src.write_bytes(payload)
    dst = tmp_path / "local.bin"
    sha = hashlib.sha256(payload).hexdigest()

    with pytest.raises(OSError):
        _FlakyLocal(fail_after=2).download_to_file(
            str(src), str(dst), expected_sha256=sha)
    part = tmp_path / "local.bin.part"
    # Corrupt the partial (same size, wrong bytes) so the resumed hash fails.
    raw = bytearray(part.read_bytes())
    raw[0] ^= 0xFF
    part.write_bytes(bytes(raw))

    res = _FlakyLocal().download_to_file(str(src), str(dst), expected_sha256=sha)
    assert res["ok"] and res["attempts"] == 2
    assert dst.read_bytes() == payload
    assert not part.exists()


def test_download_restarts_when_remote_file_changed(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_DOWNLOAD_CHUNK", "1024")
    src = tmp_path / "remote.bin"
    src.write_bytes(b"a" * 5000)
    dst = tmp_path / "local.bin"
    with pytest.raises(OSError):
        _FlakyLocal(fail_after=1).download_to_file(str(src), str(dst))
    src.write_bytes(b"b" * 6000)
    res = _FlakyLocal().download_to_file(str(src), str(dst))
    assert res["resumed"] is False and res["resumed_from"] == 0
    assert dst.read_bytes() == b"b" * 6000


def test_download_refuses_planted_symlink_partial(tmp_path):
    src = tmp_path / "remote.bin"
    src.write_bytes(b"x" * 2048)
    victim = tmp_path / "victim.bin"
    victim.write_bytes(b"do-not-touch")
    dst = tmp_path / "local.bin"
    part = tmp_path / "local.bin.part"
    meta = tmp_path / "local.bin.part.json"
    try:
        part.symlink_to(victim)
    except (OSError, NotImplementedError):
        pytest.skip("symlink creation not permitted on this platform")
    st = src.stat()
    meta.write_text(json.dumps({"remote_path": str(src), "size": st.st_size,
                                "mtime": getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))}))
    with pytest.raises(TransportError) as ei:
        LocalTransport().download_to_file(str(src), str(dst))
    assert "refusing non-regular partial file" in str(ei.value)
    assert victim.read_bytes() == b"do-not-touch"
    assert not dst.exists()


def test_download_max_bytes_refusal_does_not_create_destination(tmp_path):
    src = tmp_path / "remote.bin"
    src.write_bytes(os.urandom(2048))
    dst = tmp_path / "local.bin"
    with pytest.raises(TransportError) as ei:
        LocalTransport().download_to_file(str(src), str(dst), max_bytes=100)
    assert "above the 100 byte limit" in str(ei.value)
    assert not dst.exists()
    assert not (tmp_path / "local.bin.part").exists()


def test_file_download_error_redacts_registered_secret():
    from winrdp_mcp import log
    log.register_secret("FileDownloadSecret")

    class _BoomTransport:
        def remote_stat(self, *a, **k):
            raise RuntimeError("stat failed: FileDownloadSecret")

    class _Ctx:
        def transport_for(self, host=None):
            return _BoomTransport()

    m = _FakeMCP()
    files.register(m, _Ctx())
    r = m.fns["file_download"]("C:\\x.bin", "C:\\local.bin")
    assert r["ok"] is False and "stat remote file failed" in r["error"]
    assert "FileDownloadSecret" not in r["error"]


@needs_windows
def test_file_download_tool_size_guard(tmp_path):
    ctx = Context()
    ctx.vault.add(Host(alias="_rt_local", host="localhost", transport="local"))
    m = _FakeMCP()
    files.register(m, ctx)
    try:
        src = tmp_path / "remote.bin"
        src.write_bytes(b"x" * 4096)
        dst = tmp_path / "local.bin"
        r = m.fns["file_download"](str(src), str(dst), host="_rt_local", max_mb=0.001)
        assert r["ok"] is False and r["needs_confirmation"] is True
        assert not dst.exists()
        r2 = m.fns["file_download"](str(src), str(dst), host="_rt_local",
                                    max_mb=0.001, force=True)
        assert r2["ok"] and r2["verified"] and dst.read_bytes() == b"x" * 4096
    finally:
        ctx.vault.remove("_rt_local")
        ctx.close()


class _ChunkedLocal(Transport):
    """Base Transport.upload over a real local PowerShell with a simulated mid-flight drop."""

    name = "chunked-local"

    def __init__(self, fail_after=None):
        self.fail_after = fail_after
        self.calls = 0
        self._local = LocalTransport()

    def _call(self, script, timeout):
        if self.fail_after is not None and self.calls >= self.fail_after:
            raise OSError("simulated connection drop")
        self.calls += 1
        return self._local.run_ps(script, timeout)

    def run_ps(self, script, timeout=120, idempotent=False):
        return self._call(script, timeout)

    def _run_ps_inline(self, script, timeout=120, idempotent=False):
        return self._call(script, timeout)


@needs_windows
def test_upload_finalize_detects_corruption_and_cleans_state(tmp_path):
    data = os.urandom(64 * 1024)
    remote = str(tmp_path / "corrupt.bin")
    with pytest.raises((OSError, TransportError)):
        _ChunkedLocal(fail_after=5).upload(data, remote)
    gz = tmp_path / "corrupt.bin.gz.b64"
    assert gz.exists() and (tmp_path / "corrupt.bin.gz.state").exists()
    # Corrupt the already-written base64 temp; the next attempt resumes on bad bytes.
    with open(gz, "r+b") as f:
        f.write(b"QUJD" * 32)
    with pytest.raises(TransportError):
        _ChunkedLocal().upload(data, remote)
    assert not os.path.exists(remote)
    assert not gz.exists() and not (tmp_path / "corrupt.bin.gz.state").exists()
    # A clean retry starts from scratch and succeeds with hash verification.
    _ChunkedLocal().upload(data, remote)
    assert open(remote, "rb").read() == data


@needs_windows
def test_sync_folder_delta_skips_unchanged_and_handles_mirror(tmp_path):
    ctx = Context()
    ctx.vault.add(Host(alias="_rt_sync", host="localhost", transport="local"))
    m = _FakeMCP()
    files.register(m, ctx)
    try:
        src = tmp_path / "src"
        src.mkdir()
        (src / "a.txt").write_text("alpha")
        (src / "b.txt").write_text("bravo")
        (src / "sub").mkdir()
        (src / "sub" / "c.txt").write_text("charlie")
        dest = tmp_path / "dest"

        r1 = m.fns["sync_folder"](str(src), str(dest), host="_rt_sync", delta=True)
        assert r1["ok"] and r1["files_sent"] == 3
        assert r1["delta"]["changed"] == 3 and r1["delta"]["unchanged"] == 0
        assert (dest / "a.txt").read_text() == "alpha"
        assert (dest / "sub" / "c.txt").read_text() == "charlie"

        r2 = m.fns["sync_folder"](str(src), str(dest), host="_rt_sync", delta=True)
        assert r2["ok"] and r2["files_sent"] == 0
        assert r2["delta"]["unchanged"] == 3 and r2["delta"]["changed"] == 0
        assert set(r2["seconds"]) == {"zip", "upload", "expand"}

        (src / "a.txt").write_text("ALPHA")  # modified; b/c unchanged
        r3 = m.fns["sync_folder"](str(src), str(dest), host="_rt_sync", delta=True)
        assert r3["ok"] and r3["files_sent"] == 1
        assert r3["delta"]["changed"] == 1 and r3["delta"]["unchanged"] == 2
        assert (dest / "a.txt").read_text() == "ALPHA"
        assert (dest / "b.txt").read_text() == "bravo"
        assert (dest / "sub" / "c.txt").read_text() == "charlie"

        # mirror + delta: update a and delete b locally -> b is removed remotely,
        # unchanged files stay in place (no full wipe).
        (src / "a.txt").write_text("ALPHA-2")
        (src / "b.txt").unlink()
        r4 = m.fns["sync_folder"](str(src), str(dest), host="_rt_sync",
                                  delta=True, mirror=True)
        assert r4["ok"] and r4["files_sent"] == 1
        assert r4["delta"]["deleted"] == 1
        assert not (dest / "b.txt").exists()
        assert (dest / "a.txt").read_text() == "ALPHA-2"
        assert (dest / "sub" / "c.txt").read_text() == "charlie"
    finally:
        ctx.vault.remove("_rt_sync")
        ctx.close()
