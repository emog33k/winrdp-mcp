"""Tests for the second feature wave: transfer channels, safe transfer, monitoring,
Defender helpers, baselines, plain_text/output stats, launch_as_user, batch, diagnostics."""

from __future__ import annotations

import base64
import gzip
import hashlib
import http.server
import json
import os
import threading

import pytest

from winrdp_mcp import config, elevation, ps, transfer
from winrdp_mcp.context import Context
from winrdp_mcp.tools import baseline, files, gui, monitor, provisioning, scripting, system, windows
from winrdp_mcp.transports import ExecResult, TransportError
from winrdp_mcp.vault import Host

needs_windows = pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


@pytest.fixture
def local_tools():
    ctx = Context()
    ctx.vault.add(Host(alias="_nf_local", host="localhost", transport="local"))
    m = _FakeMCP()
    for mod in (files, monitor, system, scripting):
        mod.register(m, ctx)
    yield m.fns, ctx
    ctx.vault.remove("_nf_local")
    ctx.close()


# --------------------------------------------------------------- encoding / decoding
def test_decode_console_handles_utf8_utf16_and_oem():
    assert ps.decode_console("привет".encode("utf-8")) == "привет"
    assert ps.decode_console(b"\xff\xfe" + "ok".encode("utf-16-le")) == "ok"
    # cp866 Russian OEM cannot be valid UTF-8 for this phrase; explicit encoding works.
    assert ps.decode_console("привет".encode("cp866"), "cp866") == "привет"
    # Invalid UTF-8 bytes must never raise.
    assert isinstance(ps.decode_console(b"\xff\xfe\x80", "auto"), str)


def test_encode_decode_payload_roundtrip():
    raw = os.urandom(2048) + b"hello" * 50
    for enc in transfer.ENCODINGS:
        encoded, meta = transfer.encode_payload(raw, enc)
        assert transfer.decode_payload(encoded, enc, meta["key"]) == raw
        assert meta["sha256"] == hashlib.sha256(raw).hexdigest()
    with pytest.raises(ValueError):
        transfer.encode_payload(b"x", "xor", "not-hex")
    with pytest.raises(ValueError):
        transfer.encode_payload(b"x", "bogus")


def test_transfer_server_token_and_range():
    import tempfile

    data = b"0123456789abcdef" * 100
    fd, path = tempfile.mkstemp()
    os.close(fd)
    with open(path, "wb") as f:
        f.write(data)
    try:
        with transfer.TransferServer(path, bind="127.0.0.1", port=0) as srv:
            url = srv.url_for("127.0.0.1")
            import urllib.error
            import urllib.request
            with urllib.request.urlopen(url) as r:
                assert r.status == 200
                assert r.read() == data
                assert r.headers["Accept-Ranges"] == "bytes"
            req = urllib.request.Request(url, headers={"Range": "bytes=10-19"})
            with urllib.request.urlopen(req) as r:
                assert r.status == 206
                assert r.read() == data[10:20]
                assert r.headers["Content-Range"] == f"bytes 10-19/{len(data)}"
            bad = url.rsplit("/", 1)[0] + "/wrong-token"
            with pytest.raises(urllib.error.HTTPError) as ei:
                urllib.request.urlopen(bad)
            assert ei.value.code == 404
    finally:
        os.remove(path)


# --------------------------------------------------------------- local integration
@needs_windows
def test_write_encoded_decode_and_cleanup(local_tools, tmp_path):
    fns, _ = local_tools
    raw = os.urandom(4096) + b"payload"
    out = tmp_path / "sample.bin"
    r = fns["write_encoded"](str(out), content_base64=base64.b64encode(raw).decode(),
                             host="_nf_local", encoding="gzip+xor", cleanup_decoded=False)
    assert r["ok"] and r["decoded"] and r["verified"]
    assert out.read_bytes() == raw
    assert not (tmp_path / "sample.bin.enc").exists()  # cleanup_encoded default

    # decode=False writes only the opaque blob at the requested path
    enc_path = tmp_path / "blob.bin"
    r2 = fns["write_encoded"](str(enc_path), content="hello", host="_nf_local",
                              encoding="xor", decode=False)
    assert r2["ok"] and r2["decoded"] is False and "key" in r2
    assert enc_path.read_bytes() != b"hello"


@needs_windows
def test_file_upload_safe_transfer_and_http(local_tools, tmp_path):
    fns, _ = local_tools
    raw = os.urandom(20000)
    src = tmp_path / "src.bin"
    src.write_bytes(raw)
    dest = tmp_path / "safe.bin"
    r = fns["file_upload"](str(src), str(dest), host="_nf_local", safe_transfer=True,
                           encoding="gzip+xor")
    assert r["ok"] and r["verified"] and dest.read_bytes() == raw
    assert not (tmp_path / "safe.bin.enc").exists()

    dest2 = tmp_path / "http.bin"
    r2 = fns["file_upload"](str(src), str(dest2), host="_nf_local", channel="http")
    assert r2["ok"] and r2["channel"] == "http" and r2["verified"]
    assert dest2.read_bytes() == raw


@needs_windows
def test_file_download_verifies_sha_and_is_atomic(local_tools, tmp_path):
    fns, _ = local_tools
    src = tmp_path / "remote.bin"
    src.write_bytes(b"download-me")
    local = tmp_path / "local.bin"
    sha = hashlib.sha256(b"download-me").hexdigest()
    r = fns["file_download"](str(src), str(local), host="_nf_local", expected_sha256=sha)
    assert r["ok"] and r["verified"] and local.read_bytes() == b"download-me"

    bad = tmp_path / "bad.bin"
    bad.write_bytes(b"keep")
    r2 = fns["file_download"](str(src), str(bad), host="_nf_local", expected_sha256="0" * 64)
    assert r2["ok"] is False and bad.read_bytes() == b"keep"


@needs_windows
def test_fetch_url_to_file_redirect_sha_and_size(local_tools, tmp_path):
    fns, _ = local_tools
    payload = b"fetch-body-" * 200
    sha = hashlib.sha256(payload).hexdigest()

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == "/redir":
                self.send_response(302)
                self.send_header("Location", "/data")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}/redir"
        dest = tmp_path / "fetched.bin"
        r = fns["fetch_url_to_file"](url, str(dest), host="_nf_local",
                                     expected_sha256=sha, expected_size=len(payload))
        assert r["ok"] and r["verified"] and r["resumed"] is False
        assert dest.read_bytes() == payload
        # size mismatch throws inside the box script; destination must not appear
        dest_bad = tmp_path / "bad.bin"
        with pytest.raises(RuntimeError, match="size mismatch"):
            fns["fetch_url_to_file"](url, str(dest_bad), host="_nf_local",
                                     expected_size=1)
        assert not dest_bad.exists()
    finally:
        srv.shutdown()
        srv.server_close()


@needs_windows
def test_run_powershell_plain_text_and_stats(local_tools, monkeypatch):
    fns, _ = local_tools
    r = fns["run_powershell"]("Write-Output 'hello'", host="_nf_local")
    assert r["stdout"].strip() == "hello"
    assert r["stdout_bytes"] >= 5 and r["stderr_bytes"] == 0
    assert r["truncated"] is False
    assert fns["run_powershell"]("Write-Output 'hello'", host="_nf_local",
                                 plain_text=True) == r["stdout"]
    monkeypatch.setenv("WINRDP_PLAIN_TEXT", "1")
    assert isinstance(fns["run_powershell"]("Write-Output 'x'", host="_nf_local"), str)
    monkeypatch.setenv("WINRDP_PLAIN_TEXT", "0")
    r3 = fns["run_powershell"]("Write-Output 'abcdef'", host="_nf_local", max_output=3)
    assert r3["truncated"] is True and "truncated" in r3["stdout"]
    # run_python shares the plain_text/stats envelope
    pr = fns["run_python"]("print('py-ok')", host="_nf_local")
    assert pr["stdout"].strip() == "py-ok" and "stdout_bytes" in pr
    assert isinstance(fns["run_python"]("print('py-ok')", host="_nf_local", plain_text=True), str)


@needs_windows
def test_sync_folder_verify_and_safe_transfer(local_tools, tmp_path):
    fns, _ = local_tools
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("hello", encoding="utf-8")
    d1 = tmp_path / "d1"
    r = fns["sync_folder"](str(src), str(d1), host="_nf_local")
    assert r["ok"] and r["verified"] and r["safe_transfer"] is False
    assert (d1 / "a.txt").read_text() == "hello"
    d2 = tmp_path / "d2"
    r2 = fns["sync_folder"](str(src), str(d2), host="_nf_local", safe_transfer=True)
    assert r2["ok"] and r2["safe_transfer"] is True
    assert (d2 / "a.txt").read_text() == "hello"


@needs_windows
def test_run_and_monitor_local_captures_process_and_new_file(local_tools, tmp_path):
    fns, _ = local_tools
    watch = tmp_path / "watch"
    watch.mkdir()
    made = watch / "made.txt"
    r = fns["run_and_monitor"](
        r"C:\Windows\System32\cmd.exe",
        args=f'/c echo hi > "{made}"', host="_nf_local", duration=4, interval=0.3,
        watch_paths=[str(watch)], include_network=False, stop_when_exit=True,
        exit_grace=0.2, timeout=30)
    assert r["launched"] is True and r["root_pid"]
    assert r["root_exited"] is True and r["exit_code"] == 0
    assert any(p["pid"] == r["root_pid"] for p in r["processes"])
    assert any(f["path"].casefold() == str(made).casefold() for f in r["files"]["new"])
    assert r["connections"] == []
    assert r["processes_truncated"] is False and r["connections_truncated"] is False


def test_baseline_compare_helpers():
    base = {"data": {
        "defender_exclusions": {"paths": ["C:\\a"], "extensions": [], "processes": [],
                                "ips": []},
        "tasks": [{"name": "T1", "path": "\\", "state": "Ready", "user": "SYSTEM",
                   "run_level": "Highest",
                   "actions": [{"execute": "x.exe", "arguments": "", "working_directory": ""}]}],
        "processes": [{"pid": 1, "name": "a.exe", "command_line": "a", "executable": "a"}],
        "files": [{"path": "C:\\f", "size": 1, "mtime": "t1"}],
    }}
    cur = {"data": {
        "defender_exclusions": {"paths": ["C:\\a", "C:\\b"], "extensions": ["exe"],
                                "processes": [], "ips": []},
        "tasks": [{"name": "T1", "path": "\\", "state": "Running", "user": "SYSTEM",
                   "run_level": "Highest",
                   "actions": [{"execute": "x.exe", "arguments": "", "working_directory": ""}]},
                  {"name": "T2", "path": "\\", "state": "Ready", "user": "SYSTEM",
                   "run_level": "Highest", "actions": []}],
        "processes": [{"pid": 2, "name": "a.exe", "command_line": "a", "executable": "a"},
                      {"pid": 3, "name": "b.exe", "command_line": "b", "executable": "b"}],
        "files": [{"path": "C:\\f", "size": 2, "mtime": "t2"},
                  {"path": "C:\\g", "size": 1, "mtime": "t3"}],
    }}
    d = baseline.compare_snapshots(base, cur)
    assert d["defender_exclusions"]["paths"] == {"added": ["C:\\b"], "removed": []}
    assert d["defender_exclusions"]["extensions"]["added"] == ["exe"]
    assert [t["name"] for t in d["tasks"]["added"]] == ["T2"]
    # task state flip alone is not a modification
    assert d["tasks"]["modified"] == []
    assert [p["name"] for p in d["processes"]["added"]] == ["b.exe"]
    assert d["files"]["added"][0]["path"] == "C:\\g"
    assert d["files"]["modified"][0]["old_size"] == 1


@needs_windows
def test_baseline_save_diff_restore_files(local_tools, tmp_path):
    fns, ctx = local_tools
    bm = _FakeMCP()
    baseline.register(bm, ctx)
    root = tmp_path / "root"
    root.mkdir()
    (root / "keep.txt").write_bytes(b"orig")
    (root / "mod.txt").write_bytes(b"before")
    name = f"bl_{os.getpid()}"
    r = bm.fns["baseline_save"](name, host="_nf_local", components=["files"], paths=[str(root)],
                                backup_files=True)
    assert r["ok"] and r["counts"]["files"] == 2
    try:
        (root / "new.txt").write_bytes(b"new")
        (root / "mod.txt").write_bytes(b"after")
        d = bm.fns["baseline_diff"](name, host="_nf_local")
        assert d["summary"]["files"]["added"] == 1
        assert d["summary"]["files"]["modified"] == 1
        plan = bm.fns["baseline_restore"](name, host="_nf_local", dry_run=True)
        assert plan["dry_run"] and plan["actions"]["files"]["to_delete"]
        assert (root / "new.txt").exists()  # dry run touched nothing
        res = bm.fns["baseline_restore"](name, host="_nf_local")
        assert res["ok"]
        assert not (root / "new.txt").exists()
        assert (root / "mod.txt").read_bytes() == b"before"
        assert bm.fns["baseline_list"](host="_nf_local")
    finally:
        p = baseline._snapshot_path("_nf_local", name)
        try:
            os.remove(p)
        except OSError:
            pass
        import shutil
        shutil.rmtree(str(p.parent / f"{name}_files"), ignore_errors=True)


# --------------------------------------------------------------- Defenders / diagnostics
def test_defender_exclusions_set_script_and_events_contract():
    class C:
        def __init__(self):
            self.calls = []

        def exec_json(self, body, **kw):
            self.calls.append((body, kw))
            return [] if "Get-WinEvent" in body else {"ok": True}

    c = C()
    m = _FakeMCP()
    windows.register(m, c)
    m.fns["defender_exclusions_set"](paths=["C:\\x"], extensions=["exe"], replace=True,
                                     host="h")
    body, kw = c.calls[-1]
    assert kw["elevated"] is True
    assert "Remove-MpPreference -ExclusionPath" in body
    assert "Add-MpPreference -ExclusionPath 'C:\\x'" in body
    assert "Add-MpPreference -ExclusionExtension 'exe'" in body
    assert m.fns["defender_events"](host="h") == []
    ev_body = c.calls[-1][0]
    assert "1116,1117,5007" in ev_body and "Windows Defender/Operational" in ev_body
    assert m.fns["defender_events"](event_ids=[], host="h")[0]["error"]
    assert m.fns["defender_exclusion_add"](host="h")["error"]


def test_enable_ssh_reports_actionable_diagnostics():
    class C:
        def exec_ps(self, script, **kw):
            return ExecResult("", "Add-WindowsCapability : Access is denied. 0x80070005", 1)

    m = _FakeMCP()
    provisioning.register(m, C())
    r = m.fns["enable_ssh"](host="h")
    assert r["ok"] is False
    assert r["diagnostics"] and "Access is denied" in r["diagnostics"][0]
    assert any("Administrator" in s for s in r["next_steps"])
    assert r["hint"]


def test_context_timeout_message_is_actionable():
    class T:
        name = "fake"

        def run_ps(self, script, timeout=120, idempotent=False):
            raise TimeoutError("timed out")

    ctx = Context()
    ctx.vault.add(Host(alias="_nf_timeout", host="localhost", transport="local"))
    ctx._transports["_nf_timeout"] = T()
    try:
        with pytest.raises(TransportError) as ei:
            ctx.exec_ps("$true", host="_nf_timeout", timeout=2)
        msg = str(ei.value)
        assert "may still be running" in msg and "task_status" in msg
        assert "kill_on_timeout" not in msg
    finally:
        ctx.vault.remove("_nf_timeout")
        ctx.close()


# --------------------------------------------------------------- launch_as_user / shell_execute
def test_launch_as_user_builds_interactive_script(monkeypatch):
    captured = {}

    def fake_run_in_user(transport, script, **kw):
        captured.update({"transport": transport, "script": script, **kw})
        payload = {"launched": True, "pid": 123, "mode": "shell", "path": "C:\\x.exe",
                   "waited": False, "exited": False, "exit_code": None, "still_running": True}
        return ExecResult(f"{ps.BEGIN}\n{json.dumps(payload)}\n{ps.END}\n", "", 0)

    monkeypatch.setattr(elevation, "run_in_user_session", fake_run_in_user)

    class C:
        def transport_for(self, host):
            return object()

    m = _FakeMCP()
    gui.register(m, C())
    r = m.fns["launch_as_user"]("C:\\x.exe", args="--a 1", cwd="C:\\work", host="h",
                                mode="shell", verb="open", session_id=2, env={"K": "V"})
    assert r["launched"] is True and r["pid"] == 123
    script = captured["script"]
    assert "Start-Process -FilePath 'C:\\x.exe'" in script
    assert "-Verb 'open'" in script and "-ArgumentList '--a 1'" in script
    assert "-WorkingDirectory 'C:\\work'" in script
    assert captured["session_id"] == 2 and captured["env"] == {"K": "V"}
    # shell_execute delegates; explorer mode selects the path
    r2 = m.fns["shell_execute"]("C:\\doc.txt", host="h", verb="edit")
    assert r2["launched"] is True and "-Verb 'edit'" in captured["script"]
    m.fns["launch_as_user"]("C:\\a.txt", host="h", mode="explorer")
    assert "explorer.exe" in captured["script"] and "/select" in captured["script"]
    assert m.fns["launch_as_user"]("x", host="h", mode="bad")["error"]


# --------------------------------------------------------------- batch meta-tool
def test_batch_tool_runs_calls_and_reports_errors():
    import asyncio

    from winrdp_mcp.server import build_server

    mcp, ctx = build_server()
    try:
        async def run():
            from fastmcp import Client
            async with Client(mcp) as c:
                res = await c.call_tool("batch", {"calls": [
                    {"tool": "list_hosts", "args": {}},
                    {"tool": "no_such_tool", "args": {}},
                    {"tool": "batch", "args": {"calls": []}},
                    {"tool": "remove_host", "args": {"alias": "ghost"}},
                ]})
                return res.data

        data = asyncio.new_event_loop().run_until_complete(run())
        assert data["count"] == 4 and data["errors"] == 3
        assert data["results"][0]["ok"] is True
        assert "unknown tool" in data["results"][1]["error"]
        # Destructive tools must be called directly so destructiveHint/confirmation applies.
        assert data["results"][3]["ok"] is False
        assert "cannot run inside batch" in data["results"][3]["error"]
    finally:
        ctx.close()


def test_batch_cannot_bypass_confirm_destructive(monkeypatch):
    """With WINRDP_CONFIRM_DESTRUCTIVE=1, batch still refuses destructive inner tools."""
    import asyncio

    from winrdp_mcp.server import build_server

    monkeypatch.setenv("WINRDP_CONFIRM_DESTRUCTIVE", "1")
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    mcp, ctx = build_server()
    try:
        async def run():
            from fastmcp import Client
            async with Client(mcp) as c:
                res = await c.call_tool("batch", {"calls": [
                    {"tool": "remove_host", "args": {"alias": "ghost"}},
                ]})
                return res.data

        data = asyncio.new_event_loop().run_until_complete(run())
        assert data["count"] == 1 and data["errors"] == 1
        assert data["results"][0]["ok"] is False
        assert "cannot run inside batch" in data["results"][0]["error"]
    finally:
        ctx.close()


# --------------------------------------------------------------- default limits / bind hardening
def test_http_bind_defaults_to_routed_interface(monkeypatch):
    from winrdp_mcp.tools import files

    monkeypatch.delenv("WINRDP_HTTP_TRANSFER_BIND", raising=False)
    monkeypatch.setattr(transfer, "local_ip_for", lambda h: "10.1.2.3")
    assert files._http_bind_and_advertised(None, "203.0.113.10", None) == (
        "10.1.2.3", "10.1.2.3")
    assert files._http_bind_and_advertised("auto", "203.0.113.10", None) == (
        "10.1.2.3", "10.1.2.3")
    assert files._http_bind_and_advertised(None, "127.0.0.1", None) == (
        "127.0.0.1", "127.0.0.1")
    assert files._http_bind_and_advertised(None, "localhost", None) == (
        "127.0.0.1", "127.0.0.1")
    # explicit wildcard is respected, but the advertised URL still uses the routed IP
    assert files._http_bind_and_advertised("0.0.0.0", "203.0.113.10", None) == (
        "0.0.0.0", "10.1.2.3")
    # explicit interface IP is both bound and advertised; http_host overrides advertisement
    assert files._http_bind_and_advertised("192.168.1.5", "203.0.113.10", None) == (
        "192.168.1.5", "192.168.1.5")
    assert files._http_bind_and_advertised("192.168.1.5", "203.0.113.10", "files.lab") == (
        "192.168.1.5", "files.lab")
    # no usable route -> fall back to wildcard rather than a loopback-only bind
    monkeypatch.setattr(transfer, "local_ip_for", lambda h: "127.0.0.1")
    assert files._http_bind_and_advertised(None, "203.0.113.10", None) == (
        "0.0.0.0", "127.0.0.1")


def test_default_output_limit_resolution(monkeypatch):
    monkeypatch.delenv("WINRDP_DEFAULT_MAX_OUTPUT", raising=False)
    assert config.DEFAULT_MAX_OUTPUT == 50_000
    assert config.resolve_max_output() == 50_000
    assert config.resolve_max_output(0) == 50_000
    assert config.resolve_max_output(10) == 10
    assert config.resolve_max_output(-1) == 0
    monkeypatch.setenv("WINRDP_DEFAULT_MAX_OUTPUT", "1234")
    assert config.resolve_max_output(0) == 1234
    assert config.resolve_max_output(None) == 1234
    assert config.resolve_max_output(99) == 99
    assert config.resolve_max_output(-1) == 0
    monkeypatch.setenv("WINRDP_DEFAULT_MAX_OUTPUT", "0")
    assert config.resolve_max_output(0) == 0


@needs_windows
def test_default_output_cap_applies_and_can_be_disabled(local_tools, monkeypatch):
    fns, _ = local_tools
    monkeypatch.setenv("WINRDP_DEFAULT_MAX_OUTPUT", "4")
    r = fns["run_powershell"]("Write-Output 'abcdef'", host="_nf_local")
    assert r["truncated"] is True and "abcdef" not in r["stdout"]
    r_all = fns["run_powershell"]("Write-Output 'abcdef'", host="_nf_local", max_output=-1)
    assert r_all["truncated"] is False and "abcdef" in r_all["stdout"]
    c = fns["run_cmd"]("echo abcdef", host="_nf_local")
    assert c["truncated"] is True
    pr = fns["run_python"]("print('abcdef')", host="_nf_local")
    assert pr["truncated"] is True and "abcdef" not in pr["stdout"]


def test_monitor_limits_body_and_validation(local_tools, monkeypatch):
    body = monitor._monitor_body(launch=True, command="cmd.exe", max_processes=3,
                                 max_connections=4)
    assert "$__maxProcs=3" in body and "$__maxConns=4" in body
    assert "processes_truncated=[bool]$script:__procTrunc" in body
    assert "connections_truncated=[bool]$script:__connTrunc" in body
    monkeypatch.setenv("WINRDP_MONITOR_MAX_PROCESSES", "77")
    monkeypatch.setenv("WINRDP_MONITOR_MAX_CONNECTIONS", "88")
    assert config.monitor_max_processes() == 77
    assert config.monitor_max_connections() == 88
    fns, _ = local_tools
    assert "max_processes" in fns["run_and_monitor"](
        "cmd.exe", max_processes=-1, host="_nf_local")["error"]
    assert "max_connections" in fns["monitor_process"](
        pid=1, max_connections=100001, host="_nf_local")["error"]


def test_env_chunked_upload_writes_base64_text_not_raw_bytes():
    """Regression: WinRS env chunks must write base64 TEXT into .gz.b64 (finalize decodes
    + gunzips it). Writing decoded gzip bytes there yielded a 0-byte remote file."""
    from winrdp_mcp.transports import WinRMTransport

    t = object.__new__(WinRMTransport)
    ps_calls: list[str] = []
    env_calls: list[tuple[str, dict]] = []

    def fake_run_ps(script, timeout=120, idempotent=False):
        ps_calls.append(script)
        return ExecResult("0\n", "", 0)

    def fake_env(script, env, timeout=120):
        env_calls.append((script, env))
        return ExecResult("", "", 0)

    t.run_ps = fake_run_ps          # type: ignore[method-assign]
    t._run_ps_with_env = fake_env   # type: ignore[method-assign]
    data = os.urandom(9000)         # gzip+b64 > 12000 -> at least two chunks
    t._upload_chunked_env(data, r"C:\tmp\x.bin", timeout=30)
    assert len(env_calls) >= 2
    assert "WriteAllText" in env_calls[0][0]
    assert all("AppendAllText" in s for s, _ in env_calls[1:])
    assert not any("WriteAllBytes" in s or "FromBase64String" in s for s, _ in env_calls)
    joined = "".join(e["WINRDP_UPLOAD_B64"] for _, e in env_calls)
    assert base64.b64decode(joined) == gzip.compress(data, mtime=0)
    assert any("FromBase64Transform" in s for s in ps_calls)
    assert all(s.startswith("$ErrorActionPreference='Stop';") for s in ps_calls)


@needs_windows
def test_file_delete_cleans_partial_and_accepts_missing(local_tools, tmp_path):
    fns, _ = local_tools
    dest = tmp_path / "old.bin"
    for suffix in ("", ".gz.b64", ".gz.state", ".upload.tmp"):
        (tmp_path / (dest.name + suffix)).write_bytes(b"old")
    delete = fns["file_delete"]
    assert delete(str(dest), host="_nf_local", cleanup_partial=True)["deleted"]
    assert not list(tmp_path.glob("old.bin*"))
    assert not delete(str(dest), host="_nf_local", missing_ok=True)["deleted"]
