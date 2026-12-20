"""Token/output efficiency: spill-full-output, automatic compaction, base64 opt-in."""

from __future__ import annotations

import asyncio
import base64
import json
import os

from winrdp_mcp import compact, log, ps
from winrdp_mcp.tools import gui, scripting, system
from winrdp_mcp.transports import ExecResult


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _ExecCtx:
    def __init__(self, stdout="", stderr="", rc=0):
        self.stdout = stdout
        self.stderr = stderr
        self.rc = rc

    def exec_ps(self, script, **kwargs):
        return ExecResult(self.stdout, self.stderr, self.rc)

    def transport_for(self, host=None):
        class T:
            def run_cmd(self, command, timeout=120):
                return ExecResult(self_outer.stdout, self_outer.stderr, self_outer.rc)

            name = "local"
        self_outer = self
        return T()

    def run_detached(self, script, host=None):
        return {}


def test_spill_text_saves_redacted_private_full_output(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.delenv("WINRDP_SAVE_FULL_OUTPUT", raising=False)
    log.clear_secrets() if hasattr(log, "clear_secrets") else None
    log.register_secret("TOPSECRET")
    text = "header line\ntail-marker\n" + ("x" * 500) + "\npassword=TOPSECRET;\n"
    preview, cut, nbytes, path = compact.spill_text(
        text, 12, tool="run_powershell", stream="stdout")
    assert cut is True and nbytes == len(text.encode("utf-8"))
    assert preview.startswith(text[:12])
    assert "truncated" in preview and "full output saved:" in preview
    assert path and path in preview and os.path.isfile(path)
    assert "tail-marker" not in preview
    saved = open(path, encoding="utf-8").read()
    assert "tail-marker" in saved and "header line" in saved
    assert "TOPSECRET" not in saved and "password=***" in saved
    if os.name == "posix":
        mode = os.stat(path).st_mode
        assert mode & 0o077 == 0


def test_spill_text_no_truncation_and_opt_out(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    assert compact.spill_text("abc", 0, tool="t") == ("abc", False, 3, "")
    assert compact.spill_text("abc", 10, tool="t") == ("abc", False, 3, "")
    monkeypatch.setenv("WINRDP_SAVE_FULL_OUTPUT", "0")
    preview, cut, _, path = compact.spill_text("abcdefghij", 3, tool="t")
    assert cut is True and path == ""
    assert "truncated" in preview and "save failed" in preview


def test_compact_payload_envelope_metadata(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_COMPACT_PREVIEW_CHARS", "7")
    text = json.dumps({"items": [{"v": i} for i in range(200)]})
    new_text, meta = compact.compact_payload("event_log", text, limit=60)
    env = json.loads(new_text)
    assert env == meta
    assert env["_compact"] is True and env["truncated"] is True
    assert env["tool"] == "event_log"
    assert env["original_chars"] == len(text)
    assert env["preview"] == text[:7] and env["preview_chars"] == 7
    assert env["full_output_saved"] is True and os.path.isfile(env["full_output_path"])
    assert open(env["full_output_path"], encoding="utf-8").read() == text


def test_response_and_preview_limit_env(monkeypatch):
    monkeypatch.delenv("WINRDP_RESPONSE_MAX_CHARS", raising=False)
    monkeypatch.delenv("WINRDP_COMPACT_PREVIEW_CHARS", raising=False)
    assert compact.response_limit() == 60_000
    assert compact.preview_limit() == 4_000
    monkeypatch.setenv("WINRDP_RESPONSE_MAX_CHARS", "0")
    assert compact.response_limit() == 0
    monkeypatch.setenv("WINRDP_RESPONSE_MAX_CHARS", "123")
    assert compact.response_limit() == 123
    monkeypatch.setenv("WINRDP_COMPACT_PREVIEW_CHARS", "17")
    assert compact.preview_limit() == 17


def test_run_powershell_and_cmd_save_full_stream_on_truncation(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    ctx = _ExecCtx(stdout="abcdefghij", stderr="err")
    m = _FakeMCP()
    system.register(m, ctx)
    r = m.fns["run_powershell"]("x", max_output=5, host="box")
    assert r["truncated"] is True
    assert r["stdout"].startswith("abcde") and "abcdef" not in r["stdout"]
    assert r["stdout_full_path"] and os.path.isfile(r["stdout_full_path"])
    assert open(r["stdout_full_path"], encoding="utf-8").read() == "abcdefghij"
    assert r["stdout_bytes"] == 10 and "stderr_full_path" not in r
    plain = m.fns["run_powershell"]("x", max_output=5, plain_text=True, host="box")
    assert isinstance(plain, str) and "full output saved:" in plain

    c = m.fns["run_cmd"]("echo", max_output=5, host="box")
    assert c["truncated"] is True and c["stdout_full_path"]
    assert open(c["stdout_full_path"], encoding="utf-8").read() == "abcdefghij"


def test_scripting_fmt_exec_spills_full_stream(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    r = ExecResult("0123456789", "e" * 20, 0)
    d = scripting._fmt_exec("box", r, python="py.exe", max_output=4)
    assert d["truncated"] is True and d["stdout"].startswith("0123")
    assert "stdout_full_path" in d and "stderr_full_path" in d
    assert open(d["stdout_full_path"], encoding="utf-8").read() == "0123456789"
    plain = scripting._fmt_exec("box", r, python="py.exe", max_output=4, plain_text=True)
    assert isinstance(plain, str) and "full output saved:" in plain


def test_compact_middleware_truncates_large_result_and_spills(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_RESPONSE_MAX_CHARS", "40")
    monkeypatch.setenv("WINRDP_COMPACT_PREVIEW_CHARS", "12")
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    from winrdp_mcp.server import build_server

    mcp, ctx = build_server()
    try:
        from fastmcp import Client

        async def go():
            async with Client(mcp) as c:
                return await c.call_tool("list_hosts", {})

        res = asyncio.run(go())
    finally:
        ctx.close()
    text = res.content[0].text
    env = json.loads(text)
    assert env["_compact"] is True and env["tool"] == "list_hosts"
    assert env["truncated"] is True and env["preview_chars"] == 12
    assert env["original_chars"] > 40
    assert env["full_output_path"] and os.path.isfile(env["full_output_path"])
    assert getattr(res, "structured_content", None) == env
    assert getattr(res, "data", None) == env


def test_compact_middleware_preserves_list_tool_structured_schema(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_RESPONSE_MAX_CHARS", "100")
    monkeypatch.setenv("WINRDP_COMPACT_PREVIEW_CHARS", "10")
    from fastmcp import Client, FastMCP

    from winrdp_mcp.server import _install_compact_middleware

    mcp = FastMCP("compact-list-test")

    @mcp.tool
    def big_list(count: int = 40) -> list[dict]:
        return [{"i": i, "text": "x" * 40} for i in range(int(count))]

    _install_compact_middleware(mcp)

    async def go():
        async with Client(mcp) as c:
            tools = await c.list_tools()
            res = await c.call_tool("big_list", {})
            return tools, res

    tools, res = asyncio.run(go())
    schema = next(t.outputSchema for t in tools if t.name == "big_list")
    assert "result" in (schema.get("properties") or {})
    env = json.loads(res.content[0].text)
    assert env["_compact"] is True and env["tool"] == "big_list"
    sc = getattr(res, "structured_content", None)
    assert isinstance(sc, dict) and set(sc.keys()) == {"result"}
    assert sc["result"] == [env]


def test_compact_middleware_leaves_small_results_untouched(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_RESPONSE_MAX_CHARS", "0")
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    from winrdp_mcp.server import build_server

    mcp, ctx = build_server()
    try:
        from fastmcp import Client

        async def go():
            async with Client(mcp) as c:
                return await c.call_tool("list_hosts", {})

        res = asyncio.run(go())
    finally:
        ctx.close()
    assert isinstance(res.data, (dict, list))
    assert "_compact" not in str(res.content[0].text)


def test_metrics_record_compacted_size(tmp_path, monkeypatch):
    metrics = tmp_path / "metrics.jsonl"
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_TOOL_METRICS", "1")
    monkeypatch.setenv("WINRDP_TOOL_METRICS_FILE", str(metrics))
    monkeypatch.setenv("WINRDP_RESPONSE_MAX_CHARS", "25")
    monkeypatch.setenv("WINRDP_COMPACT_PREVIEW_CHARS", "5")
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    from winrdp_mcp.server import build_server

    mcp, ctx = build_server()
    try:
        from fastmcp import Client

        async def go():
            async with Client(mcp) as c:
                await c.call_tool("list_hosts", {})

        asyncio.run(go())
    finally:
        ctx.close()
    lines = [json.loads(x) for x in metrics.read_text(encoding="utf-8").splitlines()
             if x.strip()]
    assert lines and lines[-1]["tool"] == "list_hosts"
    # Compacted envelope is much smaller than a large raw payload, and metrics still work.
    assert lines[-1]["ok"] is True and lines[-1]["output_chars"] > 0
    assert lines[-1]["output_chars"] < 3000


def test_screenshot_base64_is_opt_in_when_image_block_unavailable(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    raw = b"\x89PNG\r\n\x1a\nfake-png-data"
    ctx = _ExecCtx(stdout=base64.b64encode(raw).decode("ascii"))
    m = _FakeMCP()
    system.register(m, ctx)
    monkeypatch.setattr(system, "Image", None)
    r = m.fns["screenshot"](host="box")
    assert r["ok"] is True and "image_base64" not in r
    assert r["bytes"] == len(raw) and os.path.isfile(r["path"])
    assert open(r["path"], "rb").read() == raw
    r2 = m.fns["screenshot"](host="box", return_base64=True)
    assert base64.b64decode(r2["image_base64"]) == raw and r2["bytes"] == len(raw)


def test_record_screen_base64_is_opt_in_when_image_block_unavailable(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    raw = b"GIF89a-fake-gif-data"
    ctx = _ExecCtx(stdout=base64.b64encode(raw).decode("ascii"))
    m = _FakeMCP()
    gui.register(m, ctx)
    monkeypatch.setattr(gui, "Image", None)
    r = m.fns["record_screen"](host="box", seconds=1, fps=1)
    assert r["ok"] is True and "gif_base64" not in r
    assert os.path.isfile(r["path"]) and open(r["path"], "rb").read() == raw
    r2 = m.fns["record_screen"](host="box", seconds=1, fps=1, return_base64=True)
    assert base64.b64decode(r2["gif_base64"]) == raw


def test_spill_redacts_json_keys_and_quoted_log_patterns(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    payload = json.dumps({
        "user": "normaluser",
        "password": "JSONSECRET",
        "nested": {"token": "TOK123"},
        "note": "Authorization: Bearer ABCDEF",
    })
    red = log.redact(payload)
    assert "JSONSECRET" not in red and "TOK123" not in red
    assert '"password": "***"' in red
    preview, cut, _, path = compact.spill_text(payload, 30, tool="run_powershell")
    assert cut is True and path
    assert "JSONSECRET" not in preview
    saved = open(path, encoding="utf-8").read()
    assert "JSONSECRET" not in saved and "TOK123" not in saved and "ABCDEF" not in saved
    parsed = json.loads(saved)
    assert parsed["password"] == "***" and parsed["nested"]["token"] == "***"
    assert parsed["user"] == "normaluser"


def test_binary_output_respects_opt_out(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_SAVE_FULL_OUTPUT", "0")
    res = compact.save_binary_output("screenshot", b"abc", suffix="png")
    assert res["saved"] is False and res["path"] == ""
    assert not (tmp_path / "outputs").exists() or not list((tmp_path / "outputs").iterdir())


def test_spill_is_bounded_on_disk_and_pruned(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path / "bounded"))
    monkeypatch.setenv("WINRDP_OUTPUTS_MAX_FILE_BYTES", "200")
    monkeypatch.setenv("WINRDP_OUTPUTS_MAX_TOTAL_BYTES", "1000")
    monkeypatch.setenv("WINRDP_OUTPUTS_MAX_FILES", "10")
    saved = compact.save_full_output("run_powershell.stdout", "x" * 5000)
    assert saved["saved"] is True and saved["disk_truncated"] is True
    assert os.path.getsize(saved["path"]) <= 200
    body = open(saved["path"], encoding="utf-8").read()
    assert "saved copy truncated on disk" in body

    monkeypatch.setenv("WINRDP_HOME", str(tmp_path / "prune"))
    monkeypatch.setenv("WINRDP_OUTPUTS_MAX_FILE_BYTES", "200")
    monkeypatch.setenv("WINRDP_OUTPUTS_MAX_TOTAL_BYTES", "300")
    monkeypatch.setenv("WINRDP_OUTPUTS_MAX_FILES", "10")
    paths = [compact.save_full_output(f"t{i}", "y" * 190)["path"] for i in range(4)]
    out_dir = tmp_path / "prune" / "outputs"
    remaining = os.listdir(out_dir)
    assert len(remaining) == 1
    assert os.path.basename(paths[-1]) in remaining
    assert sum(os.path.getsize(out_dir / n) for n in remaining) <= 300


def test_cap_output_legacy_still_works():
    out, cut, nbytes = ps.cap_output("abcdef", 3)
    assert cut is True and nbytes == 6 and out.startswith("abc") and "truncated" in out
