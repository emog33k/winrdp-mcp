"""MCP-level scenarios and heartbeat regressions."""
import asyncio
import threading

import pytest
from fastmcp import Client

from winrdp_mcp.server import build_server
from winrdp_mcp.transports import ExecResult
from winrdp_mcp.vault import Host


@pytest.fixture
def server(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_HEARTBEAT_SECONDS", "1")
    monkeypatch.setenv("WINRDP_PROFILE", "core")
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    mcp, ctx = build_server()
    ctx.vault.add(Host(alias="one", host="localhost", tags=["dev"]), make_active=True)
    ctx.vault.add(Host(alias="two", host="localhost"), make_active=False)
    try:
        yield mcp, ctx
    finally:
        ctx.close()


def test_heartbeat_status_and_cleanup(server):
    mcp, ctx = server
    stop = threading.Event()
    messages = []

    def slow(*args, **kwargs):
        stop.wait(6)
        return ExecResult("ok", "", 0)

    ctx.exec_ps = slow

    async def go():
        received = asyncio.Event()

        async def handler(progress, total, message):
            messages.append(message)
            received.set()

        async with Client(mcp) as c:
            work = asyncio.create_task(c.call_tool("run_powershell", {"script": "private text",
                                       "host": "one"}, progress_handler=handler))
            try:
                await asyncio.wait_for(received.wait(), 4)
                status = (await c.call_tool("operation_status", {})).structured_content
                row, = status["running"].values()
                assert row["host"] == "one" and row["elapsed_s"] >= 0.9
                assert "private text" not in str(status) + str(messages)
                assert "elapsed" in messages[0]
            finally:
                stop.set()
                await work
            assert not (await c.call_tool("operation_status", {})).structured_content["running"]

    asyncio.run(go())


def test_scenarios(server):
    mcp, ctx = server
    seen = []

    def fake(script, host, **kwargs):
        seen.append((host, script))
        return ExecResult(host, "", int(host == "two"))

    ctx.exec_ps = fake

    async def go():
        async with Client(mcp) as c:
            async def call(tool, **kw):
                return (await c.call_tool(tool, kw)).structured_content

            steps = [{"tool": "run_powershell", "args": {"script": s}} for s in ("first", "next")]
            await call("scenario_save", name="check", calls=steps)
            assert (await call("scenario_list"))["scenarios"] == ["check"]
            assert (await call("scenario_show", name="check"))["calls"] == steps
            assert (await call("scenario_run", name="check", tag="dev", dry_run=True))["hosts"] == ["one"]
            for args in ({"aliases": "one,bad"}, {"host": "one", "all_hosts": True}, {"aliases": ", "}):
                assert (await c.call_tool("scenario_run", dict(args, name="check"),
                                          raise_on_error=False)).is_error
            assert not seen
            out = await call("scenario_run", name="check", all_hosts=True)
            assert not out["ok"] and out["results"]["two"]["skipped"] == 1
            assert sorted(seen) == [("one", "first"), ("one", "next"), ("two", "first")]
            await call("scenario_save", name="check", script="quick", overwrite=True)
            assert (await call("scenario_run", name="check"))["hosts"] == ["one"]
            assert seen[-1] == ("one", "quick")
            assert (await call("scenario_delete", name="check"))["deleted"]
            for step in ({"tool": "batch"}, {"tool": "file_delete"},
                         {"tool": "run_powershell", "args": {"host": "two", "script": "bad"}}):
                assert (await c.call_tool("scenario_save", {"name": "bad", "calls": [step]},
                                          raise_on_error=False)).is_error

    asyncio.run(go())


def test_winrm_receive_stops_on_deadline_and_cleans_up(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import Mock

    from winrm.exceptions import WinRMOperationTimeoutError

    from winrdp_mcp import transports

    t = object.__new__(transports.WinRMTransport)
    protocol = Mock()
    t._session = SimpleNamespace(protocol=protocol)
    protocol.get_command_output_raw.side_effect = [
        (b"partial", b"", None, False), WinRMOperationTimeoutError()
    ]
    clock = iter([0, 0, 1, 3])
    monkeypatch.setattr(transports, "time", SimpleNamespace(monotonic=lambda: next(clock)))
    with pytest.raises(transports.TransportError, match="received 7 bytes"):
        t._receive_command("cmd.exe", [], 2)
    protocol.cleanup_command.assert_called_once()
    protocol.close_shell.assert_called_once()
    assert protocol.get_command_output_raw.call_count == 2


def test_dynamic_scenario_tools(monkeypatch, tmp_path):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    monkeypatch.setenv("WINRDP_PROFILE", "dynamic")
    mcp, ctx = build_server()

    async def go():
        async with Client(mcp) as c:
            await c.call_tool("enable_toolset", {"name": "scenarios"})
            result = await c.call_tool("scenario_save", {"name": "quick", "script": "Get-Date"})
            assert result.structured_content["steps"] == 1
            await c.call_tool("disable_toolset", {"name": "scenarios"})
            assert "scenario_save" not in mcp._winrdp_tool_registry

    try:
        asyncio.run(go())
    finally:
        ctx.close()
