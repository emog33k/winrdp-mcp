"""Tests for token auditing: offline tool-definition sizing + runtime call metrics."""

from __future__ import annotations

import asyncio
import json

from winrdp_mcp import token_audit
from winrdp_mcp.server import build_server


def test_count_tokens_is_monotonic():
    assert token_audit.count_tokens("", provider="approx") == 0
    small = token_audit.count_tokens("hello world", provider="approx")
    big = token_audit.count_tokens("hello world " * 100, provider="approx")
    assert 0 < small < big


def test_measure_tool_list_and_render():
    class T:
        def __init__(self, name, desc, schema):
            self.name = name
            self.description = desc
            self.parameters = schema
            self.annotations = None

    tools = [
        T("small", "hi", {"type": "object", "properties": {}}),
        T("big", "a much longer description " * 40,
          {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}}),
    ]
    rep = token_audit.measure_tool_list(tools, provider="approx")
    assert rep["tool_count"] == 2
    assert rep["tools"][0]["name"] == "big"
    assert rep["total_tokens"] > rep["schema_tokens"] > 0
    text = token_audit.render_report(rep, top=1)
    assert "Tools: 2" in text and "big" in text and "+1 more tools" in text


def test_compare_reports_detects_changes():
    base = {"total_tokens": 100, "tools": [
        {"name": "a", "total_tokens": 80}, {"name": "b", "total_tokens": 20}]}
    cur = {"total_tokens": 60, "tools": [
        {"name": "a", "total_tokens": 40}, {"name": "c", "total_tokens": 20}]}
    cmp = token_audit.compare_reports(base, cur, threshold_percent=5)
    assert cmp["total_delta"] == -40
    assert [r["name"] for r in cmp["added"]] == ["c"]
    assert [r["name"] for r in cmp["removed"]] == ["b"]
    assert cmp["changed"][0]["name"] == "a" and cmp["changed"][0]["delta"] == -40
    out = token_audit.render_compare(cmp)
    assert "100 -> 60" in out and "Removed tools" in out and "Added tools" in out


def test_metrics_record_summarize_and_redact(tmp_path, monkeypatch):
    path = tmp_path / "metrics.jsonl"
    monkeypatch.setenv("WINRDP_TOOL_METRICS_FILE", str(path))
    monkeypatch.delenv("WINRDP_TOOL_METRICS", raising=False)
    assert token_audit.metrics_enabled() is False
    # Same args twice -> duplicate_calls; an error call counted with error_rate.
    token_audit.record_call_metric("system_info", {"host": "box", "password": "TOPSECRET"},
                                   True, 12.5, '{"ok": true}', None)
    token_audit.record_call_metric("system_info", {"host": "box", "password": "TOPSECRET"},
                                   True, 10.0, '{"ok": true}', None)
    token_audit.record_call_metric("system_info", {"host": "box", "password": "TOPSECRET"},
                                   False, 2.0, "", "boom")
    raw = path.read_text(encoding="utf-8")
    assert "TOPSECRET" not in raw and "box" not in raw  # no raw args/results
    summary = token_audit.summarize_metrics(str(path))
    assert summary["records"] == 3 and summary["tools"] == 1
    row = summary["stats"][0]
    assert row["tool"] == "system_info"
    assert row["call_count"] == 3
    assert row["duplicate_calls"] == 1
    assert row["error_count"] == 1 and row["error_rate"] == 0.333
    assert row["max_output_tokens"] >= row["p95_output_tokens"] >= 1
    assert row["total_tokens"] == row["input_tokens_total"] + row["output_tokens_total"]
    out = token_audit.render_metrics(summary)
    assert "Records: 3" in out and "system_info" in out


def test_offline_report_covers_new_tools():
    rep = token_audit.tool_token_report(profile="dynamic")
    names = {r["name"] for r in rep["tools"]}
    assert rep["profile"] == "dynamic"
    assert rep["provider"] in ("approx", "tiktoken", "tiktoken:cl100k_base")
    assert {"run_powershell", "run_python", "batch", "list_toolsets"} <= names
    # dynamic profile must stay lean compared to the full list
    full = token_audit.tool_token_report(profile="full")
    assert full["tool_count"] > rep["tool_count"]
    assert full["total_tokens"] > rep["total_tokens"]


def test_metrics_middleware_records_real_calls(tmp_path, monkeypatch):
    metrics = tmp_path / "tool_metrics.jsonl"
    monkeypatch.setenv("WINRDP_TOOL_METRICS", "1")
    monkeypatch.setenv("WINRDP_TOOL_METRICS_FILE", str(metrics))
    monkeypatch.setenv("WINRDP_AUDIT_LOG", "0")
    mcp, ctx = build_server()
    try:
        from fastmcp import Client

        async def go():
            async with Client(mcp) as c:
                await c.call_tool("list_hosts", {})

        asyncio.run(go())
    finally:
        ctx.close()
    lines = [json.loads(x) for x in metrics.read_text(encoding="utf-8").splitlines() if x.strip()]
    assert lines and lines[-1]["tool"] == "list_hosts"
    assert lines[-1]["ok"] is True
    assert lines[-1]["output_chars"] > 0 and lines[-1]["output_tokens"] > 0
    assert "args_hash" in lines[-1]
