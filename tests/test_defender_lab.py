"""Defender security-lab bundle tests: snapshot, wait events, scan-file, RTP guard."""

from __future__ import annotations

import os

import pytest

from winrdp_mcp import ps, server
from winrdp_mcp.tools import windows
from winrdp_mcp.transports import LocalTransport

needs_windows = pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _WinCtx:
    def __init__(self, exec_result=None, long_result=None, events=None):
        self.exec_result = exec_result
        self.long_result = long_result
        self.events = events if events is not None else []
        self.calls: list[tuple[str, str, dict]] = []

    def exec_json(self, body, host=None, elevated=False, timeout=120):
        self.calls.append(("exec_json", body, {"host": host, "elevated": elevated,
                                               "timeout": timeout}))
        if "Get-WinEvent" in body:
            return self.events
        return self.exec_result

    def run_long_json(self, body, host=None, timeout=120, progress=None, elevated=False):
        self.calls.append(("run_long_json", body,
                           {"host": host, "timeout": timeout, "elevated": elevated,
                            "progress": progress}))
        return self.long_result


def _tools(ctx):
    m = _FakeMCP()
    windows.register(m, ctx)
    return m.fns


def test_defender_realtime_requires_confirmation_to_disable():
    ctx = _WinCtx(exec_result={"ok": True, "realtime_enabled": False})
    fns = _tools(ctx)
    r = fns["defender_realtime"](enable=False, host="box")
    assert r["ok"] is False and r["needs_confirmation"] is True
    assert "was not changed" in r["error"]
    assert ctx.calls == []  # no remote call without confirm

    r2 = fns["defender_realtime"](enable=False, host="box", confirm=True)
    assert r2["ok"] is True
    assert len(ctx.calls) == 1 and ctx.calls[0][2]["elevated"] is True
    body = ctx.calls[0][1]
    assert "DisableRealtimeMonitoring $true" in body and "confirmed=$true" in body

    fns["defender_realtime"](enable=True, host="box")
    assert "DisableRealtimeMonitoring $false" in ctx.calls[1][1]
    assert "confirmed=$false" in ctx.calls[1][1]


def test_defender_snapshot_combines_sections_and_events():
    status_data = {
        "status": {"available": True, "realtime_enabled": True, "tamper_protected": True,
                   "signature_version": "1.2.3", "signature_age_days": 0},
        "realtime": {"available": True, "enabled": True,
                     "disable_realtime_monitoring": False},
        "exclusions": {"paths": ["C:\\lab"], "extensions": [], "processes": [], "ips": []},
        "detections": [{"threat_id": 1, "threat_name": "EICAR", "resources": ["C:\\x"]}],
        "threats": [{"threat_id": 1, "threat_name": "EICAR", "is_active": False}],
        "detection_count": 1, "threat_count": 1,
    }
    events = [{"time": "2026-01-01T00:00:01+00:00", "event_id": 1116,
               "name": "EICAR", "path": "C:\\x", "process": "powershell.exe"}]
    ctx = _WinCtx(exec_result=status_data, events=events)
    fns = _tools(ctx)
    snap = fns["defender_snapshot"](host="box", event_count=5, since_hours=2)
    assert snap["ok"] is True
    assert snap["status"]["realtime_enabled"] is True
    assert snap["realtime"]["enabled"] is True
    assert snap["exclusions"]["paths"] == ["C:\\lab"]
    assert snap["detection_count"] == 1 and snap["threat_count"] == 1
    assert snap["events"][0]["event_id"] == 1116 and snap["event_count"] == 1
    assert snap["event_window"] == {"since_hours": 2,
                                    "event_ids": [1116, 1117, 5007]}
    assert ctx.calls[0][0] == "exec_json" and ctx.calls[0][2]["elevated"] is True
    assert "Get-MpComputerStatus" in ctx.calls[0][1]
    assert "Get-MpPreference" in ctx.calls[0][1]
    assert "Get-MpThreatDetection" in ctx.calls[0][1]
    ev_body = ctx.calls[1][1]
    assert "Get-WinEvent" in ev_body and "AddHours(-2)" in ev_body
    assert fns["defender_snapshot"](event_count=0)["ok"] is False
    assert fns["defender_snapshot"](since_hours=-1)["ok"] is False


def test_defender_snapshot_reports_event_query_error_without_failing_status(monkeypatch):
    ctx = _WinCtx(exec_result={"status": {"available": False}}, events=[])
    monkeypatch.setattr(windows, "defender_events_query",
                        lambda *a, **k: [{"error": "bad event_ids"}])
    snap = _tools(ctx)["defender_snapshot"](host="box")
    assert snap["ok"] is True and snap["events"] == []
    assert "bad event_ids" in snap["events_error"]


def test_defender_event_query_body_windows_and_filters():
    calls = []

    class C:
        def exec_json(self, body, host=None, **kw):
            calls.append((body, host, kw))
            return []

    r = windows.defender_events_query(
        C(), "box", count=10, event_ids=[1115, 1117], oldest_first=True,
        start_time="2026-01-01T00:00:00Z", end_time="2026-01-01T00:05:00Z")
    assert r == [] and len(calls) == 1
    body, host, kw = calls[0]
    assert host == "box" and kw.get("elevated") is True
    assert "Id=@(1115,1117)" in body
    assert "[DateTimeOffset]::Parse('2026-01-01T00:00:00Z')" in body
    assert "StartTime" in body and "EndTime" in body
    assert "Sort-Object TimeCreated" in body
    assert "ToXml()" in body and "Threat Name" in body and "Process Name" in body
    err = windows.defender_events_query(C(), "box", event_ids=[])
    assert err and "event_ids" in err[0]["error"]


def test_defender_wait_events_filters_and_correlates_since_time(monkeypatch):
    calls = []
    batches = [
        [],
        [
            {"time": "2026-01-01T00:00:01+00:00", "event_id": 1116, "name": "EICAR.Test",
             "threat_id": "1", "path": "C:\\lab\\eicar.com", "process": "powershell.exe"},
            {"time": "2026-01-01T00:00:02+00:00", "event_id": 1116, "name": "Other",
             "threat_id": "2", "path": "C:\\other\\x.exe", "process": "cmd.exe"},
        ],
    ]

    def fake_query(ctx, host, **kw):
        calls.append((host, kw))
        return batches[min(len(calls) - 1, len(batches) - 1)]

    monkeypatch.setattr(windows, "defender_events_query", fake_query)
    ctx = _WinCtx()
    fns = _tools(ctx)
    res = fns["defender_wait_events"](
        timeout=5, poll_interval=0.2, since_time="2026-01-01T00:00:00Z",
        threat_name="eicar", process="power", host="box")
    assert res["ok"] and res["found"] and not res["timed_out"]
    assert res["count"] == 1 and res["events"][0]["name"] == "EICAR.Test"
    assert res["event_ids"] == [1116, 1117, 5007]
    assert len(calls) == 2
    assert calls[0][0] == "box"
    assert calls[0][1]["start_time"] == "2026-01-01T00:00:00Z"
    assert calls[0][1]["end_time"] and calls[0][1]["oldest_first"] is True


def test_defender_wait_events_include_existing_times_out(monkeypatch):
    calls = []

    def fake_query(ctx, host, **kw):
        calls.append(kw)
        return []

    clock = [0.0]
    monkeypatch.setattr(windows, "defender_events_query", fake_query)
    monkeypatch.setattr(windows.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(windows.time, "sleep", lambda s: clock.__setitem__(0, clock[0] + s))
    res = _tools(_WinCtx())["defender_wait_events"](
        timeout=1, poll_interval=0.2, include_existing=True, host="box")
    assert res["ok"] and res["found"] is False and res["timed_out"] is True
    assert res["polls"] >= 5 and res["events"] == []
    assert all(kw.get("since_hours") == 24 for kw in calls)
    assert all("start_time" not in kw for kw in calls)
    assert _tools(_WinCtx())["defender_wait_events"](timeout=0)["ok"] is False
    assert _tools(_WinCtx())["defender_wait_events"](poll_interval=0.01)["ok"] is False


def test_defender_scan_file_reports_matching_detection_and_events():
    long_output = "scan output\n" + ("x" * 5000)
    ctx = _WinCtx(long_result={
        "rc": 2, "output": long_output,
        "detections": [
            {"threat_id": 1, "threat_name": "EICAR", "resources": ["C:\\lab\\eicar.com"],
             "action": "success", "initial_time": "2026-01-01T00:00:01"},
        ],
    }, events=[
        {"time": "2026-01-01T00:00:01+00:00", "event_id": 1116, "name": "EICAR",
         "path": "C:\\lab\\eicar.com", "process": "MpCmdRun.exe"},
        {"time": "2026-01-01T00:00:02+00:00", "event_id": 1116, "name": "Other",
         "path": "C:\\other\\x.exe", "process": "cmd.exe"},
    ])
    fns = _tools(ctx)
    res = fns["defender_scan_file"](path="C:\\lab\\eicar.com", host="box", timeout=120)
    assert res["ok"] is True and res["scan"]["threats_found"] is True
    assert res["scan"]["clean"] is False and res["scan"]["rc"] == 2
    assert res["scan"]["output_truncated"] is True
    assert len(res["matching_detections"]) == 1
    assert res["events"]["matching_count"] == 1
    assert res["events"]["matching"][0]["path"] == "C:\\lab\\eicar.com"
    assert ctx.calls[0][0] == "run_long_json" and ctx.calls[0][2]["elevated"] is True
    body = ctx.calls[0][1]
    assert "-Scan -ScanType 3 -File $p" in body
    assert r"'C:\lab\eicar.com'" in body
    ev_call = next(c for c in ctx.calls if c[0] == "exec_json")
    assert ev_body_ok(ev_call[1])


def ev_body_ok(body: str) -> bool:
    return all(x in body for x in ("Get-WinEvent", "1115,1116,1117,1006,2001,5007"))


def test_defender_scan_file_clean_and_validation():
    ctx = _WinCtx(long_result={"rc": 0, "output": "no threats", "detections": []}, events=[])
    fns = _tools(ctx)
    res = fns["defender_scan_file"](path="C:\\lab\\clean.bin", host="box", timeout=60)
    assert res["ok"] is True and res["scan"]["clean"] is True
    assert res["scan"]["threats_found"] is False
    assert res["matching_detections"] == [] and res["events"]["matching_count"] == 0
    assert fns["defender_scan_file"](path="")["ok"] is False
    assert fns["defender_scan_file"](path="x", timeout=0)["ok"] is False


def test_defender_lab_annotations():
    assert "defender_snapshot" in server.READONLY
    assert "defender_wait_events" in server.READONLY
    assert _ann_readonly("defender_snapshot") and _ann_readonly("defender_wait_events")
    assert server._annotations_for("defender_realtime").destructiveHint is True
    assert server._annotations_for("defender_scan_file").destructiveHint is True


def _ann_readonly(name: str) -> bool:
    return bool(server._annotations_for(name).readOnlyHint)


@needs_windows
def test_defender_realtime_error_does_not_promise_env_auto_confirm():
    ctx = _WinCtx(exec_result={"ok": True})
    r = _tools(ctx)["defender_realtime"](enable=False, host="box")
    assert r["needs_confirmation"] is True
    assert "confirm=True" in r["error"]
    assert "WINRDP_CONFIRM_DESTRUCTIVE" not in r["error"]


def test_defender_snapshot_and_scan_survive_event_query_exceptions(monkeypatch):
    from winrdp_mcp import log
    log.register_secret("DefenderLabSecret")

    def boom(*a, **k):
        raise RuntimeError("events down: DefenderLabSecret")

    monkeypatch.setattr(windows, "defender_events_query", boom)
    status_data = {"status": {"available": True, "realtime_enabled": True}}
    snap = _tools(_WinCtx(exec_result=status_data))["defender_snapshot"](host="box")
    assert snap["ok"] is True and snap["status"]["available"] is True
    assert snap["events"] == []
    assert "events down" in snap["events_error"]
    assert "DefenderLabSecret" not in snap["events_error"]

    scan_ctx = _WinCtx(long_result={"rc": 0, "output": "clean", "detections": []})
    res = _tools(scan_ctx)["defender_scan_file"](
        path="C:\\lab\\clean.bin", host="box", timeout=60)
    assert res["ok"] is True and res["scan"]["clean"] is True
    assert "events down" in res["events"]["error"]
    assert "DefenderLabSecret" not in res["events"]["error"]

    def scan_boom(*a, **k):
        raise RuntimeError("scan secret DefenderLabSecret")

    class BoomCtx(_WinCtx):
        def run_long_json(self, *a, **k):
            raise scan_boom()

    failed = _tools(BoomCtx())["defender_scan_file"](path="C:\\x", host="box")
    assert failed["ok"] is False and "scan failed" in failed["error"]
    assert "DefenderLabSecret" not in failed["error"]


def test_defender_tool_powershell_bodies_parse():
    ctx = _WinCtx(exec_result={"status": {}, "realtime": {}, "exclusions": {},
                               "detections": [], "threats": []}, long_result={"rc": 0})
    fns = _tools(ctx)
    fns["defender_snapshot"](host="box", include_events=False)
    fns["defender_scan_file"](path="C:\\lab\\x.bin", host="box", include_events=False)
    local = LocalTransport()
    for _, body, _ in ctx.calls:
        probe = "[void][scriptblock]::Create(" + ps.ps_string(body) + "); Write-Output 'PARSE_OK'"
        r = local.run_ps(probe)
        assert r.rc == 0 and "PARSE_OK" in r.stdout, (r.stderr, body[:500])
