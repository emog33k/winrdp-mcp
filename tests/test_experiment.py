"""run_experiment orchestration + cleanup preview/apply."""

from __future__ import annotations

import hashlib
import json
import os
import types
from pathlib import Path

import pytest

from winrdp_mcp.config import REMOTE_TMP
from winrdp_mcp.tools import baseline, experiment, monitor, system, windows
from winrdp_mcp.tools import files as files_tools


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


def _make_ctx():
    return types.SimpleNamespace(
        resolve=lambda host: types.SimpleNamespace(alias=host or "box"),
    )


# ------------------------------------------------------------------ path safety
@pytest.mark.parametrize("path,protected", [
    ("C:\\Windows\\System32\\x.exe", True),
    ("C:\\Program Files\\App\\x.exe", True),
    ("C:\\Program Files (x86)\\x.exe", True),
    ("C:\\", True),
    ("C:\\ProgramData", True),
    ("C:\\ProgramData\\Microsoft\\x", True),
    ("\\\\server\\share\\x.exe", True),
    ("relative\\x.exe", True),
    ("C:\\Windows\\..\\Lab\\x.exe", True),
    ("C:\\PROGRA~1\\App\\x.exe", True),
    ("C:\\Windows.\\x.exe", True),
    ("C:\\Windows \\x.exe", True),
    ("C:\\Lab\\x.txt:ads", True),
    ("C:\\Lab\\file~1.exe", True),
    ("\\\\?\\C:\\Lab\\x.exe", True),
    ("C:\\Lab\\ok.exe", False),
    ("C:\\ProgramData\\winrdp-mcp\\tmp\\x.exe", False),
    ("C:\\Users\\admin\\Desktop\\sample.exe", False),
    ("C:\\Lab\\run\\payload.bin", False),
])
def test_is_protected_path(path, protected):
    assert experiment.is_protected_path(path) is protected


# ------------------------------------------------------------------ fake host
class _FakeTransport:
    def __init__(self, host_ctx=None):
        self.files = {}
        self.ps_calls = []
        self.host_ctx = host_ctx

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.files[remote_path] = data
        if self.host_ctx is not None:
            self.host_ctx.state["files"].add(remote_path)
            parent = remote_path.rsplit("\\", 1)[0]
            if parent and parent != remote_path:
                self.host_ctx.state["temp_dirs"].add(parent)

    def run_ps(self, script, timeout=120, idempotent=False):
        self.ps_calls.append(script)
        return types.SimpleNamespace(stdout="", stderr="", rc=0)


class _FakeHostCtx:
    """Models the remote box state so cleanup apply idempotency is real."""

    def __init__(self, alias="box"):
        self.alias = alias
        self.exec_calls = []
        self.state = {
            "files": set(), "temp_dirs": set(), "tasks": set(), "run_keys": set(),
            "firewall_rules": set(), "services": set(), "processes": {},
        }
        self.t = _FakeTransport(self)

    def resolve(self, host):
        return types.SimpleNamespace(alias=host or self.alias)

    def transport_for(self, host=None):
        return self.t

    def exec_json(self, body, host=None, **kw):
        self.exec_calls.append(body)
        if "$spec=(" in body:
            raw = body.split("$spec=('", 1)[1].rsplit("' | ConvertFrom-Json);", 1)[0]
            spec = json.loads(raw.replace("''", "'"))
            return self._apply(spec)
        return {}

    def exec_ps(self, script, host=None, **kw):
        return types.SimpleNamespace(stdout="", stderr="", rc=0, ok=True)

    def _apply(self, spec):
        safe_calls = []
        res = {k: [] for k in experiment._EMPTY_ARTIFACT_KINDS}
        res["errors"] = []
        for p in spec["files"]:
            ex = p in self.state["files"]
            if ex and p in self.t.files:
                del self.t.files[p]
            if ex:
                self.state["files"].discard(p)
            res["files"].append({"path": p, "existed": ex, "changed": ex})
            safe_calls.append(("file", p))
        for p in spec["temp_dirs"]:
            ex = p in self.state["temp_dirs"]
            if ex:
                self.state["temp_dirs"].discard(p)
            res["temp_dirs"].append({"path": p, "existed": ex, "changed": ex})
        for t in spec["tasks"]:
            key = (t["name"], t["path"])
            ex = key in self.state["tasks"]
            if ex:
                self.state["tasks"].discard(key)
            res["tasks"].append({**t, "existed": ex, "changed": ex})
        for k in spec["run_keys"]:
            key = (k["location"], k["name"])
            ex = key in self.state["run_keys"]
            if ex:
                self.state["run_keys"].discard(key)
            res["run_keys"].append({**k, "existed": ex, "changed": ex})
        for f in spec["firewall_rules"]:
            ex = f["name"] in self.state["firewall_rules"]
            if ex:
                self.state["firewall_rules"].discard(f["name"])
            res["firewall_rules"].append({**f, "existed": ex, "changed": ex})
        for s in spec["services"]:
            ex = s["name"] in self.state["services"]
            if ex:
                self.state["services"].discard(s["name"])
            res["services"].append({**s, "existed": ex, "changed": ex})
        for p in spec["processes"]:
            actual = self.state["processes"].get(int(p["pid"]))
            if actual is None:
                res["processes"].append({"pid": p["pid"], "name": p["name"],
                                         "status": "not_found", "changed": False})
            elif actual.lower() in (p["name"].lower(), (p["name"] + ".exe").lower()):
                del self.state["processes"][int(p["pid"])]
                res["processes"].append({"pid": p["pid"], "name": p["name"],
                                         "status": "killed", "changed": True})
            else:
                res["processes"].append({"pid": p["pid"], "name": p["name"],
                                         "status": "name_mismatch", "changed": False})
        # record last sanitized spec for assertions
        self.last_spec = spec
        self.last_targets = safe_calls
        return res


@pytest.fixture
def patched_run(monkeypatch, tmp_path):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    ctx = _FakeHostCtx("box")
    m = _FakeMCP()
    experiment.register(m, ctx)

    calls = {}

    def fake_collect(c, host, comps, paths, **kw):
        return calls["after"] if calls.get("phase") == "after" else calls["before"]

    def fake_registry(c, host):
        return calls["reg_after"] if calls.get("phase") == "after" else calls["reg_before"]

    def fake_monitor(c, body, host, **kw):
        calls["phase"] = "after"
        calls["monitor_kw"] = kw
        calls["monitor_body"] = body
        return calls["monitor_result"]

    def fake_defender(c, host, **kw):
        calls["defender_kw"] = kw
        return calls["defender_result"]

    monkeypatch.setattr(baseline, "_collect", fake_collect)
    monkeypatch.setattr(experiment, "_registry_snapshot", fake_registry)
    monkeypatch.setattr(monitor, "_run_monitor", fake_monitor)
    monkeypatch.setattr(windows, "defender_events_query", fake_defender)
    monkeypatch.setattr(files_tools, "_remote_sha256",
                        lambda t, p: hashlib.sha256(t.files[p]).hexdigest().upper())

    calls["before"] = {
        "tasks": [{"name": "OldTask", "path": "\\", "state": "Ready", "user": "",
                   "run_level": "", "actions": []}],
        "firewall": [], "services": [], "startup": [],
    }
    calls["reg_before"] = {"HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|Old": "x"}
    calls["after"] = {
        "tasks": [
            {"name": "OldTask", "path": "\\", "state": "Ready", "user": "",
             "run_level": "", "actions": []},
            {"name": "NewTask", "path": "\\", "state": "Ready", "user": "",
             "run_level": "", "actions": [{"execute": "cmd.exe", "arguments": "/c x",
                                            "working_directory": ""}]},
        ],
        "firewall": [{"name": "NewFw", "display_name": "NewFw", "direction": "Inbound",
                      "action": "Allow", "enabled": True, "profile": "Any"}],
        "services": [{"name": "NewSvc", "display_name": "NewSvc", "state": "Running",
                      "start_mode": "Auto", "path_name": "x", "start_name": "LocalSystem"}],
        "startup": [],
    }
    calls["reg_after"] = {
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|Old": "x",
        "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run|Evil": "C:\\evil.exe",
    }
    calls["monitor_result"] = {
        "launched": True, "root_pid": 111, "root_pids": [111], "exit_code": 0,
        "root_alive": False, "root_exited": True, "duration_s": 1.5,
        "killed_pids": [],
        "processes": [
            {"pid": 111, "ppid": 4, "name": "payload.exe", "command_line": "payload.exe",
             "executable": "C:\\lab\\payload.exe", "alive": False, "lifetime_s": 1.2,
             "exited_at": None, "parent_tracked": False},
            {"pid": 222, "ppid": 111, "name": "child.exe", "command_line": "child.exe",
             "executable": "C:\\lab\\child.exe", "alive": False, "lifetime_s": 0.5,
             "exited_at": None, "parent_tracked": True},
        ],
        "connections": [
            {"protocol": "tcp", "local_address": "10.0.0.2", "local_port": 50000,
             "remote_address": "1.2.3.4", "remote_port": 443, "state": "Established",
             "pid": 111, "first_seen": "t0"},
            {"protocol": "tcp", "local_address": "10.0.0.2", "local_port": 445,
             "remote_address": "0.0.0.0", "remote_port": 0, "state": "Listen",
             "pid": 111, "first_seen": "t0"},
            {"protocol": "tcp", "local_address": "10.0.0.2", "local_port": 50001,
             "remote_address": "5.6.7.8", "remote_port": 80, "state": "Established",
             "pid": 999, "first_seen": "t0"},
        ],
        "processes_truncated": False, "network_error": None,
        "files": {"watched_roots": ["C:\\Lab"], "new": [{"path": "C:\\Lab\\drop.txt"}],
                  "modified": [], "removed": [], "truncated": False},
    }
    calls["defender_result"] = [
        {"time": "2026-01-01T00:00:01+00:00", "event_id": 1116,
         "name": "TestThreat", "threat_id": "1", "path": "C:\\lab\\payload.exe",
         "process": "payload.exe", "action": "Quarantine", "user": "SYSTEM",
         "severity": "Severe", "old_value": None, "new_value": None, "error": None},
    ]
    yield m, ctx, calls
    # end fixture


def test_run_experiment_full_report_and_cleanup(patched_run, tmp_path):
    m, ctx, calls = patched_run
    local = tmp_path / "sample.exe"
    local.write_bytes(b"MZ-payload")
    remote = "C:\\Lab\\sample.exe"
    ctx.state["files"].add(remote)
    ctx.state["tasks"].add(("NewTask", "\\"))
    ctx.state["firewall_rules"].add("NewFw")
    ctx.state["services"].add("NewSvc")
    ctx.state["run_keys"].add(("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Evil"))
    ctx.state["processes"][111] = "payload.exe"

    report = m.fns["run_experiment"](
        local_path=str(local), remote_path=remote, args="--quiet", host="box",
        wait_timeout=30, cleanup=True, tag="lab1", include_screenshot=False,
    )
    assert report["ok"] is True
    assert report["upload"]["verified"] is True
    assert report["upload"]["remote_path"] == remote
    assert report["process"]["root_pid"] == 111
    assert report["process"]["exit_code"] == 0
    assert report["process"]["timed_out"] is False
    assert report["process"]["processes"][1]["pid"] == 222
    # outbound TCP: only non-listen connection owned by a tracked pid
    out = report["network"]["tcp_outbound"]
    assert len(out) == 1 and out[0]["remote_address"] == "1.2.3.4"
    # defender window and ids
    assert calls["defender_kw"]["event_ids"] == experiment.EXPERIMENT_DEFENDER_IDS
    assert calls["defender_kw"]["start_time"] < calls["defender_kw"]["end_time"]
    assert report["defender"]["events"][0]["event_id"] == 1116
    assert report["defender"]["events"][0]["attribution"]["pids"] == [111]
    assert report["defender"]["attributed_count"] == 1
    assert report["defender"]["tracked_pids"] == [111, 222]
    # changes include task/firewall/service/registry additions
    assert report["changes"]["tasks"]["added"][0]["name"] == "NewTask"
    assert report["changes"]["registry"]["added"][0]["name"] == "Evil"
    assert report["files"]["new"][0]["path"] == "C:\\Lab\\drop.txt"
    # Automatic cleanup removes only attributed artifacts (uploaded file + tracked
    # process). Diff-derived additions are unverified and need explicit cleanup_apply.
    assert report["cleanup"]["applied"] is True
    assert report["cleanup"]["changed"]["files"] == 1
    assert remote not in ctx.t.files
    assert 111 not in ctx.state["processes"]
    assert report["cleanup"]["unverified_not_applied"]["tasks"] == 1
    assert report["cleanup"]["unverified_not_applied"]["firewall_rules"] == 1
    assert report["cleanup"]["unverified_not_applied"]["services"] == 1
    assert report["cleanup"]["unverified_not_applied"]["run_keys"] == 1
    assert ("NewTask", "\\") in ctx.state["tasks"]
    assert "NewFw" in ctx.state["firewall_rules"]
    assert "NewSvc" in ctx.state["services"]
    assert ("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Evil") in ctx.state["run_keys"]
    assert report["manifest_path"].endswith(".json")

    # Preview marks diff-derived items unverified; explicit confirmed apply removes them.
    prev = m.fns["cleanup_preview"](run_id=report["run_id"])
    assert prev["unverified_total"] == 4
    assert any(t.get("unverified") for t in prev["actions"]["tasks"])
    applied = m.fns["cleanup_apply"](run_id=report["run_id"], confirm=True)
    assert applied["ok"] is True and applied["changed"]["tasks"] == 1
    assert ("NewTask", "\\") not in ctx.state["tasks"]
    assert "NewFw" not in ctx.state["firewall_rules"]
    assert "NewSvc" not in ctx.state["services"]
    assert ("HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", "Evil") not in ctx.state["run_keys"]

    # cleanup_apply again is idempotent: nothing changed, no errors
    again = m.fns["cleanup_apply"](run_id=report["run_id"], confirm=True)
    assert again["ok"] is True
    assert sum(again["changed"].values()) == 0


def test_run_experiment_cleanup_false_preview_and_confirm(patched_run, tmp_path):
    m, ctx, _ = patched_run
    local = tmp_path / "sample.exe"
    local.write_bytes(b"MZ2")
    remote = "C:\\Lab\\keep.exe"

    report = m.fns["run_experiment"](
        local_path=str(local), remote_path=remote, host="box",
        wait_timeout=10, cleanup=False, tag="keep",
    )
    assert report["ok"] is True and report["cleanup"]["applied"] is False
    assert remote in ctx.t.files  # left in place

    calls_before = len(ctx.exec_calls)
    prev = m.fns["cleanup_preview"](tag="keep", host="box")
    assert prev["ok"] is True and prev["dry_run"] is True
    assert prev["actions"]["files"] == [{"path": remote}]
    assert len(ctx.exec_calls) == calls_before  # preview made no remote calls

    refused = m.fns["cleanup_apply"](run_id=report["run_id"])
    assert refused["ok"] is False and refused["needs_confirmation"] is True
    assert len(ctx.exec_calls) == calls_before  # no confirm -> no mutation

    applied = m.fns["cleanup_apply"](run_id=report["run_id"], confirm=True)
    assert applied["ok"] is True and applied["changed"]["files"] == 1
    assert remote not in ctx.t.files
    # second apply idempotent
    again = m.fns["cleanup_apply"](run_id=report["run_id"], confirm=True)
    assert again["ok"] is True and sum(again["changed"].values()) == 0


def test_cleanup_refuses_protected_system_paths(tmp_path, monkeypatch):
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    ctx = _FakeHostCtx("box")
    m = _FakeMCP()
    experiment.register(m, ctx)
    safe = "C:\\ProgramData\\winrdp-mcp\\tmp\\ok.exe"
    bad = "C:\\Windows\\System32\\evil.exe"
    manifest = {
        "run_id": "exp_manual1", "host": "box", "tag": "",
        "created_at": "2026-01-01T00:00:00+00:00",
        "artifacts": {
            "files": [{"path": safe}, {"path": bad}],
            "processes": [{"pid": 4, "name": "System"}],
        },
    }
    experiment._save_manifest(manifest)
    prev = m.fns["cleanup_preview"](run_id="exp_manual1")
    assert prev["actions"]["files"] == [{"path": safe}]
    assert any(r["path"] == bad for r in prev["refused"])
    assert prev["actions"]["processes"] == []  # pid <= 4 ignored
    res = m.fns["cleanup_apply"](run_id="exp_manual1", confirm=True)
    assert res["ok"] is True
    assert ctx.last_spec["files"] == [safe]
    assert bad not in ctx.last_spec["files"]
    assert any(r["path"] == bad for r in res["refused"])


def test_run_experiment_screenshot_failure_does_not_abort_report_manifest_or_cleanup(
        patched_run, tmp_path, monkeypatch):
    m, ctx, _ = patched_run
    local = tmp_path / "sample.exe"
    local.write_bytes(b"MZ-shot")
    remote = "C:\\Lab\\shot.exe"

    def boom(*a, **k):
        raise RuntimeError("screenshot transport down")

    monkeypatch.setattr(system, "_capture_png", boom)
    report = m.fns["run_experiment"](
        local_path=str(local), remote_path=remote, host="box",
        wait_timeout=10, cleanup=True, include_screenshot=True, tag="shot",
    )
    assert report["ok"] is True
    assert report["screenshot"]["ok"] is False
    assert "screenshot transport down" in report["screenshot"]["error"]
    assert report["manifest_path"].endswith(".json")
    assert report["cleanup"]["applied"] is True and remote not in ctx.t.files
    assert report["upload"]["verified"] is True


def test_run_experiment_screenshot_saved_privately_under_outputs(
        patched_run, tmp_path, monkeypatch):
    m, ctx, _ = patched_run
    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    local = tmp_path / "sample.exe"
    local.write_bytes(b"MZ-shot-ok")
    raw_png = b"\x89PNG\r\n\x1a\nfake"
    monkeypatch.setattr(system, "_capture_png", lambda *a, **k: (raw_png, None))
    report = m.fns["run_experiment"](
        local_path=str(local), remote_path="C:\\Lab\\shot.exe", host="box",
        wait_timeout=10, cleanup=True, include_screenshot=True, tag="shotok",
    )
    shot = report["screenshot"]
    assert shot["ok"] is True and shot["bytes"] == len(raw_png)
    assert shot["sha256"] == hashlib.sha256(raw_png).hexdigest()
    assert Path(shot["path"]).parent == tmp_path / "outputs"
    assert Path(shot["path"]).read_bytes() == raw_png
    assert not (tmp_path / "experiments").exists()
    # Outputs directory is owner-only on POSIX; on Windows it is under the user's data dir.
    if os.name == "posix":
        assert (tmp_path / "outputs").stat().st_mode & 0o077 == 0

    # Binary spill opt-out also governs experiment screenshots (no unmanaged file left).
    monkeypatch.setenv("WINRDP_SAVE_FULL_OUTPUT", "0")
    report2 = m.fns["run_experiment"](
        local_path=str(local), remote_path="C:\\Lab\\shot.exe", host="box",
        wait_timeout=10, cleanup=True, include_screenshot=True, tag="shotoff",
    )
    assert report2["screenshot"]["ok"] is False
    assert "disabled" in report2["screenshot"]["error"]


def test_run_experiment_redacts_secrets_in_screenshot_and_upload_errors(
        patched_run, tmp_path, monkeypatch):
    from winrdp_mcp import log
    m, ctx, _ = patched_run
    log.register_secret("ExperimentErrSecret")
    local = tmp_path / "sample.exe"
    local.write_bytes(b"MZ")
    monkeypatch.setattr(system, "_capture_png",
                        lambda *a, **k: (b"", "capture failed ExperimentErrSecret"))
    report = m.fns["run_experiment"](
        local_path=str(local), remote_path="C:\\Lab\\x.exe", host="box",
        wait_timeout=5, cleanup=True, include_screenshot=True, tag="redactshot",
    )
    assert report["screenshot"]["ok"] is False
    assert "ExperimentErrSecret" not in report["screenshot"]["error"]

    def bad_upload(*a, **k):
        raise RuntimeError("upload failed ExperimentErrSecret")

    monkeypatch.setattr(ctx.t, "upload", bad_upload)
    failed = m.fns["run_experiment"](local_path=str(local), remote_path="C:\\Lab\\y.exe",
                                     host="box", wait_timeout=5, cleanup=True)
    assert failed["ok"] is False and failed["stage"] == "upload"
    assert "ExperimentErrSecret" not in failed["error"]


def test_cleanup_apply_body_executes_real_powershell_and_is_idempotent(tmp_path):
    if os.name != "nt":
        pytest.skip("needs Windows PowerShell")
    from winrdp_mcp import ps
    from winrdp_mcp.transports import LocalTransport

    target_file = tmp_path / "artifact.txt"
    target_file.write_text("x")
    target_dir = tmp_path / "tempdir"
    target_dir.mkdir()
    (target_dir / "inner.txt").write_text("y")
    spec = {"files": [str(target_file)], "temp_dirs": [str(target_dir)],
            "tasks": [], "run_keys": [], "firewall_rules": [], "services": [],
            "processes": []}
    body = ("$ErrorActionPreference='Continue';$spec=(" + ps.ps_string(
        json.dumps(spec, ensure_ascii=False)) + " | ConvertFrom-Json);"
        + experiment._APPLY_BODY_TAIL + ";$result=$res")
    t = LocalTransport()
    r1 = t.run_ps(ps.wrap_json(body), timeout=60)
    data1 = ps.parse_json(r1.stdout)
    assert data1["errors"] == []
    assert data1["files"][0]["changed"] is True
    assert data1["temp_dirs"][0]["changed"] is True
    assert not target_file.exists() and not target_dir.exists()

    r2 = t.run_ps(ps.wrap_json(body), timeout=60)
    data2 = ps.parse_json(r2.stdout)
    assert data2["errors"] == []
    assert data2["files"][0]["existed"] is False and data2["files"][0]["changed"] is False
    assert data2["temp_dirs"][0]["existed"] is False
    assert data2["temp_dirs"][0]["changed"] is False


def test_run_experiment_default_remote_path_creates_temp_dir_artifact(patched_run, tmp_path):
    m, ctx, _ = patched_run
    local = tmp_path / "thing.bin"
    local.write_bytes(b"data")
    report = m.fns["run_experiment"](local_path=str(local), host="box",
                                      wait_timeout=5, cleanup=True)
    assert report["ok"] is True
    rpath = report["upload"]["remote_path"]
    assert rpath.startswith(REMOTE_TMP + "\\winrdp_exp_" + report["run_id"])
    # cleanup removed the uploaded file and its temp dir
    assert rpath not in ctx.t.files
    assert report["cleanup"]["changed"]["temp_dirs"] == 1
