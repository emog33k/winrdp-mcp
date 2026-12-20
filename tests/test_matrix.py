"""Fleet test matrix: bounded parallelism, isolation, uploads, cleanup, diff report."""

from __future__ import annotations

import hashlib
import re
import time
import types

from winrdp_mcp.tools import files as files_tools
from winrdp_mcp.tools import matrix


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _FakeTransport:
    def __init__(self):
        self.files = {}
        self.dirs = set()
        self.ps_calls = []
        self.cleanup_rc = 0

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.files[remote_path] = data
        parent = remote_path.rsplit("\\", 1)[0]
        if "winrdp_matrix_" in parent:
            self.dirs.add(parent)

    def run_ps(self, script, timeout=120, idempotent=False):
        self.ps_calls.append(script)
        m = re.search(r"\$p='([^']+)'", script)
        d = re.search(r"\$d='([^']+)'", script)
        file_gone = 0
        dir_gone = 1
        if m:
            if self.cleanup_rc == 0:
                self.files.pop(m.group(1), None)
            file_gone = int(self.cleanup_rc == 0 and m.group(1) not in self.files)
        if d:
            if self.cleanup_rc == 0:
                self.dirs.discard(d.group(1))
            dir_gone = int(d.group(1) not in self.dirs)
        out = f"WINRDP_CLEAN_FILE_GONE={file_gone}\nWINRDP_CLEAN_DIR_GONE={dir_gone}\n"
        return types.SimpleNamespace(stdout=out, stderr="", rc=self.cleanup_rc)


class _FakeCtx:
    def __init__(self, aliases):
        self.aliases = list(aliases)
        self.transports = {a: _FakeTransport() for a in aliases}
        self.exec_calls = []

    # hosts_tools._select uses ctx.vault.get / all
    @property
    def vault(self):
        return types.SimpleNamespace(
            get=lambda alias: (types.SimpleNamespace(alias=alias, tags=[])
                               if alias in self.aliases else None),
            all=lambda: [types.SimpleNamespace(alias=a, tags=[]) for a in self.aliases],
        )

    def transport_for(self, alias=None):
        return self.transports[alias]

    def exec_ps(self, script, host=None, elevated=False, as_user=False, timeout=120, wrap=False):
        self.exec_calls.append((host, script, timeout))
        if host == "slow":
            time.sleep(2.5)
        if host == "boom":
            raise RuntimeError("connection exploded")
        if host == "timeout":
            raise RuntimeError("command timed out on host after 1s")
        out = "ok\n" if host in ("h1", "h2") else f"hello from {host}\n"
        rc = 0 if host != "h3" else 2
        return types.SimpleNamespace(stdout=out, stderr="", rc=rc)


def test_run_matrix_file_mode_uploads_unique_paths_and_cleans_up(monkeypatch, tmp_path):
    monkeypatch.setattr(matrix, "_HOST_GRACE", 0.1)
    monkeypatch.setattr(files_tools, "_remote_sha256",
                        lambda t, p: hashlib.sha256(t.files[p]).hexdigest().upper())
    ctx = _FakeCtx(["h1", "h2"])
    m = _FakeMCP()
    matrix.register(m, ctx)
    local = tmp_path / "probe.exe"
    local.write_bytes(b"MZmatrix")
    rep = m.fns["run_matrix"](aliases="h1,h2", local_path=str(local), timeout=5,
                              max_parallel=2, cleanup=True)
    assert rep["ok"] is True
    assert rep["summary"]["mode"] == "file"
    assert rep["summary"]["passed"] == 2 and rep["summary"]["total"] == 2
    for alias in ("h1", "h2"):
        row = rep["results"][alias]
        assert row["upload"]["verified"] is True
        assert row["upload"]["remote_path"].startswith(
            "C:\\ProgramData\\winrdp-mcp\\tmp\\winrdp_matrix_")
        assert row["cleanup"]["removed_upload"] is True
        assert row["cleanup"]["removed_dir"] is True
        assert not ctx.transports[alias].files  # uploaded file cleaned
        assert not ctx.transports[alias].dirs  # auto-created parent dir cleaned
    paths = {rep["results"][a]["upload"]["remote_path"] for a in ("h1", "h2")}
    assert len(paths) == 2  # unique per host
    assert rep["diff"]["identical_stdout"] is True
    assert rep["diff"]["rc_groups"] == {"0": ["h1", "h2"]}


def test_run_matrix_script_mode_reports_pass_fail_and_diff(monkeypatch):
    monkeypatch.setattr(matrix, "_HOST_GRACE", 0.1)
    ctx = _FakeCtx(["h1", "h3", "h4"])
    m = _FakeMCP()
    matrix.register(m, ctx)
    rep = m.fns["run_matrix"](aliases="h1,h3,h4", script="Write-Output hi", timeout=5,
                              max_parallel=3, cleanup=False)
    assert rep["ok"] is False
    assert rep["summary"]["passed"] == 2 and rep["summary"]["failed"] == 1
    assert rep["results"]["h1"]["status"] == "passed"
    assert rep["results"]["h3"]["status"] == "failed" and rep["results"]["h3"]["rc"] == 2
    assert rep["results"]["h4"]["stdout"].strip() == "hello from h4"
    assert rep["diff"]["identical_stdout"] is False
    assert {g["hosts"][0] for g in rep["diff"]["stdout_groups"]} == {"h1", "h3", "h4"}
    assert "2" in rep["diff"]["rc_groups"]


def test_run_matrix_isolates_host_timeout_and_errors(monkeypatch):
    monkeypatch.setattr(matrix, "_HOST_GRACE", 0.1)
    ctx = _FakeCtx(["slow", "h1", "h2"])
    m = _FakeMCP()
    matrix.register(m, ctx)
    started = time.time()
    rep = m.fns["run_matrix"](aliases="slow,h1,h2", script="x", timeout=1,
                              max_parallel=3)
    elapsed = time.time() - started
    assert elapsed < 2.0  # hung host timed out without blocking the fleet
    assert rep["results"]["slow"]["status"] == "timeout"
    assert rep["results"]["h1"]["status"] == "passed"
    assert rep["results"]["h2"]["status"] == "passed"
    assert rep["summary"]["timed_out"] == 1 and rep["summary"]["passed"] == 2
    assert rep["ok"] is False

    # explicit transport timeout exception and generic error are classified
    ctx2 = _FakeCtx(["timeout", "boom", "h1"])
    m2 = _FakeMCP()
    matrix.register(m2, ctx2)
    rep2 = m2.fns["run_matrix"](aliases="timeout,boom,h1", script="x", timeout=5,
                                max_parallel=3)
    assert rep2["results"]["timeout"]["status"] == "timeout"
    assert rep2["results"]["boom"]["status"] == "error"
    assert "connection exploded" in rep2["results"]["boom"]["error"]
    assert rep2["results"]["h1"]["status"] == "passed"


def test_run_matrix_cleanup_reports_failure_and_keeps_explicit_remote_parent(
        monkeypatch, tmp_path):
    monkeypatch.setattr(matrix, "_HOST_GRACE", 0.1)
    monkeypatch.setattr(files_tools, "_remote_sha256",
                        lambda t, p: hashlib.sha256(t.files[p]).hexdigest().upper())
    local = tmp_path / "probe.exe"
    local.write_bytes(b"MZ")
    ctx = _FakeCtx(["h1", "h2"])
    m = _FakeMCP()
    matrix.register(m, ctx)
    ctx.transports["h1"].cleanup_rc = 1  # removal cannot be verified
    rep = m.fns["run_matrix"](aliases="h1,h2", local_path=str(local), timeout=5,
                              max_parallel=2, cleanup=True)
    bad = rep["results"]["h1"]["cleanup"]
    assert bad["removed_upload"] is False and bad["removed_dir"] is False
    assert bad["rc"] == 1 and bad["error"]
    assert ctx.transports["h1"].files  # still present on host

    # Explicit remote_path: never delete the user's parent directory.
    explicit = "C:\\Users\\Public\\myprobe.exe"
    rep2 = m.fns["run_matrix"](aliases="h2", local_path=str(local),
                               remote_path=explicit, timeout=5, max_parallel=1,
                               cleanup=True)
    clean = rep2["results"]["h2"]["cleanup"]
    assert clean["removed_upload"] is True and "remote_dir" not in clean
    assert "myprobe" not in " ".join(ctx.transports["h2"].files)


def test_run_matrix_error_redacts_registered_secret(monkeypatch):
    from winrdp_mcp import log
    log.register_secret("MatrixErrSecret")
    monkeypatch.setattr(matrix, "_HOST_GRACE", 0.1)
    ctx = _FakeCtx(["h1"])

    def boom(*a, **k):
        raise RuntimeError("host failed: MatrixErrSecret")

    ctx.exec_ps = boom
    m = _FakeMCP()
    matrix.register(m, ctx)
    rep = m.fns["run_matrix"](aliases="h1", script="x", timeout=5)
    err = rep["results"]["h1"]["error"]
    assert "host failed" in err and "MatrixErrSecret" not in err


def test_run_matrix_validation():
    ctx = _FakeCtx(["h1"])
    m = _FakeMCP()
    matrix.register(m, ctx)
    assert m.fns["run_matrix"](aliases="h1")["ok"] is False  # neither source
    assert m.fns["run_matrix"](aliases="h1", script="x", local_path="C:\\nope")["ok"] is False
    assert m.fns["run_matrix"](aliases="ghost", script="x")["ok"] is False
