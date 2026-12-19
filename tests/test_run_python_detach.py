"""run_python(detach=True): background execution, log files, cleanup and rc propagation."""

from __future__ import annotations

import os

import pytest

from winrdp_mcp.tools import scripting
from winrdp_mcp.transports import ExecResult
from winrdp_mcp.vault import Host


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _WinTransport:
    name = "winrm"

    def __init__(self):
        self.ps_scripts: list[str] = []
        self.uploads: list[tuple[bytes, str]] = []

    def is_posix(self):
        return False

    def run_ps(self, script, timeout=120, idempotent=False):
        self.ps_scripts.append(script)
        return ExecResult("", "", 0)

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.uploads.append((data, remote_path))


class _PosixTransport:
    name = "ssh"

    def __init__(self, pid="4242"):
        self.sh_scripts: list[str] = []
        self.uploads: list[tuple[bytes, str]] = []
        self.pid = pid

    def is_posix(self):
        return True

    def run_sh(self, script, timeout=120):
        self.sh_scripts.append(script)
        if "echo $!" in script:
            return ExecResult(self.pid + "\n", "", 0)
        return ExecResult("", "", 0)

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.uploads.append((data, remote_path))


class _Ctx:
    def __init__(self, transport):
        self.t = transport
        self.host = Host(alias="a", host="h")
        self.detached: list[tuple[str, str | None]] = []

    def resolve(self, host):
        return self.host

    def transport_for(self, host):
        return self.t

    def run_detached(self, script, host=None):
        self.detached.append((script, host))
        return {
            "detached": True,
            "task": "winrdp_bg_abc123",
            "stdout_log": r"C:\ProgramData\winrdp-mcp\secure\winrdp_bg_abc123.out",
            "stderr_log": r"C:\ProgramData\winrdp-mcp\secure\winrdp_bg_abc123.err",
            "note": "base note",
        }


def test_run_python_detach_windows_stages_and_launches_scheduled_task(monkeypatch):
    t = _WinTransport()
    ctx = _Ctx(t)
    m = _FakeMCP()
    monkeypatch.setattr(scripting, "_find_python", lambda transport: r"C:\Python\python.exe")
    scripting.register(m, ctx)

    code = "print('hello from background')"
    r = m.fns["run_python"](code, host="a", args="--flag 7", pip="requests",
                            detach=True, timeout=10)

    assert r["detached"] is True and r["task"] == "winrdp_bg_abc123"
    assert r["host"] == "a" and r["python"] == r"C:\Python\python.exe"
    assert "task_status" in r["note"] and "task_stop" in r["note"]
    assert len(t.uploads) == 1 and t.uploads[0][0] == code.encode("utf-8")
    remote = t.uploads[0][1]
    assert remote.endswith(".py")

    assert len(ctx.detached) == 1
    script, host = ctx.detached[0]
    assert host == "a"
    assert code not in script  # code is uploaded, not embedded in the task script
    assert "'C:\\Python\\python.exe'" in script
    assert f"'{remote}'" in script and "--flag 7" in script
    assert "Remove-Item -LiteralPath" in script and remote in script
    assert "$__rc=$LASTEXITCODE" in script and "exit $__rc" in script

    pip_scripts = [s for s in t.ps_scripts if "pip install" in s]
    assert pip_scripts and "'requests'" in pip_scripts[0]


def test_run_python_detach_posix_uses_nohup_with_logs(monkeypatch):
    t = _PosixTransport(pid="55555")
    ctx = _Ctx(t)
    m = _FakeMCP()
    monkeypatch.setattr(scripting, "_find_python", lambda transport: "/usr/bin/python3")
    scripting.register(m, ctx)

    r = m.fns["run_python"]("print('bg')", host="a", args="--x", detach=True)
    assert r["detached"] is True and r["pid"] == "55555"
    assert r["host"] == "a" and r["python"] == "/usr/bin/python3"
    assert r["stdout_log"].endswith(".out") and r["stderr_log"].endswith(".err")
    assert "tail_file" in r["note"]

    assert len(t.sh_scripts) == 1
    launch = t.sh_scripts[0]
    assert launch.startswith("nohup sh -c ")
    assert ">/dev/null 2>&1 & echo $!" in launch
    assert "/usr/bin/python3" in launch and "--x" in launch
    assert r["stdout_log"] in launch and r["stderr_log"] in launch
    assert "rm -f" in launch
    assert len(t.uploads) == 1 and t.uploads[0][0] == b"print('bg')"


def test_run_python_detach_rejects_as_user(monkeypatch):
    t = _WinTransport()
    ctx = _Ctx(t)
    m = _FakeMCP()
    monkeypatch.setattr(scripting, "_find_python", lambda transport: r"C:\Python\python.exe")
    scripting.register(m, ctx)
    with pytest.raises(ValueError, match="as_user=True is not supported with detach=True"):
        m.fns["run_python"]("print(1)", host="a", as_user=True, detach=True)


def test_run_python_file_forwards_detach(tmp_path, monkeypatch):
    f = tmp_path / "job.py"
    f.write_text("print('file bg')\n", encoding="utf-8")
    t = _WinTransport()
    ctx = _Ctx(t)
    m = _FakeMCP()
    monkeypatch.setattr(scripting, "_find_python", lambda transport: r"C:\Python\python.exe")
    scripting.register(m, ctx)
    r = m.fns["run_python_file"](str(f), host="a", detach=True)
    assert r["detached"] is True and len(ctx.detached) == 1
    assert t.uploads[0][0] == b"print('file bg')\n"


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
def test_detached_python_script_parses_as_powershell(monkeypatch):
    from winrdp_mcp import ps
    from winrdp_mcp.transports import LocalTransport

    t = _WinTransport()
    ctx = _Ctx(t)
    m = _FakeMCP()
    monkeypatch.setattr(scripting, "_find_python", lambda transport: r"C:\Python\python.exe")
    scripting.register(m, ctx)
    m.fns["run_python"]("print(1)", host="a", detach=True)
    script, _ = ctx.detached[0]
    wrapped = f"& {{ {script} }} 1> 'out.txt' 2> 'err.txt'"
    r = LocalTransport().run_ps(
        "try{[void][scriptblock]::Create(" + ps.ps_string(wrapped) + ");'OK'}"
        "catch{'ERR:'+$_.Exception.Message}",
        timeout=60,
    )
    assert "OK" in r.stdout
