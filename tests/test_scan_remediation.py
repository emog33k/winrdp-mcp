"""Regression tests for the GitHub code-scanning (AI Scan) findings.

Each test maps to a finding number from the repository's security/code-scanning page.
All local — no remote box or network needed.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import stat
import sys
import threading
import types

import pytest

from winrdp_mcp import config, diagnostics, elevation, provision, ps
from winrdp_mcp.tools import scheduling
from winrdp_mcp.transports import ExecResult, Transport, TransportError, WinRMTransport
from winrdp_mcp.vault import Host


# --- #1 agent/serve HTTP defaults + auth guard --------------------------------
def test_http_defaults_to_loopback_and_requires_auth_remotely(monkeypatch):
    import click

    import winrdp_mcp.__main__ as main_mod

    params = {p.name: p for p in main_mod.agent.params}
    assert params["bind"].default == "127.0.0.1"
    assert {p.name: p for p in main_mod.serve.params}["bind"].default == "127.0.0.1"

    monkeypatch.delenv("WINRDP_HTTP_TOKEN", raising=False)
    with pytest.raises(click.ClickException):
        main_mod._http_auth_middleware("0.0.0.0")
    assert main_mod._http_auth_middleware("127.0.0.1") is None

    monkeypatch.setenv("WINRDP_HTTP_TOKEN", "tok-123")
    mw = main_mod._http_auth_middleware("0.0.0.0")
    assert mw and len(mw) == 1


def test_bearer_middleware_rejects_missing_or_wrong_token():
    import winrdp_mcp.__main__ as main_mod

    async def scenario():
        sent: list[dict] = []
        called: list[bool] = []

        async def send(msg):
            sent.append(msg)

        async def receive():
            return {"type": "http.request"}

        async def app(scope, receive, send):
            called.append(True)
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b"ok"})

        mw = main_mod._BearerTokenMiddleware(app, "secret-token")
        scope = {"type": "http", "path": "/mcp", "headers": [(b"authorization", b"Bearer nope")]}
        await mw(scope, receive, send)
        assert sent[0]["status"] == 401 and not called

        sent.clear()
        scope["headers"] = [(b"authorization", b"Bearer secret-token")]
        await mw(scope, receive, send)
        assert sent[0]["status"] == 200 and called

    asyncio.run(scenario())


# --- #2 / #6 diagnostics: no Basic fallback over HTTP, honor cert validation ---
def test_diagnose_does_not_probe_basic_over_plain_http(monkeypatch):
    tried: list[str] = []
    monkeypatch.setattr(diagnostics, "_www_authenticate", lambda *a, **k: "Basic")
    monkeypatch.setattr(diagnostics, "port_open", lambda *a, **k: False)
    monkeypatch.setattr(diagnostics, "_try_winrm_auth",
                        lambda h, auth, timeout=15.0, proxy=None: (
                            tried.append(auth) or {"auth": auth, "ok": False,
                                                   "kind": "credentials-rejected"}))
    monkeypatch.setattr(diagnostics, "SSHTransport", _FakeSSHClass)
    h = Host(alias="a", host="box", username="u", password="p", winrm_auth="ntlm")
    diagnostics.diagnose(h)
    assert tried == ["ntlm"]

    tried.clear()
    h_ssl = Host(alias="a", host="box", username="u", password="p", winrm_auth="ntlm", use_ssl=True)
    diagnostics.diagnose(h_ssl)
    assert tried == ["ntlm", "basic"]

    tried.clear()
    h_basic = Host(alias="a", host="box", username="u", password="p", winrm_auth="basic")
    diagnostics.diagnose(h_basic)
    assert tried == ["basic", "ntlm"]


class _FakeSSHClass:
    def __init__(self, *a, **k):
        pass

    def probe(self):
        return False

    def close(self):
        pass


def test_try_winrm_auth_honors_cert_validation(monkeypatch):
    captured: dict = {}

    class FakeSession:
        def __init__(self, endpoint, auth, transport, server_cert_validation):
            captured["endpoint"] = endpoint
            captured["validation"] = server_cert_validation

        def run_ps(self, script):
            return types.SimpleNamespace(status_code=0, std_out=b"BOX", std_err=b"")

    mod = types.ModuleType("winrm")
    mod.Session = FakeSession
    monkeypatch.setitem(sys.modules, "winrm", mod)
    h = Host(alias="a", host="box", username="u", password="p",
             use_ssl=True, winrm_cert_validation="validate")
    res = diagnostics._try_winrm_auth(h, "ntlm")
    assert res["ok"] is True and captured["validation"] == "validate"
    assert captured["endpoint"].startswith("https://")


# --- #3 ps_string: Unicode smart quotes ------------------------------------------
def test_ps_string_escapes_unicode_single_quotes():
    s = "\u2018a\u2019b\u201ac\u201bd"
    out = ps.ps_string(s)
    for q in ("\u2018", "\u2019", "\u201a", "\u201b"):
        assert q + q in out
    # Double-quote family is literal inside a single-quoted PS string — must stay intact.
    d = "\u201c\u201d\u201e"
    assert ps.ps_string(d) == "'" + d + "'"


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
def test_ps_string_smart_quote_cannot_inject_powershell():
    from winrdp_mcp.transports import LocalTransport

    payload = "\u2018;Write-Output PWNED;Write-Output \u2018"
    r = LocalTransport().run_ps(
        f"$x={ps.ps_string(payload)};"
        "Write-Output ('TYPE=' + $x.GetType().Name);"
        "Write-Output ('LEN=' + $x.Length)",
        timeout=30,
    )
    assert "TYPE=String" in r.stdout and f"LEN={len(payload)}" in r.stdout
    assert "PWNED" not in r.stdout


# --- #4 / #11 remote dir hardening + secure staging ------------------------------
def test_ensure_remote_dirs_hardens_all_managed_dirs_and_stays_inline():
    from winrdp_mcp.transports import _MAX_INLINE_PS

    script = ps.ensure_remote_dirs()
    assert len(script) < _MAX_INLINE_PS
    for d in (config.REMOTE_ROOT, config.REMOTE_TOOLS, config.REMOTE_TMP, config.REMOTE_SECURE):
        assert ps.ps_string(d) in script
    assert "setowner" in script and "S-1-5-32-544" in script
    assert "SetAccessRuleProtection" in script and "Set-Acl" in script
    assert "IsInRole" in script  # non-elevated local sessions only create dirs


def test_harden_dir_statement_targets_system_and_admins_only():
    stmt = ps._harden_dir_statement()
    assert "'S-1-5-18'" in stmt and "'S-1-5-32-544'" in stmt
    assert "setowner" in stmt and "Set-Acl" in stmt
    assert "S-1-5-32-545" not in stmt  # no Users group


def test_run_elevated_and_detached_stage_scripts_in_secure_dir():
    t = _RecordingElevTransport()
    res = elevation.run_elevated(t, "'ok'", timeout=5)
    assert res.rc == 0
    assert t.uploads and all(p.startswith(config.REMOTE_SECURE + "\\") for p in t.uploads)
    assert any("Set-Acl" in s for s in t.scripts)  # ensure_remote_dirs ran first

    t2 = _RecordingElevTransport()
    elevation.run_detached(t2, "'ok'")
    assert t2.uploads and t2.uploads[0].startswith(config.REMOTE_SECURE + "\\")


class _RecordingElevTransport:
    def __init__(self):
        self.uploads: list[str] = []
        self.scripts: list[str] = []

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.uploads.append(remote_path)

    def upload_sensitive(self, data, remote_path, timeout=300, progress=None):
        self.uploads.append(remote_path)

    def run_ps(self, script, timeout=120, idempotent=False):
        self.scripts.append(script)
        if script.startswith("Test-Path -LiteralPath"):
            return ExecResult("True\n", "", 0)
        if "Get-Content -LiteralPath" in script:
            return ExecResult("rc=0\n" if ".done" in script else "ok\n", "", 0)
        return ExecResult("", "", 0)


def test_stage_secrets_fails_closed_when_secure_dir_prep_fails():
    from winrdp_mcp.context import Context

    class Failing(Transport):
        def __init__(self):
            self.uploaded = 0

        def run_ps(self, script, timeout=120, idempotent=False):
            return ExecResult("", "access denied", 5)

        def upload(self, data, remote_path, timeout=300, progress=None):
            self.uploaded += 1

    fake = Failing()
    with pytest.raises(TransportError):
        Context()._stage_secrets(fake, {"pw": "S3cr3t"})
    assert fake.uploaded == 0


def test_stage_secrets_uses_sensitive_upload_and_secure_dir():
    from winrdp_mcp.context import Context

    class Safe(Transport):
        def __init__(self):
            self.sensitive: list[str] = []
            self.plain: list[str] = []

        def run_ps(self, script, timeout=120, idempotent=False):
            return ExecResult("", "", 0)

        def upload(self, data, remote_path, timeout=300, progress=None):
            self.plain.append(remote_path)

        def upload_sensitive(self, data, remote_path, timeout=300, progress=None):
            self.sensitive.append(remote_path)
            assert b"S3cr3t" not in data

    t = Safe()
    _prelude, paths = Context()._stage_secrets(t, {"pw": "S3cr3t"})
    assert t.sensitive == paths and not t.plain
    assert all(p.startswith(config.REMOTE_SECURE + "\\") for p in paths)


# --- #10 interactive-session dir ACL + env secret not in script -------------------
def test_run_in_user_session_env_secret_not_in_script():
    t = _UserSessionTransport()
    elevation.run_in_user_session(t, "'ok'", timeout=1,
                                   env={"WINREMOTE_AUTH_KEY": "top-secret-key"})
    wrapper_data = b"".join(d for d, p in t.uploads if p.endswith("run.ps1"))
    assert b"top-secret-key" not in wrapper_data
    assert b"env.json" in wrapper_data and b"SetEnvironmentVariable" in wrapper_data
    assert any(p.endswith("env.json") and b"top-secret-key" in d for d, p in t.sensitive)
    assert any("Set-Acl" in s and "NTAccount('admin')" in s for s in t.scripts)
    assert all("top-secret-key" not in s for s in t.scripts)
    assert all("top-secret-key" not in s for s in t.register_scripts)


class _UserSessionTransport:
    def __init__(self):
        self.scripts: list[str] = []
        self.register_scripts: list[str] = []
        self.uploads: list[tuple[bytes, str]] = []
        self.sensitive: list[tuple[bytes, str]] = []

    def run_ps(self, script, timeout=120, idempotent=False):
        self.scripts.append(script)
        if "Get-Command qwinsta" in script:
            payload = {"active": True, "console": True, "rows": [
                {"session": "console", "user": "admin", "id": "1",
                 "state": "Active", "active": True}]}
            return ExecResult(f"{ps.BEGIN}\n{json.dumps(payload)}\n{ps.END}\n", "", 0)
        if "Register-ScheduledTask" in script:
            self.register_scripts.append(script)
            return ExecResult("", "", 0)
        if script.startswith("Test-Path -LiteralPath"):
            return ExecResult("True\n", "", 0)
        if "Get-Content -LiteralPath" in script:
            return ExecResult("rc=0\n" if ".done" in script else "ok\n", "", 0)
        return ExecResult("", "", 0)

    def upload(self, data, remote_path, timeout=300, progress=None):
        self.uploads.append((data, remote_path))

    def upload_sensitive(self, data, remote_path, timeout=300, progress=None):
        self.sensitive.append((data, remote_path))


# --- #13 nssm integrity -----------------------------------------------------------
def test_nssm_is_hash_pinned_and_verified_before_use():
    m = _FakeMCP()
    ctx = _SchedCtx()
    scheduling.register(m, ctx)
    m.fns["persist_as_service"]("svc", "cmd /c echo hi", host="h")
    assert len(scheduling._NSSM_SHA256) == 64
    body = ctx.long_body
    assert scheduling._NSSM_SHA256 in body
    assert "Get-FileHash" in body and "nssm.exe hash mismatch" in body
    assert "Set-Acl" in body and "$env:TEMP" not in body

    m.fns["unpersist_service"]("svc", host="h")
    assert "Get-FileHash" in ctx.exec_body and scheduling._NSSM_SHA256 in ctx.exec_body
    assert "sc.exe" in ctx.exec_body


class _FakeMCP:
    def __init__(self):
        self.fns = {}

    def tool(self, fn):
        self.fns[fn.__name__] = fn
        return fn


class _SchedCtx:
    def __init__(self):
        self.long_body = ""
        self.exec_body = ""

    def run_long_json(self, body, host=None, timeout=120, progress=None):
        self.long_body = body
        return {"ok": True}

    def exec_json(self, body, host=None, elevated=False, timeout=120, **kw):
        self.exec_body = body
        return {"ok": True}


# --- #14 sync zip owner-only mode -------------------------------------------------
@pytest.mark.skipif(os.name != "posix", reason="POSIX file mode check")
def test_build_zip_creates_owner_only_archive(tmp_path):
    from winrdp_mcp.localscan import build_zip, scan

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("hello")
    dest = tmp_path / "sync.zip"
    s = scan(str(src))
    build_zip(s, str(dest))
    assert stat.S_IMODE(os.stat(dest).st_mode) & 0o077 == 0


# --- #15 pip_install / run_python pip validation + quoting -------------------------
def test_pip_tokens_reject_injection_and_accept_valid_specs():
    from winrdp_mcp.tools import _validate as V
    from winrdp_mcp.tools.scripting import _pip_tokens

    assert _pip_tokens("requests flask[socks]>=2.0, pytest==8.*") == [
        "requests", "flask[socks]>=2.0", "pytest==8.*"]
    for bad in ("requests;calc", "requests|whoami", "requests$(id)",
                "-e", "--target=/tmp", 'requests"'):
        with pytest.raises(V.ValidationError):
            _pip_tokens(bad)


def test_pip_install_quotes_each_package(monkeypatch):
    from winrdp_mcp.tools import scripting

    t = _PipTransport()
    m = _FakeMCP()
    ctx = _FakeToolCtx(t)
    monkeypatch.setattr(scripting, "_find_python", lambda transport: "C:\\Python\\python.exe")
    scripting.register(m, ctx)
    r = m.fns["pip_install"]("requests flask", host="a")
    assert r["rc"] == 0
    script = next(s for s in t.ps_scripts if "pip install" in s)
    assert "'requests'" in script and "'flask'" in script
    assert "'requests flask'" not in script  # each token quoted separately

    with pytest.raises(Exception):
        m.fns["pip_install"]("requests;calc", host="a")


class _PipTransport:
    name = "winrm"

    def __init__(self):
        self.ps_scripts: list[str] = []

    def is_posix(self):
        return False

    def run_ps(self, script, timeout=120, idempotent=False):
        self.ps_scripts.append(script)
        return ExecResult("", "", 0)


class _FakeToolCtx:
    def __init__(self, transport):
        self.transport = transport
        self.host = Host(alias="a", host="h")

    def resolve(self, host):
        return self.host

    def transport_for(self, host):
        return self.transport


# --- #16 annotations: local-writing tools are not read-only ------------------------
def test_local_writing_tools_are_not_marked_readonly():
    from winrdp_mcp import server

    assert "file_download" not in server.READONLY
    assert "rdp_connection_file" not in server.READONLY
    ann = server._annotations_for("file_download")
    if ann is not None:
        hint = getattr(ann, "readOnlyHint", getattr(ann, "read_only_hint", None))
        assert hint is False


# --- #5 no HTTPS -> HTTP downgrade / #7-#9 SSH host-key policy ---------------------
def test_open_transport_never_downgrades_https_to_http(monkeypatch):
    calls: list[bool] = []
    monkeypatch.setattr(provision, "_try_winrm",
                        lambda h, use_ssl: (calls.append(use_ssl), None)[1])
    monkeypatch.setattr(provision, "_try_ssh", lambda h: None)
    with pytest.raises(TransportError):
        provision.open_transport(Host(alias="a", host="h", transport="winrm", use_ssl=True))
    assert calls == [True]

    calls.clear()
    with pytest.raises(TransportError):
        provision.open_transport(Host(alias="a", host="h", transport="winrm", use_ssl=False))
    assert calls == [False, True]


def test_provision_rung1_never_downgrades_https_to_http(monkeypatch):
    calls: list[bool] = []
    monkeypatch.setattr(provision, "_try_winrm",
                        lambda h, use_ssl: (calls.append(use_ssl), None)[1])
    monkeypatch.setattr(provision, "_try_ssh", lambda h: None)
    monkeypatch.setattr(provision, "_scan", lambda host: {
        "winrm_http": False, "winrm_https": False, "ssh": False, "rdp": False,
        "smb": False, "dcom": False})
    rep = provision.provision(Host(alias="a", host="h", use_ssl=True),
                              allow_wmi_bootstrap=False, fast_transfer=False)
    assert rep.success is False
    assert calls == [True]


def test_known_hosts_persists_tofu_keys(tmp_path, monkeypatch):
    paramiko = pytest.importorskip("paramiko")
    from winrdp_mcp import transports

    monkeypatch.setenv("WINRDP_HOME", str(tmp_path))
    kh = transports._known_hosts_path()
    assert str(tmp_path) in kh

    client = paramiko.SSHClient()
    transports._load_known_hosts(client)
    key = paramiko.RSAKey.generate(1024)
    hostname = "[example.test]:2222"
    client.get_host_keys().add(hostname, key.get_name(), key)
    transports._persist_known_hosts(client)
    assert os.path.exists(kh)

    c2 = paramiko.SSHClient()
    transports._load_known_hosts(c2)
    assert hostname in dict(c2.get_host_keys().items())
    assert c2.get_host_keys().check(hostname, key) is True


def test_open_ssh_client_policy_and_no_save_on_failed_auth(monkeypatch):
    paramiko = pytest.importorskip("paramiko")
    from winrdp_mcp import transports

    saved: list = []
    monkeypatch.setattr(transports, "_persist_known_hosts", lambda c: saved.append(c))
    monkeypatch.setattr(paramiko.SSHClient, "connect", lambda self, **kw: None)

    c = transports.open_ssh_client("h", "u", "p")
    assert isinstance(c._policy, paramiko.AutoAddPolicy) and len(saved) == 1
    c2 = transports.open_ssh_client("h", "u", "p", host_key_policy="reject")
    assert isinstance(c2._policy, paramiko.RejectPolicy) and len(saved) == 1

    def boom(self, **kw):
        raise OSError("auth failed")

    monkeypatch.setattr(paramiko.SSHClient, "connect", boom)
    with pytest.raises(OSError):
        transports.open_ssh_client("h", "u", "p")
    assert len(saved) == 1  # failed auth must not pin a key


def test_winrm_sftp_fast_channel_honors_host_key_policy(monkeypatch):
    from winrdp_mcp import transports

    t = object.__new__(WinRMTransport)
    t._fchan = None
    t.host = "h"
    t._user = "u"
    t._password = "p"
    t._oplock = threading.RLock()
    t._ssh_host_key_policy = "reject"
    monkeypatch.setattr(transports, "port_open", lambda host, port, timeout=2: port == 22)
    captured: dict = {}

    class FakeSSH:
        def __init__(self, *a, **k):
            captured.update(k)

        def verify_sftp(self):
            return True

        def close(self):
            pass

    monkeypatch.setattr(transports, "SSHTransport", FakeSSH)
    ch = t._fast_channel()
    assert ch and ch[0] == "sftp" and captured.get("host_key_policy") == "reject"


def test_tunnel_honors_host_key_policy(monkeypatch):
    from winrdp_mcp import transports
    from winrdp_mcp.tools import tunnel

    captured: dict = {}

    def fake_open(host, username, password, **kw):
        captured.update(kw)
        raise RuntimeError("stop")

    monkeypatch.setattr(transports, "open_ssh_client", fake_open)
    with pytest.raises(RuntimeError):
        tunnel._Tunnel("a", "h", "u", "p", "127.0.0.1", 80, 0, host_key_policy="reject")
    assert captured.get("host_key_policy") == "reject"
    assert captured.get("look_for_keys") is False and captured.get("allow_agent") is False


# --- #12 secret upload via WinRS env (not the command line) -----------------------
class _FakeProto:
    def __init__(self):
        self.shells: list[dict] = []
        self.commands: list[str] = []
        self.operation_timeout_sec = 180
        self.read_timeout_sec = 210

    def open_shell(self, env_vars=None):
        self.shells.append(env_vars)
        return f"sh{len(self.shells)}"

    def run_command(self, shell_id, command):
        self.commands.append(command)
        return "cmd1"

    def get_command_output(self, shell_id, command_id):
        return b"", b"", 0

    def cleanup_command(self, shell_id, command_id):
        pass

    def close_shell(self, shell_id):
        pass


def _winrm_with_fake_proto():
    t = object.__new__(WinRMTransport)
    t.host = "h"
    t._oplock = threading.RLock()
    t._fchan = False
    t._session = types.SimpleNamespace(protocol=_FakeProto())
    return t


def test_base_transport_sensitive_upload_fails_closed():
    t = Transport()
    with pytest.raises(TransportError, match="secret-safe"):
        t.upload_sensitive(b"secret", r"C:\secure\x.b64")


def test_sensitive_upload_uses_env_not_command_line():
    t = _winrm_with_fake_proto()
    secret = b"Sup3rSecretPassword!"
    t.upload_sensitive(secret, r"C:\ProgramData\winrdp-mcp\secure\x.b64")
    proto = t._session.protocol
    assert len(proto.shells) == 1 and len(proto.commands) == 1
    env = proto.shells[0]
    b64 = base64.b64encode(secret).decode("ascii")
    assert env["WINRDP_UPLOAD_B64"] == b64
    assert env["WINRDP_UPLOAD_PATH"].endswith("x.b64")
    # The PowerShell command line must be static — no data/base64 embedded in -EncodedCommand.
    cmd = proto.commands[0]
    enc = cmd.split()[-1]
    decoded = base64.b64decode(enc).decode("utf-16-le")
    assert b64 not in decoded and "Sup3rSecret" not in decoded
    assert "FromBase64String($env:WINRDP_UPLOAD_B64)" in decoded
    assert "WriteAllBytes" in decoded


def test_sensitive_upload_chunks_large_data_without_cmdline_leak():
    t = _winrm_with_fake_proto()
    data = os.urandom(10000)  # base64 > 12000 -> two chunks
    t.upload_sensitive(data, r"C:\secure\big.b64")
    proto = t._session.protocol
    assert len(proto.shells) == 2
    joined = "".join(s["WINRDP_UPLOAD_B64"] for s in proto.shells)
    assert joined == base64.b64encode(data).decode("ascii")
    decoded = [base64.b64decode(c.split()[-1]).decode("utf-16-le") for c in proto.commands]
    assert "WriteAllBytes" in decoded[0] and "Append" in decoded[1]
    for d in decoded:
        assert "WINRDP_UPLOAD_B64" in d
        assert base64.b64encode(data).decode("ascii")[:32] not in d


# --- #10 deploy_ui_agent passes auth key via env, not argv -------------------------
def test_deploy_ui_agent_does_not_put_key_on_command_line(monkeypatch):
    from winrdp_mcp.tools import provisioning

    called: dict = {}

    def fake_run_in_user(transport, script, **kw):
        called["script"] = script
        called.update(kw)
        return ExecResult("", "", 0)

    monkeypatch.setattr(elevation, "run_in_user_session", fake_run_in_user)
    m = _FakeMCP()
    t = _PipTransport()
    ctx = _FakeToolCtx(t)
    ctx.transport_for = lambda host: t
    ctx.resolve = lambda host: Host(alias="a", host="h")
    # deploy_ui_agent checks python via a script containing "Get-Command"
    t.run_ps = lambda script, timeout=120, idempotent=False: ExecResult(
        "C:\\Python\\python.exe\n" if "Get-Command python" in script else "ok", "", 0)
    provisioning.register(m, ctx)
    key = "good-key-123"
    r = m.fns["deploy_ui_agent"](host="a", bind="0.0.0.0", auth_key=key)
    assert r["ok"] is True
    assert key not in called["script"] and "--auth-key" not in called["script"]
    assert called["env"] == {"WINREMOTE_AUTH_KEY": key}
