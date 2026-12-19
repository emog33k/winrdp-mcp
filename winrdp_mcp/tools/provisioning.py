"""Provisioning-adjacent tools: on-demand tooling, UAC policy, elevation, agent deploy."""

from __future__ import annotations

import os
import subprocess
from typing import Optional

from .. import elevation, tooling
from ..models import ExecResult
from ..progress import Context, Progress
from ..provision import ENABLE_SSH_PS, bootstrap_oneliner, enable_winrm_script
from . import _validate as V


def register(mcp, ctx) -> None:
    # ------------------------------------------------------------------ tooling
    @mcp.tool
    def stage_tool(source: str, name: Optional[str] = None, host: Optional[str] = None) -> dict:
        """Pull a helper tool onto a box on demand: preset (psexec, handle, procdump, autoruns, tcpview, pslist, accesschk, sigcheck), http(s) URL downloaded on the box, or local file uploaded. Lands in C:/ProgramData/winrdp-mcp/tools."""
        return tooling.stage_tool(ctx.transport_for(host), source, name)

    @mcp.tool
    def stage_script(content: str, name: str, host: Optional[str] = None) -> dict:
        """Write a script (PowerShell/batch/py/text) into the box's tool cache and return
        its remote path, ready to run with run_powershell/run_cmd."""
        return tooling.stage_script(ctx.transport_for(host), content, name)

    @mcp.tool
    def list_staged_tools(host: Optional[str] = None) -> list:
        """List tools/scripts staged on a box."""
        return tooling.list_staged(ctx.transport_for(host))

    @mcp.tool
    def cleanup_staged(name: Optional[str] = None, host: Optional[str] = None,
                       dry_run: bool = False) -> dict:
        """Remove a staged tool by name, or wipe the whole tool cache if name is omitted.

        Returns the manifest it covered (target, count, bytes, files). dry_run=True reports
        what would be removed without deleting anything."""
        return tooling.cleanup(ctx.transport_for(host), name, dry_run=dry_run)

    # ------------------------------------------------------------------ elevation / UAC
    @mcp.tool
    def run_elevated(script: str, host: Optional[str] = None, run_as: str = "SYSTEM",
                     timeout: int = 300, kill_on_timeout: bool = False) -> ExecResult:
        """Run PowerShell with a full token via a one-shot Scheduled Task. run_as SYSTEM (default) needs no password. Always uses a Scheduled Task (unlike run_powershell(elevated=True), which runs directly if the session already has a full token). On timeout the task remains for task_status/task_stop unless kill_on_timeout=True."""
        t = ctx.transport_for(host)
        r = elevation.run_elevated(t, script, run_as=run_as, timeout=timeout,
                                   kill_on_timeout=kill_on_timeout)
        return {"stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}

    @mcp.tool
    def uac_get(host: Optional[str] = None) -> dict:
        """Read the box's UAC policy (EnableLUA, admin prompt behaviour, token filter)."""
        return ctx.exec_json(elevation.get_uac_policy_script(), host=host)

    @mcp.tool
    def uac_set(host: Optional[str] = None, enable_lua: Optional[bool] = None,
                disable_admin_prompt: bool = False, disable_token_filter: bool = False) -> dict:
        """Adjust UAC policy. disable_token_filter=True lets non-builtin local admins get a
        full token over the network (LocalAccountTokenFilterPolicy=1). EnableLUA changes
        need a reboot."""
        script = elevation.set_uac_script(
            enable_lua=enable_lua,
            admin_approval_off=disable_admin_prompt,
            token_filter_off=disable_token_filter,
        )
        return ctx.exec_json(script, host=host, elevated=True)

    @mcp.tool
    def enable_winrm(host: Optional[str] = None, basic: bool = False) -> dict:
        """Re-run the WinRM enablement script through the current transport. basic=True also enables Basic auth + AllowUnencrypted for proxies that break NTLM; register with winrm_auth='basic'. Security: scope WinRM at the firewall to the operator IP."""
        r = ctx.exec_ps(enable_winrm_script(basic), host=host, timeout=180)
        return {"ok": "WINRDP_WINRM_ENABLED" in r.stdout,
                "basic_enabled": (basic and "WINRDP_BASIC_ENABLED" in r.stdout),
                "stdout": r.stdout, "stderr": r.stderr}

    @mcp.tool
    def enable_ssh(host: Optional[str] = None, mcp_ctx: Context | None = None) -> dict:
        """Install and start Windows OpenSSH server, open the firewall, and set PowerShell as the default SSH shell. On failure returns diagnostics (access/token filtering, Windows Update/WSUS source, sshd problems) and next steps. Needs an Administrator account or provision_host()."""
        prog = Progress(mcp_ctx, 100)
        prog.report(10, "installing & starting OpenSSH server (download + feature install)")
        r = ctx.exec_ps(ENABLE_SSH_PS, host=host, elevated=True, timeout=300)
        prog.report(100, "OpenSSH step finished")
        ok = "WINRDP_SSH_ENABLED" in r.stdout
        out = {"ok": ok, "stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}
        if not ok:
            low = ((r.stderr or "") + "\n" + (r.stdout or "")).lower()
            diags: list[str] = []
            steps: list[str] = []
            if ("access is denied" in low or "0x80070005" in low
                    or "access denied" in low):
                diags.append("Access is denied during OpenSSH install/service setup")
                steps.append("Verify the registered account is a local Administrator "
                             "(the Scheduled Task runs as SYSTEM, but a non-admin account "
                             "cannot register it). Check with test_host() / list_users().")
                steps.append("If this is a non-builtin local admin box, ensure "
                             "LocalAccountTokenFilterPolicy=1 (provision_host() / "
                             "enable_winrm() hardens this) and re-run enable_ssh().")
            if ("0x800f0954" in low or "0x800f0906" in low or "0x8024" in low
                    or "wsus" in low or "windows update" in low or "source files" in low
                    or "cannot find" in low):
                diags.append("Add-WindowsCapability could not reach Windows Update/WSUS "
                             "for OpenSSH.Server")
                steps.append("Allow the box to reach Windows Update (or configure a "
                             "feature-on-demand source), or install OpenSSH from the "
                             "optional-capability/MSI offline, then run provision_host() "
                             "again. SMB/TCP 445 or WinRM chunked transfer still works.")
            if "sshd" in low and ("cannot find" in low or "not found" in low or "failed" in low):
                diags.append("OpenSSH server service is missing or failed to start")
                steps.append("Check 'Get-WindowsCapability -Online -Name OpenSSH.Server*' "
                             "and 'Get-Service sshd' on the box via run_powershell().")
            if not diags:
                diags.append("OpenSSH enable script exited without WINRDP_SSH_ENABLED")
            steps.append("Run diagnose_host() and test_host() for the full transport/"
                         "session matrix; the stderr/stdout above shows the exact cmdlet error.")
            out["diagnostics"] = diags
            out["hint"] = steps[0]
            out["next_steps"] = steps
        return out

    @mcp.tool
    def rdp_bootstrap(host: Optional[str] = None, open_rdp: bool = True,
                      enable_basic: bool = False) -> dict:
        """Last-resort bootstrap when only RDP 3389 is reachable: copies the enable-WinRM command to the operator clipboard and (if open_rdp) launches mstsc with saved credentials. Paste it once in an elevated box terminal, then re-run provision_host(). enable_basic=True also enables WinRM Basic auth for proxies that break NTLM."""
        h = ctx.resolve(host)
        line = bootstrap_oneliner(h, basic=enable_basic)
        copied = False
        if os.name == "nt":
            try:
                subprocess.run("clip", input=line.encode("utf-16-le"), check=True,
                               capture_output=True)
                copied = True
            except Exception:  # noqa: BLE001 — clipboard is a convenience, not required
                copied = False
        launched = False
        if open_rdp and os.name == "nt":
            user = f"{h.domain}\\{h.username}" if h.domain else h.username
            if h.password:
                subprocess.run(["cmdkey", f"/generic:TERMSRV/{h.host}", f"/user:{user}",
                                f"/pass:{h.password}"], capture_output=True)
            try:
                subprocess.Popen(["mstsc", f"/v:{h.host}:{h.rdp_port}"])
                launched = True
            except Exception:  # noqa: BLE001
                launched = False
        return {
            "clipboard_copied": copied,
            "rdp_launched": launched,
            "oneliner": line,
            "steps": [
                "In the RDP session: Start (right-click) -> Terminal/PowerShell (Admin).",
                "Paste (Ctrl+V) and press Enter; wait for 'WINRDP_WINRM_ENABLED'.",
                "Back here: run provision_host() again.",
            ],
            "note": ("Command is on your clipboard; mstsc is connecting." if copied and launched
                     else "Copy the 'oneliner' and paste it into an elevated PowerShell on the box."),
        }

    # ------------------------------------------------------------------ interactive UI agent
    @mcp.tool
    def deploy_ui_agent(host: Optional[str] = None, port: int = 8765,
                        auth_key: Optional[str] = None, bind: str = "127.0.0.1",
                        mcp_ctx: Context | None = None) -> dict:
        """Deploy the interactive-desktop UI agent (winremote-mcp) and start its HTTP MCP endpoint. Defaults to 127.0.0.1; reach it with port_forward(remote_port=port). Binding 0.0.0.0 requires auth_key (otherwise unauthenticated desktop control). Requires Python + pip on the box."""
        if auth_key:
            V.token(auth_key, "auth_key")
        loopback = bind in ("127.0.0.1", "localhost", "::1")
        if not loopback:
            V.host(bind, "bind")
            if not auth_key:
                return {
                    "ok": False,
                    "error": (f"refusing to bind the UI agent to {bind} without an auth_key — that "
                              "would expose an UNAUTHENTICATED remote desktop-control endpoint on "
                              "the box. Pass auth_key=..., or keep bind='127.0.0.1' and reach it via "
                              "port_forward(remote_port=%d)." % int(port)),
                }
        t = ctx.transport_for(host)
        # Verify python
        chk = t.run_ps("(Get-Command python -ErrorAction SilentlyContinue).Source", timeout=30)
        if not chk.stdout.strip():
            return {
                "ok": False,
                "error": "python not found on box; install Python first or use PowerShell tools",
            }
        prog = Progress(mcp_ctx, 100)
        prog.report(15, "installing the UI agent (pip install winremote-mcp)")
        install = t.run_ps("python -m pip install --upgrade winremote-mcp", timeout=600)
        prog.report(80, "starting the UI agent in the desktop session")
        # launch in the interactive session so it can see the desktop.
        # The auth key is NOT put on the process command line: winremote-mcp reads
        # WINREMOTE_AUTH_KEY from the environment, and run_in_user_session passes it through
        # a short-lived user-private env file loaded by the wrapper (never argv/script body).
        launch = (
            f"Start-Process -WindowStyle Hidden powershell -ArgumentList "
            f"'-NoProfile','-Command','winremote-mcp serve --http --host {bind} --port {int(port)}'"
        )
        env = {"WINREMOTE_AUTH_KEY": auth_key} if auth_key else None
        r = elevation.run_in_user_session(t, launch, timeout=60, env=env)
        prog.report(100, "UI agent deployed")
        h = ctx.resolve(host)
        if loopback:
            endpoint = f"http://127.0.0.1:{int(port)}/mcp"
            note = ("Agent bound to loopback on the box. Reach it with "
                    f"port_forward(remote_port={int(port)}), then add the local URL as an HTTP MCP "
                    "server in Claude.")
        else:
            endpoint = f"http://{h.host}:{int(port)}/mcp"
            note = "Add this URL as an HTTP MCP server in Claude (auth_key required to connect)."
        return {
            "ok": True,
            "install_log_tail": install.stdout[-500:],
            "endpoint": endpoint,
            "bind": bind,
            "authenticated": bool(auth_key),
            "note": note,
            "launch_stderr": r.stderr,
        }
