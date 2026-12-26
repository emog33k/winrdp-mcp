"""Multi-host inventory tools: add / list / select / remove / test / provision."""

from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Optional

from .. import health
from ..config import WINRM_HTTP_PORT
from ..diagnostics import _DEAD_IP
from ..progress import Context, Progress
from ..provision import _scan, bootstrap_oneliner
from ..transports import port_open
from ..vault import Host


def register(mcp, ctx) -> None:
    @mcp.tool
    def add_host(
        alias: str,
        host: str,
        username: str = "",
        password: str = "",
        domain: str = "",
        transport: str = "auto",
        use_ssl: bool = False,
        winrm_auth: str = "",
        winrm_port: int = 5985,
        ssh_port: int = 22,
        rdp_port: int = 3389,
        winrm_cert_validation: str = "ignore",
        ssh_host_key_policy: str = "auto",
        console_encoding: str = "",
        tags: str = "",
        make_active: bool = True,
        expected_name: str = "",
        proxy: str = "",
    ) -> dict:
        """Register a box in the encrypted inventory. transport auto|winrm|ssh|local; winrm_cert_validation ignore|validate; ssh_host_key_policy auto|reject; console_encoding e.g. cp866/cp1251 if output is mojibake; tags csv; expected_name enforces COMPUTERNAME; winrm_auth ntlm|basic|auto (or WINRDP_DEFAULT_WINRM_AUTH; auto tries NTLM then Basic fallback); proxy is optional operator-side proxy ("" = WINRDP_PROXY env/legacy env; "auto" = detect existing env or common local SOCKS5 ports such as 127.0.0.1:7897; "direct" = bypass; or an explicit URL like socks5h://127.0.0.1:7897). make_active targets it by default."""
        auth = winrm_auth or os.environ.get("WINRDP_DEFAULT_WINRM_AUTH", "") or "ntlm"
        h = Host(
            alias=alias, host=host, username=username, password=password, domain=domain,
            transport=transport, use_ssl=use_ssl, winrm_auth=auth, proxy=proxy.strip(),
            winrm_port=winrm_port, ssh_port=ssh_port, rdp_port=rdp_port,
            winrm_cert_validation=winrm_cert_validation, ssh_host_key_policy=ssh_host_key_policy,
            console_encoding=console_encoding,
            tags=[t.strip() for t in tags.split(",") if t.strip()],
            expected_name=expected_name.strip(),
        )
        same_host = [x.alias for x in ctx.vault.all()
                     if x.alias != alias and x.host == host]
        ctx.vault.add(h, make_active=make_active)
        ctx.invalidate(alias)
        out = {"added": alias, "active": ctx.vault.active.alias if ctx.vault.active else None}
        if same_host:
            out["aliases_for_same_host"] = same_host
            out["warning"] = (
                f"{host} is already registered as {', '.join(same_host)}; a command aimed at "
                "the wrong alias hits the same box. Set expected_name so test_host verifies "
                "the computer name.")
        return out

    @mcp.tool
    def list_hosts() -> dict:
        """List all registered boxes (passwords redacted) and which one is active.

        `duplicate_hosts` maps one address to every alias pointing at it — a guard against
        firing a command at the wrong name on a many-aliases-one-box inventory.
        """
        hosts = ctx.vault.all()
        by_host: dict = {}
        for h in hosts:
            by_host.setdefault(h.host, []).append(h.alias)
        return {
            "active": ctx.vault.active.alias if ctx.vault.active else None,
            "hosts": [h.redacted() for h in hosts],
            "duplicate_hosts": {k: v for k, v in by_host.items() if len(v) > 1},
        }

    @mcp.tool
    def use_host(alias: str) -> dict:
        """Make a registered box the active target for subsequent tool calls."""
        if not ctx.vault.set_active(alias):
            return {"error": f"unknown alias '{alias}'"}
        return {"active": alias}

    @mcp.tool
    def remove_host(alias: str) -> dict:
        """Remove a box from the inventory."""
        ctx.invalidate(alias)
        return {"removed": ctx.vault.remove(alias), "alias": alias}

    @mcp.tool
    def test_host(host: Optional[str] = None, expected_name: Optional[str] = None) -> dict:
        """Full health matrix (identity, principal, transfer, elevation, session, platform, advisory ports). Returns ok, failed_step, steps, capabilities; a failed probe invalidates the cached transport. expected_name enforces COMPUTERNAME."""
        h = ctx.resolve(host)
        intercepts = port_open(_DEAD_IP, WINRM_HTTP_PORT, timeout=2)
        ports = _scan(h.host)
        result: dict = {
            "alias": h.alias, "host": h.host, "ports": ports,
            "operator_network": "intercepting-proxy-or-vpn" if intercepts else "direct",
            "ports_reliable": not intercepts,
        }
        if intercepts:
            result["ports_note"] = (
                "unreliable — a connect to a guaranteed-dead IP succeeded, so the operator "
                "network accepts connects for any address; do not read ports as health")
        try:
            t = ctx.transport_for(host)
            hc = health.check_health(
                t, expected_name=(expected_name or h.expected_name or None))
            result.update({
                "transport": t.name, "ok": hc["ok"], "online": hc["ok"],
                "kind": hc.get("kind", "windows"),
                "failed_step": hc["failed_step"], "failed_steps": hc["failed_steps"],
                "steps": hc["steps"], "capabilities": hc["capabilities"],
                "computername": hc.get("hostname"),
            })
        except Exception as e:  # noqa: BLE001 — surface the probe failure, don't cache it
            result.update({
                "transport": None, "ok": False, "online": False,
                "failed_step": "transport", "failed_steps": ["transport"],
                "error": str(e),
                "steps": [{"name": "transport", "ok": False, "detail": str(e)}],
            })
        if not result.get("ok") or result.get("failed_step") == "transport":
            ctx.invalidate(h.alias)
            if result.get("kind") != "posix":  # the bootstrap one-liner is Windows-only
                result["bootstrap_oneliner"] = bootstrap_oneliner(h)
        return result

    @mcp.tool
    def diagnose_host(host: Optional[str] = None) -> dict:
        """Connectivity doctor: detects an intercepting proxy/VPN, lists WinRM auth schemes, tries direct and proxy-aware WinRM auth combinations, classifies the real error, probes SSH, and returns a verdict with concrete fixes (proxy URL, basic auth, firewall, direct routing)."""
        from ..diagnostics import diagnose
        return diagnose(ctx.resolve(host))

    @mcp.tool
    def transport_reset(host: Optional[str] = None) -> dict:
        """Drop cached transport connection(s) and rebuild on the next call, without restarting the MCP server. Omit host to reset the active host; pass host='*' to reset every host in the inventory. Useful after changing a proxy, auth, or network route."""
        if host == "*":
            aliases = [h.alias for h in ctx.vault.all()]
        else:
            aliases = [ctx.resolve(host).alias]
        for alias in aliases:
            ctx.invalidate(alias)
        return {"reset": aliases, "count": len(aliases),
                "note": "next tool call reconnects with the current host settings"}

    @mcp.tool
    def provision_host(
        host: Optional[str] = None,
        enable_ssh: bool = False,
        allow_wmi_bootstrap: bool = True,
        fast_transfer: bool = True,
        enable_basic: bool = False,
        mcp_ctx: Context | None = None,
    ) -> dict:
        """Zero-config provision: climb WinRM -> SSH -> SMB/WMI -> bootstrap, enabling WinRM, firewall and local-admin token filtering. fast_transfer=True also ensures SMB or OpenSSH SFTP. enable_basic=True for operator proxies that break NTLM. Returns a report and bootstrap_oneliner when a manual paste is needed."""
        p = Progress(mcp_ctx, 100)
        return ctx.provision(host, enable_ssh=enable_ssh, allow_wmi_bootstrap=allow_wmi_bootstrap,
                             fast_transfer=fast_transfer, enable_basic=enable_basic,
                             progress_cb=lambda pct, msg: p.report(pct, msg))

    @mcp.tool
    def run_on_hosts(
        script: str,
        aliases: str = "",
        tag: str = "",
        elevated: bool = False,
        timeout: int = 120,
        max_parallel: int = 8,
        mcp_ctx: Context | None = None,
    ) -> dict:
        """Run one PowerShell script across many boxes in parallel and collect results.

        Select targets by `aliases` (comma-separated) or `tag`; omit both to hit every
        registered box. Returns per-host {stdout, stderr, rc} keyed by alias — the payoff
        of the multi-host inventory.
        """
        targets = _select(ctx, aliases, tag)
        if not targets:
            return {"error": "no matching hosts"}

        def _run(alias: str) -> tuple[str, dict]:
            try:
                r = ctx.exec_ps(script, host=alias, elevated=elevated, timeout=timeout)
                return alias, {"stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}
            except Exception as e:  # noqa: BLE001
                return alias, {"error": str(e)}

        out: dict[str, dict] = {}
        progress = Progress(mcp_ctx, len(targets))
        with ThreadPoolExecutor(max_workers=max(1, min(max_parallel, len(targets)))) as ex:
            futs = [ex.submit(_run, a) for a in targets]
            for f in as_completed(futs):
                alias, res = f.result()
                out[alias] = res
                progress.report(len(out), f"{alias} finished ({len(out)}/{len(targets)})")
        return {"hosts": targets, "results": out}

    @mcp.tool
    def reboot_and_wait(host: Optional[str] = None, timeout: int = 300, force: bool = True,
                        mcp_ctx: Context | None = None) -> dict:
        """Reboot a box and block until it is reachable again (WinRM/SSH back up).
        Essential for automation that must continue after a restart."""
        import time

        h = ctx.resolve(host)
        p = Progress(mcp_ctx, timeout)
        flag = "/f " if force else ""
        ctx.transport_for(host).run_cmd(f"shutdown /r {flag}/t 3", timeout=30)
        ctx.invalidate(h.alias)
        p.report(0, f"reboot issued on {h.alias}; waiting for it to go down")
        time.sleep(15)  # let it start going down
        start = time.time()
        deadline = start + timeout
        port = h.winrm_port if h.transport in ("auto", "winrm") else h.ssh_port
        while time.time() < deadline:
            elapsed = time.time() - start
            if port_open(h.host, port) or port_open(h.host, h.ssh_port) or port_open(h.host, WINRM_HTTP_PORT):
                p.report(min(elapsed, timeout), f"{h.alias} port is back — verifying remoting")
                try:
                    r = ctx.transport_for(host).run_ps("$env:COMPUTERNAME", timeout=20)
                    if r.ok:
                        p.report(timeout, f"{h.alias} back online")
                        return {"online": True, "computername": r.stdout.strip(),
                                "waited_s": round(timeout - (deadline - time.time()), 1)}
                except Exception:
                    ctx.invalidate(h.alias)
            else:
                p.report(min(elapsed, timeout), f"waiting for {h.alias} to come back — {int(elapsed)}s/{timeout}s")
            time.sleep(5)
        return {"online": False, "message": f"box did not come back within {timeout}s"}


def _select(ctx, aliases: str, tag: str) -> list:
    names = [a.strip() for a in aliases.split(",") if a.strip()]
    if names:
        # Dedup (preserving order): a duplicate alias would fan out two concurrent calls onto
        # the SAME cached transport — needless work, and it leans on the per-host lock.
        out, seen = [], set()
        for a in names:
            if a not in seen and ctx.vault.get(a):
                seen.add(a)
                out.append(a)
        return out
    if tag:
        return [h.alias for h in ctx.vault.all() if tag in (h.tags or [])]
    return [h.alias for h in ctx.vault.all()]
