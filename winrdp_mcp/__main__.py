"""CLI entry point.

    winrdp-mcp serve                     # MCP over stdio (controller; add to Claude Code)
    winrdp-mcp serve --http --port 8765  # MCP over HTTP (remote clients)
    winrdp-mcp agent                     # run on the box itself (transport=local)
    winrdp-mcp bootstrap                  # print the paste-once enable-WinRM one-liner
    winrdp-mcp add-host ...              # register a box from the shell
    winrdp-mcp provision <alias>         # provision a registered box from the shell
"""

from __future__ import annotations

import hmac
import json
import os
import sys

import click

from . import __version__
from .provision import ENABLE_WINRM_PS, bootstrap_oneliner
from .server import build_server
from .vault import Host, Vault

_LOOPBACK_BINDS = {"127.0.0.1", "localhost", "::1"}


class _BearerTokenMiddleware:
    """Minimal ASGI bearer-token gate for HTTP MCP mode (when WINRDP_HTTP_TOKEN is set)."""

    def __init__(self, app, token: str):
        self.app = app
        self._token = token

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        from starlette.responses import JSONResponse

        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        got = headers.get("authorization", "")
        want = f"Bearer {self._token}"
        if not hmac.compare_digest(got.encode("utf-8"), want.encode("utf-8")):
            resp = JSONResponse({"error": "unauthorized"}, status_code=401,
                                headers={"WWW-Authenticate": "Bearer"})
            await resp(scope, receive, send)
            return
        await self.app(scope, receive, send)


def _http_auth_middleware(bind: str):
    """Guard HTTP mode: loopback-only unless WINRDP_HTTP_TOKEN is configured.

    A non-loopback bind without auth exposes shell/desktop control to anyone who can reach
    the port. Requiring a bearer token (or refusing) closes that default-open exposure.
    """
    token = os.environ.get("WINRDP_HTTP_TOKEN", "").strip()
    if bind not in _LOOPBACK_BINDS and not token:
        raise click.ClickException(
            f"refusing to bind the HTTP MCP server to non-loopback {bind!r} without "
            "authentication. Set WINRDP_HTTP_TOKEN=<token> and send "
            "`Authorization: Bearer <token>` from the client, or bind 127.0.0.1 and tunnel.")
    if not token:
        return None
    from starlette.middleware import Middleware

    return [Middleware(_BearerTokenMiddleware, token=token)]


def _run_http(mcp, bind: str, port: int) -> None:
    kwargs = {"transport": "http", "host": bind, "port": port}
    mw = _http_auth_middleware(bind)
    if mw:
        kwargs["middleware"] = mw
    mcp.run(**kwargs)


@click.group(context_settings={"help_option_names": ["-h", "--help"]})
@click.version_option(__version__)
def cli() -> None:
    """winrdp-mcp — zero-config MCP server for Windows RDP administration."""


@cli.command()
@click.option("--http", "use_http", is_flag=True, help="Serve over HTTP instead of stdio.")
@click.option("--host", "bind", default="127.0.0.1", help="HTTP bind host.")
@click.option("--port", default=8765, type=int, help="HTTP port.")
@click.option("--local", is_flag=True, help="Also manage this machine as host 'local'.")
@click.option("--debug", is_flag=True, help="Verbose debug logging to stderr.")
def serve(use_http: bool, bind: str, port: int, local: bool, debug: bool) -> None:
    """Run the MCP server (controller mode)."""
    mcp, ctx = build_server(local=local, debug=debug)
    try:
        if use_http:
            _run_http(mcp, bind, port)
        else:
            mcp.run()
    finally:
        ctx.close()  # tear down cached transports / SSH tunnels on shutdown


@cli.command()
@click.option("--http", "use_http", is_flag=True, help="Serve over HTTP (for remote Claude).")
@click.option("--host", "bind", default="127.0.0.1", help="HTTP bind host (default: loopback).")
@click.option("--port", default=8765, type=int, help="HTTP port.")
@click.option("--debug", is_flag=True, help="Verbose debug logging to stderr.")
def agent(use_http: bool, bind: str, port: int, debug: bool) -> None:
    """Run on the box itself: manage this machine via the local transport."""
    seed = Host(alias="local", host="localhost", transport="local")
    mcp, ctx = build_server(local=True, seed_host=seed, debug=debug)
    try:
        if use_http:
            _run_http(mcp, bind, port)
        else:
            mcp.run()
    finally:
        ctx.close()


@cli.command("audit-tokens")
@click.option("--provider", default="auto", type=click.Choice(["auto", "tiktoken", "approx"]),
              help="Tokenizer: tiktoken if installed, else deterministic ~chars/4.")
@click.option("--top", default=25, type=int, show_default=True,
              help="Show the top N heaviest tools (0 = all).")
@click.option("--profile", default=None,
              help="Measure a tool profile (full|core|admin|rdp|dynamic) instead of env default.")
@click.option("--output", type=click.Path(), default=None,
              help="Write the full JSON report here.")
@click.option("--baseline", type=click.Path(exists=True), default=None,
              help="Compare against a previous --output JSON report.")
@click.option("--threshold-percent", default=5.0, type=float, show_default=True)
@click.option("--json", "as_json", is_flag=True, help="Print the full JSON report.")
def audit_tokens_cmd(provider, top, profile, output, baseline, threshold_percent, as_json) -> None:
    """Measure advertised MCP tool definitions (tokens for names/descriptions/schemas).

    Shows which tools inflate the model's tool list before a single call is made. Save a
    baseline JSON with --output, then re-run with --baseline to see the delta after edits.
    """
    from .token_audit import compare_reports, render_compare, render_report, tool_token_report

    report = tool_token_report(profile=profile, provider=provider)
    if output:
        with open(output, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    if as_json:
        click.echo(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        click.echo(render_report(report, top=top))
    if baseline:
        with open(baseline, "r", encoding="utf-8") as f:
            base = json.load(f)
        cmp = compare_reports(base, report, threshold_percent=threshold_percent)
        click.echo("\n" + render_compare(cmp))


@cli.command("token-report")
@click.option("--file", "path", default=None, type=click.Path(),
              help="Metrics JSONL (default: WINRDP_TOOL_METRICS_FILE or data dir).")
@click.option("--top", default=30, type=int, show_default=True)
@click.option("--json", "as_json", is_flag=True)
def token_report_cmd(path, top, as_json) -> None:
    """Summarize runtime per-call token metrics (requires WINRDP_TOOL_METRICS=1)."""
    from .token_audit import metrics_path, render_metrics, summarize_metrics

    summary = summarize_metrics(path or metrics_path())
    if as_json:
        click.echo(json.dumps(summary, ensure_ascii=False, indent=2))
    else:
        click.echo(render_metrics(summary, top=top))


@cli.command()
def bootstrap() -> None:
    """Print the one-line command to enable WinRM on a box (paste into an RDP session)."""
    click.echo("# Paste this once into an elevated PowerShell / RDP session on the box:\n")
    click.echo(bootstrap_oneliner(Host(alias="_", host="_")))
    click.echo("\n# (equivalent readable script below)\n")
    click.echo(ENABLE_WINRM_PS.strip())


@cli.command("add-host")
@click.argument("alias")
@click.argument("host")
@click.option("--username", "-u", default="")
@click.option("--password", "-p", default="")
@click.option("--domain", "-d", default="")
@click.option("--transport", default="auto", type=click.Choice(["auto", "winrm", "ssh", "local"]))
@click.option("--ssl", is_flag=True)
def add_host_cmd(alias, host, username, password, domain, transport, ssl) -> None:
    """Register a box in the encrypted inventory (shared with the server)."""
    v = Vault()
    v.add(Host(alias=alias, host=host, username=username, password=password,
               domain=domain, transport=transport, use_ssl=ssl))
    click.echo(f"added '{alias}' -> {host} (active)")


@cli.command("list-hosts")
def list_hosts_cmd() -> None:
    """List registered boxes."""
    v = Vault()
    active = v.active.alias if v.active else None
    for h in v.all():
        mark = "*" if h.alias == active else " "
        click.echo(f"{mark} {h.alias:16} {h.host:24} {h.transport}")


@cli.command("provision")
@click.argument("alias", required=False)
def provision_cmd(alias) -> None:
    """Provision a registered box (or the active one) from the shell."""
    from .provision import provision as do_provision

    v = Vault()
    h = v.get(alias) if alias else v.active
    if not h:
        click.echo("no such host; add one with add-host", err=True)
        sys.exit(1)
    rep = do_provision(h)
    v.update(h)
    click.echo(json.dumps(rep.to_dict(), indent=2))


if __name__ == "__main__":
    cli()
