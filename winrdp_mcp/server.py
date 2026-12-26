"""FastMCP server assembly, tool safety annotations, and tool allowlisting."""

from __future__ import annotations

import inspect
import json
import os
import threading
import time
from typing import Any, Optional

from fastmcp import FastMCP

from . import __version__, config, log, progress, prompts, resources, toolsets
from .context import Context
from .tools import register_all
from .vault import Host

try:
    from mcp.types import ToolAnnotations
except Exception:  # pragma: no cover
    ToolAnnotations = None

_log = log.get("server")

INSTRUCTIONS = """\
winrdp-mcp — provision and fully administer Windows RDP boxes (Win10/11/Server).

Typical flow:
  1. add_host(alias, host, username, password)      register a box (creds encrypted at rest)
  2. provision_host()                               make it manageable with zero manual setup
  3. system_info() / run_powershell(...) / ...      administer it

`host` is optional on every tool: omit it to target the active host (set with use_host),
or pass an alias to hit a specific box. Manage several boxes from one server.

Power features:
  * run_powershell(elevated=True)   full-token execution (real UAC bypass via Scheduled Task)
  * run_powershell(as_user=True)    run inside the interactive RDP desktop session
  * run_python(code, pip=...)       run a script on the box; runtime auto-installed
  * run_on_hosts(script, tag=...)   fan a command across the fleet in parallel
  * scenarios (dynamic: enable_toolset("scenarios")): scenario_save(name, script=... or calls=[...]) / scenario_run(name, host=... or all_hosts=True)
  * operation_status()            inspect ongoing calls and time since last progress
  * stage_tool("psexec" | URL | local-file)   pull helpers onto a box on demand
  * rdp_enable / rdp_sessions / rdp_open       first-class RDP control + connect
  * screenshot()                    capture the live RDP desktop
  * send_keys / mouse_click / ui_invoke / gui_script   drive the interactive desktop GUI

If you see list_toolsets/enable_toolset (the 'dynamic' profile), only core tools are loaded
up front: call enable_toolset('rdp'|'gui'|'network'|...) to pull in a group when a task
needs it. For a rare one-off, prefer run_powershell over enabling a whole group.
"""

# Read-only tools: never mutate box state. Safe to auto-run.
READONLY = {
    "list_hosts", "test_host", "system_info", "performance", "event_log", "screenshot",
    "file_list", "file_read", "file_search", "file_hash", "get_acl",
    "list_services", "service_info", "list_processes", "process_details", "list_tasks",
    "list_users", "firewall_rules",
    "reg_read", "uac_get", "list_staged_tools", "rdp_status", "rdp_sessions",
    "net_info", "ping", "port_check", "net_connections", "port_proxy_list",
    "cim_query", "hotfixes", "defender_status", "defender_exclusions", "defender_quarantine",
    "env_get", "list_startup",
    "list_installed_software", "list_windows", "ui_find",
    "wait_for_port", "wait_for_service", "wait_for_process", "wait_for_file",
    "wait_for_window", "tail_file", "ocr_screen", "record_screen", "port_forward_list",
    "health_report", "whoami_priv", "failed_logons", "list_open_ports",
    "list_toolsets", "diagnose_host", "task_status", "defender_events",
    "defender_snapshot", "defender_wait_events",
    "baseline_diff", "baseline_list", "cleanup_preview", "session_list",
    "audit_log_tail", "operation_status", "scenario_list", "scenario_show",
}

# Destructive tools: delete data, kill processes, cut access, or reboot. Clients should
# gate these behind confirmation.
DESTRUCTIVE = {
    "remove_host", "file_delete", "reboot", "power_action", "reboot_and_wait",
    "kill_process", "user_delete", "service_delete", "reg_delete", "firewall_delete",
    "rdp_disable", "clear_event_log", "uninstall_software", "defender_realtime",
    "task_delete", "cleanup_staged", "rdp_logoff_session", "port_proxy_delete",
    "install_rdp_wrapper", "uac_set", "rdp_connect_to_console", "rdp_set_port",
    "unpersist_service", "task_stop", "defender_exclusion_remove",
    "defender_quarantine_restore", "defender_history_clear",
    "baseline_restore", "defender_exclusions_set", "cleanup_apply", "run_experiment",
    "session_close", "defender_scan_file", "scenario_run", "scenario_delete",
}

# Idempotent writers: converge the box to a desired state, so re-running with the same
# args has no further effect. Lets a client safely retry on a dropped connection.
# (idempotentHint is only meaningful for tools that write, i.e. not in READONLY.)
IDEMPOTENT = {
    "rdp_enable", "rdp_disable", "enable_ssh", "enable_winrm", "set_dns", "env_set",
    "reg_write", "reg_delete", "apply_baseline", "use_host", "uac_set", "rdp_set_port",
    "rdp_allow_multiple_sessions", "grant_acl", "take_own", "make_dir",
    "defender_exclusion_add", "defender_realtime", "file_delete", "remove_host",
    "enable_toolset", "disable_toolset", "defender_exclusion_remove",
    "defender_exclusions_set", "baseline_restore", "transport_reset", "cleanup_apply",
}

# Tools whose reach stays inside the target box (no internet/third-party endpoints) are a
# closed world; everything else (package managers, URL downloads, web-staged tools, raw
# shell) can reach out, so it stays open-world.
CLOSED_WORLD = {
    "list_hosts", "test_host", "system_info", "performance", "event_log", "file_list",
    "file_read", "file_search", "file_hash", "get_acl", "list_services",
    "service_info", "list_processes", "process_details", "list_tasks", "list_users",
    "firewall_rules", "reg_read",
    "uac_get", "rdp_status", "rdp_sessions", "net_info", "net_connections",
    "port_proxy_list", "cim_query", "hotfixes", "defender_status",
    "defender_exclusions", "defender_quarantine", "env_get",
    "list_startup", "list_installed_software", "list_windows", "ui_find",
    "health_report", "whoami_priv", "failed_logons", "list_open_ports",
    "list_staged_tools", "list_windows", "task_status", "defender_events",
    "defender_snapshot", "defender_wait_events",
    "defender_exclusion_add", "defender_exclusions_set", "baseline_save",
    "baseline_diff", "baseline_list", "baseline_restore", "monitor_process",
    "transport_reset", "cleanup_preview", "cleanup_apply", "session_list",
    "session_close", "audit_log_tail",
}

# Acronyms that should stay upper-cased in the human-readable display title.
_ACRONYMS = {
    "rdp": "RDP", "acl": "ACL", "uac": "UAC", "dns": "DNS", "ssh": "SSH",
    "winrm": "WinRM", "os": "OS", "cpu": "CPU", "ui": "UI", "ocr": "OCR",
    "cim": "CIM", "id": "ID", "ip": "IP", "url": "URL", "smb": "SMB",
}


def _title_for(name: str) -> str:
    """A human-friendly display name, e.g. run_powershell -> 'Run Powershell'."""
    return " ".join(_ACRONYMS.get(w, w.capitalize()) for w in name.split("_"))


def _annotations_for(name: str):
    if ToolAnnotations is None:
        return None
    # Human titles are optional in MCP and duplicate the tool name; omitting them by
    # default saves ~6 tokens per tool on large tool lists. WINRDP_TOOL_TITLES=1 adds them.
    title = _title_for(name) if config.env_bool("WINRDP_TOOL_TITLES", False) else None
    open_world = name not in CLOSED_WORLD
    if name in READONLY:
        return ToolAnnotations(title=title, readOnlyHint=True, destructiveHint=False,
                               openWorldHint=open_world)
    idempotent = name in IDEMPOTENT
    if name in DESTRUCTIVE:
        return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=True,
                               idempotentHint=idempotent, openWorldHint=open_world)
    # mutating but not destructive (create/set/start ...)
    return ToolAnnotations(title=title, readOnlyHint=False, destructiveHint=False,
                           idempotentHint=idempotent, openWorldHint=open_world)


def _csv_env(key: str) -> set[str]:
    raw = os.environ.get(key, "")
    return {p.strip() for p in raw.split(",") if p.strip()}


_audit_lock = threading.Lock()


def _audit_write(tool: str, host, ok: bool, ms: float, error: str | None,
                 args=None, summary: dict | None = None) -> None:
    """Append one redacted JSONL record per tool call (delegates to winrdp_mcp.audit)."""
    from . import audit
    audit.record(tool, host, ok, ms, error, args=args, summary=summary)


def _install_audit_middleware(mcp: FastMCP) -> None:
    """Per-call audit log (JSONL under the data dir). WINRDP_AUDIT_LOG=0 disables it."""
    from . import audit
    if not audit.enabled():
        return
    try:
        from fastmcp.server.middleware import Middleware
    except Exception:  # pragma: no cover — older FastMCP without middleware
        _log.warning("audit log unavailable: this FastMCP lacks middleware")
        return

    class Audit(Middleware):
        async def on_call_tool(self, context, call_next):
            name = getattr(context.message, "name", "")
            args = getattr(context.message, "arguments", None) or {}
            host = args.get("host") if isinstance(args, dict) else None
            started = time.time()
            ok, err, result = True, None, None
            try:
                result = await call_next(context)
                return result
            except Exception as e:
                ok, err = False, f"{type(e).__name__}: {e}"
                raise
            finally:
                try:
                    summary = audit.summarize_result(result)
                except Exception:  # noqa: BLE001
                    summary = {}
                _audit_write(name, host, ok, (time.time() - started) * 1000, err,
                             args=args, summary=summary)

    mcp.add_middleware(Audit())
    _log.info("per-call audit log enabled (%s)", config.data_dir() / "audit.log")


def _result_text(result) -> str:
    if result is None:
        return ""
    if isinstance(result, str):
        return result
    for meth in ("model_dump_json", "to_json"):
        fn = getattr(result, meth, None)
        if callable(fn):
            try:
                return fn()
            except Exception:  # noqa: BLE001
                pass
    content = getattr(result, "content", None)
    if content is not None:
        try:
            parts = [getattr(c, "text", str(c)) for c in content]
            return json.dumps(parts, ensure_ascii=False, default=str)
        except Exception:  # noqa: BLE001
            pass
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except Exception:  # noqa: BLE001
        return str(result)


def _install_metrics_middleware(mcp: FastMCP) -> None:
    """Opt-in per-call token/size metrics (WINRDP_TOOL_METRICS=1).

    Records result character/token estimates and durations to tool_metrics.jsonl; never
    stores raw arguments/results (only sizes + an args hash). Summarize with
    ``winrdp-mcp token-report``.
    """
    from . import token_audit

    if not token_audit.metrics_enabled():
        return
    try:
        from fastmcp.server.middleware import Middleware
    except Exception:  # pragma: no cover
        _log.warning("token metrics unavailable: this FastMCP lacks middleware")
        return

    class Metrics(Middleware):
        async def on_call_tool(self, context, call_next):
            name = getattr(context.message, "name", "")
            args = getattr(context.message, "arguments", None) or {}
            started = time.time()
            ok, err, result = True, None, None
            try:
                result = await call_next(context)
                return result
            except Exception as e:
                ok, err = False, f"{type(e).__name__}: {e}"
                raise
            finally:
                token_audit.record_call_metric(
                    name, args, ok, (time.time() - started) * 1000, _result_text(result), err)

    mcp.add_middleware(Metrics())
    _log.info("token metrics enabled (%s)", token_audit.metrics_path())


def _install_compact_middleware(mcp: FastMCP) -> None:
    """Automatic token/output compaction for oversized text tool results.

    Any text result larger than WINRDP_RESPONSE_MAX_CHARS (default 60,000; 0 disables) is
    replaced by a compact JSON envelope with a preview and full_output_path (full text
    spilled to the private local outputs dir). Normal-sized responses are untouched, so
    default schemas do not change; native image blocks are left intact.
    """
    from . import compact

    if compact.response_limit() <= 0:
        return
    try:
        from fastmcp.server.middleware import Middleware
        from fastmcp.tools import ToolResult
        from mcp.types import TextContent
    except Exception:  # pragma: no cover
        _log.warning("compact-output middleware unavailable: this FastMCP lacks middleware")
        return

    class CompactOutput(Middleware):
        async def on_call_tool(self, context, call_next):
            result = await call_next(context)
            limit = compact.response_limit()
            if limit <= 0:
                return result
            content = getattr(result, "content", None)
            if not content:
                return result
            text_parts: list[str] = []
            for item in content:
                if getattr(item, "type", None) == "text" or hasattr(item, "text"):
                    text_parts.append(str(getattr(item, "text", "")))
                else:
                    # Preserve mixed/image content untouched; binary blocks are already
                    # explicit results (e.g. screenshot image blocks).
                    return result
            if not text_parts:
                return result
            combined = "\n".join(text_parts)
            if len(combined) <= limit:
                return result
            tool_name = getattr(context.message, "name", "")
            new_text, meta = compact.compact_payload(tool_name, combined, limit)
            # Preserve the original structured-content shape: FastMCP wraps list-returning
            # tools as {"result": [...]} per their output schema, so putting the envelope
            # dict there directly would violate that schema.
            orig_struct = getattr(result, "structured_content", None)
            if (isinstance(orig_struct, dict) and set(orig_struct.keys()) == {"result"}
                    and isinstance(orig_struct.get("result"), list)):
                new_structured = {"result": [meta]}
            else:
                new_structured = meta
            try:
                compacted = ToolResult(
                    content=[TextContent(type="text", text=new_text)],
                    structured_content=new_structured,
                    is_error=bool(getattr(result, "is_error", False)),
                )
                return compacted
            except Exception as e:  # noqa: BLE001 — never fail a tool call over compaction
                _log.debug("compact middleware failed to rebuild result: %s", e)
                return result

    mcp.add_middleware(CompactOutput())
    _log.info("automatic output compaction enabled (limit=%d chars)", compact.response_limit())


def _install_confirm_middleware(mcp: FastMCP, destructive: set[str]) -> None:
    """Opt-in server-side confirmation for destructive tools (MCP 2026 elicitation).

    Enabled with WINRDP_CONFIRM_DESTRUCTIVE=1. Before a destructive tool runs, the server
    asks the operator to confirm via elicitation. If the client doesn't support elicitation,
    the call proceeds (the destructiveHint annotation still lets the client gate it). This is
    belt-and-suspenders on top of client-side gating, for clients that don't gate themselves.
    """
    try:
        from fastmcp.exceptions import ToolError
        from fastmcp.server.elicitation import AcceptedElicitation
        from fastmcp.server.middleware import Middleware
    except Exception:  # pragma: no cover — older FastMCP without middleware
        _log.warning("WINRDP_CONFIRM_DESTRUCTIVE set but this FastMCP lacks elicitation middleware")
        return

    class ConfirmDestructive(Middleware):
        async def on_call_tool(self, context, call_next):
            name = getattr(context.message, "name", "")
            fctx = context.fastmcp_context
            if name in destructive and fctx is not None:
                args = getattr(context.message, "arguments", None) or {}
                target = args.get("host") or "the active host"
                if name == "scenario_run":
                    if args.get("dry_run") is True:
                        return await call_next(context)
                    target = ("all hosts" if args.get("all_hosts") else
                              args.get("aliases") or args.get("tag") or target)
                    target = f"{target} (scenario {args.get('name')})"
                try:
                    # response_type=bool: a yes/no confirmation. (FastMCP 4 requires an
                    # explicit response_type; 3.x accepts bool too, so this works on both.)
                    result = await fctx.elicit(
                        f"Confirm destructive operation '{name}' on {target}? "
                        "This can delete data, cut access, or reboot the box.",
                        response_type=bool,
                    )
                except Exception:  # noqa: BLE001 — client can't elicit; defer to client gating
                    result = None
                # Proceed only on an explicit accept with True; decline/cancel/False -> block.
                if result is not None:
                    confirmed = (isinstance(result, AcceptedElicitation)
                                 and getattr(result, "data", None) is True)
                    if not confirmed:
                        raise ToolError(f"'{name}' cancelled by operator (confirmation declined).")
            return await call_next(context)

    mcp.add_middleware(ConfirmDestructive())
    _log.info("destructive-tool confirmation enabled (%d tools)", len(destructive))


def _install_tool_wrapper(mcp: FastMCP) -> dict:
    """Wrap ``mcp.tool`` so every tool gets safety annotations and honours the allowlist.

    WINRDP_ENABLED_TOOLS (csv) — if set, ONLY these tools are registered.
    WINRDP_DISABLED_TOOLS (csv) — these tools are skipped.
    """
    enabled = _csv_env("WINRDP_ENABLED_TOOLS")
    disabled = _csv_env("WINRDP_DISABLED_TOOLS")
    original = mcp.tool
    registry: dict[str, Any] = {}
    try:
        mcp._winrdp_tool_registry = registry  # used by the `batch` meta-tool
    except Exception:  # noqa: BLE001
        pass

    def wrapper(fn=None, **kwargs):
        def apply(f):
            name = kwargs.get("name") or getattr(f, "__name__", "")
            if (enabled and name not in enabled) or (name in disabled):
                _log.debug("tool %s skipped by allowlist", name)
                return f  # not registered, but callable stays usable
            if "annotations" not in kwargs:
                ann = _annotations_for(name)
                if ann is not None:
                    kwargs["annotations"] = ann
            result = original(f, **kwargs)
            registry[name] = f
            return result

        if fn is not None and callable(fn):
            return apply(fn)
        return apply  # used as @mcp.tool(...)

    mcp.tool = wrapper  # type: ignore[assignment]
    return registry


def _jsonable(value: Any) -> Any:
    """Convert a tool return value into something JSON-serializable for the batch result."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, dict):
        return {str(k): _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_jsonable(v) for v in value]
    data = getattr(value, "data", None)
    fmt = getattr(value, "format", None)
    if isinstance(data, (bytes, bytearray)):
        import base64
        return {"type": type(value).__name__, "format": fmt,
                "base64": base64.b64encode(bytes(data)).decode("ascii")}
    if hasattr(value, "model_dump"):
        try:
            return _jsonable(value.model_dump())
        except Exception:  # noqa: BLE001
            pass
    return {"type": type(value).__name__, "repr": repr(value)[:1000]}


def _register_batch_tool(mcp: FastMCP, registry: Optional[dict] = None) -> None:
    """Register a meta-tool that runs several winrdp-mcp tool calls in one MCP request.

    Useful for clients/scripts that otherwise spawn a fresh MCP client process per call:
    one `batch(calls=[{tool, args}, ...])` round-trip executes them sequentially in-process.
    """
    if registry is None:
        registry = getattr(mcp, "_winrdp_tool_registry", {})

    @mcp.tool
    async def batch(calls: list[dict], continue_on_error: bool = True,
                    host: Optional[str] = None, max_calls: int = 100) -> dict:
        """Run multiple winrdp-mcp tool calls sequentially in one MCP request.

        `calls` is a list of {"tool": "<name>", "args": {...}} objects (aliases: "name"
        for tool, "arguments" for args). `host` (optional) fills in `args.host` for any
        inner tool that accepts a host and did not specify one. Results are returned as
        {"results": [{"index", "tool", "ok", "result"|"error"}], "count", "errors"}.
        `continue_on_error=False` stops at the first exception (or result with ok=false);
        `max_calls` caps the list (default 100) to keep one request bounded. The meta-tool
        itself cannot be nested. Destructive tools are rejected inside batch — call them
        directly so the client-side destructiveHint gate and the server's confirmation
        middleware apply.
        """
        if not isinstance(calls, list) or not calls:
            return {"error": "calls must be a non-empty list of {tool, args} objects",
                    "results": [], "count": 0, "errors": 0}
        if not (1 <= int(max_calls) <= 500):
            return {"error": "max_calls must be between 1 and 500"}
        if len(calls) > int(max_calls):
            return {"error": f"too many calls ({len(calls)} > max_calls={int(max_calls)})"}
        results: list[dict] = []
        errors = 0
        for idx, item in enumerate(calls):
            if not isinstance(item, dict):
                results.append({"index": idx, "tool": None, "ok": False,
                                "error": "each call must be an object {tool, args}"})
                errors += 1
                if not continue_on_error:
                    break
                continue
            name = item.get("tool") or item.get("name")
            args = item.get("args", item.get("arguments", {}))
            if not isinstance(args, dict):
                results.append({"index": idx, "tool": name, "ok": False,
                                "error": "args must be an object"})
                errors += 1
                if not continue_on_error:
                    break
                continue
            if name == "batch" or not name or name not in registry:
                results.append({"index": idx, "tool": name, "ok": False,
                                "error": f"unknown tool {name!r}"})
                errors += 1
                if not continue_on_error:
                    break
                continue
            if name in DESTRUCTIVE:
                results.append({
                    "index": idx, "tool": name, "ok": False,
                    "error": (f"destructive tool {name!r} cannot run inside batch; "
                              "call it directly so confirmation applies"),
                })
                errors += 1
                if not continue_on_error:
                    break
                continue
            fn = registry[name]
            call_args = dict(args)
            if host is not None and "host" not in call_args:
                try:
                    if "host" in inspect.signature(fn).parameters:
                        call_args["host"] = host
                except (TypeError, ValueError):
                    pass
            try:
                await progress.milestone(None, idx, len(calls), f"step {idx + 1}/{len(calls)} {name}")
                if inspect.iscoroutinefunction(fn):
                    out = fn(**call_args)
                else:
                    import asyncio
                    out = await asyncio.to_thread(fn, **call_args)
                if inspect.isawaitable(out):
                    out = await out
                out = _jsonable(out)
                ok = not (isinstance(out, dict) and (
                    ("error" in out and len(out) == 1) or out.get("ok") is False))
                results.append({"index": idx, "tool": name, "ok": ok, "result": out})
                if not ok:
                    errors += 1
                    if not continue_on_error:
                        break
            except Exception as e:  # noqa: BLE001 — batch reports per-call failures
                errors += 1
                results.append({"index": idx, "tool": name, "ok": False,
                                "error": f"{type(e).__name__}: {e}"})
                if not continue_on_error:
                    break
        return {"results": results, "count": len(results), "errors": errors}

def build_server(*, local: bool = False, seed_host: Host | None = None,
                 debug: bool = False) -> tuple[FastMCP, Context]:
    log.setup(debug=debug)
    ctx = Context(default_local=local)
    if seed_host is not None:
        ctx.vault.add(seed_host, make_active=True)

    mcp = FastMCP("winrdp-mcp", instructions=INSTRUCTIONS)
    tool_registry = _install_tool_wrapper(mcp)
    progress.install(mcp)
    _install_audit_middleware(mcp)
    _install_metrics_middleware(mcp)
    _install_compact_middleware(mcp)
    if os.environ.get("WINRDP_CONFIRM_DESTRUCTIVE", "").strip() in ("1", "true", "yes", "on"):
        _install_confirm_middleware(mcp, DESTRUCTIVE)

    @mcp.custom_route("/health", methods=["GET"])
    async def health(_request):  # pragma: no cover
        from starlette.responses import JSONResponse

        return JSONResponse({"status": "ok", "version": __version__, "hosts": len(ctx.vault.all())})

    profile = os.environ.get("WINRDP_PROFILE", "full").strip() or "full"
    if profile == "dynamic":
        # Lean start: core tools + list/enable/disable_toolset meta-tools. The model grows
        # its own tool list on demand (2026 dynamic-discovery guidance for tool bloat).
        toolsets.register(mcp, ctx)
    else:
        register_all(mcp, ctx, profile=profile)
    _register_batch_tool(mcp, tool_registry)
    prompts.register(mcp, ctx)
    resources.register(mcp, ctx)
    _log.info("winrdp-mcp %s ready (profile=%s, %d hosts in inventory)",
              __version__, profile, len(ctx.vault.all()))
    return mcp, ctx
