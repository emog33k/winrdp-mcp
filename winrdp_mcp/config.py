"""Filesystem paths and process-wide settings for winrdp-mcp."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional


def env_str(name: str, default: str = "") -> str:
    """Read a string setting from the environment at call time (tests can patch it)."""
    v = os.environ.get(name)
    return v if v is not None and v != "" else default


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "y", "t")


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name)
    try:
        return int(raw) if raw is not None and raw.strip() != "" else default
    except ValueError:
        return default


def env_float(name: str, default: float) -> float:
    raw = os.environ.get(name)
    try:
        return float(raw) if raw is not None and raw.strip() != "" else default
    except ValueError:
        return default


def env_list(name: str, default: Optional[list[str]] = None, *, sep: str = ",") -> list[str]:
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        return list(default or [])
    return [p.strip() for p in raw.split(sep) if p.strip()]


def data_dir() -> Path:
    """Per-user data directory (inventory, vault key, staged-tool cache manifest)."""
    override = os.environ.get("WINRDP_HOME")
    if override:
        p = Path(override)
    elif os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        p = Path(base) / "winrdp-mcp"
    else:
        base = os.environ.get("XDG_DATA_HOME") or os.path.join(os.path.expanduser("~"), ".local", "share")
        p = Path(base) / "winrdp-mcp"
    p.mkdir(parents=True, exist_ok=True)
    return p


def inventory_path() -> Path:
    return data_dir() / "inventory.json"


def key_path() -> Path:
    return data_dir() / "vault.key"


def baselines_dir() -> Path:
    """Controller-side storage for baseline snapshots (one subdirectory per host alias)."""
    d = data_dir() / "baselines"
    d.mkdir(parents=True, exist_ok=True)
    return d


def console_encoding() -> str:
    """Operator-configured remote console encoding: ''/'auto' = heuristic decode.

    Set ``WINRDP_CONSOLE_ENCODING`` (e.g. ``cp866`` for Russian OEM cmd output or ``cp1251``)
    when auto-detection guesses wrongly on a box. Hosts can override it per host.
    """
    raw = env_str("WINRDP_CONSOLE_ENCODING", "").strip()
    return "" if raw.lower() in ("", "auto") else raw


def _path_list_env(name: str, default: list[str]) -> list[str]:
    """Split a path-list env var on ';' or ',' (Windows paths use ';')."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    sep = ";" if ";" in raw else ","
    return [p.strip() for p in raw.split(sep) if p.strip()]


def monitor_default_watch_paths() -> list[str]:
    """Default directories watched by run_and_monitor/monitor_process on the target box."""
    return _path_list_env(
        "WINRDP_MONITOR_WATCH_PATHS",
        [r"%ProgramData%", r"%TEMP%", r"%APPDATA%", r"%USERPROFILE%\Desktop"],
    )


def baseline_default_paths() -> list[str]:
    """Default file roots snapshotted by baseline_save/diff when `paths` is omitted."""
    return _path_list_env("WINRDP_BASELINE_PATHS", [])


def http_transfer_bind() -> str:
    """Bind address for the HTTP pull channel; ''/'auto' = operator IP routed to target."""
    return env_str("WINRDP_HTTP_TRANSFER_BIND", "")


def http_transfer_port() -> int:
    return env_int("WINRDP_HTTP_TRANSFER_PORT", 0)


DEFAULT_MAX_OUTPUT = 50_000


def default_max_output() -> int:
    """Global server-side output cap for script/cmd runners (chars; 0 = unlimited).

    ``WINRDP_DEFAULT_MAX_OUTPUT`` overrides the 50,000-character default. Tools accept
    ``max_output=-1`` to request the full output for one call.
    """
    return max(0, env_int("WINRDP_DEFAULT_MAX_OUTPUT", DEFAULT_MAX_OUTPUT))


def resolve_max_output(max_output: Optional[int] = None) -> int:
    """Resolve a tool's ``max_output`` argument to a character limit.

    positive value -> explicit cap; negative -> unlimited; 0/None -> server default.
    """
    if max_output is not None:
        try:
            v = int(max_output)
        except (TypeError, ValueError):
            v = 0
        if v < 0:
            return 0
        if v > 0:
            return v
    return default_max_output()


def monitor_max_processes() -> int:
    """Default cap on tracked processes returned by monitor tools (env configurable)."""
    return max(0, min(100_000, env_int("WINRDP_MONITOR_MAX_PROCESSES", 500)))


def monitor_max_connections() -> int:
    """Default cap on tracked network connections returned by monitor tools."""
    return max(0, min(100_000, env_int("WINRDP_MONITOR_MAX_CONNECTIONS", 500)))


def scripts_dir() -> Path:
    """Directory holding bundled PowerShell bootstrap scripts."""
    # Installed layout: winrdp_mcp/_scripts ; dev layout: <repo>/scripts
    here = Path(__file__).resolve().parent
    candidates = [here / "_scripts", here.parent / "scripts"]
    for c in candidates:
        if c.is_dir():
            return c
    return candidates[0]


# Remote staging locations on managed boxes.
REMOTE_ROOT = r"C:\ProgramData\winrdp-mcp"
REMOTE_TOOLS = REMOTE_ROOT + r"\tools"
REMOTE_TMP = REMOTE_ROOT + r"\tmp"
# All managed dirs are hardened by ps.ensure_remote_dirs to owner Administrators with a
# protected DACL granting only SYSTEM + Administrators. REMOTE_SECURE holds transient secret
# files and SYSTEM-run staged scripts; REMOTE_TOOLS holds cached helpers (nssm, staged
# tools). Interactive-session scripts get a per-run subdirectory under REMOTE_TMP with an
# ACL scoped to the interactive user (elevation.run_in_user_session).
REMOTE_SECURE = REMOTE_ROOT + r"\secure"

# Default WinRM ports.
WINRM_HTTP_PORT = 5985
WINRM_HTTPS_PORT = 5986
SSH_PORT = 22
RDP_PORT = 3389
SMB_PORT = 445
