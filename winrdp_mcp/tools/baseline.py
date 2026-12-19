"""Box state baselines: snapshot, diff, and selective restore.

Snapshots are stored on the controller under ``<data_dir>/baselines/<alias>/<name>.json``
(host state itself is never modified by ``baseline_save``) and can include:

  * ``defender_exclusions`` — paths/extensions/processes/IPs;
  * ``tasks`` — scheduled tasks (name, path, actions, principal);
  * ``processes`` — running processes (name/command line/executable signatures);
  * ``files`` — files under explicit ``paths`` (or ``WINRDP_BASELINE_PATHS``): size/mtime,
    with optional local backup of file contents for restoring modified files;
  * ``services``, ``users``, ``firewall``, ``startup`` — diff-only inventory.

``baseline_diff`` compares the live box against a saved snapshot. ``baseline_restore``
can revert exclusions (exact or merge), delete files added since the snapshot, restore
modified files from backups when present, and unregister scheduled tasks added since the
snapshot; it supports ``dry_run=True`` and should be used with the components you mean.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from typing import Any, Optional

from .. import config, ps
from ..progress import Context, Progress
from . import _validate as V

DEFAULT_COMPONENTS = ["defender_exclusions", "tasks", "processes", "files"]
ALLOWED_COMPONENTS = {
    "defender_exclusions", "tasks", "processes", "files",
    "services", "users", "firewall", "startup",
}
RESTORABLE = {"defender_exclusions", "files", "tasks"}


def _safe_part(value: str, what: str) -> str:
    raw = str(value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,96}", raw) or raw in (".", ".."):
        raise V.ValidationError(
            f"{what} must be 1-96 characters of letters/digits/._- (no path separators), got {value!r}")
    return raw


def _alias_part(alias: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", alias or "host")[:64] or "host"
    digest = hashlib.sha1((alias or "").encode("utf-8")).hexdigest()[:6]
    return f"{cleaned}_{digest}"


def _snapshot_path(alias: str, name: str) -> "os.PathLike[str]":
    safe_name = _safe_part(name, "name")
    return config.baselines_dir() / _alias_part(alias) / f"{safe_name}.json"


def _backup_dir(alias: str, name: str):
    d = config.baselines_dir() / _alias_part(alias) / f"{_safe_part(name, 'name')}_files"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _write_private(path, data: bytes) -> None:
    path = str(path)
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="winrdp_bl_", dir=parent)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except Exception:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


def _json_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


# ---------------------------------------------------------------------------
# PowerShell state collection
# ---------------------------------------------------------------------------
def _collect_body(components: list[str], paths: list[str], *, recursive: bool = True,
                  max_depth: int = 0, max_files: int = 20000,
                  max_firewall: int = 5000) -> str:
    body: list[str] = [
        "$ErrorActionPreference='Continue';",
        f"$__comp={ps.ps_string(','.join(components))};$__paths=@(" +
        ",".join(ps.ps_string(p) for p in paths) + ");",
    ]
    if "defender_exclusions" in components:
        body.append(
            "$__def=$null;"
            "try{$mp=Get-MpPreference -ErrorAction SilentlyContinue;"
            "if($mp){$__def=@{paths=@($mp.ExclusionPath|Where-Object{$_});"
            "extensions=@($mp.ExclusionExtension|Where-Object{$_});"
            "processes=@($mp.ExclusionProcess|Where-Object{$_});"
            "ips=@($mp.ExclusionIpAddress|Where-Object{$_})}}}"
            "catch{$__def=@{error=$_.Exception.Message}};"
        )
    if "tasks" in components:
        body.append(
            "$__tasks=@();try{$__tasks=@(Get-ScheduledTask -ErrorAction SilentlyContinue|"
            "ForEach-Object{$__a=@($_.Actions|Where-Object{$_}|ForEach-Object{"
            "@{execute=[string]$_.Execute;arguments=[string]$_.Arguments;"
            "working_directory=[string]$_.WorkingDirectory}});"
            "@{name=[string]$_.TaskName;path=[string]$_.TaskPath;state=[string]$_.State;"
            "user=if($_.Principal){[string]$_.Principal.UserId}else{$null};"
            "run_level=if($_.Principal){[string]$_.Principal.RunLevel}else{$null};"
            "actions=$__a}})}catch{};"
        )
    if "processes" in components:
        body.append(
            "$__procs=@();try{$__procs=@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|"
            "ForEach-Object{@{pid=[int]$_.ProcessId;name=[string]$_.Name;"
            "ppid=[int]$_.ParentProcessId;command_line=[string]$_.CommandLine;"
            "executable=[string]$_.ExecutablePath}})}catch{};"
        )
    if "files" in components:
        if recursive and max_depth > 0:
            enum = (f"Get-ChildItem -LiteralPath $p -Recurse -File -Depth {int(max_depth)} "
                    f"-ErrorAction SilentlyContinue")
        elif recursive:
            enum = "Get-ChildItem -LiteralPath $p -Recurse -File -ErrorAction SilentlyContinue"
        else:
            enum = "Get-ChildItem -LiteralPath $p -File -ErrorAction SilentlyContinue"
        body.append(
            "$__files=@();$__ftr=$false;$__froots=@();"
            f"$__maxFiles={int(max_files)};"
            "foreach($p0 in $__paths){"
            "$p=[Environment]::ExpandEnvironmentVariables([string]$p0);"
            "if(-not $p -or -not (Test-Path -LiteralPath $p)){continue};"
            "$__froots+=$p;"
            f"$__items=@({enum});"
            "foreach($f in $__items){"
            "if($__files.Count -ge $__maxFiles){$__ftr=$true;break};"
            "$__files+=@{path=$f.FullName;size=[int64]$f.Length;mtime=$f.LastWriteTimeUtc.ToString('o')}"
            "};if($__ftr){break}};"
        )
    if "services" in components:
        body.append(
            "$__services=@();try{$__services=@(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue|"
            "ForEach-Object{@{name=[string]$_.Name;display_name=[string]$_.DisplayName;"
            "state=[string]$_.State;start_mode=[string]$_.StartMode;"
            "path_name=[string]$_.PathName;start_name=[string]$_.StartName}})}catch{};"
        )
    if "users" in components:
        body.append(
            "$__users=@();try{"
            "$__lu=Get-Command Get-LocalUser -ErrorAction SilentlyContinue;"
            "if($__lu){$__users=@(Get-LocalUser -ErrorAction SilentlyContinue|ForEach-Object{"
            "@{name=[string]$_.Name;enabled=[bool]$_.Enabled;"
            "sid=if($_.SID){[string]$_.SID.Value}else{$null}}})}"
            "else{$__users=@(Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' "
            "-ErrorAction SilentlyContinue|ForEach-Object{@{name=[string]$_.Name;"
            "enabled=[bool]$_.Disabled -eq $false;sid=[string]$_.SID}})}}catch{};"
        )
    if "firewall" in components:
        body.append(
            "$__fw=@();$__fwtr=$false;"
            f"$__maxFw={int(max_firewall)};"
            "try{$__fw=@(Get-NetFirewallRule -ErrorAction SilentlyContinue|"
            "Select-Object -First $__maxFw|ForEach-Object{@{name=[string]$_.Name;"
            "display_name=[string]$_.DisplayName;direction=[string]$_.Direction;"
            "action=[string]$_.Action;enabled=[string]$_.Enabled;"
            "profile=[string]$_.Profile}});"
            "$__fwtr=(@(Get-NetFirewallRule -ErrorAction SilentlyContinue).Count -gt $__maxFw)}catch{};"
        )
    if "startup" in components:
        body.append(
            "$__startup=@();try{$__startup=@(Get-CimInstance Win32_StartupCommand "
            "-ErrorAction SilentlyContinue|ForEach-Object{@{name=[string]$_.Name;"
            "command=[string]$_.Command;location=[string]$_.Location;user=[string]$_.User}})}catch{};"
        )
    result_parts = [
        "generated_at=(Get-Date).ToString('o');hostname=$env:COMPUTERNAME"
    ]
    for comp, var in (("defender_exclusions", "__def"), ("tasks", "__tasks"),
                      ("processes", "__procs"),
                      ("files", "__files"), ("services", "__services"),
                      ("users", "__users"), ("firewall", "__fw"), ("startup", "__startup")):
        if comp in components:
            result_parts.append(f"{comp}=${var}")
    if "files" in components:
        result_parts.append("files_roots=@($__froots);files_truncated=[bool]$__ftr")
    if "firewall" in components:
        result_parts.append("firewall_truncated=[bool]$__fwtr")
    body.append("$result=[ordered]@{" + ";".join(result_parts) + "}")
    return "\n".join(body)


def _collect(ctx, host, components: list[str], paths: list[str], *, recursive: bool = True,
             max_depth: int = 0, max_files: int = 20000, max_firewall: int = 5000,
             timeout: int = 300) -> dict:
    body = _collect_body(components, paths, recursive=recursive, max_depth=max_depth,
                         max_files=max_files, max_firewall=max_firewall)
    data = ctx.exec_json(body, host=host, depth=8, timeout=timeout)
    if not isinstance(data, dict):
        raise RuntimeError(f"baseline collection returned {type(data).__name__}, expected object")
    if "error" in data and "hostname" not in data:
        raise RuntimeError(f"baseline collection failed: {data['error']}")
    return data


# ---------------------------------------------------------------------------
# Normalization + comparison (pure, unit-tested)
# ---------------------------------------------------------------------------
def _norm_exclusions(raw: Any) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    return {
        "paths": sorted({str(x) for x in _json_list(raw.get("paths")) if x is not None},
                        key=str.casefold),
        "extensions": sorted({str(x) for x in _json_list(raw.get("extensions")) if x is not None},
                             key=str.casefold),
        "processes": sorted({str(x) for x in _json_list(raw.get("processes")) if x is not None},
                            key=str.casefold),
        "ips": sorted({str(x) for x in _json_list(raw.get("ips")) if x is not None},
                      key=str.casefold),
    }


def _norm_tasks(raw: Any) -> list[dict]:
    out = []
    for t in _json_list(raw):
        if not isinstance(t, dict):
            continue
        actions = []
        for a in _json_list(t.get("actions")):
            if isinstance(a, dict):
                actions.append({
                    "execute": str(a.get("execute") or ""),
                    "arguments": str(a.get("arguments") or ""),
                    "working_directory": str(a.get("working_directory") or ""),
                })
        out.append({
            "name": str(t.get("name") or ""),
            "path": str(t.get("path") or "\\"),
            "state": str(t.get("state") or ""),
            "user": str(t.get("user") or ""),
            "run_level": str(t.get("run_level") or ""),
            "actions": actions,
        })
    return out


def _task_key(t: dict) -> str:
    path = t.get("path") or "\\"
    return path.rstrip("\\") + "\\" + (t.get("name") or "")


def _task_restorable_view(t: dict) -> dict:
    return {
        "path": t.get("path") or "\\",
        "user": t.get("user") or "",
        "run_level": t.get("run_level") or "",
        "actions": t.get("actions") or [],
    }


def _norm_procs(raw: Any) -> list[dict]:
    out = []
    for p in _json_list(raw):
        if not isinstance(p, dict):
            continue
        out.append({
            "pid": p.get("pid"),
            "name": str(p.get("name") or ""),
            "command_line": str(p.get("command_line") or ""),
            "executable": str(p.get("executable") or ""),
        })
    return out


def _proc_sig(p: dict) -> str:
    return (str(p.get("name") or "").casefold() + "|"
            + str(p.get("executable") or "").casefold() + "|"
            + str(p.get("command_line") or "").casefold())


def _norm_files(raw: Any) -> list[dict]:
    out = []
    for f in _json_list(raw):
        if not isinstance(f, dict) or not f.get("path"):
            continue
        out.append({"path": str(f["path"]), "size": int(f.get("size") or 0),
                    "mtime": str(f.get("mtime") or "")})
    return out


def _files_map(files: list[dict]) -> dict[str, dict]:
    return {str(f["path"]).casefold(): f for f in files}


def _norm_named(raw: Any, key_fields: tuple[str, ...]) -> dict[str, dict]:
    out: dict[str, dict] = {}
    for item in _json_list(raw):
        if not isinstance(item, dict):
            continue
        key = "|".join(str(item.get(k) or "") for k in key_fields).casefold()
        if key:
            out[key] = {str(k): (v if v is not None else "") for k, v in item.items()}
    return out


_SERVICE_KEY = ("name",)
_USER_KEY = ("name",)
_FIREWALL_KEY = ("name",)
_STARTUP_KEY = ("name", "location", "user")


def compare_snapshots(base: dict, cur: dict) -> dict:
    """Compare two normalized collection dicts; returns per-component diff sections."""
    diff: dict[str, Any] = {}
    bd = base.get("data") or base
    cd = cur.get("data") if isinstance(cur, dict) and "data" in cur else cur

    if "defender_exclusions" in bd or "defender_exclusions" in cd:
        be = _norm_exclusions(bd.get("defender_exclusions"))
        ce = _norm_exclusions(cd.get("defender_exclusions"))
        sec = {}
        for cat in ("paths", "extensions", "processes", "ips"):
            bset, cset = set(be[cat]), set(ce[cat])
            sec[cat] = {
                "added": sorted(cset - bset, key=str.casefold),
                "removed": sorted(bset - cset, key=str.casefold),
            }
        diff["defender_exclusions"] = sec

    if "tasks" in bd or "tasks" in cd:
        bt = {_task_key(t): t for t in _norm_tasks(bd.get("tasks"))}
        ct = {_task_key(t): t for t in _norm_tasks(cd.get("tasks"))}
        added = [ct[k] for k in sorted(set(ct) - set(bt), key=str.casefold)]
        removed = [bt[k] for k in sorted(set(bt) - set(ct), key=str.casefold)]
        modified = []
        for k in sorted(set(bt) & set(ct), key=str.casefold):
            if _task_restorable_view(bt[k]) != _task_restorable_view(ct[k]):
                modified.append({"key": k, "baseline": bt[k], "current": ct[k]})
        diff["tasks"] = {"added": added, "removed": removed, "modified": modified}

    if "processes" in bd or "processes" in cd:
        bp = {_proc_sig(p): p for p in _norm_procs(bd.get("processes"))}
        cp = {_proc_sig(p): p for p in _norm_procs(cd.get("processes"))}
        diff["processes"] = {
            "added": [cp[k] for k in sorted(set(cp) - set(bp))],
            "removed": [bp[k] for k in sorted(set(bp) - set(cp))],
            "common_count": len(set(bp) & set(cp)),
        }

    if "files" in bd or "files" in cd:
        bf = _files_map(_norm_files(bd.get("files")))
        cf = _files_map(_norm_files(cd.get("files")))
        added = [cf[k] for k in sorted(set(cf) - set(bf), key=str.casefold)]
        removed = [bf[k] for k in sorted(set(bf) - set(cf), key=str.casefold)]
        modified = []
        for k in sorted(set(bf) & set(cf), key=str.casefold):
            b, c = bf[k], cf[k]
            if b["size"] != c["size"] or b["mtime"] != c["mtime"]:
                modified.append({
                    "path": c["path"], "old_size": b["size"], "new_size": c["size"],
                    "old_mtime": b["mtime"], "new_mtime": c["mtime"],
                })
        diff["files"] = {"added": added, "removed": removed, "modified": modified,
                         "baseline_truncated": bool(bd.get("files_truncated")),
                         "current_truncated": bool(cd.get("files_truncated"))}

    for comp, key_fields in (("services", _SERVICE_KEY), ("users", _USER_KEY),
                             ("firewall", _FIREWALL_KEY), ("startup", _STARTUP_KEY)):
        if comp in bd or comp in cd:
            bmap = _norm_named(bd.get(comp), key_fields)
            cmap = _norm_named(cd.get(comp), key_fields)
            ignore = {"state", "process_id"} if comp == "services" else set()

            def clean(d: dict) -> dict:
                return {k: v for k, v in d.items() if k not in ignore}

            added = [cmap[k] for k in sorted(set(cmap) - set(bmap), key=str.casefold)]
            removed = [bmap[k] for k in sorted(set(bmap) - set(cmap), key=str.casefold)]
            modified = []
            for k in sorted(set(bmap) & set(cmap), key=str.casefold):
                if clean(bmap[k]) != clean(cmap[k]):
                    modified.append({"key": k, "baseline": bmap[k], "current": cmap[k]})
            diff[comp] = {"added": added, "removed": removed, "modified": modified}
    return diff


# ---------------------------------------------------------------------------
# Snapshot storage + local file backups
# ---------------------------------------------------------------------------
def load_snapshot(alias: str, name: str) -> dict:
    p = _snapshot_path(alias, name)
    if not os.path.isfile(p):
        raise FileNotFoundError(f"baseline '{name}' not found for host '{alias}' (expected {p})")
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)


def save_snapshot(alias: str, name: str, snapshot: dict) -> str:
    p = str(_snapshot_path(alias, name))
    _write_private(p, json.dumps(snapshot, ensure_ascii=False, indent=2).encode("utf-8"))
    return p


def _backup_files(ctx, host, t, alias: str, name: str, files: list[dict], *,
                  max_files: int, max_file_mb: float, max_total_mb: float) -> tuple[dict, dict]:
    """Download small files into the local baseline dir; returns (backups_map, summary)."""
    bdir = _backup_dir(alias, name)
    backups: dict[str, dict] = {}
    errors: list[dict] = []
    total = 0
    per_file = int(max_file_mb * 1024 * 1024)
    total_cap = int(max_total_mb * 1024 * 1024)
    count = 0
    for f in files:
        path = f["path"]
        size = int(f.get("size") or 0)
        if count >= max_files:
            errors.append({"path": path, "error": f"backup_max_files ({max_files}) reached"})
            continue
        if size > per_file:
            errors.append({"path": path, "error": f"file larger than backup_max_mb ({max_file_mb})"})
            continue
        if total + size > total_cap:
            errors.append({"path": path, "error": f"backup_total_mb ({max_total_mb}) reached"})
            continue
        try:
            data = t.download(path, timeout=300)
            if len(data) != size:
                # File changed between listing and download — re-list not worth it; note it.
                size = len(data)
            digest = hashlib.sha256(data).hexdigest()
            rel = hashlib.sha1(path.casefold().encode("utf-8")).hexdigest()[:16] + "__" + re.sub(
                r"[^A-Za-z0-9._-]", "_", os.path.basename(path))[-80:]
            _write_private(bdir / rel, data)
            backups[path] = {"file": rel, "sha256": digest, "size": len(data)}
            total += len(data)
            count += 1
        except Exception as e:  # noqa: BLE001
            errors.append({"path": path, "error": f"{type(e).__name__}: {e}"})
    summary = {"backed_up": len(backups), "bytes": total, "errors": errors[:50],
               "error_count": len(errors), "dir": str(bdir)}
    return backups, summary


# ---------------------------------------------------------------------------
# Tool registration
# ---------------------------------------------------------------------------
def register(mcp, ctx) -> None:
    def _resolve_components(components: Optional[list[str]], default: Optional[list[str]] = None
                            ) -> list[str]:
        comps = list(components) if components is not None else list(
            default if default is not None else config.env_list(
                "WINRDP_BASELINE_COMPONENTS", DEFAULT_COMPONENTS))
        bad = [c for c in comps if c not in ALLOWED_COMPONENTS]
        if bad:
            raise V.ValidationError(
                f"unknown baseline component(s) {bad}; allowed: {sorted(ALLOWED_COMPONENTS)}")
        return comps

    @mcp.tool
    def baseline_save(name: str = "default", host: Optional[str] = None,
                      components: Optional[list[str]] = None,
                      paths: Optional[list[str]] = None, recursive: bool = True,
                      max_depth: int = 0, max_files: int = 20000,
                      max_firewall: int = 5000, backup_files: bool = True,
                      backup_max_files: int = 200, backup_max_mb: float = 25.0,
                      backup_total_mb: float = 100.0,
                      mcp_ctx: Context | None = None) -> dict:
        """Save a baseline snapshot locally for a host. components: defender_exclusions, tasks, processes, files, services, users, firewall, startup (default or WINRDP_BASELINE_COMPONENTS). files scans paths (or WINRDP_BASELINE_PATHS) with recursive/max_depth/max_files. backup_files=True downloads small files (backup_max_files, backup_max_mb, backup_total_mb) so restore can restore content. Returns name, path, counts, backup_summary."""
        _safe_part(name, "name")
        alias = ctx.resolve(host).alias
        comps = _resolve_components(components)
        if not comps:
            return {"ok": False, "error": "no baseline components selected"}
        file_paths = list(paths) if paths is not None else config.baseline_default_paths()
        if "files" in comps and not file_paths:
            return {"ok": False, "error": ("files component needs paths=[...] (or set "
                                           "WINRDP_BASELINE_PATHS), or drop 'files' from components")}
        prog = Progress(mcp_ctx, 100)
        prog.report(5, f"collecting baseline '{name}' state on {alias}")
        data = _collect(ctx, host, comps, file_paths, recursive=recursive,
                        max_depth=max_depth, max_files=max_files,
                        max_firewall=max_firewall)
        snapshot: dict[str, Any] = {
            "version": 1,
            "name": name,
            "host_alias": alias,
            "saved_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "components": comps,
            "paths": file_paths,
            "options": {"recursive": recursive, "max_depth": max_depth,
                        "max_files": max_files, "max_firewall": max_firewall},
            "data": data,
        }
        counts = {c: len(_json_list(data.get(c))) for c in comps}
        if "files" in comps and backup_files:
            prog.report(30, f"backing up baseline files (up to {backup_max_files})")
            t = ctx.transport_for(host)
            backups, bsummary = _backup_files(
                ctx, host, t, alias, name, _norm_files(data.get("files")),
                max_files=backup_max_files, max_file_mb=backup_max_mb,
                max_total_mb=backup_total_mb)
            snapshot["file_backups"] = backups
            snapshot["backup_summary"] = bsummary
        p = save_snapshot(alias, name, snapshot)
        prog.report(100, f"baseline '{name}' saved")
        out = {"ok": True, "name": name, "host": alias, "path": p,
               "saved_at": snapshot["saved_at"], "components": comps,
               "counts": counts, "files_roots": data.get("files_roots", []),
               "files_truncated": bool(data.get("files_truncated"))}
        if "backup_summary" in snapshot:
            out["backup_summary"] = snapshot["backup_summary"]
        return out

    @mcp.tool
    def baseline_list(host: Optional[str] = None) -> list:
        """List saved baseline snapshots for a host alias (name, saved_at, components)."""
        alias = ctx.resolve(host).alias
        d = config.baselines_dir() / _alias_part(alias)
        if not d.is_dir():
            return []
        out = []
        for p in sorted(d.glob("*.json")):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    snap = json.load(f)
                out.append({"name": snap.get("name", p.stem), "saved_at": snap.get("saved_at"),
                            "components": snap.get("components", []),
                            "paths": snap.get("paths", []), "path": str(p),
                            "backed_up_files": len(snap.get("file_backups") or {})})
            except Exception:  # noqa: BLE001 — skip unreadable snapshot
                continue
        return out

    @mcp.tool
    def baseline_diff(name: str = "default", host: Optional[str] = None,
                      components: Optional[list[str]] = None,
                      paths: Optional[list[str]] = None, recursive: Optional[bool] = None,
                      max_depth: Optional[int] = None, max_files: Optional[int] = None,
                      max_firewall: Optional[int] = None,
                      mcp_ctx: Context | None = None) -> dict:
        """Compare current box state with a saved snapshot. components limits collection; paths overrides file roots. Returns {diff per component: added/removed/modified, summary counts}. Processes match by name/exe/cmdline; services ignore volatile state; files by size/mtime."""
        alias = ctx.resolve(host).alias
        snap = load_snapshot(alias, name)
        snap_comps = list(snap.get("components") or [])
        comps = _resolve_components(components, default=snap_comps) if components is not None else snap_comps
        opts = snap.get("options") or {}
        file_paths = list(paths) if paths is not None else list(snap.get("paths") or [])
        prog = Progress(mcp_ctx, 100)
        prog.report(5, f"collecting current state for diff '{name}'")
        cur = _collect(ctx, host, comps, file_paths,
                       recursive=opts.get("recursive", True) if recursive is None else recursive,
                       max_depth=(opts.get("max_depth", 0) if max_depth is None else max_depth),
                       max_files=(opts.get("max_files", 20000) if max_files is None else max_files),
                       max_firewall=(opts.get("max_firewall", 5000)
                                     if max_firewall is None else max_firewall))
        # Only compare components that exist in both the snapshot and current collection.
        base_view = {"data": {c: (snap.get("data") or {}).get(c) for c in comps
                              if c in snap_comps}}
        cur_view = {"data": {c: cur.get(c) for c in comps if c in snap_comps}}
        diff = compare_snapshots(base_view, cur_view)
        summary = {}
        for c, sec in diff.items():
            if isinstance(sec, dict):
                if c == "defender_exclusions":
                    summary[c] = {cat: {"added": len(v.get("added", [])),
                                        "removed": len(v.get("removed", []))}
                                  for cat, v in sec.items() if isinstance(v, dict)}
                else:
                    summary[c] = {k: len(v) for k, v in sec.items() if isinstance(v, list)}
        prog.report(100, "diff complete")
        return {"ok": True, "name": name, "host": alias, "saved_at": snap.get("saved_at"),
                "components": comps, "diff": diff, "summary": summary}

    @mcp.tool
    def baseline_restore(name: str = "default", host: Optional[str] = None,
                         components: Optional[list[str]] = None,
                         paths: Optional[list[str]] = None, dry_run: bool = False,
                         exact_exclusions: bool = True, delete_added_files: bool = True,
                         restore_modified_files: bool = True,
                         unregister_added_tasks: bool = True,
                         max_changes: int = 500,
                         mcp_ctx: Context | None = None) -> dict:
        """Restore restorable baseline components: defender_exclusions (add missing; exact_exclusions also removes added), files (delete added under roots; restore modified from backups), tasks (unregister added). Other components are diff-only. paths overrides scan roots; dry_run=True returns the plan without changes; max_changes caps destructive actions."""
        alias = ctx.resolve(host).alias
        snap = load_snapshot(alias, name)
        snap_comps = list(snap.get("components") or [])
        comps = list(components) if components is not None else snap_comps
        bad = [c for c in comps if c not in ALLOWED_COMPONENTS]
        if bad:
            raise V.ValidationError(f"unknown baseline component(s) {bad}")
        restore_comps = [c for c in comps if c in RESTORABLE and c in snap_comps]
        skipped = [c for c in comps if c not in RESTORABLE or c not in snap_comps]
        opts = snap.get("options") or {}
        file_paths = list(paths) if paths is not None else list(snap.get("paths") or [])
        prog = Progress(mcp_ctx, 100)
        result: dict[str, Any] = {
            "ok": True, "name": name, "host": alias, "dry_run": bool(dry_run),
            "components": restore_comps, "skipped_components": skipped,
            "actions": {}, "errors": [],
        }
        if not restore_comps:
            result["note"] = "nothing restorable selected (restorable: defender_exclusions, files, tasks)"
            return result
        prog.report(5, "collecting current state for restore")
        cur = _collect(ctx, host, restore_comps, file_paths,
                       recursive=opts.get("recursive", True),
                       max_depth=opts.get("max_depth", 0),
                       max_files=opts.get("max_files", 20000),
                       max_firewall=opts.get("max_firewall", 5000))
        base_view = {"data": {c: (snap.get("data") or {}).get(c) for c in restore_comps}}
        cur_view = {"data": {c: cur.get(c) for c in restore_comps}}
        diff = compare_snapshots(base_view, cur_view)

        # ---- defender exclusions ----------------------------------------------------
        if "defender_exclusions" in restore_comps:
            sec = diff.get("defender_exclusions") or {}
            cat_to_ps = {
                "paths": ("ExclusionPath", "Add-MpPreference", "Remove-MpPreference"),
                "extensions": ("ExclusionExtension", "Add-MpPreference", "Remove-MpPreference"),
                "processes": ("ExclusionProcess", "Add-MpPreference", "Remove-MpPreference"),
                "ips": ("ExclusionIpAddress", "Add-MpPreference", "Remove-MpPreference"),
            }
            adds: list[tuple[str, str]] = []
            removes: list[tuple[str, str]] = []
            for cat, sec_cat in sec.items():
                param = cat_to_ps.get(cat)
                if not param:
                    continue
                for val in sec_cat.get("added", []):
                    if exact_exclusions:
                        removes.append((cat, str(val)))
                for val in sec_cat.get("removed", []):
                    adds.append((cat, str(val)))
            plan = {
                "to_add": [{"category": c, "value": v} for c, v in adds],
                "to_remove": [{"category": c, "value": v} for c, v in removes],
            }
            if not dry_run and (adds or removes):
                lines: list[str] = []
                for cat, val in adds[:max_changes]:
                    pname = cat_to_ps[cat][0]
                    lines.append(f"Add-MpPreference -{pname} {ps.ps_string(val)}")
                for cat, val in removes[:max_changes]:
                    pname = cat_to_ps[cat][0]
                    lines.append(f"Remove-MpPreference -{pname} {ps.ps_string(val)}")
                if len(adds) + len(removes) > max_changes:
                    plan["truncated"] = len(adds) + len(removes) - max_changes
                lines.append("$result=@{ok=$true;applied=" + str(min(len(adds) + len(removes), max_changes)) + "}")
                try:
                    out = ctx.exec_json(";".join(lines), host=host, elevated=True, timeout=180)
                    plan["applied"] = out
                except Exception as e:  # noqa: BLE001
                    result["ok"] = False
                    result["errors"].append({"component": "defender_exclusions",
                                             "error": f"{type(e).__name__}: {e}"})
            result["actions"]["defender_exclusions"] = plan

        # ---- scheduled tasks ---------------------------------------------------------
        if "tasks" in restore_comps:
            tsec = diff.get("tasks") or {}
            added_tasks = tsec.get("added") or []
            removed_tasks = tsec.get("removed") or []
            modified_tasks = tsec.get("modified") or []
            plan = {
                "to_unregister": [{"name": t.get("name"), "path": t.get("path")}
                                  for t in added_tasks],
                "missing_from_box": [{"name": t.get("name"), "path": t.get("path")}
                                     for t in removed_tasks],
                "modified_not_recreated": [m.get("key") for m in modified_tasks],
            }
            if (not dry_run and unregister_added_tasks and added_tasks):
                lines = ["$ErrorActionPreference='Stop';"]
                applied = 0
                for t in added_tasks[:max_changes]:
                    nm = str(t.get("name") or "")
                    tp = str(t.get("path") or "\\")
                    if not nm:
                        continue
                    lines.append("try{Unregister-ScheduledTask -TaskName " + ps.ps_string(nm)
                                 + " -TaskPath " + ps.ps_string(tp)
                                 + " -Confirm:$false -ErrorAction SilentlyContinue}catch{};")
                    applied += 1
                if len(added_tasks) > max_changes:
                    plan["truncated"] = len(added_tasks) - max_changes
                lines.append(f"$result=@{{ok=$true;attempted={applied}}}")
                try:
                    out = ctx.exec_json("\n".join(lines), host=host, elevated=True, timeout=180)
                    plan["applied"] = out
                except Exception as e:  # noqa: BLE001
                    result["ok"] = False
                    result["errors"].append({"component": "tasks",
                                             "error": f"{type(e).__name__}: {e}"})
            result["actions"]["tasks"] = plan

        # ---- files -------------------------------------------------------------------
        if "files" in restore_comps:
            fsec = diff.get("files") or {}
            added_files = fsec.get("added") or []
            removed_files = fsec.get("removed") or []
            modified_files = fsec.get("modified") or []
            backups = snap.get("file_backups") or {}
            bdir = (config.baselines_dir() / _alias_part(alias)
                    / f"{_safe_part(name, 'name')}_files")
            roots = [r.rstrip("\\/").casefold() + os.sep for r in
                     (cur.get("files_roots") or file_paths)]

            def _under_roots(path: str) -> bool:
                p = str(path).casefold().replace("/", "\\")
                return any(p.startswith(r.replace("/", "\\")) for r in roots) if roots else False

            to_delete = [f for f in added_files if delete_added_files and _under_roots(f.get("path", ""))]
            skipped_delete = [f for f in added_files if not _under_roots(f.get("path", ""))]
            to_restore = []
            unrestored = []
            if restore_modified_files:
                for m in modified_files:
                    path = str(m.get("path") or "")
                    b = backups.get(path)
                    if b and os.path.isfile(os.path.join(str(bdir), str(b.get("file") or ""))):
                        to_restore.append({"path": path, "backup": b.get("file")})
                    else:
                        unrestored.append({"path": path, "reason": "no backup stored in baseline"})
            else:
                unrestored = [{"path": m.get("path"), "reason": "restore_modified_files=False"}
                              for m in modified_files]
            plan = {
                "to_delete": [{"path": f.get("path"), "size": f.get("size")} for f in to_delete],
                "restore_from_backup": to_restore,
                "unrestored_modified": unrestored,
                "skipped_outside_roots": [f.get("path") for f in skipped_delete],
                "missing_from_box": [{"path": f.get("path"), "size": f.get("size")}
                                     for f in removed_files],
            }
            if not dry_run:
                t = ctx.transport_for(host)
                deleted, failed = [], []
                for f in to_delete[:max_changes]:
                    path = str(f.get("path") or "")
                    try:
                        t.run_ps(f"Remove-Item -LiteralPath {ps.ps_string(path)} -Force "
                                 "-ErrorAction SilentlyContinue", timeout=60)
                        deleted.append(path)
                    except Exception as e:  # noqa: BLE001
                        failed.append({"path": path, "error": f"{type(e).__name__}: {e}"})
                if len(to_delete) > max_changes:
                    plan["truncated"] = len(to_delete) - max_changes
                restored = []
                for item in to_restore[:max_changes]:
                    path = item["path"]
                    src = bdir / item["backup"]
                    try:
                        with open(src, "rb") as fh:
                            blob = fh.read()
                        t.upload(blob, path, timeout=300)
                        restored.append(path)
                    except Exception as e:  # noqa: BLE001
                        failed.append({"path": path, "error": f"{type(e).__name__}: {e}"})
                plan["deleted"] = deleted
                plan["restored_modified"] = restored
                plan["failed"] = failed
                if failed:
                    result["ok"] = False
                    result["errors"].append({"component": "files", "errors": failed})
            result["actions"]["files"] = plan

        prog.report(100, "restore complete" if not dry_run else "restore plan complete")
        return result
