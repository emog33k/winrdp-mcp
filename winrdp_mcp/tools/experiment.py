"""Lab experiments: one-call upload/run/observe/report/cleanup + artifact cleanup."""

from __future__ import annotations

import hashlib
import json
import ntpath
import os
import re
import time
from datetime import datetime, timezone
from typing import Any, Optional

from .. import compact, config, log, ps
from ..config import REMOTE_TMP
from ..progress import Context, Progress
from . import baseline, monitor, windows
from . import files as files_tools
from . import system as system_tools

# Defender operational events relevant to a lab run (detections, config changes,
# scan start/finish, history clear).
EXPERIMENT_DEFENDER_IDS = [1115, 1116, 1117, 1006, 2001]

RUN_KEY_LOCATIONS = [
    r"HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
    r"HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
    r"HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
]
_RUN_KEY_ALLOWED = {k.casefold() for k in RUN_KEY_LOCATIONS}

_EMPTY_ARTIFACT_KINDS = ("files", "temp_dirs", "tasks", "run_keys",
                         "firewall_rules", "services", "processes")


# ---------------------------------------------------------------------------
# Safety: protected system paths
# ---------------------------------------------------------------------------
_PROTECTED_DIRS = (
    "windows", "boot", "recovery", "system volume information", "$recycle.bin",
    "program files", "program files (x86)", "perflogs",
)


_BAD_PATH_CHARS = set('*?[]"<>|')


def _norm_win_path(path: str) -> str:
    """Strict canonical Windows path, or '' if the path is unsafe/ambiguous.

    Rejects UNC/device/rooted-relative prefixes, alternate data streams, wildcard and
    control characters, any '.'/'..' component, trailing dots/spaces per component (Win32
    strips them, which could alias a protected directory), and 8.3 '~' short names.
    """
    s = str(path or "")
    if not s or "\x00" in s:
        return ""
    s = s.strip()
    if not s or s.startswith(("\\", "/")):
        return ""
    s = s.replace("/", "\\")
    if not re.match(r"^[A-Za-z]:\\", s):
        return ""
    rest = s[3:]
    if not rest:
        return ""
    for comp in rest.split("\\"):
        if comp == "":
            continue
        if comp in (".", ".."):
            return ""
        if comp != comp.rstrip(" ."):
            return ""
        if ":" in comp or "~" in comp:
            return ""
        if any(ch in _BAD_PATH_CHARS or ord(ch) < 32 for ch in comp):
            return ""
    p = ntpath.normpath(s)
    if not re.match(r"^[A-Za-z]:\\[^\\]", p):
        return ""
    return p


def is_protected_path(path: str) -> bool:
    """True for unsafe paths (see _norm_win_path) and OS/Program Files/root locations."""
    p = _norm_win_path(path)
    if not p:
        return True
    low = p.casefold()
    if low in ("c:\\programdata", "c:\\users"):
        return True
    if low.startswith("c:\\programdata\\microsoft"):
        return True
    # Protect OS/Program Files trees on any drive letter.
    for d in _PROTECTED_DIRS:
        if re.match(r"^[a-z]:\\" + re.escape(d) + r"(\\|$)", low):
            return True
    return False


# ---------------------------------------------------------------------------
# Manifest storage
# ---------------------------------------------------------------------------
def _runs_dir():
    d = config.data_dir() / "runs"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _safe_run_id(run_id: str) -> str:
    raw = str(run_id or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,96}", raw) or raw in (".", ".."):
        raise ValueError("run_id must be 1-96 chars of letters/digits/._-")
    return raw


def _manifest_path(run_id: str):
    return _runs_dir() / f"{_safe_run_id(run_id)}.json"


def _save_manifest(manifest: dict) -> str:
    p = _manifest_path(manifest["run_id"])
    tmp = p.with_suffix(f".{os.urandom(4).hex()}.tmp")
    tmp.write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(p)
    return str(p)


def _load_manifests(run_id: str = "", tag: str = "", session: str = "",
                    host_alias: str = "") -> list[dict]:
    if run_id:
        p = _manifest_path(run_id)
        if not p.is_file():
            raise FileNotFoundError(f"experiment run '{run_id}' not found")
        m = json.loads(p.read_text(encoding="utf-8"))
        if host_alias and m.get("host") != host_alias:
            raise ValueError(f"run '{run_id}' belongs to host '{m.get('host')}', not '{host_alias}'")
        return [m]
    tagv = (tag or session or "").strip()
    if not tagv:
        raise ValueError("provide run_id or tag/session")
    out = []
    for p in sorted(_runs_dir().glob("*.json")):
        try:
            m = json.loads(p.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001 — skip corrupt local manifests
            continue
        if m.get("tag") == tagv and (not host_alias or m.get("host") == host_alias):
            out.append(m)
    if not out:
        raise FileNotFoundError(f"no experiment runs with tag/session '{tagv}'"
                                + (f" for host '{host_alias}'" if host_alias else ""))
    return out


# ---------------------------------------------------------------------------
# Registry Run-key + baseline snapshots
# ---------------------------------------------------------------------------
def _registry_snapshot(ctx, host) -> dict:
    keys_ps = ",".join(ps.ps_string(k) for k in RUN_KEY_LOCATIONS)
    body = (
        f"$keys=@({keys_ps});$out=@{{}};"
        "foreach($k in $keys){"
        "if(Test-Path -LiteralPath $k){"
        "$p=Get-ItemProperty -LiteralPath $k -ErrorAction SilentlyContinue;"
        "if($p){$p.PSObject.Properties|Where-Object{$_.Name -notlike 'PS*'}|"
        "ForEach-Object{$out[($k+'|'+$_.Name)]=[string]$_.Value}}};"
        "};$result=$out"
    )
    data = ctx.exec_json(body, host=host, depth=4, timeout=120)
    return data if isinstance(data, dict) else {}


def _registry_diff(before: dict, after: dict) -> dict:
    def index(raw: dict) -> dict:
        out = {}
        for k, v in (raw or {}).items():
            s = str(k)
            if "|" not in s:
                continue
            loc, name = s.split("|", 1)
            out[(loc.casefold(), name.casefold())] = (loc, name, str(v))
        return out

    b, a = index(before), index(after)
    added, modified, removed = [], [], []
    for key, (loc, name, val) in sorted(a.items()):
        if key not in b:
            added.append({"location": loc, "name": name, "value": val})
        elif b[key][2] != val:
            modified.append({"location": loc, "name": name,
                             "old_value": b[key][2], "new_value": val})
    for key, (loc, name, val) in sorted(b.items()):
        if key not in a:
            removed.append({"location": loc, "name": name, "value": val})
    return {"added": added, "modified": modified, "removed": removed}


def _snapshot_state(ctx, host) -> dict:
    comps = ["tasks", "firewall", "services", "startup"]
    base = baseline._collect(ctx, host, comps, [], timeout=180)
    return {"baseline": base, "registry": _registry_snapshot(ctx, host)}


# ---------------------------------------------------------------------------
# Preview / cleanup engine
# ---------------------------------------------------------------------------
def _empty_artifacts() -> dict:
    return {k: [] for k in _EMPTY_ARTIFACT_KINDS}


def _valid_artifact_name(value, *, no_sep: bool = False) -> bool:
    s = str(value or "").strip()
    if not s or len(s) > 256:
        return False
    if s != str(value or ""):  # leading/trailing whitespace is ambiguous
        return False
    if any(ord(c) < 32 or c in "*?[]\"'" for c in s):
        return False
    if no_sep and ("\\" in s or "/" in s):
        return False
    return True


def _clean_name(value) -> str:
    return str(value).strip()


def _valid_task_path(value: str) -> bool:
    if not value or not value.startswith("\\") or len(value) > 512:
        return False
    if ".." in value or any(ord(c) < 32 or c in "*?[]\"'" for c in value):
        return False
    return True


def _dedup(items: list[dict], key_fields: tuple[str, ...]) -> list[dict]:
    seen, out = set(), []
    for item in items:
        if not isinstance(item, dict):
            continue
        key = tuple(str(item.get(f) or "").casefold() for f in key_fields)
        if key in seen:
            continue
        seen.add(key)
        out.append(item)
    return out


def _normalize_artifacts(art: dict) -> tuple[dict, list[dict]]:
    art = art if isinstance(art, dict) else {}
    refused: list[dict] = []
    files, temp_dirs = [], []
    for kind, dest in (("files", files), ("temp_dirs", temp_dirs)):
        for item in art.get(kind) or []:
            p = item.get("path") if isinstance(item, dict) else item
            if not p:
                continue
            if is_protected_path(str(p)):
                refused.append({"kind": kind, "path": str(p),
                                "reason": "refused: protected system path"})
                continue
            dest.append(str(p))
    files = _unique_paths(files)
    temp_dirs = _unique_paths(temp_dirs)
    tasks, firewall_rules, services, run_keys, processes = [], [], [], [], []
    for t in art.get("tasks") or []:
        if isinstance(t, dict) and _valid_artifact_name(t.get("name")):
            tpath = str(t.get("path") or "\\").strip()
            if not _valid_task_path(tpath):
                continue
            entry = {"name": _clean_name(t["name"]), "path": tpath}
            if t.get("unverified"):
                entry["unverified"] = True
            tasks.append(entry)
    for f in art.get("firewall_rules") or []:
        if isinstance(f, dict) and _valid_artifact_name(f.get("name")):
            entry = {"name": _clean_name(f["name"])}
            if f.get("unverified"):
                entry["unverified"] = True
            firewall_rules.append(entry)
    for s in art.get("services") or []:
        if isinstance(s, dict) and _valid_artifact_name(s.get("name"), no_sep=True):
            entry = {"name": _clean_name(s["name"])}
            if s.get("unverified"):
                entry["unverified"] = True
            services.append(entry)
    for k in art.get("run_keys") or []:
        if isinstance(k, dict) and k.get("location") and _valid_artifact_name(k.get("name")):
            if str(k["location"]).casefold() not in _RUN_KEY_ALLOWED:
                continue
            entry = {"location": str(k["location"]), "name": _clean_name(k["name"])}
            if k.get("unverified"):
                entry["unverified"] = True
            run_keys.append(entry)
    for p in art.get("processes") or []:
        if not isinstance(p, dict) or p.get("pid") is None:
            continue
        try:
            pid = int(p["pid"])
        except (TypeError, ValueError):
            continue
        if pid <= 4:
            continue
        processes.append({"pid": pid, "name": str(p.get("name") or "")})
    norm = {
        "files": [{"path": p} for p in files],
        "temp_dirs": [{"path": p} for p in temp_dirs],
        "tasks": _dedup(tasks, ("path", "name")),
        "run_keys": _dedup(run_keys, ("location", "name")),
        "firewall_rules": _dedup(firewall_rules, ("name",)),
        "services": _dedup(services, ("name",)),
        "processes": _dedup(processes, ("pid", "name")),
    }
    return norm, refused


def _unique_paths(values: list[str]) -> list[str]:
    seen, out = set(), []
    for v in values:
        k = str(v).casefold()
        if k not in seen:
            seen.add(k)
            out.append(str(v))
    return out


def _preview_for_manifests(manifests: list[dict]) -> dict:
    actions = {k: [] for k in _EMPTY_ARTIFACT_KINDS}
    refused: list[dict] = []
    runs = []
    for m in manifests:
        norm, ref = _normalize_artifacts(m.get("artifacts") or {})
        for k in actions:
            actions[k].extend(norm[k])
        refused.extend({"run_id": m.get("run_id"), **r} for r in ref)
        runs.append({"run_id": m.get("run_id"), "host": m.get("host"),
                     "tag": m.get("tag"), "created_at": m.get("created_at")})
    counts = {k: len(actions[k]) for k in actions}
    unverified = sum(
        1 for k in actions for item in actions[k]
        if isinstance(item, dict) and item.get("unverified"))
    note = "preview only — nothing was changed"
    if unverified:
        note += ("; entries marked unverified=true are before/after diff additions not "
                 "attributed to the experiment — run_experiment(cleanup=True) does not "
                 "remove them automatically; cleanup_apply(confirm=True) will")
    return {
        "ok": True,
        "dry_run": True,
        "runs": runs,
        "actions": actions,
        "counts": counts,
        "total": sum(counts.values()),
        "unverified_total": unverified,
        "refused": refused,
        "note": note,
    }


_APPLY_BODY_TAIL = r"""
$res=[ordered]@{files=@();temp_dirs=@();tasks=@();run_keys=@();firewall_rules=@();
services=@();processes=@();errors=@()};
foreach($p in @($spec.files)){
  try{$ex=Test-Path -LiteralPath $p;
    if($ex){Remove-Item -LiteralPath $p -Force -ErrorAction Stop};
    $res.files+=@{path=$p;existed=[bool]$ex;changed=[bool]($ex -and -not (Test-Path -LiteralPath $p))}
  }catch{$res.errors+=@{kind='file';target=$p;error=$_.Exception.Message}}
};
foreach($p in @($spec.temp_dirs)){
  try{$ex=Test-Path -LiteralPath $p;
    if($ex){Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction Stop};
    $res.temp_dirs+=@{path=$p;existed=[bool]$ex;changed=[bool]($ex -and -not (Test-Path -LiteralPath $p))}
  }catch{$res.errors+=@{kind='temp_dir';target=$p;error=$_.Exception.Message}}
};
foreach($t in @($spec.tasks)){
  try{$task=Get-ScheduledTask -TaskName $t.name -TaskPath $t.path -ErrorAction SilentlyContinue;
    $ex=$null -ne $task;
    if($ex){Unregister-ScheduledTask -TaskName $t.name -TaskPath $t.path -Confirm:$false -ErrorAction Stop};
    $res.tasks+=@{name=$t.name;path=$t.path;existed=[bool]$ex;changed=[bool]$ex}
  }catch{$res.errors+=@{kind='task';target=$t.name;error=$_.Exception.Message}}
};
foreach($k in @($spec.run_keys)){
  try{$has=$false;
    if(Test-Path -LiteralPath $k.location){
      $it=Get-ItemProperty -LiteralPath $k.location -Name $k.name -ErrorAction SilentlyContinue;
      if($null -ne $it){$has=$true}
    };
    if($has){Remove-ItemProperty -LiteralPath $k.location -Name $k.name -ErrorAction Stop};
    $res.run_keys+=@{location=$k.location;name=$k.name;existed=[bool]$has;changed=[bool]$has}
  }catch{$res.errors+=@{kind='run_key';target=$k.name;error=$_.Exception.Message}}
};
foreach($f in @($spec.firewall_rules)){
  try{$rule=@(Get-NetFirewallRule -ErrorAction SilentlyContinue|Where-Object{$_.Name -ceq $f.name}|Select-Object -First 1);
    $ex=$rule.Count -gt 0;
    if($ex){Remove-NetFirewallRule -Name $rule[0].Name -ErrorAction Stop};
    $res.firewall_rules+=@{name=$f.name;existed=[bool]$ex;changed=[bool]$ex}
  }catch{$res.errors+=@{kind='firewall_rule';target=$f.name;error=$_.Exception.Message}}
};
foreach($s in @($spec.services)){
  try{$svc=@(Get-Service -ErrorAction SilentlyContinue|Where-Object{$_.Name -ceq $s.name}|Select-Object -First 1);
    $ex=$svc.Count -gt 0;
    if($ex){Stop-Service -Name $svc[0].Name -Force -ErrorAction SilentlyContinue;
      & sc.exe delete $svc[0].Name | Out-Null; $ok=($LASTEXITCODE -eq 0)}
    else{$ok=$true};
    $res.services+=@{name=$s.name;existed=[bool]$ex;changed=[bool]($ex -and $ok)}
  }catch{$res.errors+=@{kind='service';target=$s.name;error=$_.Exception.Message}}
};
foreach($p in @($spec.processes)){
  try{$pr=Get-CimInstance Win32_Process -Filter ("ProcessId=" + [int]$p.pid) -ErrorAction SilentlyContinue;
    if($null -eq $pr){$res.processes+=@{pid=[int]$p.pid;name=$p.name;status='not_found';changed=$false}}
    elseif(($pr.Name -ieq $p.name) -or ($pr.Name -ieq ($p.name + '.exe')) -or (($p.name + '.exe') -ieq $pr.Name)){
      & taskkill /PID $p.pid /T /F 2>$null | Out-Null;
      $res.processes+=@{pid=[int]$p.pid;name=$p.name;status='killed';changed=$true}
    } else {
      $res.processes+=@{pid=[int]$p.pid;name=$p.name;status='name_mismatch';
        actual=$pr.Name;changed=$false}
    }
  }catch{$res.errors+=@{kind='process';target=$p.pid;error=$_.Exception.Message}}
};
$result=$res
"""


def _apply_manifest(ctx, manifest: dict, *, include_unverified: bool = True) -> dict:
    norm, refused = _normalize_artifacts(manifest.get("artifacts") or {})
    skipped = {k: 0 for k in _EMPTY_ARTIFACT_KINDS}
    if not include_unverified:
        # Before/after baseline diff additions may belong to unrelated concurrent activity
        # (Windows Update, another admin). Automatic run_experiment cleanup skips them;
        # explicit cleanup_apply(confirm=True) removes them after the operator reviews the
        # preview.
        for kind in ("tasks", "run_keys", "firewall_rules", "services"):
            kept = []
            for item in norm[kind]:
                if item.get("unverified"):
                    skipped[kind] += 1
                else:
                    kept.append(item)
            norm[kind] = kept
    if not any(norm.values()):
        return {"run_id": manifest.get("run_id"), "host": manifest.get("host"),
                "changed": {k: 0 for k in _EMPTY_ARTIFACT_KINDS},
                "skipped_unverified": skipped,
                "errors": [], "refused": refused,
                "note": ("nothing to clean (unverified diff-derived artifacts skipped)"
                         if any(skipped.values()) else "nothing to clean")}
    host = manifest.get("host")
    spec = {
        "files": [x["path"] for x in norm["files"]],
        "temp_dirs": [x["path"] for x in norm["temp_dirs"]],
        "tasks": norm["tasks"], "run_keys": norm["run_keys"],
        "firewall_rules": norm["firewall_rules"], "services": norm["services"],
        "processes": norm["processes"],
    }
    body = "$ErrorActionPreference='Continue';$spec=(" + ps.ps_string(
        json.dumps(spec, ensure_ascii=False)) + " | ConvertFrom-Json);" + _APPLY_BODY_TAIL
    data = ctx.exec_json(body, host=host, elevated=True, timeout=300)
    if not isinstance(data, dict):
        data = {"errors": [{"kind": "apply", "error": f"unexpected result: {data!r}"}]}
    changed = {}
    for k in _EMPTY_ARTIFACT_KINDS:
        rows = data.get(k) or []
        if isinstance(rows, dict):
            rows = [rows]
        changed[k] = sum(1 for r in rows if isinstance(r, dict) and r.get("changed"))
    out = {
        "run_id": manifest.get("run_id"), "host": host,
        "changed": changed, "skipped_unverified": skipped,
        "errors": data.get("errors") or [],
        "refused": refused,
        "details": {k: data.get(k) for k in _EMPTY_ARTIFACT_KINDS if data.get(k)},
    }
    return out


def _apply_manifests(ctx, manifests: list[dict], *,
                     include_unverified: bool = True) -> dict:
    per_run = []
    totals = {k: 0 for k in _EMPTY_ARTIFACT_KINDS}
    skipped = {k: 0 for k in _EMPTY_ARTIFACT_KINDS}
    errors: list[dict] = []
    refused: list[dict] = []
    for m in manifests:
        res = _apply_manifest(ctx, m, include_unverified=include_unverified)
        per_run.append(res)
        for k in totals:
            totals[k] += int((res.get("changed") or {}).get(k) or 0)
            skipped[k] += int((res.get("skipped_unverified") or {}).get(k) or 0)
        errors.extend(res.get("errors") or [])
        refused.extend({"run_id": m.get("run_id"), **r} for r in res.get("refused") or [])
        if res.get("note") != "nothing to clean":
            m["last_cleanup"] = {
                "at": _utc_now(),
                "changed": res.get("changed"),
                "errors": res.get("errors") or [],
                "refused": res.get("refused") or [],
            }
            try:
                _save_manifest(m)
            except Exception:  # noqa: BLE001 — cleanup result already computed
                pass
    return {
        "ok": not errors,
        "run_ids": [m.get("run_id") for m in manifests],
        "changed": totals,
        "skipped_unverified": skipped,
        "errors": errors[:100],
        "refused": refused,
        "per_run": per_run,
    }


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _cap_list(items: Any, limit: int = 200) -> tuple[list, bool]:
    if not isinstance(items, list):
        return [], False
    return items[:limit], len(items) > limit


# ---------------------------------------------------------------------------
# run_experiment orchestration
# ---------------------------------------------------------------------------
def _cap_conn(c: dict) -> dict:
    return {
        "pid": c.get("pid"),
        "protocol": c.get("protocol"),
        "local_address": c.get("local_address"),
        "local_port": c.get("local_port"),
        "remote_address": c.get("remote_address"),
        "remote_port": c.get("remote_port"),
        "state": c.get("state"),
        "first_seen": c.get("first_seen"),
    }


def _cap_proc(p: dict) -> dict:
    return {
        "pid": p.get("pid"),
        "ppid": p.get("ppid"),
        "name": p.get("name"),
        "command_line": p.get("command_line"),
        "executable": p.get("executable"),
        "alive": p.get("alive"),
        "lifetime_s": p.get("lifetime_s"),
        "exited_at": p.get("exited_at"),
        "parent_tracked": p.get("parent_tracked"),
    }


def _change_section(sec: Any, limit: int = 100) -> Any:
    if not isinstance(sec, dict):
        return sec
    out: dict = {}
    for key in ("added", "removed", "modified"):
        if key in sec:
            vals = sec.get(key)
            if isinstance(vals, list):
                out[key], out[f"{key}_truncated"] = _cap_list(vals, limit)
                out[f"{key}_count"] = len(vals)
            else:
                out[key] = vals
    for key in ("common_count", "baseline_truncated", "current_truncated"):
        if key in sec:
            out[key] = sec[key]
    return out


def _outbound_tcp(connections: list, tracked_pids: set[int]) -> tuple[list[dict], bool]:
    out = []
    for c in connections or []:
        if not isinstance(c, dict):
            continue
        if str(c.get("protocol") or "").lower() != "tcp":
            continue
        if str(c.get("state") or "").lower() == "listen":
            continue
        ra = str(c.get("remote_address") or "")
        if ra in ("", "0.0.0.0", "::"):
            continue
        try:
            pid = int(c.get("pid"))
        except (TypeError, ValueError):
            pid = None
        if tracked_pids and pid is not None and pid not in tracked_pids:
            continue
        out.append(_cap_conn(c))
    return _cap_list(out, 200)


def _report_processes(procs: list) -> tuple[list[dict], bool]:
    rows = [_cap_proc(p) for p in procs or [] if isinstance(p, dict)]
    return _cap_list(rows, 200)


def _attribute_defender_events(events: list, procs_raw: list,
                               remote_path: str = "") -> tuple[list, int]:
    """Annotate Defender events whose process name/path matches the tracked test process
    tree (by image basename -> tracked PIDs) or whose path falls under the uploaded target."""
    name_pids: dict = {}
    for p in procs_raw or []:
        if not isinstance(p, dict):
            continue
        nm = str(p.get("name") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if not nm:
            continue
        try:
            pid = int(p["pid"]) if p.get("pid") is not None else None
        except (TypeError, ValueError):
            pid = None
        if pid is not None:
            name_pids.setdefault(nm, set()).add(pid)
    target = str(remote_path or "").lower()
    attributed = 0
    out = []
    for e in events or []:
        if not isinstance(e, dict):
            out.append(e)
            continue
        e = dict(e)
        proc = str(e.get("process") or "").replace("/", "\\")
        base = proc.rsplit("\\", 1)[-1].lower()
        pids = sorted(name_pids.get(base, set())) if base else []
        ev_path = str(e.get("path") or "")
        path_match = bool(target and target in ev_path.lower())
        if pids or path_match:
            e["attribution"] = {"pids": pids, "remote_path_match": path_match}
            attributed += 1
        out.append(e)
    return out, attributed


def register(mcp, ctx) -> None:
    @mcp.tool
    def run_experiment(
        local_path: str = "",
        remote_path: str = "",
        command: str = "",
        args: str = "",
        host: Optional[str] = None,
        cwd: str = "",
        wait_timeout: int = 60,
        elevated: bool = False,
        as_user: bool = False,
        session_id: Optional[int] = None,
        cleanup: bool = True,
        watch_paths: Optional[list[str]] = None,
        poll_interval: float = 0.5,
        max_depth: int = 3,
        max_files: int = 5000,
        include_screenshot: bool = False,
        tag: str = "",
        mcp_ctx: Context | None = None,
    ) -> dict:
        """One-call lab execution + evidence report. Uploads local_path to remote_path with SHA-256 verification (or uses an existing remote_path when local_path is empty), launches command/args (default: remote_path) while monitoring, then reports the process tree/exit code, outbound TCP connections attributed to test PIDs, Defender events 1115/1116/1117/1006/2001 in the run window, files/tasks/services/startup/registry Run-key changes, optional screenshot, and a cleanup preview. cleanup=True also removes the recorded artifacts; cleanup=False leaves them and returns run_id for cleanup_preview/cleanup_apply. elevated/as_user are mutually exclusive; tag groups runs for later cleanup."""
        if not local_path and not remote_path and not command:
            return {"ok": False, "error": "provide local_path, remote_path, or command"}
        if local_path and not os.path.isfile(local_path):
            return {"ok": False, "error": f"not a file: {local_path}"}
        if not (1 <= int(wait_timeout) <= 3600):
            return {"ok": False, "error": "wait_timeout must be between 1 and 3600 seconds"}
        if not (0.1 <= float(poll_interval) <= 60):
            return {"ok": False, "error": "poll_interval must be between 0.1 and 60 seconds"}
        if not (0 <= int(max_depth) <= 64):
            return {"ok": False, "error": "max_depth must be between 0 and 64"}
        if not (1 <= int(max_files) <= 100000):
            return {"ok": False, "error": "max_files must be between 1 and 100000"}
        if elevated and as_user:
            return {"ok": False, "error": "elevated=True and as_user=True are mutually exclusive"}
        if session_id is not None and not as_user:
            return {"ok": False, "error": "session_id only applies with as_user=True"}
        if tag and (not isinstance(tag, str) or len(tag) > 128):
            return {"ok": False, "error": "tag must be a string of at most 128 characters"}

        alias = ctx.resolve(host).alias
        run_id = f"exp_{time.strftime('%Y%m%d_%H%M%S')}_{os.urandom(3).hex()}"
        prog = Progress(mcp_ctx, 100)
        artifacts = _empty_artifacts()
        upload_info: dict = {}
        target_cmd = (command or "").strip()
        created_remote = False

        if local_path:
            with open(local_path, "rb") as f:
                data = f.read()
            sha = hashlib.sha256(data).hexdigest()
            if not remote_path:
                remote_path = f"{REMOTE_TMP}\\winrdp_exp_{run_id}\\{os.path.basename(local_path)}"
                artifacts["temp_dirs"].append({"path": ntpath.dirname(remote_path)})
            prog.report(5, f"uploading {os.path.basename(local_path)} ({len(data)} bytes)")
            t = ctx.transport_for(host)
            try:
                t.upload(data, remote_path, timeout=300)
            except Exception as e:  # noqa: BLE001
                return {"ok": False, "stage": "upload",
                        "error": log.redact(f"upload failed: {type(e).__name__}: {str(e)[:1000]}"),
                        "local_path": local_path, "remote_path": remote_path}
            remote_sha = files_tools._remote_sha256(t, remote_path)
            if remote_sha.lower() != sha:
                if cleanup and not is_protected_path(remote_path):
                    try:
                        t.run_ps(f"Remove-Item -LiteralPath {ps.ps_string(remote_path)} -Force "
                                 "-ErrorAction SilentlyContinue", timeout=60)
                    except Exception:  # noqa: BLE001
                        pass
                return {"ok": False, "stage": "upload_verify",
                        "error": "upload verification failed: remote SHA-256 mismatch",
                        "local_path": local_path, "remote_path": remote_path,
                        "sha256": sha, "remote_sha256": remote_sha or None}
            created_remote = True
            artifacts["files"].append({"path": remote_path, "sha256": sha})
            upload_info = {"uploaded": True, "local_path": local_path,
                           "remote_path": remote_path, "bytes": len(data),
                           "sha256": sha, "verified": True}
        else:
            upload_info = {"uploaded": False, "remote_path": remote_path or "",
                           "note": "no local_path supplied; using existing remote path/command"}

        if not target_cmd:
            target_cmd = remote_path
        if not target_cmd:
            return {"ok": False, "error": "no command to run (provide command or remote_path)"}

        prog.report(10, "capturing pre-run state")
        try:
            before = _snapshot_state(ctx, host)
        except Exception as e:  # noqa: BLE001 — keep the experiment usable without a snapshot
            before = {"baseline": {}, "registry": {},
                      "error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}

        started_at = _utc_now()
        prog.report(20, f"launching {target_cmd} (timeout {int(wait_timeout)}s)")
        mon: dict
        try:
            body = monitor._monitor_body(
                launch=True, command=target_cmd, args=args, cwd=cwd, mode="process",
                duration=int(wait_timeout), interval=float(poll_interval),
                watch_paths=watch_paths, max_depth=int(max_depth), max_files=int(max_files),
                max_processes=config.monitor_max_processes(),
                max_connections=config.monitor_max_connections(),
                include_network=True, include_udp=False, include_modified=True,
                include_removed=False, stop_when_exit=True, exit_grace=1.0,
                kill_on_end=False,
            )
            mon = monitor._run_monitor(
                ctx, body, host, elevated=elevated, as_user=as_user,
                session_id=session_id, timeout=int(wait_timeout) + 120,
            )
            if not isinstance(mon, dict):
                mon = {"error": f"monitor returned {type(mon).__name__}"}
        except Exception as e:  # noqa: BLE001 — report evidence/cleanup even if watch failed
            mon = {"error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}
        finished_at = _utc_now()

        prog.report(60, "collecting post-run state and Defender events")
        try:
            after = _snapshot_state(ctx, host)
        except Exception as e:  # noqa: BLE001
            after = {"baseline": {}, "registry": {},
                     "error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}

        # ---- changes ------------------------------------------------------------
        diff_raw = baseline.compare_snapshots(
            {"data": before.get("baseline") or {}},
            {"data": after.get("baseline") or {}})
        changes = {c: _change_section(sec) for c, sec in diff_raw.items()}
        reg_diff = _registry_diff(before.get("registry") or {}, after.get("registry") or {})
        changes["registry"] = {
            "added": reg_diff["added"][:100],
            "modified": reg_diff["modified"][:100],
            "removed": reg_diff["removed"][:100],
            "counts": {k: len(reg_diff[k]) for k in ("added", "modified", "removed")},
        }
        changes["summary"] = {
            c: {k: v for k, v in sec.items() if k.endswith("_count")}
            for c, sec in changes.items() if isinstance(sec, dict) and "added_count" in sec
        }
        # Record observed before/after diff additions as *unverified* artifacts: they may
        # belong to unrelated concurrent host activity, so cleanup=False preview shows them
        # and explicit cleanup_apply(confirm=True) can remove them, but run_experiment's
        # automatic cleanup does not delete them.
        for t_item in (diff_raw.get("tasks") or {}).get("added") or []:
            if isinstance(t_item, dict) and t_item.get("name"):
                artifacts["tasks"].append({"name": t_item["name"],
                                           "path": t_item.get("path") or "\\",
                                           "unverified": True})
        for f_item in (diff_raw.get("firewall") or {}).get("added") or []:
            if isinstance(f_item, dict) and f_item.get("name"):
                artifacts["firewall_rules"].append({"name": f_item["name"],
                                                    "unverified": True})
        for s_item in (diff_raw.get("services") or {}).get("added") or []:
            if isinstance(s_item, dict) and s_item.get("name"):
                artifacts["services"].append({"name": s_item["name"],
                                              "unverified": True})
        for k_item in reg_diff["added"]:
            artifacts["run_keys"].append({"location": k_item["location"],
                                          "name": k_item["name"],
                                          "unverified": True})

        # ---- processes / network / files ----------------------------------------
        procs_raw = mon.get("processes") or []
        procs_compact, procs_trunc = _report_processes(procs_raw)
        tracked_pids = set()
        for p in procs_raw:
            if isinstance(p, dict) and p.get("pid") is not None:
                try:
                    tracked_pids.add(int(p["pid"]))
                except (TypeError, ValueError):
                    pass
                if p.get("name"):
                    artifacts["processes"].append({"pid": p.get("pid"), "name": p.get("name")})
        outbound, conn_trunc = _outbound_tcp(mon.get("connections") or [], tracked_pids)
        process_section = {
            "root_pid": mon.get("root_pid"),
            "root_pids": mon.get("root_pids") or [],
            "exit_code": mon.get("exit_code"),
            "root_alive": mon.get("root_alive"),
            "root_exited": mon.get("root_exited"),
            "timed_out": bool(mon.get("root_alive")) or (
                "root_exited" in mon and not bool(mon.get("root_exited"))),
            "duration_s": mon.get("duration_s"),
            "killed_pids": mon.get("killed_pids") or [],
            "processes": procs_compact,
            "processes_truncated": bool(mon.get("processes_truncated")) or procs_trunc,
        }
        if mon.get("error"):
            process_section["error"] = mon["error"]
        files_sec = mon.get("files") or {}
        files_new, _ = _cap_list(files_sec.get("new") or [], 200)
        files_mod, _ = _cap_list(files_sec.get("modified") or [], 200)
        files_rem, _ = _cap_list(files_sec.get("removed") or [], 200)
        files_section = {
            "watched_roots": files_sec.get("watched_roots") or [],
            "new": files_new, "modified": files_mod, "removed": files_rem,
            "truncated": bool(files_sec.get("truncated")),
        }

        # ---- Defender events in the exact run window ----------------------------
        try:
            dev_events = windows.defender_events_query(
                ctx, host, count=200, event_ids=EXPERIMENT_DEFENDER_IDS,
                oldest_first=True, start_time=started_at, end_time=finished_at)
        except Exception as e:  # noqa: BLE001
            dev_events = [{"error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}]
        if isinstance(dev_events, list) and dev_events and isinstance(dev_events[0], dict) \
                and dev_events[0].get("error") and "event_id" not in dev_events[0]:
            defender_section = {"event_ids": EXPERIMENT_DEFENDER_IDS,
                                "window": {"start": started_at, "end": finished_at},
                                "error": dev_events[0]["error"], "events": []}
        else:
            ev_attributed, ev_attributed_count = _attribute_defender_events(
                dev_events if isinstance(dev_events, list) else [], procs_raw, remote_path)
            ev_capped, ev_trunc = _cap_list(ev_attributed, 200)
            defender_section = {"event_ids": EXPERIMENT_DEFENDER_IDS,
                                "window": {"start": started_at, "end": finished_at},
                                "events": ev_capped, "count": len(ev_capped),
                                "truncated": ev_trunc,
                                "attributed_count": ev_attributed_count,
                                "tracked_pids": sorted(tracked_pids)}

        # ---- optional screenshot -------------------------------------------------
        # Never let screenshot capture abort evidence reporting, manifest saving or cleanup.
        screenshot_section: Optional[dict] = None
        if include_screenshot:
            try:
                raw, err = system_tools._capture_png(
                    ctx, host=host, session_id=session_id if as_user else None)
                if err:
                    screenshot_section = {"ok": False, "error": log.redact(str(err))}
                else:
                    saved = compact.save_binary_output("experiment_screenshot", raw, suffix="png")
                    if saved.get("saved"):
                        screenshot_section = {"ok": True, "path": saved["path"],
                                              "bytes": len(raw),
                                              "sha256": hashlib.sha256(raw).hexdigest()}
                    else:
                        screenshot_section = {
                            "ok": False,
                            "error": log.redact(str(saved.get("error") or "screenshot save failed")),
                            "bytes": len(raw),
                            "sha256": hashlib.sha256(raw).hexdigest()}
            except Exception as e:  # noqa: BLE001 — screenshot is optional evidence
                screenshot_section = {
                    "ok": False,
                    "error": log.redact(f"{type(e).__name__}: {str(e)[:500]}")}

        # ---- manifest, cleanup preview/apply ------------------------------------
        manifest = {
            "run_id": run_id,
            "host": alias,
            "tag": tag,
            "created_at": _utc_now(),
            "remote_path": remote_path,
            "command": target_cmd,
            "args": args,
            "uploaded": bool(created_remote),
            "artifacts": {k: _dedup(v, _ARTIFACT_KEYS.get(k, ("path",)))
                          for k, v in artifacts.items()},
        }
        manifest_path = ""
        try:
            manifest_path = _save_manifest(manifest)
        except Exception as e:  # noqa: BLE001 — report still useful
            manifest_path = f"(save failed: {e})"
        preview = _preview_for_manifests([manifest])
        if cleanup:
            apply_res = _apply_manifests(ctx, [manifest], include_unverified=False)
            cleanup_section = {
                "preview": {"counts": preview["counts"], "refused": preview["refused"],
                            "unverified_total": preview.get("unverified_total", 0)},
                "applied": True, "changed": apply_res["changed"],
                "unverified_not_applied": apply_res.get("skipped_unverified", {}),
                "errors": apply_res["errors"][:50],
                "refused": apply_res["refused"],
            }
            if preview.get("unverified_total"):
                cleanup_section["note"] = (
                    "unverified diff-derived changes were not deleted automatically; review "
                    "cleanup_preview and use cleanup_apply(run_id=..., confirm=True) if they "
                    "belong to the experiment")
        else:
            cleanup_section = {
                "preview": preview, "applied": False,
                "note": ("cleanup=False: artifacts left in place; call "
                         f"cleanup_apply(run_id='{run_id}', confirm=True) to remove them"),
            }

        ok = not mon.get("error")
        report: dict = {
            "ok": ok,
            "run_id": run_id,
            "host": alias,
            "tag": tag,
            "window": {"start": started_at, "end": finished_at},
            "upload": upload_info,
            "command": {"executable": target_cmd, "args": args, "cwd": cwd,
                        "elevated": bool(elevated), "as_user": bool(as_user),
                        "session_id": session_id},
            "process": process_section,
            "network": {"tcp_outbound": outbound, "truncated": conn_trunc,
                        "network_error": mon.get("network_error")},
            "defender": defender_section,
            "changes": changes,
            "files": files_section,
            "screenshot": screenshot_section,
            "cleanup": cleanup_section,
            "manifest_path": manifest_path,
        }
        if mon.get("error"):
            report["error"] = mon["error"]
        if before.get("error") or after.get("error"):
            report["snapshot_errors"] = {
                k: v for k, v in (("before", before.get("error")),
                                  ("after", after.get("error"))) if v
            }
        prog.report(100, "experiment complete")
        return report

    @mcp.tool
    def cleanup_preview(run_id: str = "", host: Optional[str] = None,
                        tag: str = "", session: str = "") -> dict:
        """Read-only preview of artifacts an experiment created on a host (uploaded files, temp dirs, scheduled tasks, registry Run keys, firewall rules, services, processes). Select by run_id or by tag/session; host filters by alias. Never mutates the box; protected system paths are listed under refused instead of actions."""
        host_alias = ctx.resolve(host).alias if host is not None else ""
        try:
            manifests = _load_manifests(run_id, tag, session, host_alias)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "dry_run": True,
                    "error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}
        return _preview_for_manifests(manifests)

    @mcp.tool
    def cleanup_apply(run_id: str = "", host: Optional[str] = None,
                      tag: str = "", session: str = "",
                      confirm: bool = False) -> dict:
        """Apply cleanup for one experiment run (run_id) or every run with a tag/session. Requires explicit confirm=True; without it returns the preview and makes no changes. Stops recorded processes (matching PID+name), unregisters added tasks, removes added firewall rules/services/Run-key values, and deletes uploaded files/temp dirs. Protected system paths are refused. Idempotent: already-cleaned items report changed=false."""
        host_alias = ctx.resolve(host).alias if host is not None else ""
        try:
            manifests = _load_manifests(run_id, tag, session, host_alias)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}
        if not confirm:
            prev = _preview_for_manifests(manifests)
            return {"ok": False, "needs_confirmation": True,
                    "error": ("explicit confirmation required: pass confirm=True to delete "
                              "artifacts/processes listed in preview"),
                    "preview": prev}
        res = _apply_manifests(ctx, manifests)
        res["confirmed"] = True
        return res


_ARTIFACT_KEYS = {
    "files": ("path",), "temp_dirs": ("path",), "tasks": ("path", "name"),
    "run_keys": ("location", "name"), "firewall_rules": ("name",),
    "services": ("name",), "processes": ("pid", "name"),
}
