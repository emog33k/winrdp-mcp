"""Fleet test matrix: run the same local file or PowerShell script across many hosts.

Each host gets an isolated timeout and its own upload path, bounded parallelism, and a
consistent structured pass/fail result; the report also gives a simple diff of return
codes and stdout/stderr across hosts.
"""

from __future__ import annotations

import hashlib
import os
import queue
import re
import threading
import time
from typing import Optional

from .. import config, log, ps
from ..config import REMOTE_TMP
from ..progress import Context, Progress
from . import files as files_tools
from . import hosts as hosts_tools

# Extra wall-clock grace on top of a host's timeout before the scheduler marks a worker
# hung and moves on. Real transports already bound calls by timeout; this is the backstop
# for a transport that ignores its timeout.
_HOST_GRACE = 2.0


def _safe_part(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", str(value or ""))[:48] or "host"


def _norm_out(text: str) -> str:
    return (text or "").replace("\r\n", "\n").replace("\r", "\n")


def _digest(text: str) -> str:
    return hashlib.sha256(_norm_out(text).encode("utf-8", "replace")).hexdigest()


def _groups(rows: dict[str, dict], field: str) -> list[dict]:
    buckets: dict[str, list[str]] = {}
    preview: dict[str, str] = {}
    lengths: dict[str, int] = {}
    for alias, res in rows.items():
        val = _norm_out(str(res.get(field) or ""))
        h = _digest(val)
        buckets.setdefault(h, []).append(alias)
        preview.setdefault(h, val[:400])
        lengths.setdefault(h, len(val))
    out = []
    for h, hosts in sorted(buckets.items(), key=lambda kv: sorted(kv[1])[0]):
        out.append({"sha256": h, "hosts": sorted(hosts), "chars": lengths[h],
                    "preview": preview[h]})
    return out


def _diff_results(rows: dict[str, dict]) -> dict:
    rc_groups: dict[str, list[str]] = {}
    for alias, res in rows.items():
        key = str(res.get("rc")) if res.get("rc") is not None else str(res.get("status") or "error")
        rc_groups.setdefault(key, []).append(alias)
    stdout_groups = _groups(rows, "stdout")
    stderr_groups = _groups(rows, "stderr")
    return {
        "rc_groups": {k: sorted(v) for k, v in sorted(rc_groups.items())},
        "stdout_groups": stdout_groups,
        "stderr_groups": stderr_groups,
        "identical_stdout": len(stdout_groups) <= 1,
        "identical_stderr": len(stderr_groups) <= 1,
    }


def _run_targets(targets: list[str], run_one, timeout: float, max_parallel: int) -> dict[str, dict]:
    """Run ``run_one(alias)`` with bounded parallelism and per-host timeouts.

    A worker that hangs past ``timeout + _HOST_GRACE`` is marked timed out and its slot is
    freed so the rest of the fleet continues; the hung thread is a daemon and its late
    result is ignored.
    """
    results: dict[str, dict] = {}
    pending = list(targets)
    active: dict[str, float] = {}
    done_q: "queue.Queue[tuple[str, dict]]" = queue.Queue()
    workers = max(1, int(max_parallel))

    def worker(alias: str) -> None:
        try:
            res = run_one(alias)
        except Exception as e:  # noqa: BLE001 — one host must not break the matrix
            msg = str(e)
            low = msg.lower()
            status = "timeout" if ("timed out" in low or "timeout" in low) else "error"
            res = {"host": alias, "ok": False, "status": status, "rc": None,
                   "stdout": "", "stderr": "",
                   "error": log.redact(f"{type(e).__name__}: {msg[:800]}")}
        done_q.put((alias, res))

    while pending or active:
        while pending and len(active) < workers:
            alias = pending.pop(0)
            active[alias] = time.time()
            threading.Thread(target=worker, args=(alias,), daemon=True).start()
        if not active:
            continue
        try:
            alias, res = done_q.get(timeout=0.05)
            if alias in active:
                del active[alias]
                results[alias] = res
        except queue.Empty:
            pass
        now = time.time()
        for alias in list(active):
            if now - active[alias] > float(timeout) + _HOST_GRACE:
                del active[alias]
                results[alias] = {
                    "host": alias, "ok": False, "status": "timeout", "rc": None,
                    "stdout": "", "stderr": "",
                    "error": (f"timed out after {timeout}s (isolated per-host timeout; "
                              "the host did not return in time)"),
                    "duration_s": round(float(timeout) + _HOST_GRACE, 2),
                }
    return results


def register(mcp, ctx) -> None:
    @mcp.tool
    def run_matrix(
        aliases: str = "",
        tag: str = "",
        local_path: str = "",
        script: str = "",
        remote_path: str = "",
        args: str = "",
        command: str = "",
        timeout: int = 120,
        max_parallel: int = 8,
        elevated: bool = False,
        as_user: bool = False,
        cleanup: bool = True,
        max_output: int = 0,
        mcp_ctx: Context | None = None,
    ) -> dict:
        """Run the same local file or PowerShell script across hosts (aliases csv or tag) with bounded parallelism and isolated per-host timeouts. Provide exactly one of local_path (uploaded to a unique remote path, verified SHA-256, then run with command/args; default command = remote_path) or script (inline PowerShell). Results are keyed by alias with ok/status (passed|failed|timeout|error)/rc/stdout/stderr/duration/cleanup, plus summary and a simple diff (rc/stdout/stderr groups) between hosts. cleanup=True removes the uploaded file after each host. max_output caps each stream (0=server default, -1=unlimited)."""
        if bool(local_path) == bool(script):
            return {"ok": False, "error": "provide exactly one of local_path or script"}
        if local_path and not os.path.isfile(local_path):
            return {"ok": False, "error": f"not a file: {local_path}"}
        if not (1 <= int(timeout) <= 3600):
            return {"ok": False, "error": "timeout must be between 1 and 3600 seconds"}
        if not (1 <= int(max_parallel) <= 64):
            return {"ok": False, "error": "max_parallel must be between 1 and 64"}
        if elevated and as_user:
            return {"ok": False, "error": "elevated=True and as_user=True are mutually exclusive"}

        targets = hosts_tools._select(ctx, aliases, tag)
        if not targets:
            return {"ok": False, "error": "no matching hosts"}

        matrix_id = f"{time.strftime('%Y%m%d_%H%M%S')}_{os.urandom(3).hex()}"
        data = b""
        local_sha = ""
        if local_path:
            with open(local_path, "rb") as f:
                data = f.read()
            local_sha = hashlib.sha256(data).hexdigest()
        limit = config.resolve_max_output(max_output)
        prog = Progress(mcp_ctx, len(targets))
        completed = 0
        lock = threading.Lock()

        def note_done(alias: str) -> None:
            nonlocal completed
            with lock:
                completed += 1
                n = completed
            prog.report(n, f"{n}/{len(targets)} hosts complete (last: {alias})")

        def run_one(alias: str) -> dict:
            started = time.time()
            res: dict = {"host": alias, "ok": False, "status": "error", "rc": None,
                         "stdout": "", "stderr": "", "duration_s": 0.0}
            uploaded_path = ""
            auto_parent = ""
            upload_info: dict = {}
            cleanup_info: Optional[dict] = None
            t = None
            try:
                if local_path:
                    t = ctx.transport_for(alias)
                    if remote_path:
                        rpath = remote_path
                    else:
                        auto_parent = (f"{REMOTE_TMP}\\winrdp_matrix_{matrix_id}_"
                                       f"{_safe_part(alias)}")
                        rpath = f"{auto_parent}\\{os.path.basename(local_path)}"
                    t.upload(data, rpath, timeout=max(60, min(300, int(timeout) + 60)))
                    uploaded_path = rpath
                    remote_sha = files_tools._remote_sha256(t, rpath)
                    if remote_sha.lower() != local_sha:
                        res.update({"status": "error", "error": (
                            "upload verification failed: remote SHA-256 mismatch "
                            f"({remote_sha or 'unreadable'})")})
                        res["upload"] = {"uploaded": True, "verified": False,
                                         "remote_path": rpath, "sha256": local_sha,
                                         "remote_sha256": remote_sha or None}
                        return res
                    upload_info = {"uploaded": True, "verified": True, "remote_path": rpath,
                                   "bytes": len(data), "sha256": local_sha}
                    exe = (command or rpath)
                    exec_script = (
                        f"& {ps.ps_string(exe)} {args}\n"
                        "$__rc=$LASTEXITCODE; if($null -eq $__rc){$__rc=0}; exit [int]$__rc"
                    )
                else:
                    exec_script = script
                r = ctx.exec_ps(exec_script, host=alias, elevated=elevated, as_user=as_user,
                                timeout=int(timeout), wrap=True)
                out, cut_out, out_bytes = ps.cap_output(r.stdout, limit)
                err, cut_err, err_bytes = ps.cap_output(r.stderr, limit)
                res.update({
                    "ok": r.rc == 0, "status": "passed" if r.rc == 0 else "failed",
                    "rc": r.rc, "stdout": out, "stderr": err,
                    "truncated": cut_out or cut_err,
                    "stdout_bytes": out_bytes, "stderr_bytes": err_bytes,
                })
            except Exception as e:  # noqa: BLE001 — one host's failure is data, not a crash
                msg = str(e)
                low = msg.lower()
                status = "timeout" if ("timed out" in low or "timeout" in low) else "error"
                res.update({"ok": False, "status": status, "error": log.redact(msg[:1000])})
            finally:
                if upload_info:
                    res["upload"] = upload_info
                if uploaded_path and cleanup:
                    try:
                        if t is None:
                            t = ctx.transport_for(alias)
                        cleanup_script = (
                            "$ErrorActionPreference='Stop';"
                            f"$p={ps.ps_string(uploaded_path)};"
                            "if(Test-Path -LiteralPath $p){"
                            "Remove-Item -LiteralPath $p -Force};"
                            "$fileGone=-not (Test-Path -LiteralPath $p);"
                            "$dirGone=$true;")
                        if auto_parent:
                            cleanup_script += (
                                f"$d={ps.ps_string(auto_parent)};"
                                "if(Test-Path -LiteralPath $d){try{"
                                "[IO.Directory]::Delete($d,$false);"
                                "$dirGone=-not (Test-Path -LiteralPath $d)"
                                "}catch{$dirGone=$false}};")
                        cleanup_script += (
                            "'WINRDP_CLEAN_FILE_GONE='+[int]$fileGone;"
                            "'WINRDP_CLEAN_DIR_GONE='+[int]$dirGone")
                        r = t.run_ps(cleanup_script, timeout=30)
                        out = r.stdout or ""
                        removed = (getattr(r, "rc", 1) == 0
                                   and "WINRDP_CLEAN_FILE_GONE=1" in out)
                        dir_removed = (not auto_parent
                                       or "WINRDP_CLEAN_DIR_GONE=1" in out)
                        cleanup_info = {"removed_upload": bool(removed),
                                        "remote_path": uploaded_path}
                        if auto_parent:
                            cleanup_info["remote_dir"] = auto_parent
                            cleanup_info["removed_dir"] = bool(dir_removed)
                        if not removed or not dir_removed:
                            cleanup_info["rc"] = getattr(r, "rc", None)
                            cleanup_info["error"] = log.redact(
                                (r.stderr or "").strip()[:500]
                                or "cleanup could not verify removal")
                    except Exception as e:  # noqa: BLE001
                        cleanup_info = {"removed_upload": False, "remote_path": uploaded_path,
                                        "error": log.redact(f"{type(e).__name__}: {str(e)[:500]}")}
                        if auto_parent:
                            cleanup_info["remote_dir"] = auto_parent
                            cleanup_info["removed_dir"] = False
                    res["cleanup"] = cleanup_info
                res["duration_s"] = round(time.time() - started, 2)
            note_done(alias)
            return res

        overall_start = time.time()
        results = _run_targets(targets, run_one, timeout=timeout, max_parallel=max_parallel)
        # Keep the caller's target order for deterministic reports.
        ordered = {alias: results.get(alias, {
            "host": alias, "ok": False, "status": "error", "rc": None, "stdout": "",
            "stderr": "", "error": "no result", "duration_s": 0.0}) for alias in targets}
        passed = sum(1 for r in ordered.values() if r.get("status") == "passed")
        failed = sum(1 for r in ordered.values() if r.get("status") == "failed")
        timed_out = sum(1 for r in ordered.values() if r.get("status") == "timeout")
        errors = sum(1 for r in ordered.values() if r.get("status") == "error")
        return {
            "ok": failed == 0 and timed_out == 0 and errors == 0,
            "matrix_id": matrix_id,
            "targets": targets,
            "summary": {
                "total": len(targets), "passed": passed, "failed": failed,
                "timed_out": timed_out, "errors": errors,
                "duration_s": round(time.time() - overall_start, 2),
                "timeout_s": int(timeout), "max_parallel": int(max_parallel),
                "mode": "file" if local_path else "script",
                "cleanup": bool(cleanup),
            },
            "results": ordered,
            "diff": _diff_results(ordered),
        }
