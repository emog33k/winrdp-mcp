"""System tools: shell execution, system info, performance, event log, screenshot, power."""

from __future__ import annotations

import base64
from typing import Any, Optional

from .. import compact, config, ps
from ..models import ExecResult

try:  # rich image return when available
    from fastmcp.utilities.types import Image
except Exception:  # pragma: no cover
    Image = None


def _clip(text: str, limit: int) -> tuple[str, bool]:
    """Server-side output cap. limit<=0 means unlimited."""
    clipped, cut, _ = ps.cap_output(text, limit)
    return clipped, cut


def _capture_png(ctx, host=None, session_id: Optional[int] = None) -> tuple[bytes, str]:
    """Capture the interactive desktop as PNG bytes; returns (data, error)."""
    cap = (
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing;"
        "$b=[Windows.Forms.SystemInformation]::VirtualScreen;"
        "$bmp=New-Object Drawing.Bitmap $b.Width,$b.Height;"
        "$g=[Drawing.Graphics]::FromImage($bmp);"
        "$g.CopyFromScreen($b.X,$b.Y,0,0,$bmp.Size);"
        "$ms=New-Object IO.MemoryStream;"
        "$bmp.Save($ms,[Drawing.Imaging.ImageFormat]::Png);"
        "[Convert]::ToBase64String($ms.ToArray())"
    )
    r = ctx.exec_ps(cap, host=host, as_user=True, session_id=session_id, timeout=60)
    b64 = "".join(ln.strip() for ln in r.stdout.splitlines() if ln.strip())
    if not b64:
        return b"", (r.stderr or "no image captured (is an RDP session connected?)")
    try:
        return base64.b64decode(b64), ""
    except Exception as e:  # noqa: BLE001
        return b"", f"invalid screenshot payload: {e}"


def register(mcp, ctx) -> None:
    @mcp.tool
    def run_powershell(
        script: str,
        host: Optional[str] = None,
        elevated: bool = False,
        as_user: bool = False,
        detach: bool = False,
        loopback: bool = False,
        timeout: int = 120,
        kill_on_timeout: bool = False,
        session_id: Optional[int] = None,
        max_output: int = 0,
        plain_text: Optional[bool] = None,
        idempotent: bool = False,
    ) -> Any:
        """Run a PowerShell script on a box (remote; never local unless host uses transport=local). elevated=True runs with a full token (Scheduled Task only when needed; loopback=True forces it); as_user=True runs in the interactive desktop session (session_id optional); detach=True survives disconnect and returns task+logs; kill_on_timeout=True kills the process tree; max_output caps each stream (0=server default 50000 chars, -1=unlimited); plain_text returns stdout as a string. idempotent=True allows one reconnect retry for replay-safe direct WinRM scripts. Errors fail with rc=1. Returns {stdout, stderr, rc, truncated, stdout_bytes, stderr_bytes}."""
        if detach:
            return ctx.run_detached(script, host=host)
        r = ctx.exec_ps(script, host=host, elevated=elevated, as_user=as_user,
                        session_id=session_id, loopback=loopback, timeout=timeout,
                        kill_on_timeout=kill_on_timeout, wrap=True,
                        **({"idempotent": True} if idempotent else {}))
        limit = config.resolve_max_output(max_output)
        out, cut_out, out_bytes, out_path = compact.spill_text(
            r.stdout, limit, tool="run_powershell", stream="stdout")
        err, cut_err, err_bytes, err_path = compact.spill_text(
            r.stderr, limit, tool="run_powershell", stream="stderr")
        effective_plain = (config.env_bool("WINRDP_PLAIN_TEXT", False)
                           if plain_text is None else bool(plain_text))
        if effective_plain:
            return out
        result = {"stdout": out, "stderr": err, "rc": r.rc,
                  "truncated": cut_out or cut_err,
                  "stdout_bytes": out_bytes, "stderr_bytes": err_bytes}
        if out_path:
            result["stdout_full_path"] = out_path
        if err_path:
            result["stderr_full_path"] = err_path
        return result

    @mcp.tool
    def run_cmd(command: str, host: Optional[str] = None, timeout: int = 120,
                max_output: int = 0) -> ExecResult:
        """Run a cmd.exe command line on a box. Returns {stdout, stderr, rc, truncated,
        stdout_bytes, stderr_bytes} (`max_output` caps each stream server-side;
        0 = server default 50000 chars, -1 = unlimited)."""
        t = ctx.transport_for(host)
        r = t.run_cmd(command, timeout=timeout)
        limit = config.resolve_max_output(max_output)
        out, cut_out, out_bytes, out_path = compact.spill_text(
            r.stdout, limit, tool="run_cmd", stream="stdout")
        err, cut_err, err_bytes, err_path = compact.spill_text(
            r.stderr, limit, tool="run_cmd", stream="stderr")
        result = {"stdout": out, "stderr": err, "rc": r.rc,
                  "truncated": cut_out or cut_err,
                  "stdout_bytes": out_bytes, "stderr_bytes": err_bytes}
        if out_path:
            result["stdout_full_path"] = out_path
        if err_path:
            result["stderr_full_path"] = err_path
        return result

    @mcp.tool
    def system_info(host: Optional[str] = None) -> dict:
        """Comprehensive box facts: OS name/version/build/edition, hostname, domain,
        uptime, CPU, memory, disks, IP addresses, and whether it is a server SKU."""
        body = (
            "$os=Get-CimInstance Win32_OperatingSystem;"
            "$cs=Get-CimInstance Win32_ComputerSystem;"
            "$cpu=Get-CimInstance Win32_Processor|Select-Object -First 1;"
            "$disks=@(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3'|ForEach-Object{"
            "@{drive=$_.DeviceID;size_gb=[math]::Round($_.Size/1GB,1);free_gb=[math]::Round($_.FreeSpace/1GB,1)}});"
            "$ips=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True'|"
            "ForEach-Object{$_.IPAddress}|Where-Object{$_ -and $_ -notmatch ':'});"
            "$result=[ordered]@{"
            "hostname=$env:COMPUTERNAME;domain=$cs.Domain;"
            "os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;"
            "os_arch=$os.OSArchitecture;product_type=$os.ProductType;"  # 1=work,2=DC,3=server
            "is_server=($os.ProductType -ne 1);"
            "install_date=$os.InstallDate.ToString('o');"
            "last_boot=$os.LastBootUpTime.ToString('o');"
            "uptime_hours=[math]::Round(((Get-Date)-$os.LastBootUpTime).TotalHours,1);"
            "cpu=$cpu.Name;cpu_cores=$cs.NumberOfLogicalProcessors;"
            "mem_total_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1);"
            "mem_free_gb=[math]::Round($os.FreePhysicalMemory/1MB,1);"
            "disks=$disks;ip_addresses=$ips;"
            "logged_on_user=$cs.UserName}"
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def performance(host: Optional[str] = None, top: int = 8) -> dict:
        """Live CPU %, memory, per-disk free space, and the top processes by memory."""
        body = (
            "$os=Get-CimInstance Win32_OperatingSystem;"
            "$cpu=(Get-CimInstance Win32_Processor|Measure-Object -Property LoadPercentage -Average).Average;"
            f"$procs=@(Get-Process|Sort-Object WorkingSet64 -Descending|Select-Object -First {int(top)}|"
            "ForEach-Object{@{name=$_.ProcessName;pid=$_.Id;mem_mb=[math]::Round($_.WorkingSet64/1MB,1)}});"
            "$result=[ordered]@{"
            "cpu_load_pct=$cpu;"
            "mem_total_mb=[math]::Round($os.TotalVisibleMemorySize/1KB,0);"
            "mem_free_mb=[math]::Round($os.FreePhysicalMemory/1KB,0);"
            "mem_used_pct=[math]::Round(100-($os.FreePhysicalMemory/$os.TotalVisibleMemorySize*100),1);"
            "top_processes=$procs}"
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def event_log(
        log: str = "System",
        count: int = 50,
        level: Optional[str] = None,
        source: Optional[str] = None,
        host: Optional[str] = None,
    ) -> list:
        """Read recent Windows event-log entries. log: System|Application|Security|...
        level: Error|Warning|Information|Critical (optional filter)."""
        level_map = {"critical": 1, "error": 2, "warning": 3, "information": 4, "verbose": 5}
        filt = [f"LogName={ps.ps_string(log)}"]
        if level and level.lower() in level_map:
            filt.append(f"Level={level_map[level.lower()]}")
        if source:
            filt.append(f"ProviderName={ps.ps_string(source)}")
        hashtable = "@{" + ";".join(filt) + "}"
        body = (
            f"$result=@(Get-WinEvent -FilterHashtable {hashtable} -MaxEvents {int(count)} "
            "-ErrorAction SilentlyContinue|ForEach-Object{@{"
            "time=$_.TimeCreated.ToString('o');id=$_.Id;level=$_.LevelDisplayName;"
            "provider=$_.ProviderName;message=($_.Message -replace '\\s+',' ')}})"
        )
        return ps.as_list(ctx.exec_json(body, host=host))

    @mcp.tool
    def screenshot(host: Optional[str] = None, monitor: int = 0,
                   session_id: Optional[int] = None, return_base64: bool = False):
        """Capture the interactive RDP desktop from the logged-on user's session and
        return it as an image block when possible. Requires a connected session;
        session_id picks one on a multi-session host. Large base64 blobs are not returned
        by default: if native image blocks are unavailable the PNG is saved to the local
        outputs dir and its path/metadata returned; pass return_base64=True to explicitly
        request {"image_base64": ...} instead."""
        raw, err = _capture_png(ctx, host=host, session_id=session_id)
        if err:
            return {"error": err}
        if return_base64:
            return {"image_base64": base64.b64encode(raw).decode("ascii"), "format": "png",
                    "bytes": len(raw)}
        if Image is not None:
            return Image(data=raw, format="png")
        saved = compact.save_binary_output("screenshot", raw, suffix="png")
        if not saved.get("saved"):
            return {"ok": False, "format": "png", "bytes": len(raw),
                    "error": f"could not save screenshot: {saved.get('error')}",
                    "hint": "pass return_base64=True to receive the PNG inline"}
        return {"ok": True, "format": "png", "bytes": len(raw), "path": saved["path"],
                "note": "native image return unavailable; saved PNG locally; pass "
                        "return_base64=True to receive image_base64 inline"}

    @mcp.tool
    def reboot(host: Optional[str] = None, delay_seconds: int = 5, force: bool = True) -> dict:
        """Reboot a box after a short delay."""
        flag = "/f " if force else ""
        r = ctx.transport_for(host).run_cmd(f"shutdown /r {flag}/t {int(delay_seconds)}", timeout=30)
        return {"scheduled": r.ok, "stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}

    @mcp.tool
    def power_action(action: str = "shutdown", host: Optional[str] = None,
                     delay_seconds: int = 5) -> dict:
        """Power control. action: shutdown | reboot | logoff | cancel."""
        cmds = {
            "shutdown": f"shutdown /s /f /t {int(delay_seconds)}",
            "reboot": f"shutdown /r /f /t {int(delay_seconds)}",
            "logoff": "shutdown /l",
            "cancel": "shutdown /a",
        }
        if action not in cmds:
            return {"error": f"unknown action '{action}'"}
        r = ctx.transport_for(host).run_cmd(cmds[action], timeout=30)
        return {"ok": r.ok, "stdout": r.stdout, "stderr": r.stderr, "rc": r.rc}
