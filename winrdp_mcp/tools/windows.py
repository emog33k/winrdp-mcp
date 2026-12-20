"""Deeper Windows management: CIM query, features/roles, updates, Defender, env, startup."""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Optional

from .. import log, ps
from ..progress import Context, Progress
from . import _validate as V

DEFENDER_EVENT_IDS = [1116, 1117, 5007]
LAB_DEFENDER_EVENT_IDS = [1115, 1116, 1117, 1006, 2001, 5007]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def defender_events_query(ctx, host, *, count: int = 50, since_hours: int = 0,
                          event_ids: Optional[list[int]] = None,
                          include_raw: bool = False, oldest_first: bool = False,
                          start_time: str = "", end_time: str = "") -> list:
    """Shared Defender operational-event query (used by the tool and run_experiment).

    ``start_time``/``end_time`` are optional ISO-8601 strings narrowing the event window
    (takes precedence over ``since_hours``). Returns a compact list; validation failures
    come back as ``[{"error": ...}]`` like the tool always did.
    """
    ids = list(event_ids) if event_ids is not None else list(DEFENDER_EVENT_IDS)
    if not ids or any(not isinstance(i, int) or i <= 0 or i > 65535 for i in ids):
        return [{"error": "event_ids must be a non-empty list of integers in 1..65535"}]
    if not (1 <= int(count) <= 1000):
        return [{"error": "count must be between 1 and 1000"}]
    if not (0 <= int(since_hours) <= 24 * 365):
        return [{"error": "since_hours must be between 0 and 8760"}]
    id_ps = ",".join(str(int(i)) for i in ids)
    filt = "@{LogName=$log;Id=@(" + id_ps + ")}"
    time_filter = ""
    if start_time:
        time_filter += (
            f"$flt['StartTime']=[DateTimeOffset]::Parse({ps.ps_string(start_time)}).LocalDateTime;"
        )
    elif int(since_hours) > 0:
        time_filter += f"$flt['StartTime']=(Get-Date).AddHours(-{int(since_hours)});"
    if end_time:
        time_filter += (
            f"$flt['EndTime']=[DateTimeOffset]::Parse({ps.ps_string(end_time)}).LocalDateTime;"
        )
    body = (
        "$log='Microsoft-Windows-Windows Defender/Operational';"
        f"$flt={filt};"
        + time_filter
        + f"$ev=@(Get-WinEvent -FilterHashtable $flt -MaxEvents {int(count)} "
        "-ErrorAction SilentlyContinue);"
        + ("$ev=@($ev|Sort-Object TimeCreated);" if oldest_first else "")
        + "$out=@();"
        "foreach($e in $ev){"
        "$data=@{};"
        "try{[xml]$x=$e.ToXml();"
        "foreach($d in @($x.Event.EventData.Data)){"
        "if($d.Name -and $null -ne $d.'#text'){$data[[string]$d.Name]=[string]$d.'#text'}"
        "elseif($d.'#text'){if(-not $data.ContainsKey('Value')){$data['Value']=[string]$d.'#text'}}"
        "}}catch{};"
        "function __v($k){if($data.ContainsKey($k)){return $data[$k]}else{return $null}};"
        "$out+=@{time=if($e.TimeCreated){$e.TimeCreated.ToString('o')}else{$null};"
        "event_id=[int]$e.Id;name=(__v 'Threat Name');threat_id=(__v 'Threat ID');"
        "path=(__v 'Path');process=(__v 'Process Name');action=(__v 'Action Name');"
        "user=(__v 'Detection User');severity=(__v 'Severity Name');"
        "old_value=(__v 'Old Value');new_value=(__v 'New Value');"
        "error=(__v 'Error Description');"
        + ("fields=$data" if include_raw else "fields=$null") +
        "}"
        "};"
        "$result=@($out)"
    )
    return ps.as_list(ctx.exec_json(body, host=host, elevated=True, timeout=180))


def register(mcp, ctx) -> None:
    # ------------------------------------------------------------------ CIM/WMI
    @mcp.tool
    def cim_query(query: Optional[str] = None, class_name: Optional[str] = None,
                  namespace: str = "root/cimv2", host: Optional[str] = None,
                  top: int = 100) -> list:
        """Run a WQL query (or class_name) against CIM/WMI. Values are flattened to strings: arrays space-join and nested objects render as type names."""
        if query:
            src = f"-Query {ps.ps_string(query)}"
        elif class_name:
            src = f"-ClassName {ps.ps_string(class_name)}"
        else:
            return [{"error": "provide query or class_name"}]
        body = (
            f"$result=@(Get-CimInstance {src} -Namespace {ps.ps_string(namespace)} "
            f"-ErrorAction Stop|Select-Object -First {int(top)}|ForEach-Object{{"
            "$h=[ordered]@{};$_.CimInstanceProperties|Where-Object{$null -ne $_.Value}|"
            "ForEach-Object{$h[$_.Name]=[string]$_.Value};$h})"
        )
        return ps.as_list(ctx.exec_json(body, host=host, timeout=120))

    # ------------------------------------------------------------------ features / roles
    @mcp.tool
    def windows_features(action: str = "list", name: Optional[str] = None,
                         host: Optional[str] = None, timeout: int = 900,
                         mcp_ctx: Context | None = None) -> dict:
        """Manage Windows features/roles. action: list|install|remove. Auto-detects Server (Install-WindowsFeature) vs client (optional features). Install/remove run elevated and may need a reboot."""
        detect = "$srv=(Get-CimInstance Win32_OperatingSystem).ProductType -ne 1;"
        if action == "list":
            body = (
                detect +
                "if($srv){$result=@(Get-WindowsFeature|Where-Object{$_.InstallState -ne $null}|"
                "ForEach-Object{@{name=$_.Name;display=$_.DisplayName;state=$_.InstallState.ToString()}})}"
                "else{$result=@(Get-WindowsOptionalFeature -Online|ForEach-Object{@{"
                "name=$_.FeatureName;state=$_.State.ToString()}})}"
            )
            return {"features": ps.as_list(ctx.exec_json(body, host=host, timeout=timeout))}
        if not name:
            return {"error": "provide feature name"}
        if action == "install":
            body = (
                detect +
                f"if($srv){{$r=Install-WindowsFeature -Name {ps.ps_string(name)} -IncludeManagementTools;"
                "$result=@{success=$r.Success;restart_needed=$r.RestartNeeded.ToString()}}"
                f"else{{$r=Enable-WindowsOptionalFeature -Online -FeatureName {ps.ps_string(name)} -All -NoRestart;"
                "$result=@{online=$true;restart_needed=$r.RestartNeeded}}"
            )
        elif action == "remove":
            body = (
                detect +
                f"if($srv){{$r=Uninstall-WindowsFeature -Name {ps.ps_string(name)};"
                "$result=@{success=$r.Success;restart_needed=$r.RestartNeeded.ToString()}}"
                f"else{{$r=Disable-WindowsOptionalFeature -Online -FeatureName {ps.ps_string(name)} -NoRestart;"
                "$result=@{online=$true;restart_needed=$r.RestartNeeded}}"
            )
        else:
            return {"error": "action must be list|install|remove"}
        prog = Progress(mcp_ctx, 100)
        prog.report(15, f"{action} Windows feature '{name}' (can take minutes)")
        out = ctx.run_long_json(body, host=host, timeout=timeout,
                                progress=prog.heartbeat(f"{action} feature {name}"))
        prog.report(100, f"feature {action} finished")
        return out

    # ------------------------------------------------------------------ Windows Update
    @mcp.tool
    def windows_update(action: str = "check", host: Optional[str] = None,
                       timeout: int = 1800, mcp_ctx: Context | None = None) -> dict:
        """Windows Update via the built-in COM API (no extra module needed).
        action: check (list pending) | install (download+install all)."""
        p = Progress(mcp_ctx, 100)
        search = (
            "$s=New-Object -ComObject Microsoft.Update.Session;"
            "$u=$s.CreateUpdateSearcher();"
            "$r=$u.Search('IsInstalled=0 and IsHidden=0');"
        )
        if action == "check":
            body = (
                search +
                "$result=@(@($r.Updates)|ForEach-Object{@{title=$_.Title;"
                "kb=($_.KBArticleIDs -join ',');severity=[string]$_.MsrcSeverity}})"
            )
            return {"pending": ps.as_list(ctx.exec_json(body, host=host, elevated=True, timeout=timeout))}
        if action == "install":
            p.report(10, "searching, downloading and installing Windows updates (can take many minutes)")
            body = (
                search +
                "$col=New-Object -ComObject Microsoft.Update.UpdateColl;"
                "@($r.Updates)|ForEach-Object{[void]$col.Add($_)};"
                "if($col.Count -eq 0){$result=@{installed=0;note='nothing pending'}}else{"
                "$d=$s.CreateUpdateDownloader();$d.Updates=$col;[void]$d.Download();"
                "$i=$s.CreateUpdateInstaller();$i.Updates=$col;$res=$i.Install();"
                "$result=@{installed=$col.Count;result_code=$res.ResultCode;"
                "reboot_required=$res.RebootRequired}}"
            )
            out = ctx.run_long_json(body, host=host, timeout=timeout,
                                    progress=p.heartbeat("installing Windows updates"))
            p.report(100, "Windows Update finished")
            return out
        return {"error": "action must be check|install"}

    @mcp.tool
    def hotfixes(host: Optional[str] = None, top: int = 40) -> list:
        """List installed hotfixes/updates (KB, description, install date)."""
        body = (
            f"$result=@(Get-HotFix|Sort-Object InstalledOn -Descending|Select-Object -First {int(top)}|"
            "ForEach-Object{@{kb=$_.HotFixID;type=$_.Description;"
            "installed=if($_.InstalledOn){$_.InstalledOn.ToString('o')}else{$null}}})"
        )
        return ps.as_list(ctx.exec_json(body, host=host))

    # ------------------------------------------------------------------ Defender
    @mcp.tool
    def defender_status(host: Optional[str] = None) -> dict:
        """Microsoft Defender status: realtime protection, signature age, last scan."""
        body = (
            "$m=Get-MpComputerStatus -ErrorAction SilentlyContinue;"
            "$result=if($m){@{"
            "realtime=$m.RealTimeProtectionEnabled;antivirus_enabled=$m.AntivirusEnabled;"
            "signature_version=$m.AntivirusSignatureVersion;"
            "signature_age_days=$m.AntivirusSignatureAge;"
            "last_quick_scan=[string]$m.QuickScanEndTime;tamper_protection=$m.IsTamperProtected}}"
            "else{@{available=$false}}"
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def defender_realtime(enable: bool, host: Optional[str] = None,
                          confirm: bool = False) -> dict:
        """Enable or disable Defender realtime protection. Runs elevated. Disabling is
        destructive and requires explicit confirm=True; without it no change is made.
        (Tamper Protection may block disabling; disable it in the UI first if needed.)"""
        if not enable and not confirm:
            return {
                "ok": False,
                "needs_confirmation": True,
                "realtime_enabled": None,
                "error": ("disabling Defender realtime protection requires explicit "
                          "confirmation: pass confirm=True; protection was not changed"),
            }
        val = "$false" if enable else "$true"  # DisableRealtimeMonitoring is inverted
        confirmed = "$true" if (not enable and confirm) else "$false"
        body = (
            f"Set-MpPreference -DisableRealtimeMonitoring {val};"
            f"$result=@{{ok=$true;realtime_enabled=${str(enable).lower()};"
            f"confirmed={confirmed}}}"
        )
        return ctx.exec_json(body, host=host, elevated=True)

    @mcp.tool
    def defender_events(count: int = 50, since_hours: int = 0,
                        event_ids: Optional[list[int]] = None,
                        host: Optional[str] = None, include_raw: bool = False,
                        oldest_first: bool = False) -> list:
        """Recent Defender operational events in compact form. Defaults to IDs 1116, 1117, 5007; each entry has time, event_id, name, threat_id, path, process, action, user, severity, old_value, new_value, error. include_raw adds EventData. Filter by since_hours, count (1..1000), event_ids."""
        return defender_events_query(ctx, host, count=count, since_hours=since_hours,
                                     event_ids=event_ids, include_raw=include_raw,
                                     oldest_first=oldest_first)
    @mcp.tool
    def defender_exclusion_add(path: Optional[str] = None, host: Optional[str] = None,
                               extension: Optional[str] = None,
                               process: Optional[str] = None,
                               ip: Optional[str] = None) -> dict:
        """Add a Defender exclusion: a path, extension, process or IP address. Runs elevated."""
        lines = []
        added = []
        if path:
            lines.append(f"Add-MpPreference -ExclusionPath {ps.ps_string(path)}")
            added.append(f"path:{path}")
        if extension:
            lines.append(f"Add-MpPreference -ExclusionExtension {ps.ps_string(extension)}")
            added.append(f"extension:{extension}")
        if process:
            lines.append(f"Add-MpPreference -ExclusionProcess {ps.ps_string(process)}")
            added.append(f"process:{process}")
        if ip:
            lines.append(f"Add-MpPreference -ExclusionIpAddress {ps.ps_string(ip)}")
            added.append(f"ip:{ip}")
        if not lines:
            return {"error": "provide path, extension, process or ip"}
        lines.append("$result=@{ok=$true;added=@(" + ",".join(ps.ps_string(a) for a in added) + ")}")
        return ctx.exec_json(";".join(lines), host=host, elevated=True)

    @mcp.tool
    def defender_exclusions_set(paths: Optional[list[str]] = None,
                                extensions: Optional[list[str]] = None,
                                processes: Optional[list[str]] = None,
                                ips: Optional[list[str]] = None,
                                replace: bool = False,
                                host: Optional[str] = None) -> dict:
        """Set Defender exclusions in bulk. `replace=True` clears existing values of each
        category you supply before adding the new list (e.g. restore a baseline). Only the
        categories passed (not None) are touched. Runs elevated."""
        cats = [
            ("paths", "ExclusionPath", paths),
            ("extensions", "ExclusionExtension", extensions),
            ("processes", "ExclusionProcess", processes),
            ("ips", "ExclusionIpAddress", ips),
        ]
        lines: list[str] = ["$cur=Get-MpPreference -ErrorAction SilentlyContinue;"]
        applied: dict = {}
        for name, param, values in cats:
            if values is None:
                continue
            vals = [str(v) for v in values]
            if replace:
                lines.append(
                    "foreach($v in @($cur.Exclusion" + param.replace("Exclusion", "") + ")){"
                    "if($v){try{Remove-MpPreference -" + param + " $v -ErrorAction SilentlyContinue}catch{}}}"
                )
            for v in vals:
                lines.append(f"Add-MpPreference -{param} {ps.ps_string(v)}")
            applied[name] = vals
        lines.append("$result=@{ok=$true;applied=$applied;replace=" +
                     ("$true" if replace else "$false") + "}")
        # Replace the placeholder with the actual PowerShell hashtable.
        lines[-1] = ("$result=@{ok=$true;replace=" + ("$true" if replace else "$false") +
                     ";counts=@{paths=" + str(len(applied.get("paths", []))) +
                     ";extensions=" + str(len(applied.get("extensions", []))) +
                     ";processes=" + str(len(applied.get("processes", []))) +
                     ";ips=" + str(len(applied.get("ips", []))) + "}}")
        return ctx.exec_json(";".join(lines), host=host, elevated=True)

    @mcp.tool
    def defender_exclusions(host: Optional[str] = None) -> dict:
        """List Defender exclusions: paths, extensions, processes and IP addresses."""
        body = (
            "$p=Get-MpPreference -ErrorAction Stop;"
            "$result=@{paths=@($p.ExclusionPath);extensions=@($p.ExclusionExtension);"
            "processes=@($p.ExclusionProcess);ips=@($p.ExclusionIpAddress)}"
        )
        return ctx.exec_json(body, host=host, elevated=True)

    @mcp.tool
    def defender_exclusion_remove(path: Optional[str] = None,
                                  extension: Optional[str] = None,
                                  process: Optional[str] = None,
                                  host: Optional[str] = None) -> dict:
        """Remove a Defender exclusion by path, extension or process. Provide at least one."""
        if not (path or extension or process):
            return {"error": "provide path, extension or process"}
        lines = []
        removed = []
        if path:
            lines.append(f"Remove-MpPreference -ExclusionPath {ps.ps_string(path)}")
            removed.append(f"path:{path}")
        if extension:
            lines.append(f"Remove-MpPreference -ExclusionExtension {ps.ps_string(extension)}")
            removed.append(f"extension:{extension}")
        if process:
            lines.append(f"Remove-MpPreference -ExclusionProcess {ps.ps_string(process)}")
            removed.append(f"process:{process}")
        lines.append("$result=@{ok=$true;removed=@(" +
                     ",".join(ps.ps_string(r) for r in removed) + ")}")
        return ctx.exec_json(";".join(lines), host=host, elevated=True)

    @mcp.tool
    def defender_quarantine(host: Optional[str] = None) -> dict:
        """List Defender detections and threats (quarantine history): name, resources,
        detection time and status."""
        body = (
            "$names=@{};Get-MpThreat -ErrorAction SilentlyContinue|"
            "ForEach-Object{$names[[int64]$_.ThreatID]=$_.ThreatName};"
            "$dets=@(Get-MpThreatDetection -ErrorAction SilentlyContinue|ForEach-Object{@{"
            "threat_id=[int64]$_.ThreatID;"
            "threat_name=if($names.ContainsKey([int64]$_.ThreatID)){"
            "$names[[int64]$_.ThreatID]}else{$null};"
            "detection_id=[string]$_.DetectionID;"
            "initial_time=if($_.InitialDetectionTime){$_.InitialDetectionTime.ToString('o')}"
            "else{$null};resources=@($_.Resources);"
            "action=if($_.ActionSuccess){'success'}else{'failed'}}});"
            "$threats=@(Get-MpThreat -ErrorAction SilentlyContinue|ForEach-Object{@{"
            "threat_id=[int64]$_.ThreatID;threat_name=$_.ThreatName;"
            "resources=@($_.Resources);severity=[int]$_.SeverityID;"
            "detected=if($_.DetectionTime){$_.DetectionTime.ToString('o')}else{$null}}});"
            "$result=@{detections=$dets;threats=$threats}"
        )
        return ctx.exec_json(body, host=host, elevated=True)

    @mcp.tool
    def defender_quarantine_restore(threat_name: str = "", host: Optional[str] = None,
                                    all_items: bool = False) -> dict:
        """Restore quarantined items via MpCmdRun -Restore. Provide threat_name, or
        all_items=True to restore everything Defender quarantined."""
        if not threat_name and not all_items:
            return {"error": "provide threat_name or all_items=True"}
        if threat_name:
            V.obj_name(threat_name, "threat_name")
        args = "-Restore -All" if all_items else f"-Restore -Name {ps.ps_string(threat_name)}"
        body = (
            "$mp=@((Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'),"
            "(Get-ChildItem \"$env:ProgramData\\Microsoft\\Windows Defender\\Platform\\*\\"
            "MpCmdRun.exe\" -ErrorAction SilentlyContinue|Sort-Object FullName -Descending|"
            "Select-Object -First 1 -ExpandProperty FullName))|"
            "Where-Object{$_ -and (Test-Path $_)}|Select-Object -First 1;"
            "if(-not $mp){throw 'MpCmdRun.exe not found'};"
            f"$out=& $mp {args} 2>&1|Out-String;$rc=$LASTEXITCODE;"
            "$result=@{ok=($rc -eq 0);rc=$rc;output=$out}"
        )
        return ctx.exec_json(body, host=host, elevated=True)

    @mcp.tool
    def defender_history_clear(host: Optional[str] = None) -> dict:
        """Clear Defender threat history / quarantine (`Remove-MpThreat`).

        Tamper Protection blocks this. The tool checks `IsTamperProtected` first and
        returns a clear error instead of a cmdlet failure.
        """
        body = (
            "$s=Get-MpComputerStatus -ErrorAction SilentlyContinue;"
            "if($s -and $s.IsTamperProtected){"
            "$result=@{ok=$false;tamper_protected=$true;error='Tamper Protection is enabled; "
            "history/quarantine cannot be cleared. Disable it in Windows Security > Virus & "
            "threat protection > Manage settings first.'}}"
            "else{try{$before=@(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count;"
            "Remove-MpThreat -ErrorAction Stop;"
            "$after=@(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count;"
            "$result=@{ok=$true;tamper_protected=$false;before=$before;after=$after;"
            "removed=[math]::Max(0,$before-$after)}}"
            "catch{$result=@{ok=$false;tamper_protected=($s -and $s.IsTamperProtected);"
            "error=$_.Exception.Message}}}"
        )
        return ctx.exec_json(body, host=host, elevated=True)

    @mcp.tool
    def defender_scan(host: Optional[str] = None, scan_type: str = "QuickScan",
                      timeout: int = 1800, mcp_ctx: Context | None = None) -> dict:
        """Run a Defender scan. scan_type: QuickScan | FullScan. Runs elevated."""
        V.enum(scan_type, {"QuickScan", "FullScan"}, "scan_type")
        prog = Progress(mcp_ctx, 100)
        prog.report(10, f"running Defender {scan_type} (FullScan can take a long time)")
        body = f"Start-MpScan -ScanType {scan_type};$result=@{{started=$true;scan_type='{scan_type}'}}"
        out = ctx.run_long_json(body, host=host, elevated=True, timeout=timeout,
                                progress=prog.heartbeat(f"Defender {scan_type}"))
        prog.report(100, f"Defender {scan_type} finished")
        return out

    @mcp.tool
    def defender_scan_file(path: str, host: Optional[str] = None,
                           timeout: int = 600, include_events: bool = True,
                           include_raw_output: bool = False,
                           mcp_ctx: Context | None = None) -> dict:
        """Single-file Defender custom scan-and-wait (MpCmdRun -Scan -ScanType 3 -File),
        elevated and bounded by timeout. Returns scan rc/output, fresh threat detections
        (including quarantine resources/action), Defender events in the exact scan window
        (matching the file path flagged separately), and clean/threats_found flags. By
        default remediation is allowed (Defender may quarantine/delete the file)."""
        if not isinstance(path, str) or not path.strip():
            return {"ok": False, "error": "path is required"}
        if not (1 <= int(timeout) <= 3600):
            return {"ok": False, "error": "timeout must be between 1 and 3600 seconds"}
        started_at = _now_iso()
        prog = Progress(mcp_ctx, 100)
        prog.report(10, f"scanning {path} with Defender")
        body = (
            "$ErrorActionPreference='Stop';"
            f"$p={ps.ps_string(path)};"
            "if(-not(Test-Path -LiteralPath $p)){throw ('path not found: '+$p)};"
            "$t0=(Get-Date).AddSeconds(-2);"
            "$mp=@((Join-Path $env:ProgramFiles 'Windows Defender\\MpCmdRun.exe'),"
            "(Get-ChildItem \"$env:ProgramData\\Microsoft\\Windows Defender\\Platform\\*\\"
            "MpCmdRun.exe\" -ErrorAction SilentlyContinue|Sort-Object FullName -Descending|"
            "Select-Object -First 1 -ExpandProperty FullName))|"
            "Where-Object{$_ -and (Test-Path -LiteralPath $_)}|Select-Object -First 1;"
            "if(-not $mp){throw 'MpCmdRun.exe not found'};"
            "$out=& $mp -Scan -ScanType 3 -File $p 2>&1|Out-String;$rc=$LASTEXITCODE;"
            "$names=@{};Get-MpThreat -ErrorAction SilentlyContinue|"
            "ForEach-Object{$names[[int64]$_.ThreatID]=$_.ThreatName};"
            "$dets=@(Get-MpThreatDetection -ErrorAction SilentlyContinue|"
            "Where-Object{$_.InitialDetectionTime -and $_.InitialDetectionTime -ge $t0}|"
            "Sort-Object InitialDetectionTime -Descending|Select-Object -First 20|"
            "ForEach-Object{@{"
            "threat_id=[int64]$_.ThreatID;"
            "threat_name=if($names.ContainsKey([int64]$_.ThreatID)){"
            "$names[[int64]$_.ThreatID]}else{$null};"
            "detection_id=[string]$_.DetectionID;"
            "initial_time=if($_.InitialDetectionTime){$_.InitialDetectionTime.ToString('o')}"
            "else{$null};resources=@($_.Resources);"
            "action=if($_.ActionSuccess){'success'}else{'failed'}}});"
            "$result=@{rc=$rc;output=$out;detections=$dets}"
        )
        try:
            data = ctx.run_long_json(body, host=host, elevated=True, timeout=timeout,
                                     progress=prog.heartbeat(f"Defender scan of {path}"))
        except Exception as e:  # noqa: BLE001
            return {"ok": False,
                    "error": log.redact(f"scan failed: {type(e).__name__}: {str(e)[:1000]}"),
                    "path": path, "window": {"start": started_at, "end": _now_iso()}}
        finished_at = _now_iso()
        if not isinstance(data, dict):
            data = {"raw": data}
        rc = data.get("rc")
        out_text = str(data.get("output") or "")
        if include_raw_output:
            output_capped = out_text
            output_trunc = False
        else:
            output_capped, output_trunc, _ = ps.cap_output(out_text, 4000)
        path_l = str(path).lower()
        base_l = path_l.replace("/", "\\").rsplit("\\", 1)[-1]

        def _refs_path(resources: object) -> bool:
            for r in (resources or []):
                rl = str(r).lower()
                if path_l in rl or (base_l and base_l in rl):
                    return True
            return False

        raw_dets = data.get("detections") if isinstance(data.get("detections"), list) else []
        detections = [d for d in raw_dets if isinstance(d, dict)][:20]
        matching_dets = [d for d in detections if _refs_path(d.get("resources"))]

        events_section: dict = {"window": {"start": started_at, "end": finished_at}}
        matching_events: list = []
        if include_events:
            try:
                ev = defender_events_query(
                    ctx, host, count=100, event_ids=LAB_DEFENDER_EVENT_IDS,
                    oldest_first=True, start_time=started_at, end_time=finished_at)
            except Exception as e:  # noqa: BLE001 — scan results stand even if events fail
                ev = [{"error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}]
            if isinstance(ev, list) and ev and isinstance(ev[0], dict) \
                    and ev[0].get("error") and "event_id" not in ev[0]:
                events_section["error"] = ev[0]["error"]
            else:
                items = [e for e in (ev if isinstance(ev, list) else []) if isinstance(e, dict)][:100]
                matching_events = [
                    e for e in items
                    if path_l in str(e.get("path") or "").lower()
                    or (base_l and base_l in str(e.get("path") or "").lower())
                    or (base_l and base_l in str(e.get("process") or "").lower())
                ]
                events_section.update({"items": items, "count": len(items),
                                       "matching": matching_events,
                                       "matching_count": len(matching_events)})
        flagged = bool(matching_dets) or rc == 2 or any(
            int(e.get("event_id") or 0) in (1115, 1116, 1117) for e in matching_events)
        prog.report(100, "Defender scan complete")
        return {
            "ok": bool(rc in (0, 2) or flagged),
            "path": path,
            "window": {"start": started_at, "end": finished_at},
            "scan": {"rc": rc, "clean": (rc == 0 and not flagged),
                     "threats_found": flagged, "output": output_capped,
                     "output_truncated": output_trunc},
            "detections": detections,
            "matching_detections": matching_dets,
            "events": events_section if include_events else None,
        }

    @mcp.tool
    def defender_snapshot(host: Optional[str] = None, include_events: bool = True,
                          event_count: int = 20, since_hours: int = 24,
                          event_ids: Optional[list[int]] = None) -> dict:
        """Convenience Defender security-lab snapshot: protection status (RTP, tamper,
        signatures, last scans), realtime-preference flags (including whether disabling
        is requested), exclusions (paths/extensions/processes/ips), active threats and
        recent quarantine detections, plus recent Defender operational events (window
        since_hours / event_ids). Compact structured dict; read-only."""
        if not (1 <= int(event_count) <= 1000):
            return {"ok": False, "error": "event_count must be between 1 and 1000"}
        if not (0 <= int(since_hours) <= 24 * 365):
            return {"ok": False, "error": "since_hours must be between 0 and 8760"}
        body = (
            "$ErrorActionPreference='Continue';"
            "$s=Get-MpComputerStatus -ErrorAction SilentlyContinue;"
            "$p=Get-MpPreference -ErrorAction SilentlyContinue;"
            "$status=if($s){@{available=$true;"
            "realtime_enabled=$s.RealTimeProtectionEnabled;"
            "antivirus_enabled=$s.AntivirusEnabled;"
            "antispyware_enabled=$s.AntiSpywareEnabled;"
            "behavior_monitor=$s.BehaviorMonitorEnabled;"
            "ioav_protection=$s.IoavProtectionEnabled;"
            "tamper_protected=$s.IsTamperProtected;"
            "service_running=$s.IsServiceRunning;"
            "signature_version=$s.AntivirusSignatureVersion;"
            "signature_age_days=$s.AntivirusSignatureAge;"
            "last_quick_scan=[string]$s.QuickScanEndTime;"
            "last_full_scan=[string]$s.FullScanEndTime}}else{@{available=$false}};"
            "$rtp=if($p){@{available=$true;"
            "disable_realtime_monitoring=[bool]$p.DisableRealtimeMonitoring;"
            "disable_behavior_monitoring=[bool]$p.DisableBehaviorMonitoring;"
            "disable_ioav_protection=[bool]$p.DisableIOAVProtection;"
            "disable_script_scanning=[bool]$p.DisableScriptScanning;"
            "enabled=(-not [bool]$p.DisableRealtimeMonitoring);"
            "map_reporting=[int]$p.MAPSReporting;"
            "pua_protection=[int]$p.PUAProtection}}else{@{available=$false}};"
            "$exc=if($p){@{paths=@($p.ExclusionPath);"
            "extensions=@($p.ExclusionExtension);processes=@($p.ExclusionProcess);"
            "ips=@($p.ExclusionIpAddress)}}else{@{paths=@();extensions=@();"
            "processes=@();ips=@()}};"
            "$names=@{};Get-MpThreat -ErrorAction SilentlyContinue|"
            "ForEach-Object{$names[[int64]$_.ThreatID]=$_.ThreatName};"
            "$dets=@(Get-MpThreatDetection -ErrorAction SilentlyContinue|"
            "Sort-Object InitialDetectionTime -Descending|Select-Object -First 20|"
            "ForEach-Object{@{threat_id=[int64]$_.ThreatID;"
            "threat_name=if($names.ContainsKey([int64]$_.ThreatID)){"
            "$names[[int64]$_.ThreatID]}else{$null};"
            "detection_id=[string]$_.DetectionID;"
            "initial_time=if($_.InitialDetectionTime){$_.InitialDetectionTime.ToString('o')}"
            "else{$null};resources=@($_.Resources);"
            "action=if($_.ActionSuccess){'success'}else{'failed'}}});"
            "$threats=@(Get-MpThreat -ErrorAction SilentlyContinue|"
            "ForEach-Object{@{threat_id=[int64]$_.ThreatID;threat_name=$_.ThreatName;"
            "is_active=[bool]$_.IsActive;resources=@($_.Resources);"
            "severity=[int]$_.SeverityID;"
            "detected=if($_.DetectionTime){$_.DetectionTime.ToString('o')}"
            "else{$null}}});"
            "$result=@{status=$status;realtime=$rtp;exclusions=$exc;"
            "detections=$dets;threats=$threats;"
            "detection_count=@($dets).Count;threat_count=@($threats).Count}"
        )
        try:
            data = ctx.exec_json(body, host=host, elevated=True, timeout=180)
        except Exception as e:  # noqa: BLE001
            return {"ok": False,
                    "error": log.redact(f"Defender snapshot failed: {type(e).__name__}: {str(e)[:1000]}")}
        if not isinstance(data, dict):
            data = {"raw": data}
        out: dict = {
            "ok": True,
            "status": data.get("status") or {"available": False},
            "realtime": data.get("realtime") or {"available": False},
            "exclusions": data.get("exclusions") or {
                "paths": [], "extensions": [], "processes": [], "ips": []},
            "detections": data.get("detections") or [],
            "threats": data.get("threats") or [],
            "detection_count": int(data.get("detection_count") or 0),
            "threat_count": int(data.get("threat_count") or 0),
        }
        if include_events:
            try:
                ev = defender_events_query(
                    ctx, host, count=event_count, since_hours=since_hours, event_ids=event_ids)
            except Exception as e:  # noqa: BLE001 — status results stand even if events fail
                ev = [{"error": log.redact(f"{type(e).__name__}: {str(e)[:1000]}")}]
            if isinstance(ev, list) and ev and isinstance(ev[0], dict) \
                    and ev[0].get("error") and "event_id" not in ev[0]:
                out["events"] = []
                out["events_error"] = ev[0]["error"]
            else:
                items = [e for e in (ev if isinstance(ev, list) else []) if isinstance(e, dict)]
                out["events"] = items[:int(event_count)]
                out["event_count"] = len(out["events"])
                out["event_window"] = {"since_hours": int(since_hours),
                                       "event_ids": event_ids or DEFENDER_EVENT_IDS}
        return out

    @mcp.tool
    def defender_wait_events(timeout: int = 120, poll_interval: float = 2.0,
                             count: int = 200, event_ids: Optional[list[int]] = None,
                             since_time: str = "", include_existing: bool = False,
                             threat_name: str = "", path: str = "", process: str = "",
                             host: Optional[str] = None,
                             mcp_ctx: Context | None = None) -> dict:
        """Wait for matching Defender operational events. New events are collected from
        since_time (ISO-8601; pass run_experiment window.start to correlate with an
        experiment) or from now by default; include_existing=True with no since_time looks
        back 24h. Optional case-insensitive substring filters threat_name/path/process
        narrow matches (e.g. process from run_experiment's process list). Polls up to
        timeout seconds; returns found/timed_out, elapsed, window, event_ids, filters and
        matched events. Read-only."""
        if not (1 <= int(timeout) <= 3600):
            return {"ok": False, "found": False,
                    "error": "timeout must be between 1 and 3600 seconds"}
        try:
            pi = float(poll_interval)
        except (TypeError, ValueError):
            return {"ok": False, "found": False, "error": "poll_interval must be a number"}
        if not (0.2 <= pi <= 60.0):
            return {"ok": False, "found": False,
                    "error": "poll_interval must be between 0.2 and 60 seconds"}
        if not (1 <= int(count) <= 1000):
            return {"ok": False, "found": False,
                    "error": "count must be between 1 and 1000"}
        window_start = (since_time or "").strip()
        if not window_start and not include_existing:
            window_start = _now_iso()
        since_hours = 24 if (include_existing and not window_start) else 0
        filters = {"threat_name": threat_name or "", "path": path or "",
                   "process": process or ""}
        tname, tpath, tproc = (str(threat_name or "").lower(), str(path or "").lower(),
                               str(process or "").lower())
        started = time.monotonic()
        deadline = started + float(timeout)
        prog = Progress(mcp_ctx, 100)
        seen: set = set()
        matches: list = []
        polls = 0
        window_end = window_start

        def _keep(e: dict) -> bool:
            if tname and tname not in str(e.get("name") or "").lower():
                return False
            if tpath and tpath not in str(e.get("path") or "").lower():
                return False
            if tproc and tproc not in str(e.get("process") or "").lower():
                return False
            return True

        def _key(e: dict) -> tuple:
            return (str(e.get("time") or ""), e.get("event_id"),
                    str(e.get("threat_id") or ""), str(e.get("path") or ""),
                    str(e.get("process") or ""))

        while True:
            polls += 1
            now = _now_iso()
            if window_start:
                ev = defender_events_query(
                    ctx, host, count=count, event_ids=event_ids, oldest_first=True,
                    start_time=window_start, end_time=now)
            else:
                ev = defender_events_query(
                    ctx, host, count=count, event_ids=event_ids, oldest_first=True,
                    since_hours=since_hours)
            if isinstance(ev, list) and ev and isinstance(ev[0], dict) \
                    and ev[0].get("error") and "event_id" not in ev[0]:
                return {"ok": False, "found": False, "error": ev[0]["error"],
                        "window": {"start": window_start, "end": now},
                        "elapsed_s": round(time.monotonic() - started, 2),
                        "polls": polls, "filters": filters}
            for e in (ev if isinstance(ev, list) else []):
                if not isinstance(e, dict):
                    continue
                k = _key(e)
                if k in seen or not _keep(e):
                    continue
                seen.add(k)
                matches.append(e)
            if matches:
                elapsed = time.monotonic() - started
                prog.report(100, f"matched {len(matches)} Defender event(s)")
                return {
                    "ok": True, "found": True, "timed_out": False,
                    "elapsed_s": round(elapsed, 2), "polls": polls,
                    "window": {"start": window_start, "end": now},
                    "event_ids": event_ids or DEFENDER_EVENT_IDS,
                    "filters": filters, "events": matches[:int(count)],
                    "count": len(matches),
                }
            elast = time.monotonic() - started
            window_end = now
            if time.monotonic() >= deadline:
                break
            prog.report(min(95.0, elast / max(float(timeout), 1.0) * 95.0),
                         f"waiting for Defender events ({elast:.0f}/{int(timeout)}s)")
            time.sleep(min(pi, max(0.0, deadline - time.monotonic())))
        return {
            "ok": True, "found": False, "timed_out": True,
            "elapsed_s": round(time.monotonic() - started, 2), "polls": polls,
            "window": {"start": window_start, "end": window_end},
            "event_ids": event_ids or DEFENDER_EVENT_IDS,
            "filters": filters, "events": [], "count": 0,
        }

    # ------------------------------------------------------------------ environment
    @mcp.tool
    def env_get(host: Optional[str] = None, scope: str = "Machine") -> dict:
        """Read environment variables. scope: Machine | User | Process."""
        V.enum(scope, {"Machine", "User", "Process"}, "scope")
        body = (
            f"$d=[Environment]::GetEnvironmentVariables('{scope}');"
            "$h=[ordered]@{};$d.Keys|Sort-Object|ForEach-Object{$h[$_]=$d[$_]};$result=$h"
        )
        return ctx.exec_json(body, host=host)

    @mcp.tool
    def env_set(name: str, value: str, host: Optional[str] = None, scope: str = "Machine") -> dict:
        """Set an environment variable. scope: Machine | User. Machine scope runs elevated."""
        V.enum(scope, {"Machine", "User", "Process"}, "scope")
        body = (
            f"[Environment]::SetEnvironmentVariable({ps.ps_string(name)},{ps.ps_string(value)},'{scope}');"
            "$result=@{ok=$true;name=" + ps.ps_string(name) + f";scope='{scope}'}}"
        )
        return ctx.exec_json(body, host=host, elevated=(scope == "Machine"))

    # ------------------------------------------------------------------ startup / autoruns
    @mcp.tool
    def list_startup(host: Optional[str] = None) -> list:
        """List autostart entries (Run keys, Startup folders, WMI startup commands)."""
        body = (
            "$result=@(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue|ForEach-Object{@{"
            "name=$_.Name;command=$_.Command;location=$_.Location;user=$_.User}})"
        )
        return ps.as_list(ctx.exec_json(body, host=host))
