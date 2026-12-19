"""Run-and-observe monitoring: one call launches a process and reports what it did.

The poll loop runs ON the box in a single PowerShell script using CIM/WMI
(Win32_Process, Get-NetTCPConnection/Get-NetUDPEndpoint) — no cmd.exe/netstat helper
processes, so the observation itself does not pollute the process/connection picture.

Captures:
  * process tree (parent/child, command lines, executable, owner-less metadata, first/last
    seen, exit time, lifetime);
  * new / modified / removed files under configurable watch roots (default:
    ``%ProgramData%``, ``%TEMP%``, ``%APPDATA%``, ``%USERPROFILE%\\Desktop``, overridable
    via the ``watch_paths`` argument or ``WINRDP_MONITOR_WATCH_PATHS``);
  * TCP (and optionally UDP) endpoints owned by any process in the tracked tree;
  * root exit code and optional kill of the whole tree at the end.
"""

from __future__ import annotations

from typing import Optional

from .. import config, ps
from . import _validate as V


def _ps_array(items: list[str]) -> str:
    return "@(" + ",".join(ps.ps_string(x) for x in items) + ")"


def _monitor_body(
    *,
    launch: bool,
    command: str = "",
    args: str = "",
    cwd: str = "",
    mode: str = "process",
    pid: Optional[int] = None,
    name: str = "",
    duration: float = 30,
    interval: float = 0.5,
    watch_paths: Optional[list[str]] = None,
    max_depth: int = 3,
    max_files: int = 5000,
    max_processes: int = 0,
    max_connections: int = 0,
    include_network: bool = True,
    include_udp: bool = False,
    include_modified: bool = False,
    include_removed: bool = False,
    stop_when_exit: bool = True,
    exit_grace: float = 1.0,
    kill_on_end: bool = False,
) -> str:
    roots_ps = _ps_array(list(watch_paths) if watch_paths is not None else
                         config.monitor_default_watch_paths())
    # ---- snapshots + tracking helpers ------------------------------------------------
    head = [
        "$ErrorActionPreference='Stop';",
        f"$__duration=[double]{float(duration)};$__interval=[Math]::Max(0.1,[double]{float(interval)});",
        f"$__watch={roots_ps};$__maxDepth={int(max_depth)};$__maxFiles={int(max_files)};"
        f"$__maxProcs={int(max_processes)};$__maxConns={int(max_connections)};",
        f"$__incNet={'$true' if include_network else '$false'};"
        f"$__incUdp={'$true' if include_udp else '$false'};"
        f"$__incMod={'$true' if include_modified else '$false'};"
        f"$__incRem={'$true' if include_removed else '$false'};"
        f"$__stopExit={'$true' if stop_when_exit else '$false'};"
        f"$__grace=[double]{float(exit_grace)};$__killEnd={'$true' if kill_on_end else '$false'};",
        "function __Snap([string[]]$roots,[int]$maxDepth,[int]$maxFiles){",
        "$m=@{};$tr=$false;",
        "foreach($r0 in $roots){",
        "$r=[Environment]::ExpandEnvironmentVariables([string]$r0);",
        "if(-not $r -or -not (Test-Path -LiteralPath $r -PathType Container)){continue};",
        "try{",
        "if($maxDepth -gt 0){$items=@(Get-ChildItem -LiteralPath $r -Recurse -File -Depth $maxDepth -ErrorAction SilentlyContinue)}"
        "else{$items=@(Get-ChildItem -LiteralPath $r -Recurse -File -ErrorAction SilentlyContinue)}",
        "}catch{$items=@()};",
        "foreach($f in $items){",
        "if($m.Count -ge $maxFiles){$tr=$true;break};",
        "$m[$f.FullName]=@{size=[int64]$f.Length;mtime=$f.LastWriteTimeUtc.ToString('o')}",
        "}",
        "if($tr){break}",
        "};",
        "return @{map=$m;truncated=$tr;roots=$roots}",
        "}",
    ]
    # ---- launch / locate roots -------------------------------------------------------
    if launch:
        if mode == "cmd":
            cmdline = command + ((" " + args) if args else "")
            root_ps = (
                "try{$__p=Start-Process -FilePath $env:ComSpec -ArgumentList "
                f"{ps.ps_string('/c ' + cmdline)} -PassThru -ErrorAction Stop;"
                "$__rootPids=@([int]$__p.Id)}"
                "catch{throw \"launch failed: $($_.Exception.Message)\"};"
            )
        elif mode == "shell":
            extra = ""
            if args:
                extra += f" -ArgumentList {ps.ps_string(args)}"
            if cwd:
                extra += f" -WorkingDirectory {ps.ps_string(cwd)}"
            root_ps = (
                f"try{{$__p=Start-Process -FilePath {ps.ps_string(command)} -Verb 'open'{extra} "
                "-PassThru -ErrorAction Stop;$__rootPids=@([int]$__p.Id)}"
                "catch{throw \"launch failed: $($_.Exception.Message)\"};"
            )
        else:
            extra = ""
            if args:
                extra += f" -ArgumentList {ps.ps_string(args)}"
            if cwd:
                extra += f" -WorkingDirectory {ps.ps_string(cwd)}"
            root_ps = (
                f"try{{$__p=Start-Process -FilePath {ps.ps_string(command)}{extra} "
                "-PassThru -ErrorAction Stop;$__rootPids=@([int]$__p.Id)}"
                "catch{throw \"launch failed: $($_.Exception.Message)\"};"
            )
    else:
        if pid is not None:
            root_ps = (
                f"$__rootPids=@({int(pid)});"
                f"if(-not (Get-CimInstance Win32_Process -Filter 'ProcessId={int(pid)}' "
                "-ErrorAction SilentlyContinue)){throw 'process pid not found'};$__p=$null;"
            )
        else:
            V.obj_name(name, "name")
            root_ps = (
                f"$__nm={ps.ps_string(name)};"
                "$__rootPids=@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue|"
                "Where-Object{$_.Name -ieq $__nm -or $_.Name -ieq ($__nm + '.exe')}|"
                "ForEach-Object{[int]$_.ProcessId});"
                "if(@($__rootPids).Count -eq 0){throw \"process '$__nm' not found\"};$__p=$null;"
            )
    body: list[str] = list(head)
    body.append(
        "$__launchCommand=" + ps.ps_string(command if launch else "") + ";"
        "$__launchArgs=" + ps.ps_string(args if launch else "") + ";"
        "$__launchCwd=" + ps.ps_string(cwd if launch else "") + ";"
        f"$__launchMode={ps.ps_string(mode if launch else '')};$__launched={'$true' if launch else '$false'};"
        "$__p=$null;"
    )
    body.append(root_ps)
    body.extend([
        "$__before=@{map=@{};truncated=$false;roots=@()};",
        "if(@($__watch).Count -gt 0){$__before=__Snap $__watch $__maxDepth $__maxFiles}",
        "$__started=(Get-Date);",
        "$script:__tracked=@{};$script:__seen=@{};$script:__conns=@();$script:__connKeys=@{};$script:__netErr=$null;$script:__procTrunc=$false;$script:__connTrunc=$false;",
        "foreach($__rp in $__rootPids){$script:__tracked[[string]$__rp]=$true};",
        "function __PollOnce {",
        "  $__all=@(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue);",
        "  $__byId=@{};foreach($__pr in $__all){$__byId[[string]$__pr.ProcessId]=$__pr};",
        "  $__changed=$true;$__guard=0;",
        "  while($__changed -and $__guard -lt 16){",
        "    $__changed=$false;$__guard++;",
        "    foreach($__pr in $__all){",
        "      $__k=[string]$__pr.ProcessId;",
        "      if($script:__tracked.ContainsKey($__k)){continue};",
        "      if($script:__tracked.ContainsKey([string]$__pr.ParentProcessId)){"
        "if($__maxProcs -gt 0 -and $script:__tracked.Count -ge $__maxProcs){$script:__procTrunc=$true;continue};"
        "$script:__tracked[$__k]=$true;$__changed=$true}",
        "    }",
        "  };",
        "  $__now=(Get-Date);",
        "  foreach($__k in $__byId.Keys){",
        "    if(-not $script:__tracked.ContainsKey($__k)){continue};",
        "    $__pr=$__byId[$__k];",
        "    if(-not $script:__seen.ContainsKey($__k)){",
        "      $__cdt=$null;try{if($__pr.CreationDate){$__cdt=[datetime]$__pr.CreationDate}}catch{};",
        "      $script:__seen[$__k]=@{pid=[int]$__pr.ProcessId;name=[string]$__pr.Name;"
        "ppid=[int]$__pr.ParentProcessId;command_line=$__pr.CommandLine;"
        "executable=$__pr.ExecutablePath;created_dt=$__cdt;first_dt=$__now;last_dt=$__now;"
        "exit_dt=$null;alive=$true}",
        "    } else {$script:__seen[$__k].last_dt=$__now;$script:__seen[$__k].alive=$true;"
        "      if(-not $script:__seen[$__k].command_line -and $__pr.CommandLine){$script:__seen[$__k].command_line=$__pr.CommandLine}",
        "    }",
        "  };",
        "  foreach($__k in @($script:__seen.Keys)){",
        "    if(-not $__byId.ContainsKey($__k)){",
        "      if($script:__seen[$__k].alive){$script:__seen[$__k].alive=$false;$script:__seen[$__k].exit_dt=$__now}",
        "    }",
        "  };",
        "  if($__incNet -or $__incUdp){",
        "    try{",
        "      if($__incNet){",
        "        foreach($__c in @(Get-NetTCPConnection -ErrorAction SilentlyContinue)){",
        "          $__op=[int]$__c.OwningProcess;",
        "          if(-not $script:__tracked.ContainsKey([string]$__op)){continue};",
        "          $__key='tcp|'+$__c.LocalAddress+'|'+$__c.LocalPort+'|'+$__c.RemoteAddress+'|'+$__c.RemotePort+'|'+$__c.State+'|'+$__op;",
        "          if(-not $script:__connKeys.ContainsKey($__key)){",
        "            if($__maxConns -gt 0 -and $script:__conns.Count -ge $__maxConns){$script:__connTrunc=$true}",
        "            else{$script:__connKeys[$__key]=$true;",
        "            $script:__conns+=@{protocol='tcp';local_address=[string]$__c.LocalAddress;"
        "local_port=[int]$__c.LocalPort;remote_address=[string]$__c.RemoteAddress;"
        "remote_port=[int]$__c.RemotePort;state=[string]$__c.State;pid=$__op;"
        "first_seen=$__now.ToString('o')}}}",
        "        }",
        "      };",
        "      if($__incUdp){",
        "        foreach($__u in @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue)){",
        "          $__op=[int]$__u.OwningProcess;",
        "          if(-not $script:__tracked.ContainsKey([string]$__op)){continue};",
        "          $__key='udp|'+$__u.LocalAddress+'|'+$__u.LocalPort+'|'+$__op;",
        "          if(-not $script:__connKeys.ContainsKey($__key)){",
        "            if($__maxConns -gt 0 -and $script:__conns.Count -ge $__maxConns){$script:__connTrunc=$true}",
        "            else{$script:__connKeys[$__key]=$true;",
        "            $script:__conns+=@{protocol='udp';local_address=[string]$__u.LocalAddress;"
        "local_port=[int]$__u.LocalPort;remote_address='';remote_port=0;state='';pid=$__op;"
        "first_seen=$__now.ToString('o')}}}",
        "        }",
        "      }",
        "    }catch{if(-not $script:__netErr){$script:__netErr=$_.Exception.Message}}",
        "  };",
        "}",
        "$__rootAlive=$true;$__exitDeadline=$null;$__exitCode=$null;$__polls=0;",
        "$__deadline=$__started.AddSeconds($__duration);",
        "while($true){",
        "  __PollOnce;$__polls++;",
        "  if($__p -and $__p.HasExited -and $null -eq $__exitCode){try{$__exitCode=$__p.ExitCode}catch{}};",
        "  $__rootAlive=$false;",
        "  foreach($__rp in $__rootPids){if($script:__tracked.ContainsKey([string]$__rp) -and $script:__seen.ContainsKey([string]$__rp) -and $script:__seen[[string]$__rp].alive){$__rootAlive=$true}};",
        "  if(-not $__rootAlive -and $__p -and -not $__p.HasExited){$__rootAlive=$true};",
        "  $__anyAlive=$false;foreach($__s in $script:__seen.Values){if($__s.alive){$__anyAlive=$true;break}};",
        "  $__now=(Get-Date);",
        "  if($__stopExit -and -not $__rootAlive){",
        "    if(-not $__anyAlive){",
        "      if($null -eq $__exitDeadline){$__exitDeadline=$__now.AddSeconds($__grace)};",
        "      if($__now -ge $__exitDeadline){break}",
        "    }",
        "  };",
        "  if($__now -ge $__deadline){break};",
        "  Start-Sleep -Milliseconds ([int]($__interval*1000));",
        "}",
    ])
    # Kill tree at the end if requested.
    body.extend([
        "$__killed=@();",
        "if($__killEnd){",
        "  foreach($__s in @($script:__seen.Values)){",
        "    if($__s.alive){try{& taskkill /PID $($__s.pid) /T /F 2>$null|Out-Null;$__killed+=[int]$__s.pid}catch{}}",
        "  }",
        "}",
        # Final poll to catch state at exit (unless killed above).
        "if(-not $__killEnd){__PollOnce}",
        "$__ended=(Get-Date);",
        "$__procsOut=@();",
        "foreach($__k in @($script:__seen.Keys|Sort-Object {[int]$_})){",
        "  $__s=$script:__seen[$__k];",
        "  $__life=$null;",
        "  if($__s.exit_dt){$__life=[math]::Round(($__s.exit_dt-$__s.first_dt).TotalSeconds,2)}",
        "  elseif($__s.alive){$__life=[math]::Round(($__ended-$__s.first_dt).TotalSeconds,2)};",
        "  $__procsOut+=@{pid=$__s.pid;ppid=$__s.ppid;name=$__s.name;"
        "command_line=$__s.command_line;executable=$__s.executable;"
        "created=if($__s.created_dt){$__s.created_dt.ToString('o')}else{$null};"
        "first_seen=$__s.first_dt.ToString('o');last_seen=$__s.last_dt.ToString('o');"
        "exited_at=if($__s.exit_dt){$__s.exit_dt.ToString('o')}else{$null};"
        "alive=[bool]$__s.alive;lifetime_s=$__life;"
        "parent_tracked=($script:__tracked.ContainsKey([string]$__s.ppid))}",
        "};",
        "if($__p -and @($__rootPids).Count -gt 0){",
        "  $__rk=[string]$__rootPids[0];",
        "  if(-not $script:__seen.ContainsKey($__rk)){",
        "    try{$__pn=$__p.ProcessName}catch{$__pn=$null};",
        "    $__cdt=$null;try{$__cdt=$__p.StartTime}catch{};",
        "    $__procsOut=@(@{pid=[int]$__rootPids[0];ppid=0;name=$__pn;"
        "command_line=" + ps.ps_string(command if launch else "") + ";executable=" +
        ps.ps_string(command if launch else "") + ";"
        "created=if($__cdt){$__cdt.ToString('o')}else{$null};"
        "first_seen=$__started.ToString('o');last_seen=$__ended.ToString('o');"
        "exited_at=$__ended.ToString('o');alive=$false;lifetime_s=0;parent_tracked=$false}) + $__procsOut",
        "  }",
        "};",
    ])
    # File diff.
    body.extend([
        "$__new=@();$__modified=@();$__removed=@();$__ftr=$false;$__watched=@();",
        "if(@($__watch).Count -gt 0){",
        "  $__after=__Snap $__watch $__maxDepth $__maxFiles;",
        "  $__ftr=[bool]$__after.truncated;",
        "  foreach($r0 in $__watch){$__watched+=([Environment]::ExpandEnvironmentVariables([string]$r0))};",
        "  foreach($k in @($__after.map.Keys|Sort-Object)){",
        "    $a=$__after.map[$k];",
        "    if(-not $__before.map.ContainsKey($k)){$__new+=@{path=$k;size=$a.size;modified=$a.mtime}}",
        "    elseif($__incMod){$b=$__before.map[$k];"
        "if($b.size -ne $a.size -or $b.mtime -ne $a.mtime){$__modified+=@{path=$k;size=$a.size;"
        "old_size=$b.size;modified=$a.mtime;old_modified=$b.mtime}}}",
        "  };",
        "  if($__incRem){foreach($k in @($__before.map.Keys|Sort-Object)){",
        "    if(-not $__after.map.ContainsKey($k)){$b=$__before.map[$k];$__removed+=@{path=$k;size=$b.size;modified=$b.mtime}}",
        "  }};",
        "}",
        "$__rootExit=(-not $__rootAlive);",
        "$__exitFinal=$__exitCode;",
        "if($__p){try{if($__p.HasExited -and $null -ne $__p.ExitCode){$__exitFinal=$__p.ExitCode}}catch{}};",
        "$__connOut=@($script:__conns);",
        "$result=[ordered]@{"
        "launched=[bool]$__launched;root_pids=@($__rootPids);root_pid=if(@($__rootPids).Count -gt 0){[int]$__rootPids[0]}else{$null};"
        "command=" + ps.ps_string(command if launch else "") + ";args=" + ps.ps_string(args if launch else "") + ";"
        "cwd=" + ps.ps_string(cwd if launch else "") + ";mode=" + ps.ps_string(mode if launch else "") + ";"
        "duration_s=[math]::Round(($__ended-$__started).TotalSeconds,2);polls=$__polls;"
        "root_alive=[bool]$__rootAlive;root_exited=[bool]$__rootExit;exit_code=$__exitFinal;"
        "processes=@($__procsOut);connections=@($__connOut);"
        "processes_truncated=[bool]$script:__procTrunc;connections_truncated=[bool]$script:__connTrunc;"
        "network_error=$script:__netErr;"
        "files=@{watched_roots=@($__watched);new=@($__new);modified=@($__modified);"
        "removed=@($__removed);truncated=[bool]$__ftr;max_files=$__maxFiles};"
        "killed_pids=@($__killed)}",
    ])
    return "\n".join(body)


def _run_monitor(ctx, body: str, host, *, elevated: bool, as_user: bool,
                 session_id: Optional[int], timeout: int):
    # as_user needs the interactive-session path (exec_ps handles it).
    if as_user:
        r = ctx.exec_ps(ps.wrap_json(body, depth=8), host=host, as_user=True,
                        session_id=session_id, timeout=timeout)
        return ps.parse_json(r.stdout)
    if elevated:
        return ctx.exec_json(body, host=host, elevated=True, depth=8, timeout=timeout)
    if timeout > 150:
        # A single WinRM operations timeout is ~180s; for longer watches run the script in a
        # one-shot scheduled task and poll it with short calls.
        return ctx.run_long_json(body, host=host, timeout=timeout, depth=8)
    return ctx.exec_json(body, host=host, depth=8, timeout=timeout)


def register(mcp, ctx) -> None:
    @mcp.tool
    def run_and_monitor(
        command: str,
        args: str = "",
        host: Optional[str] = None,
        cwd: str = "",
        mode: str = "process",
        duration: int = 30,
        interval: float = 0.5,
        watch_paths: Optional[list[str]] = None,
        max_depth: int = 3,
        max_files: int = 5000,
        max_processes: Optional[int] = None,
        max_connections: Optional[int] = None,
        include_network: bool = True,
        include_udp: bool = False,
        include_modified: bool = False,
        include_removed: bool = False,
        stop_when_exit: bool = True,
        exit_grace: float = 1.0,
        kill_on_end: bool = False,
        elevated: bool = False,
        as_user: bool = False,
        session_id: Optional[int] = None,
        timeout: int = 0,
    ) -> dict:
        """Launch a command (mode process|shell|cmd) and watch it with on-box CIM polling for duration seconds (interval, stop_when_exit, exit_grace, kill_on_end). Captures the process tree (pid/ppid, command line, executable, lifetime_s, exit_code), TCP connections (include_udp adds UDP), and new files under watch_paths (max_depth/max_files; include_modified/include_removed). max_processes/max_connections cap captured items (0=unlimited; defaults WINRDP_MONITOR_MAX_PROCESSES/CONNECTIONS=500) with *_truncated flags. elevated/as_user/session_id supported; timeout=0 auto-sizes. Long watches run via a scheduled task."""
        V.enum(mode, {"process", "shell", "cmd"}, "mode")
        if not command.strip():
            return {"error": "provide command to launch"}
        if not (0 <= int(duration) <= 3600):
            return {"error": "duration must be between 0 and 3600 seconds"}
        if not (0.1 <= float(interval) <= 60):
            return {"error": "interval must be between 0.1 and 60 seconds"}
        if not (0 <= int(max_depth) <= 64):
            return {"error": "max_depth must be between 0 and 64"}
        if not (1 <= int(max_files) <= 100000):
            return {"error": "max_files must be between 1 and 100000"}
        eff_procs = (config.monitor_max_processes() if max_processes is None
                     else int(max_processes))
        if not (0 <= eff_procs <= 100000):
            return {"error": "max_processes must be between 0 and 100000"}
        eff_conns = (config.monitor_max_connections() if max_connections is None
                     else int(max_connections))
        if not (0 <= eff_conns <= 100000):
            return {"error": "max_connections must be between 0 and 100000"}
        if elevated and as_user:
            return {"error": "elevated=True and as_user=True are mutually exclusive"}
        timeout = int(timeout) if timeout else int(duration) + 120
        body = _monitor_body(
            launch=True, command=command, args=args, cwd=cwd, mode=mode,
            duration=duration, interval=interval, watch_paths=watch_paths,
            max_depth=max_depth, max_files=max_files, max_processes=eff_procs,
            max_connections=eff_conns, include_network=include_network,
            include_udp=include_udp, include_modified=include_modified,
            include_removed=include_removed, stop_when_exit=stop_when_exit,
            exit_grace=exit_grace, kill_on_end=kill_on_end)
        return _run_monitor(ctx, body, host, elevated=elevated, as_user=as_user,
                            session_id=session_id, timeout=timeout)

    @mcp.tool
    def monitor_process(
        pid: Optional[int] = None,
        name: Optional[str] = None,
        host: Optional[str] = None,
        duration: int = 10,
        interval: float = 0.5,
        watch_paths: Optional[list[str]] = None,
        max_depth: int = 3,
        max_files: int = 5000,
        max_processes: Optional[int] = None,
        max_connections: Optional[int] = None,
        include_network: bool = True,
        include_udp: bool = False,
        include_modified: bool = False,
        include_removed: bool = False,
        stop_when_exit: bool = True,
        exit_grace: float = 1.0,
        kill_on_end: bool = False,
        session_id: Optional[int] = None,
        timeout: int = 0,
    ) -> dict:
        """Observe an existing process for duration seconds. Select by pid or image name (all matches become roots). Same on-box CIM poller as run_and_monitor: process tree, owned TCP/UDP connections, file changes under watch_paths; max_processes/max_connections cap captured items with *_truncated flags; kill_on_end=True kills the tracked tree. Works from any admin session."""
        if pid is None and not name:
            return {"error": "provide pid or name"}
        if not (0 <= int(duration) <= 3600):
            return {"error": "duration must be between 0 and 3600 seconds"}
        if not (0.1 <= float(interval) <= 60):
            return {"error": "interval must be between 0.1 and 60 seconds"}
        if not (0 <= int(max_depth) <= 64):
            return {"error": "max_depth must be between 0 and 64"}
        if not (1 <= int(max_files) <= 100000):
            return {"error": "max_files must be between 1 and 100000"}
        eff_procs = (config.monitor_max_processes() if max_processes is None
                     else int(max_processes))
        if not (0 <= eff_procs <= 100000):
            return {"error": "max_processes must be between 0 and 100000"}
        eff_conns = (config.monitor_max_connections() if max_connections is None
                     else int(max_connections))
        if not (0 <= eff_conns <= 100000):
            return {"error": "max_connections must be between 0 and 100000"}
        timeout = int(timeout) if timeout else int(duration) + 120
        body = _monitor_body(
            launch=False, pid=pid, name=name or "", duration=duration, interval=interval,
            watch_paths=watch_paths, max_depth=max_depth, max_files=max_files,
            max_processes=eff_procs, max_connections=eff_conns,
            include_network=include_network, include_udp=include_udp,
            include_modified=include_modified, include_removed=include_removed,
            stop_when_exit=stop_when_exit, exit_grace=exit_grace, kill_on_end=kill_on_end)
        return _run_monitor(ctx, body, host, elevated=False, as_user=False,
                            session_id=session_id, timeout=timeout)
