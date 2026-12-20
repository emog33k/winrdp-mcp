param(
  [Parameter(Mandatory=$true)][string]$Dir,
  [int]$IdleTimeout = 1800,
  [string]$StartDir = ""
)
# Persistent PowerShell session worker for winrdp-mcp sessions.py.
# Keeps one Runspace alive and executes command JSON files from <Dir>\cmd, writing
# result JSON files to <Dir>\out. State (variables, functions, modules, cwd, env) persists
# across commands because every command shares the same Runspace.

$ErrorActionPreference = 'Continue'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$cmdDir = Join-Path $Dir 'cmd'
$outDir = Join-Path $Dir 'out'
New-Item -ItemType Directory -Path $cmdDir -Force | Out-Null
New-Item -ItemType Directory -Path $outDir -Force | Out-Null
$stopFile = Join-Path $Dir 'stop'
$closedFile = Join-Path $Dir 'closed.json'
$readyFile = Join-Path $Dir 'ready.json'

function Write-JsonFile([string]$path, $obj) {
  $json = $obj | ConvertTo-Json -Depth 5 -Compress
  $tmp = $path + '.tmp'
  [IO.File]::WriteAllText($tmp, $json, $utf8)
  Move-Item -LiteralPath $tmp -Destination $path -Force
}

$baseEnv = @{}
foreach ($e in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) {
  $baseEnv[[string]$e.Key] = [string]$e.Value
}

$rs = [runspacefactory]::CreateRunspace()
$rs.Open()
if ($StartDir) {
  $setp = [powershell]::Create()
  $setp.Runspace = $rs
  try {
    [void]$setp.AddScript('param($d) if(Test-Path -LiteralPath $d -PathType Container){Set-Location -LiteralPath $d}').AddArgument($StartDir)
    [void]$setp.Invoke()
  } catch {} finally { $setp.Dispose() }
}
$initCwd = ''
try { $initCwd = [string]$rs.SessionStateProxy.Path.CurrentLocation.Path } catch {}
Write-JsonFile $readyFile @{ready=$true;pid=$PID;started=(Get-Date).ToString('o');cwd=$initCwd}

$lastActivity = Get-Date
$reason = 'idle_timeout'

try {
  while ($true) {
    if (Test-Path -LiteralPath $stopFile) { $reason = 'stop'; break }
    if ($IdleTimeout -gt 0 -and ((Get-Date) - $lastActivity).TotalSeconds -ge $IdleTimeout) {
      $reason = 'idle_timeout'; break
    }
    $files = @(Get-ChildItem -LiteralPath $cmdDir -Filter '*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name)
    if ($files.Count -eq 0) { Start-Sleep -Milliseconds 100; continue }
    $f = $files[0]
    $id = $f.BaseName
    $lastActivity = Get-Date
    $outPath = Join-Path $outDir ($id + '.json')
    $res = [ordered]@{
      id = $id; status = 'ok'; rc = 0; stdout = ''; stderr = '';
      cwd = $initCwd; env = @{}; duration_s = 0.0; timed_out = $false
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ps = $null
    try {
      $spec = Get-Content -LiteralPath $f.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
      $code = [string]$spec.script
      $timeout = [int]$spec.timeout_s
      if ($timeout -le 0) { $timeout = 120 }
      $ps = [powershell]::Create()
      $ps.Runspace = $rs
      # Reset LASTEXITCODE so a stale value from an earlier native command doesn't leak.
      [void]$ps.AddScript('$global:LASTEXITCODE=$null;' + "`n" + $code)
      $async = $ps.BeginInvoke()
      $cancelFile = Join-Path $cmdDir ($id + '.cancel')
      $timedOut = $false
      $cancelled = $false
      while (-not $async.AsyncWaitHandle.WaitOne(100)) {
        if (Test-Path -LiteralPath $stopFile) { $cancelled = $true; break }
        if (Test-Path -LiteralPath $cancelFile) { $cancelled = $true; break }
        if ($sw.Elapsed.TotalSeconds -ge $timeout) { $timedOut = $true; break }
      }
      if ($timedOut -or $cancelled) {
        try { [void]$ps.Stop() } catch {}
        $res.status = if ($timedOut) { 'timeout' } else { 'cancelled' }
        $res.rc = if ($timedOut) { 124 } else { 130 }
        $res.timed_out = [bool]$timedOut
        $res.stderr = if ($timedOut) { "command timed out after $timeout s" } else { 'command cancelled' }
      } else {
        $outObjs = @($ps.EndInvoke($async))
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($o in $outObjs) {
          if ($null -eq $o) { continue }
          if ($o -is [string]) { $parts.Add([string]$o) }
          else { $parts.Add((($o | Out-String -Width 4096)).TrimEnd("`r", "`n")) }
        }
        $info = @($ps.Streams.Information | ForEach-Object { try { $_.MessageData.ToString() } catch { $null } } | Where-Object { $null -ne $_ })
        foreach ($i in $info) { $parts.Add([string]$i) }
        $res.stdout = ($parts -join "`n")
        $errParts = New-Object System.Collections.Generic.List[string]
        foreach ($e in @($ps.Streams.Error)) { if ($e) { $errParts.Add([string]$e.ToString()) } }
        foreach ($w in @($ps.Streams.Warning)) { if ($w) { $errParts.Add([string]$w.ToString()) } }
        $res.stderr = ($errParts -join "`n")
        $lec = $null
        try { $lec = $rs.SessionStateProxy.GetVariable('LASTEXITCODE') } catch {}
        if ($null -ne $lec) {
          try { $res.rc = [int]$lec } catch { $res.rc = 0 }
        } elseif ($errParts.Count -gt 0) {
          $res.rc = 1
        } else {
          $res.rc = 0
        }
        if ($res.rc -ne 0 -and $res.stderr -eq '' -and $errParts.Count -gt 0) {
          $res.stderr = ($errParts -join "`n")
        }
        if ($errParts.Count -gt 0 -and $res.rc -eq 0 -and $null -eq $lec) {
          $res.rc = 1
        }
        $res.status = if ($res.rc -eq 0) { 'ok' } else { 'error' }
      }
      try { $res.cwd = [string]$rs.SessionStateProxy.Path.CurrentLocation.Path } catch {}
      $envNow = @{}
      foreach ($e in [Environment]::GetEnvironmentVariables('Process').GetEnumerator()) {
        $k = [string]$e.Key; $v = [string]$e.Value
        if (-not $baseEnv.ContainsKey($k)) { $envNow[$k] = $v }
        elseif ($baseEnv[$k] -ne $v) { $envNow[$k] = $v }
      }
      $res.env = $envNow
    } catch {
      $res.status = 'error'
      $res.rc = 1
      $res.stderr = ('worker error: ' + $_.Exception.Message)
    } finally {
      if ($ps) { try { $ps.Dispose() } catch {} }
      $res.duration_s = [math]::Round($sw.Elapsed.TotalSeconds, 3)
      try { Write-JsonFile $outPath ([pscustomobject]$res) } catch {}
      try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch {}
      try { Remove-Item -LiteralPath (Join-Path $cmdDir ($id + '.cancel')) -Force -ErrorAction SilentlyContinue } catch {}
      # Idle time counts from command completion, not pickup: a command that runs longer
      # than IdleTimeout must not make the worker exit the moment its result is written.
      $lastActivity = Get-Date
    }
  }
} finally {
  try {
    Write-JsonFile $closedFile @{closed=$true;reason=$reason;at=(Get-Date).ToString('o');pid=$PID}
  } catch {}
  try { $rs.Close(); $rs.Dispose() } catch {}
}
