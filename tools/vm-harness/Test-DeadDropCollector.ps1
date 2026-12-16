<#
.SYNOPSIS
    Host-side check of the dead-drop collector (task 401). No VM involved.

.DESCRIPTION
    Builds the exact collector script the harness drops into the guest, runs it with
    Windows PowerShell 5.1 (the guest's engine) against scratch folders, and checks:
      - it copies a log that is being written while it runs, through FileShare.ReadWrite
      - it keeps refreshing for ObserveSec after it first sees the service log
      - it ends with exactly one "done pass=" line
      - a second run after "done" exits without touching the status file
    Exit code 0 when every check passes, 1 otherwise.
#>
param([int]$ObserveSec = 20)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PhantomVm.psm1') -Force

$root  = Join-Path ([IO.Path]::GetTempPath()) ("ss-deaddrop-test-" + [guid]::NewGuid().ToString('N'))
$logs  = Join-Path $root 'logs'
$drop  = Join-Path $root 'drop'
New-Item -ItemType Directory -Force $logs, $drop | Out-Null
$svcLog = Join-Path $logs 'PhantomHome.Service.log'
$failures = [System.Collections.Generic.List[string]]::new()
function Check([bool]$ok, [string]$what) { if ($ok) { "  ok   $what" } else { "  FAIL $what"; $failures.Add($what) } }

try {
    $script = Get-PhantomDeadDropCollector -DeadDropUnc $drop -ObserveSec $ObserveSec -LogsDir $logs
    $ps1 = Join-Path $root 'collector.ps1'
    [IO.File]::WriteAllText($ps1, $script, [Text.UTF8Encoding]::new($false))
    $ps51 = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

    # A writer that holds the service log open for write, like the service does.
    $writer = [IO.File]::Open($svcLog, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
    $sw = [IO.StreamWriter]::new($writer)
    $sw.AutoFlush = $true
    $sw.WriteLine('line-0 service started')

    $started = Get-Date
    $proc = Start-Process -FilePath $ps51 -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ps1) -PassThru -WindowStyle Hidden
    $i = 0
    while (-not $proc.HasExited -and ((Get-Date) - $started).TotalSeconds -lt ($ObserveSec + 90)) {
        $i++; $sw.WriteLine("line-$i at $(Get-Date -Format o)"); Start-Sleep -Seconds 1
    }
    if (-not $proc.HasExited) { $proc.Kill(); Check $false 'collector finished within ObserveSec + 90 s' }
    $elapsed = ((Get-Date) - $started).TotalSeconds
    $lastLine = "line-$i"
    $sw.Dispose()

    $status = Join-Path $drop '_collector-status.txt'
    $copy   = Join-Path $drop 'PhantomHome.Service.log'
    Check (Test-Path $status) 'status file written'
    Check (Test-Path $copy) 'service log copied while held open for write'
    $statusLines = if (Test-Path $status) { @(Get-Content $status) } else { @() }
    Check (@($statusLines | Where-Object { $_ -match ' started pid=' }).Count -eq 1) 'exactly one started line'
    Check (@($statusLines | Where-Object { $_ -match ' done pass=\d+ svcSeen=True' }).Count -eq 1) 'exactly one done line, service log seen'
    Check ($elapsed -ge $ObserveSec) "kept refreshing for at least ObserveSec ($([int]$elapsed) s >= $ObserveSec s)"
    $copied = if (Test-Path $copy) { @(Get-Content $copy) } else { @() }
    $lastCopied = ($copied | Select-Object -Last 1)
    Check ($copied.Count -gt 3) "the final copy includes lines written during observation ($($copied.Count) lines, last '$lastCopied')"

    # A repetition after "done" must not rewrite anything.
    $before = (Get-Item $status).LastWriteTimeUtc
    $len    = (Get-Item $status).Length
    Start-Sleep -Milliseconds 1100
    $again = Start-Process -FilePath $ps51 -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $ps1) -PassThru -WindowStyle Hidden
    if (-not $again.WaitForExit(30000)) { $again.Kill(); Check $false 'repetition exits promptly' }
    Check ((Get-Item $status).Length -eq $len -and (Get-Item $status).LastWriteTimeUtc -eq $before) 'a run after done leaves the status file untouched'

    Check ((Get-PhantomDeadDropDeadlineMinutes -ObserveSec 120) -eq 9) 'deadline for 120 s observation is the original 9 min'
    Check ((Get-PhantomDeadDropDeadlineMinutes -ObserveSec 600) -eq 14) 'deadline grows with a long observation'
}
finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures.Count -gt 0) { "FAILED: $($failures.Count) check(s)"; exit 1 }
'PASSED'
exit 0
