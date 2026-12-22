<#
.SYNOPSIS
    Install the current vm_shrd package into PRODUCT_TESTS, restart it, wait for
    the product to come up, and collect every log back to the host.

.DESCRIPTION
    All product code runs inside the guest. The host only drives VMware.

      1. Revert to an existing snapshot (never creates or deletes one) and start
      2. Copy the bundle from the shared folder into the guest, verify its SHA-256
      3. Silent install:  Setup.exe /quiet /norestart /log
      4. Restart the guest and wait for the real reboot
      5. Wait for: driver Stage 2 complete, PhantomSensor running, service running,
         and the service log reporting driver attestation
      6. Collect logs + a state report into vm_shrd\PhantomHome\diag-auto\<stamp>
      7. Leave the VM running for manual UI testing (unless -PowerOff)

    The guest is left at the logon screen after the restart. The UI and tray start
    only when someone signs in, so this run covers the service, driver and
    installer; sign in afterwards to test the UI.

.EXAMPLE
    .\tools\vm-harness\Invoke-VmTestRun.ps1
    .\tools\vm-harness\Invoke-VmTestRun.ps1 -Snapshot Test1234 -ProductWaitSec 600
#>
param(
    [string]$VmxPath  = 'C:\Users\RTX40\Documents\Virtual Machines\PRODUCT_TESTS\PRODUCT_TESTS.vmx',
    [string]$Snapshot = 'Test1234',
    [int]$ProductWaitSec = 480,
    # Arm a one-shot interactive auto-logon before the post-install restart, then
    # validate the per-user logon path (shell + per-user AppX registration) came up
    # without a kernel mass-delete block (task 396). The validation uses VIX file
    # ops, so a hung session is detected rather than hanging the harness.
    [switch]$InteractiveLogin,
    # Interactive runs: seconds the guest collector keeps refreshing the logs after the
    # service log first appears. This is the length of service life a run's log covers.
    [ValidateRange(15, 3600)][int]$ObserveSec = 120,
    # Interactive runs: a check script to run inside the guest at the first logon after
    # the restart (Set-PhantomGuestLogonScript), with LogonScriptArgs. It writes its own
    # results to the HGFS share: guest-exec is gone by then (task 390).
    [string]$LogonScript = '',
    [string]$LogonScriptArgs = '',
    [switch]$PowerOff,
    # Skip install and restart; only collect logs from the running VM, for
    # example after testing the UI by hand.
    [switch]$CollectOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'PhantomVm.psm1') -Force
# Refused before any VM step: the task starts at a logon, which only -InteractiveLogin arms.
if ($LogonScript -and -not $InteractiveLogin) { throw '-LogonScript needs -InteractiveLogin: the script starts at the logon it arms.' }
if ($LogonScript -and -not (Test-Path -LiteralPath $LogonScript)) { throw "Logon script not found: $LogonScript" }

$RepoRoot   = $PSScriptRoot | Split-Path | Split-Path
$PkgDir     = Join-Path $RepoRoot 'vm_shrd\PhantomHome'
$Bundle     = Join-Path $PkgDir 'ShadowStrikePhantom-Home-Setup.exe'
$GuestShare = '\\vmware-host\Shared Folders\vm_shrd\PhantomHome'
$GuestWork  = 'C:\ProgramData\ss-vm'
$Stamp      = Get-Date -Format 'yyyyMMdd-HHmmss'

if (-not (Test-Path $Bundle)) { throw "No package to test: $Bundle" }
$version  = (Get-Item $Bundle).VersionInfo.ProductVersion
$hostHash = (Get-FileHash $Bundle -Algorithm SHA256).Hash
$OutRel   = "diag-auto\$version-$Stamp"
$OutHost  = Join-Path $PkgDir $OutRel
New-Item -ItemType Directory -Force $OutHost | Out-Null
Start-Transcript -Path (Join-Path $OutHost 'host-run.log') -Force | Out-Null
trap {
    Write-VmLog "FATAL: $($_.Exception.Message)"
    Write-VmLog $_.ScriptStackTrace
    Stop-Transcript | Out-Null
    exit 1
}
$sw = [Diagnostics.Stopwatch]::StartNew()
function Step([string]$m) { Write-VmLog ("[{0,4}s] {1}" -f [int]$sw.Elapsed.TotalSeconds, $m) }

Initialize-PhantomVm -VmxPath $VmxPath
$inst = $null
if (-not $CollectOnly) {

# -- 1. Clean state ------------------------------------------------------------
if (Test-PhantomVmRunning) { Stop-PhantomVm -Hard }
Restore-PhantomVmSnapshot -Name $Snapshot
Start-PhantomVm
Wait-PhantomVmGuest -TimeoutSec 600
Step "Guest ready (snapshot '$Snapshot')"

# -- 1b. Keep Windows Update out of the run -------------------------------------
# TEST ENVIRONMENT ONLY, undone by the next snapshot revert. During the first
# automated run Windows Update executed the Malicious Software Removal Tool
# (KB890830) at shutdown, and it removed the service as Ransom:Win32/Locky.A
# because the binary embeds Locky indicator strings in plain text. That is a
# real product defect (task 331) and is NOT hidden by this: it is reported in
# every run's vm-state.txt. Stopping updates here only keeps an unrelated
# monthly update from deciding whether this run tests anything at all.
#
# sc.exe, not Stop-Service: a busy wuauserv makes Stop-Service block for minutes.
$wu = Invoke-PhantomGuestScript -TimeoutSec 120 -AllowFailure -Script @'
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\MRT' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\MRT' -Name DontOfferThroughWUAU -Type DWord -Value 1
foreach ($s in 'wuauserv','UsoSvc') {
    sc.exe config $s start= disabled | Out-Null
    sc.exe stop $s | Out-Null
}
Get-Process mrt -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
# An idle guest at the logon screen requests ACPI sleep and VMware suspends the
# VM in the middle of a run. Test environment only; undone by the next revert.
powercfg.exe /change standby-timeout-ac 0 | Out-Null
powercfg.exe /change hibernate-timeout-ac 0 | Out-Null
powercfg.exe /hibernate off | Out-Null
"wuauserv=" + (Get-Service wuauserv).StartType + " UsoSvc=" + (Get-Service UsoSvc).StartType + " MRT-offer=off"
'@
Step "Windows Update paused for this run: $($wu.Output.Trim())"

# -- 1c. Arm interactive auto-logon (task 396) ----------------------------------
# Set BEFORE the product is installed, so no registry self-protection is active
# yet; the value persists the post-install restart, which then boots straight
# into a real desktop session and exercises the per-user AppX registration path.
if ($InteractiveLogin) {
    $al = Set-PhantomGuestAutoLogon
    Step "Interactive auto-logon armed: $($al.Output.Trim())"
}

# -- 2. Installer into the guest ------------------------------------------------
$copy = Invoke-PhantomGuestScript -TimeoutSec 300 -Script @"
New-Item -ItemType Directory -Force '$GuestWork' | Out-Null
Copy-Item -LiteralPath '$GuestShare\ShadowStrikePhantom-Home-Setup.exe' -Destination '$GuestWork\Setup.exe' -Force
(Get-FileHash '$GuestWork\Setup.exe' -Algorithm SHA256).Hash
"@
if ($copy.Output.Trim() -ne $hostHash) { throw "Installer hash mismatch in guest: '$($copy.Output.Trim())' vs host $hostHash" }
Step "Installer $version copied, SHA-256 verified"

# -- 3. Silent install -----------------------------------------------------------
$inst = Invoke-PhantomGuestScript -TimeoutSec 900 -AllowFailure -Script @"
`$p = Start-Process -FilePath '$GuestWork\Setup.exe' -ArgumentList '/quiet','/norestart','/log','$GuestWork\install.log' -Wait -PassThru
"installer exit code: " + `$p.ExitCode
exit `$p.ExitCode
"@
Step $inst.Output
$postInstall = (Invoke-PhantomGuestScript -TimeoutSec 60 -AllowFailure -Script @'
"exe=" + (Test-Path 'C:\Program Files\ShadowStrike\Phantom\ShadowStrikePhantomService.exe') +
" serviceKey=" + (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\ShadowStrikePhantomService') +
" pendingRenames=" + @((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -EA 0).PendingFileRenameOperations | Where-Object { $_ -match 'ShadowStrike' }).Count
'@).Output.Trim()
Step "After install: $postInstall"
if ($inst.ExitCode -notin 0, 3010) {
    Write-VmLog 'Install failed - collecting what exists'
}

# -- 4. Restart -------------------------------------------------------------------
if ($inst.ExitCode -in 0, 3010) {
    # Arm a VIX-independent log dead-drop before the reboot. Once the product is
    # active the VIX guest channel can go down (task 390) and the normal collect
    # returns nothing; this scheduled task copies the logs to the HGFS share, which
    # the host reads directly (step 5b fallback). Best-effort - the normal VIX collect
    # still runs when the channel survives, and this is skipped if arming fails.
    $deadDrop = Set-PhantomGuestLogDeadDrop -DeadDropUnc "$GuestShare\$OutRel\deaddrop" -ObserveSec $ObserveSec
    Step "Log dead-drop armed: $($deadDrop.Output.Trim())"
    if ($LogonScript) {
        $logonChecks = Set-PhantomGuestLogonScript -ScriptPath $LogonScript -Arguments $LogonScriptArgs
        Step "Logon script armed: $($logonChecks.Output.Trim())"
    }

    # The collector's status file is written over HGFS once the interactive session is
    # up, so in interactive mode it is the earliest liveness signal (task 401).
    $ddStatusFile = Join-Path $OutHost 'deaddrop\_collector-status.txt'
    if ($InteractiveLogin) { Restart-PhantomGuest -TimeoutSec 900 -LivenessFile $ddStatusFile }
    else { Restart-PhantomGuest -TimeoutSec 900 }
    Step 'Guest restarted'
    $postBoot = (Invoke-PhantomGuestScript -TimeoutSec 60 -AllowFailure -Script @'
"exe=" + (Test-Path 'C:\Program Files\ShadowStrike\Phantom\ShadowStrikePhantomService.exe') +
" serviceKey=" + (Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\ShadowStrikePhantomService')
'@).Output.Trim()
    Step "After reboot: $postBoot"

    # -- 5. Wait for the product ---------------------------------------------------
    $deadline = [DateTime]::UtcNow.AddSeconds($ProductWaitSec)
    $state = $null
    # With an interactive auto-logon, VMware Tools will not run a guest process in
    # the active desktop session, so the guest-exec poll below cannot work. Let the
    # session, driver, service and per-user AppX registration settle, then validate
    # with VIX file ops (step 5b). The AppX-registration denials under test fire in
    # the first seconds after logon, so this window captures them.
    #
    # The settle ends when the guest collector writes its final "done" line - its last
    # copy is then complete and covers ObserveSec of service life - instead of after a
    # fixed 180 s that usually began after the collector had already finished. The cap
    # is the collector's logon delay, its wait for the service log and the observation
    # window, so a collector that never runs still cannot hold the run (task 401).
    if ($InteractiveLogin) {
        $settleCapSec = 75 + 180 + $ObserveSec
        Step "Interactive mode: waiting for the guest collector to finish (up to $settleCapSec s)"
        $settleDeadline = [DateTime]::UtcNow.AddSeconds($settleCapSec)
        $collectorDone = $false
        while ([DateTime]::UtcNow -lt $settleDeadline) {
            if ((Test-Path -LiteralPath $ddStatusFile) -and
                (Select-String -LiteralPath $ddStatusFile -SimpleMatch ' done pass=' -Quiet)) { $collectorDone = $true; break }
            Start-Sleep -Seconds 5
        }
        Step ("Interactive settle ended: " + $(if ($collectorDone) { 'collector finished' } else { 'cap reached, collector not finished' }))
    }
    while (-not $InteractiveLogin -and [DateTime]::UtcNow -lt $deadline) {
        $state = (Invoke-PhantomGuestScript -TimeoutSec 120 -AllowFailure -Script @'
$logs = 'C:\ProgramData\ShadowStrike\Logs'
$stage2 = [bool](Get-ChildItem $logs -Filter 'DriverResume.*.log' -ErrorAction SilentlyContinue |
          Select-String -SimpleMatch '=== Stage 2 complete. ===' -List)
$drv = (Get-Service PhantomSensor -ErrorAction SilentlyContinue).Status
$svc = (Get-Service ShadowStrikePhantomService -ErrorAction SilentlyContinue).Status
$att = [bool](Get-ChildItem $logs -Filter 'PhantomHome.Service*.log' -ErrorAction SilentlyContinue |
       Select-String -SimpleMatch 'Driver attestation passed' -List)
"stage2=$stage2 driver=$drv service=$svc attestation=$att"
'@).Output.Trim()
        if ($state -match 'stage2=True driver=Running service=Running attestation=True') { break }
        Start-Sleep -Seconds 10
    }
    Step "Product state: $state"

    # -- 5b. Interactive-login smoke (task 396) ---------------------------------
    # The per-user logon path - shell + per-user AppX registration - is what the
    # kernel mass-delete heuristic blocked into a blank desktop. Validate with VIX
    # file ops (which survive a hung session, the very failure under test), not
    # guest-exec: scan the service log for an interactive SESSION_LOGON and for
    # reason=0x2 denials against the AppX stores, plus a screenshot for the record.
    if ($InteractiveLogin) {
        $shotKB = -1
        $shot = Join-Path $OutHost 'interactive-login-screen.png'
        try {
            # Host-side screenshot via vmrun - works while the guest channel is up (the
            # healthy path). When it is wedged (task 390) it fails, and the guest-side
            # collector's desktop.png on the HGFS dead-drop is the fallback below.
            $cap = Invoke-Vmrun -Command captureScreen -Guest -Arguments @($shot) -TimeoutSec 60
            if ($cap.ExitCode -eq 0 -and (Test-Path $shot)) { $shotKB = [int]((Get-Item $shot).Length / 1KB) }
        } catch { }
        $sessionLogon = $false; $appxDenied = -1
        $svcLocal = Join-Path $OutHost 'PhantomHome.Service.interactive.log'
        $logSource = 'none'
        # Primary: VIX file copy, which works when the guest channel survived the reboot.
        try {
            Copy-FromPhantomGuest -GuestPath 'C:\ProgramData\ShadowStrike\Logs\PhantomHome.Service.log' -HostPath $svcLocal -TimeoutSec 180
            if (Test-Path $svcLocal) { $logSource = 'vix' }
        } catch { }
        # Fallback: the VIX-independent dead-drop the pre-reboot task robocopies to the
        # HGFS share (task 390 - the VIX channel is down after the product loads, HGFS is
        # not). The host sees it directly under the output folder; poll briefly, as the
        # task fires ~90s after logon and then repeats.
        if ($logSource -eq 'none') {
            $ddSvc = Join-Path $OutHost 'deaddrop\PhantomHome.Service.log'
            $ddDeadline = [DateTime]::UtcNow.AddSeconds(300)
            while (-not (Test-Path $ddSvc) -and [DateTime]::UtcNow -lt $ddDeadline) { Start-Sleep -Seconds 10 }
            if (Test-Path $ddSvc) { Copy-Item -LiteralPath $ddSvc -Destination $svcLocal -Force; $logSource = 'deaddrop' }
        }
        # Screenshot fallback: when the host-side vmrun capture failed (wedged channel),
        # use the desktop.png the guest collector dropped on HGFS.
        if ($shotKB -le 0) {
            $ddPng = Join-Path $OutHost 'deaddrop\desktop.png'
            if (Test-Path $ddPng) { Copy-Item -LiteralPath $ddPng -Destination $shot -Force; $shotKB = [int]((Get-Item $shot).Length / 1KB) }
        }
        # Surface what the guest collector actually did, so a blocked or failed collector
        # is visible in the run log rather than silent.
        $ddStatus = Join-Path $OutHost 'deaddrop\_collector-status.txt'
        if (Test-Path $ddStatus) { Write-VmLog ("Dead-drop collector: " + ((Get-Content $ddStatus) | Select-Object -Last 1)) }
        if (Test-Path $svcLocal) {
            $svclog = Get-Content $svcLocal
            # An interactive user session appears either as an OnSessionChange LOGON
            # (user signs in while the service runs) or, with auto-logon, as a user
            # token issued for a session at service-start (the user was already present
            # when the service came up, so no change event fires).
            $sessionLogon = [bool](($svclog | Select-String -SimpleMatch 'IPC auth token issued for session' | Select-Object -First 1) -or
                                   ($svclog | Select-String -SimpleMatch 'OnSessionChange' |
                                    Where-Object { $_.Line -match 'type=5|SESSION_LOGON' } | Select-Object -First 1))
            $appxDenied = @($svclog | Select-String -SimpleMatch 'KERNEL DENIED' |
                            Where-Object { $_.Line -match 'reason=0x2' -and $_.Line -match 'AppReadiness|AppRepository' }).Count
        }
        $verdict =
            if (-not $sessionLogon) { 'INCONCLUSIVE - no interactive SESSION_LOGON seen (auto-logon may not have fired)' }
            elseif ($appxDenied -gt 0) { "FAIL - $appxDenied AppX-registration denial(s); the shell-hang defect is present (task 396)" }
            else { 'PASS - interactive logon, no AppX-registration denial' }
        Step "InteractiveLogin smoke: screen=${shotKB}KB log=$logSource sessionLogon=$sessionLogon appxDenials=$appxDenied -> $verdict"
    }
}

}  # end of install/restart/wait (skipped with -CollectOnly)

# -- 6. Collect ---------------------------------------------------------------------
$collect = Invoke-PhantomGuestScript -TimeoutSec 600 -AllowFailure -Script @"
`$dst = '$GuestShare\$OutRel'
New-Item -ItemType Directory -Force `$dst | Out-Null
Copy-Item 'C:\ProgramData\ShadowStrike\Logs\*' `$dst -Recurse -Force -ErrorAction SilentlyContinue
Copy-Item '$GuestWork\install*.log' `$dst -Force -ErrorAction SilentlyContinue
Get-ChildItem `$env:TEMP -Filter '*ShadowStrike*.log' -ErrorAction SilentlyContinue | Copy-Item -Destination `$dst -Force
foreach (`$u in Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue) {
    `$l = Join-Path `$u.FullName 'AppData\Local\ShadowStrike\Logs'
    if (Test-Path `$l) { Get-ChildItem `$l -File | ForEach-Object { Copy-Item `$_.FullName (Join-Path `$dst ("client-" + `$u.Name + "-" + `$_.Name)) -Force } }
}
`$r = [System.Collections.Generic.List[string]]::new()
`$r.Add("=== collected " + (Get-Date).ToString('o'))
`$r.Add("=== services"); `$r.Add((Get-Service ShadowStrikePhantomService,PhantomSensor -ErrorAction SilentlyContinue | Format-Table -Auto Name,Status,StartType | Out-String))
`$r.Add("=== sc query PhantomSensor"); `$r.Add((sc.exe query PhantomSensor | Out-String))
`$r.Add("=== fltmc"); `$r.Add((fltmc.exe filters | Out-String))
`$r.Add("=== processes"); `$r.Add((Get-Process -ErrorAction SilentlyContinue | Where-Object ProcessName -like 'ShadowStrike*' | Format-Table -Auto Id,ProcessName,@{n='WS_MB';e={[int](`$_.WorkingSet64/1MB)}},@{n='PeakWS_MB';e={[int](`$_.PeakWorkingSet64/1MB)}},@{n='CPU_s';e={[int]`$_.CPU}} | Out-String))
`$r.Add("=== certificates"); `$r.Add((Get-ChildItem Cert:\LocalMachine\Root,Cert:\LocalMachine\TrustedPublisher | Where-Object Subject -like '*ShadowStrike*' | Format-Table -Auto PSParentPath,Subject,Thumbprint | Out-String))
`$r.Add("=== defender"); `$r.Add((Get-MpComputerStatus -ErrorAction SilentlyContinue | Format-List RealTimeProtectionEnabled,IsTamperProtected | Out-String))
`$r.Add("=== defender detections"); `$r.Add((Get-MpThreatDetection -ErrorAction SilentlyContinue | Format-List InitialDetectionTime,ThreatID,Resources | Out-String))
`$r.Add("=== MSRT (C:\Windows\debug\mrt.log, last run)"); if (Test-Path C:\Windows\debug\mrt.log) { `$t = Get-Content C:\Windows\debug\mrt.log; `$i = [Math]::Max(0, @(`$t | Select-String -SimpleMatch 'Started On').Count); `$r.Add(((`$t | Select-Object -Last 30) -join "``n")) }
`$r.Add("=== application errors (last 2h)"); `$r.Add((Get-WinEvent -FilterHashtable @{LogName='Application';Level=1,2;StartTime=(Get-Date).AddHours(-2)} -MaxEvents 40 -ErrorAction SilentlyContinue | Format-Table -Auto -Wrap TimeCreated,ProviderName,Id,Message | Out-String -Width 300))
`$r.Add("=== system errors (last 2h)"); `$r.Add((Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=(Get-Date).AddHours(-2)} -MaxEvents 40 -ErrorAction SilentlyContinue | Format-Table -Auto -Wrap TimeCreated,ProviderName,Id,Message | Out-String -Width 300))
# Start-reliability evidence (task 334): what else touched the machine around the service start.
`$r.Add("=== boot timeline (last 2h, SCM + Windows Update + Kernel-General)"); `$r.Add((Get-WinEvent -FilterHashtable @{LogName='System';ProviderName='Service Control Manager','Microsoft-Windows-WindowsUpdateClient','Microsoft-Windows-Kernel-General';StartTime=(Get-Date).AddHours(-2)} -MaxEvents 200 -ErrorAction SilentlyContinue | Sort-Object TimeCreated | Where-Object { `$_.Id -ne 7036 -or `$_.Message -match 'ShadowStrike|Update|Defender|Malicious|mrt|TrustedInstaller|Medic' } | Format-Table -Auto -Wrap @{n='Time';e={`$_.TimeCreated.ToString('HH:mm:ss.fff')}},ProviderName,Id,Message | Out-String -Width 300))
`$r.Add("=== defender operational (last 2h)"); `$r.Add((Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';StartTime=(Get-Date).AddHours(-2)} -MaxEvents 60 -ErrorAction SilentlyContinue | Sort-Object TimeCreated | Format-Table -Auto -Wrap @{n='Time';e={`$_.TimeCreated.ToString('HH:mm:ss.fff')}},Id,Message | Out-String -Width 300))
`$r.Add("=== MSRT runs (mrt.log Started On / Results)"); if (Test-Path C:\Windows\debug\mrt.log) { `$r.Add(((Get-Content C:\Windows\debug\mrt.log | Select-String -Pattern 'Started On|Engine:|Results Summary|Return code|Found|ShadowStrike' | ForEach-Object { `$_.Line.Trim() }) -join "``n")) }
`$r.Add("=== wuauserv now"); `$r.Add((Get-Service wuauserv,UsoSvc,WaaSMedicSvc -ErrorAction SilentlyContinue | Format-Table -Auto Name,Status,StartType | Out-String))
`$r | Out-File -Encoding utf8 -Width 300 (Join-Path `$dst 'vm-state.txt')
(Get-ChildItem `$dst -File | Measure-Object).Count
"@
Step "Collected $($collect.Output.Trim()) file(s) into vm_shrd\PhantomHome\$OutRel"

if ($CollectOnly) { Wait-PhantomVmGuest -TimeoutSec 60 }
if ($PowerOff) { Stop-PhantomVm -Hard } else { Step 'VM left running - sign in to test the UI' }
Write-VmLog "Done in $([int]$sw.Elapsed.TotalSeconds) s. Logs: $OutHost"
Stop-Transcript | Out-Null
