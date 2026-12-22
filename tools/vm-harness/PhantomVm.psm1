<#
.SYNOPSIS
    Host-side control of the PRODUCT_TESTS VMware Workstation VM through vmrun.

.DESCRIPTION
    Every product binary runs INSIDE the guest. The host only drives VMware:
    power, snapshot revert, guest command execution and file copies.

    Secrets
      * VM encryption password: read at run time from the Windows Credential
        Manager entry that VMware Workstation itself created when it was told to
        remember the password (target name = the .vmx encryptedVM.guid). It is
        never written to disk by this module.
      * Guest login: a PSCredential exported with Export-Clixml, so it is DPAPI
        protected for the current Windows user on this machine only.

    vmrun takes both passwords as command-line arguments; there is no other
    interface. They are therefore visible to other processes of this user for
    the lifetime of each vmrun call, and are masked in everything this module
    logs.
#>

Set-StrictMode -Version Latest

$script:Vmrun = 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe'
$script:Ctx   = $null

if (-not ('SsVmCred' -as [type])) {
    Add-Type @"
using System; using System.Runtime.InteropServices;
public static class SsVmCred {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  struct CREDENTIAL { public int Flags; public int Type; public IntPtr TargetName; public IntPtr Comment;
    public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten; public int CredentialBlobSize;
    public IntPtr CredentialBlob; public int Persist; public int AttributeCount; public IntPtr Attributes;
    public IntPtr TargetAlias; public IntPtr UserName; }
  [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
  static extern bool CredReadW(string target, int type, int flags, out IntPtr cred);
  [DllImport("advapi32.dll")] static extern void CredFree(IntPtr cred);
  public static string Read(string target) {
    IntPtr p; if (!CredReadW(target, 1, 0, out p)) return null;
    try { var c = (CREDENTIAL)Marshal.PtrToStructure(p, typeof(CREDENTIAL));
          return Marshal.PtrToStringUTF8(c.CredentialBlob, c.CredentialBlobSize); }
    finally { CredFree(p); }
  }
}
"@
}

function Write-VmLog { param([string]$Msg) Write-Host "[$(Get-Date -Format 'HH:mm:ss')] [vm] $Msg" }

function Initialize-PhantomVm {
    <# Resolves the VM, its encryption password and the guest login. Call once. #>
    param(
        [Parameter(Mandatory)][string]$VmxPath,
        [string]$GuestCredentialPath = (Join-Path $env:USERPROFILE '.shadowstrike-vm\vm-guest.xml')
    )
    if (-not (Test-Path $script:Vmrun)) { throw "vmrun.exe not found at $script:Vmrun" }
    if (-not (Test-Path $VmxPath))      { throw "VM not found: $VmxPath" }
    if (-not (Test-Path $GuestCredentialPath)) { throw "Guest login not saved: $GuestCredentialPath" }

    $vmxText = Get-Content -LiteralPath $VmxPath -Raw
    $vp = $null
    $m = [regex]::Match($vmxText, 'encryptedVM\.guid\s*=\s*"([^"]+)"')
    if ($m.Success) {
        $vp = [SsVmCred]::Read($m.Groups[1].Value)
        if (-not $vp) {
            throw "The VM is encrypted and VMware has no remembered password for it in Credential Manager. Open it once in Workstation and tick 'Remember the password'."
        }
    }
    $script:Ctx = [pscustomobject]@{
        Vmx   = $VmxPath
        Vp    = $vp
        Guest = (Import-Clixml -LiteralPath $GuestCredentialPath).GetNetworkCredential()
    }
}

function Invoke-Vmrun {
    <# Runs one vmrun command with a hard timeout. Returns ExitCode and Output. #>
    param(
        [Parameter(Mandatory)][string]$Command,
        [string[]]$Arguments = @(),
        [switch]$Guest,
        [int]$TimeoutSec = 120
    )
    if (-not $script:Ctx) { throw 'Initialize-PhantomVm has not been called.' }
    $argv = [System.Collections.Generic.List[string]]::new()
    $argv.AddRange([string[]]@('-T', 'ws'))
    if ($script:Ctx.Vp) { $argv.AddRange([string[]]@('-vp', $script:Ctx.Vp)) }
    if ($Guest) { $argv.AddRange([string[]]@('-gu', $script:Ctx.Guest.UserName, '-gp', $script:Ctx.Guest.Password)) }
    $argv.Add($Command)
    if ($Command -notin @('list')) { $argv.Add($script:Ctx.Vmx) }
    foreach ($a in $Arguments) { $argv.Add($a) }

    $psi = [System.Diagnostics.ProcessStartInfo]::new($script:Vmrun)
    foreach ($a in $argv) { $psi.ArgumentList.Add($a) }
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError  = $true
    $psi.UseShellExecute        = $false
    $psi.CreateNoWindow         = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit($TimeoutSec * 1000)) {
        try { $p.Kill($true) } catch { }
        throw "vmrun $Command timed out after $TimeoutSec s"
    }
    # Do NOT call the parameterless WaitForExit() here. 'vmrun start' spawns the
    # VMware UI/VMX processes, which inherit the redirected stdout/stderr handles
    # and keep them open for the life of the VM; waiting for end-of-stream then
    # never returns. vmrun itself has exited, so give the readers a short grace
    # period and take whatever arrived.
    [void][System.Threading.Tasks.Task]::WaitAll([System.Threading.Tasks.Task[]]@($outTask, $errTask), 5000)
    $stdout = if ($outTask.IsCompleted) { $outTask.Result } else { '' }
    $stderr = if ($errTask.IsCompleted) { $errTask.Result } else { '' }
    $text = ($stdout + $stderr).Trim()
    foreach ($secret in @($script:Ctx.Vp, $script:Ctx.Guest.Password)) {
        if ($secret) { $text = $text.Replace($secret, '***') }
    }
    [pscustomobject]@{ ExitCode = $p.ExitCode; Output = $text }
}

function Assert-Vmrun {
    param([Parameter(Mandatory)]$Result, [Parameter(Mandatory)][string]$What)
    if ($Result.ExitCode -ne 0) { throw "$What failed (vmrun exit $($Result.ExitCode)): $($Result.Output)" }
}

function Test-PhantomVmRunning {
    $r = Invoke-Vmrun -Command list
    return @($r.Output -split "`r?`n" | Where-Object { $_.Trim() -ieq $script:Ctx.Vmx }).Count -gt 0
}

function Restore-PhantomVmSnapshot {
    <# Reverts to an EXISTING snapshot. Never creates or deletes one. #>
    param([Parameter(Mandatory)][string]$Name)
    $list = Invoke-Vmrun -Command listSnapshots
    Assert-Vmrun $list 'listSnapshots'
    $names = @($list.Output -split "`r?`n" | Select-Object -Skip 1 | ForEach-Object { $_.Trim() })
    if ($names -notcontains $Name) { throw "Snapshot '$Name' does not exist. Present: $($names -join ', ')" }
    Write-VmLog "Reverting to snapshot '$Name'"
    Assert-Vmrun (Invoke-Vmrun -Command revertToSnapshot -Arguments @($Name) -TimeoutSec 300) 'revertToSnapshot'
}

function Start-PhantomVm {
    if (Test-PhantomVmRunning) { Write-VmLog 'VM already running'; return }
    Write-VmLog 'Starting VM (window visible)'
    Assert-Vmrun (Invoke-Vmrun -Command start -Arguments @('gui') -TimeoutSec 300) 'start'
}

function Stop-PhantomVm {
    param([switch]$Hard)
    if (-not (Test-PhantomVmRunning)) { return }
    $mode = if ($Hard) { 'hard' } else { 'soft' }
    Write-VmLog "Stopping VM ($mode)"
    Assert-Vmrun (Invoke-Vmrun -Command stop -Arguments @($mode) -TimeoutSec 300) 'stop'
}

function Wait-PhantomVmGuest {
    <# Waits until VMware Tools is running AND the guest login can execute a program. #>
    param([int]$TimeoutSec = 600)
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    $last = ''
    while ([DateTime]::UtcNow -lt $deadline) {
        $t = Invoke-Vmrun -Command checkToolsState -TimeoutSec 60
        if ($t.Output -match 'running') {
            $probe = Invoke-Vmrun -Command fileExistsInGuest -Arguments @('C:\Windows\System32\cmd.exe') -Guest -TimeoutSec 60
            if ($probe.ExitCode -eq 0) { return }
            $last = $probe.Output
            if ($last -match 'Invalid user name or password') { throw "Guest login refused: $last" }
        } else { $last = $t.Output }
        Start-Sleep -Seconds 5
    }
    throw "Guest not ready after $TimeoutSec s (last: $last)"
}

function Invoke-PhantomGuestScript {
    <#
        Runs a PowerShell script inside the guest as the saved login and returns
        its combined output and exit code. The script travels Base64-encoded, so
        no quoting survives into cmd.exe; the output comes back as a file.
    #>
    param(
        [Parameter(Mandatory)][string]$Script,
        [int]$TimeoutSec = 300,
        [switch]$AllowFailure
    )
    $id  = [guid]::NewGuid().ToString('N')
    $dir = 'C:\ProgramData\ss-vm'
    $out = "$dir\out-$id.txt"
    # cmd.exe owns the redirection: a direct powershell.exe launch through
    # runProgramInGuest returns 1 with no output on this guest, while the same
    # command under cmd /c works. The script's own exit code is preserved.
    $wrapped = @"
`$ErrorActionPreference = 'Continue'
`$ProgressPreference = 'SilentlyContinue'
`$global:LASTEXITCODE = 0
try { & {
$Script
} } catch { `$_ | Out-String | Write-Output; exit 1 }
exit [int]`$global:LASTEXITCODE
"@
    # The script travels as a FILE. An -EncodedCommand line is UTF-16 Base64,
    # roughly 2.7x the script size, and cmd.exe truncates command lines at 8191
    # characters - a 3 KB collection script silently never ran.
    $hostPs1  = Join-Path $env:TEMP "ss-vm-$id.ps1"
    $guestPs1 = "$dir\run-$id.ps1"
    [IO.File]::WriteAllText($hostPs1, $wrapped, [Text.UTF8Encoding]::new($true))
    $copyIn = $null
    try {
        [void](Invoke-Vmrun -Command createDirectoryInGuest -Guest -Arguments @($dir) -TimeoutSec 60)
        $copyIn = Invoke-Vmrun -Command CopyFileFromHostToGuest -Guest -Arguments @($hostPs1, $guestPs1) -TimeoutSec 120
    } finally { Remove-Item -LiteralPath $hostPs1 -Force -ErrorAction SilentlyContinue }
    # -AllowFailure must cover EVERY guest op this helper performs, not only the
    # runProgramInGuest below. Once the product is active the whole VIX guest channel
    # can go down (task 390) and the copy-in is the first casualty; it was throwing
    # past -AllowFailure and aborting the run at the postBoot/collect steps, so the
    # InteractiveLogin screenshot step was never reached. Report the infra failure in
    # the same shape runProgramInGuest uses so the caller can fall back (host-side
    # captureScreen, VIX-independent HGFS dead-drop) instead of dying here.
    if ($copyIn.ExitCode -ne 0) {
        $msg = "copy script to guest failed (vmrun exit $($copyIn.ExitCode)): $($copyIn.Output)"
        if ($AllowFailure) { return [pscustomobject]@{ ExitCode = -1; Output = $msg } }
        throw $msg
    }
    $cmdLine = "/c C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $guestPs1 > $out 2>&1"
    $r = Invoke-Vmrun -Command runProgramInGuest -Guest -TimeoutSec $TimeoutSec -Arguments @(
        'C:\Windows\System32\cmd.exe', $cmdLine)
    [void](Invoke-Vmrun -Command deleteFileInGuest -Guest -Arguments @($guestPs1) -TimeoutSec 60)
    $rc = 0
    if ($r.ExitCode -ne 0) {
        $m = [regex]::Match($r.Output, 'exit code:\s*(-?\d+)')
        if ($m.Success) { $rc = [int]$m.Groups[1].Value }
        elseif ($AllowFailure) {
            # runProgramInGuest could not even launch the helper - e.g. VMware Tools
            # will not start a process in the active interactive session, exactly the
            # state an interactive-login smoke (task 396) must survive, and the same
            # degradation that aborted earlier collect phases. With -AllowFailure the
            # caller wants to continue (to VIX-file-op validation), so report the
            # infra failure instead of aborting the whole run.
            return [pscustomobject]@{ ExitCode = -1; Output = "runProgramInGuest failed: $($r.Output)" }
        }
        else { throw "runProgramInGuest failed: $($r.Output)" }
    }
    $local = Join-Path $env:TEMP "ss-vm-out-$id.txt"
    $text = ''
    $c = $null
    foreach ($attempt in 1..3) {
        $c = Invoke-Vmrun -Command CopyFileFromGuestToHost -Guest -Arguments @($out, $local) -TimeoutSec 120
        if ($c.ExitCode -eq 0 -and (Test-Path $local)) { break }
        Start-Sleep -Seconds 2
    }
    if ($c.ExitCode -eq 0 -and (Test-Path $local)) {
        $text = (Get-Content -LiteralPath $local -Raw -Encoding utf8)
        Remove-Item -LiteralPath $local -Force
        [void](Invoke-Vmrun -Command deleteFileInGuest -Guest -Arguments @($out) -TimeoutSec 60)
    }
    if ($null -eq $text) { $text = '' }
    if ($rc -ne 0 -and -not $AllowFailure) { throw "Guest script exited $rc`n$text" }
    [pscustomobject]@{ ExitCode = $rc; Output = $text.TrimEnd() }
}

function Copy-ToPhantomGuest {
    param([Parameter(Mandatory)][string]$HostPath, [Parameter(Mandatory)][string]$GuestPath, [int]$TimeoutSec = 600)
    Assert-Vmrun (Invoke-Vmrun -Command CopyFileFromHostToGuest -Guest -Arguments @($HostPath, $GuestPath) -TimeoutSec $TimeoutSec) "copy to guest $GuestPath"
}

function Copy-FromPhantomGuest {
    param([Parameter(Mandatory)][string]$GuestPath, [Parameter(Mandatory)][string]$HostPath, [int]$TimeoutSec = 600)
    Assert-Vmrun (Invoke-Vmrun -Command CopyFileFromGuestToHost -Guest -Arguments @($GuestPath, $HostPath) -TimeoutSec $TimeoutSec) "copy from guest $GuestPath"
}

function Set-PhantomGuestAutoLogon {
    <#
        Arms an interactive auto-logon for the saved guest user on the next boot.
        The harness otherwise drives the guest through a non-interactive logon token
        at the logon screen, which never creates a desktop session and so never
        exercises the per-user logon path - the shell and the per-user AppX package
        registration that task 396 showed the kernel could block into a blank
        desktop. Call BEFORE the post-install restart; the value persists the reboot.
        The password stays inside the module (taken from the saved guest credential),
        never logged. Test VM only - undone by the next snapshot revert.
    #>
    if (-not $script:Ctx) { throw 'Initialize-PhantomVm has not been called.' }
    $user = $script:Ctx.Guest.UserName
    if ($user -match '\\') { $user = ($user -split '\\')[-1] }
    $userEsc = $user -replace "'", "''"
    $passEsc = ($script:Ctx.Guest.Password) -replace "'", "''"
    $s = @"
`$k = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path `$k -Name AutoAdminLogon   -Value '1'         -Type String -Force
Set-ItemProperty -Path `$k -Name DefaultUserName  -Value '$userEsc'  -Type String -Force
Set-ItemProperty -Path `$k -Name DefaultPassword  -Value '$passEsc'  -Type String -Force
Set-ItemProperty -Path `$k -Name DefaultDomainName -Value `$env:COMPUTERNAME -Type String -Force
# Skip the OOBE 'Choose privacy settings for your device' page, which otherwise
# covers the desktop on the first interactive sign-in so the shell and tray never
# render (the auto-logon fires, but the screenshot shows the privacy prompt, not
# the desktop). Both the product key and the policy key, set before the reboot.
New-Item -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\OOBE' -Name DisablePrivacyExperience -Type DWord -Value 1 -Force
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\OOBE' -Name DisablePrivacyExperience -Type DWord -Value 1 -Force
'armed ' + `$env:COMPUTERNAME + '\' + '$userEsc'
"@
    return (Invoke-PhantomGuestScript -Script $s -TimeoutSec 90 -AllowFailure)
}

function Get-PhantomDeadDropDeadlineMinutes {
    <# The collector's own hard stop: long enough for the logon delay, the wait for the
       service log and the observation window, never shorter than the original 9 min. #>
    param([Parameter(Mandatory)][int]$ObserveSec)
    return [Math]::Max(9, [int][Math]::Ceiling(($ObserveSec + 240) / 60.0))
}

function Get-PhantomDeadDropCollector {
    <#
        Builds the in-guest collector script (see Set-PhantomGuestLogDeadDrop). Separate
        so the host can run it against a scratch folder and check what it writes.

        It copies every product log to the dead-drop each pass and keeps doing so for
        ObserveSec after it first sees the service log, then writes a final
        "done pass=" line. The host waits for that line, so it reads the copies only
        after the last write. A repetition of the task that starts after "done" exits
        at once instead of rewriting files the host may be reading.
    #>
    param([Parameter(Mandatory)][string]$DeadDropUnc,
          [Parameter(Mandatory)][int]$ObserveSec,
          [string]$LogsDir = 'C:\ProgramData\ShadowStrike\Logs')
    $deadlineMin = Get-PhantomDeadDropDeadlineMinutes -ObserveSec $ObserveSec
    # The collector runs IN the guest; its own $-vars stay literal (single-quoted here-
    # string), with the host values spliced in by placeholder.
    $collector = @'
$ErrorActionPreference = 'Continue'
$dst     = '@@DST@@'
$logs    = '@@LOGS@@'
$observe = @@OBSERVE@@
try { New-Item -ItemType Directory -Force $dst | Out-Null } catch {}
$status = Join-Path $dst '_collector-status.txt'
if ((Test-Path -LiteralPath $status) -and (Select-String -LiteralPath $status -SimpleMatch ' done pass=' -Quiet)) { exit 0 }
Add-Content -LiteralPath $status -Value ((Get-Date -Format o) + " started pid=$PID user=$env:USERNAME session=" + [Diagnostics.Process]::GetCurrentProcess().SessionId)
$deadline = (Get-Date).AddMinutes(@@DEADLINE_MIN@@)
$pass = 0; $svcSeen = $false; $svcSeenAt = $null
while ((Get-Date) -lt $deadline) {
  $pass++
  Get-ChildItem $logs -Filter *.log -File -ErrorAction SilentlyContinue | ForEach-Object {
    try {
      $in = [IO.File]::Open($_.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
      try { $o = [IO.File]::Create((Join-Path $dst $_.Name)); try { $in.CopyTo($o) } finally { $o.Dispose() } } finally { $in.Dispose() }
      if ($_.Name -eq 'PhantomHome.Service.log') { $svcSeen = $true }
    } catch { Add-Content -LiteralPath $status -Value ((Get-Date -Format o) + " FAILED " + $_.Name + ": " + $_.Exception.Message) }
  }
  try {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $vs = [Windows.Forms.SystemInformation]::VirtualScreen
    $bmp = New-Object Drawing.Bitmap $vs.Width, $vs.Height
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.CopyFromScreen($vs.Location, [Drawing.Point]::Empty, $vs.Size)
    $bmp.Save((Join-Path $dst 'desktop.png'), [Drawing.Imaging.ImageFormat]::Png); $g.Dispose(); $bmp.Dispose()
  } catch { Add-Content -LiteralPath $status -Value ((Get-Date -Format o) + " screenshot failed: " + $_.Exception.Message) }
  Add-Content -LiteralPath $status -Value ((Get-Date -Format o) + " pass=$pass svcSeen=$svcSeen")
  if ($svcSeen -and -not $svcSeenAt) { $svcSeenAt = Get-Date }
  if ($svcSeenAt -and ((Get-Date) - $svcSeenAt).TotalSeconds -ge $observe) { break }
  Start-Sleep -Seconds 15
}
Add-Content -LiteralPath $status -Value ((Get-Date -Format o) + " done pass=$pass svcSeen=$svcSeen")
'@
    return $collector.Replace('@@DST@@', ($DeadDropUnc -replace "'", "''")).
                      Replace('@@LOGS@@', ($LogsDir -replace "'", "''")).
                      Replace('@@OBSERVE@@', [string]$ObserveSec).
                      Replace('@@DEADLINE_MIN@@', [string]$deadlineMin)
}

function Set-PhantomGuestLogDeadDrop {
    <#
        Arms a VIX-INDEPENDENT evidence collector for the post-install reboot. Once the
        product is active, VMware's VIX guest-exec + file-copy channel can go fully down
        (task 390): the sensor scores the SYSTEM-spawned encoded PowerShell that guest-exec
        uses and the whole VGAuth/VIX channel stops answering (exit -1), so the normal
        collect returns nothing. This drops a small collector script into the guest over
        the still-working pre-reboot channel and registers a scheduled task that runs it at
        the next interactive logon. The collector copies C:\ProgramData\ShadowStrike\Logs\
        *.log to a dead-drop on the HGFS shared folder - reading each file with FileShare
        ReadWrite so the live service log the service holds open for write still copies (a
        plain copy or robocopy gets a sharing violation and skips it) - captures a desktop
        screenshot, and writes a status file. The host reads it all from vm_shrd with no
        guest-exec. HGFS is a different VMware Tools component from VGAuth/VIX and keeps
        working - the normal collect already proves a guest can write to \\vmware-host\
        Shared Folders. Task Scheduler (not VGAuth) spawns the collector, which runs
        powershell -File (not the -EncodedCommand the sensor scores) as the interactive
        user, so it is not the blocked pattern. Armed BEFORE the restart. The status file
        makes a blocked or failed collector visible rather than silent. Test VM only -
        undone by the next revert.
    #>
    param([Parameter(Mandatory)][string]$DeadDropUnc, [int]$TimeoutSec = 120,
          # Seconds the collector keeps refreshing its copies after it first sees the
          # service log. The copies used to stop two passes (about 30 s) after that,
          # so a run's service log covered only its first ~90 s of life (task 401).
          [ValidateRange(15, 3600)][int]$ObserveSec = 120,
          # Test hook: where the collector reads logs from. Defaults to the product's.
          [string]$LogsDir = 'C:\ProgramData\ShadowStrike\Logs')
    if (-not $script:Ctx) { throw 'Initialize-PhantomVm has not been called.' }
    $user = $script:Ctx.Guest.UserName
    if ($user -match '\\') { $user = ($user -split '\\')[-1] }
    $userEsc = $user -replace "'", "''"
    $collector = Get-PhantomDeadDropCollector -DeadDropUnc $DeadDropUnc -ObserveSec $ObserveSec -LogsDir $LogsDir
    $deadlineMin = Get-PhantomDeadDropDeadlineMinutes -ObserveSec $ObserveSec
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($collector))
    # The arming script writes the collector to the guest and registers the task, all over
    # the still-working pre-reboot channel. The collector body travels base64-encoded to
    # dodge every nested-quoting hazard.
    $s = @"
`$p = 'C:\ProgramData\ss-vm\collector.ps1'
New-Item -ItemType Directory -Force (Split-Path `$p) | Out-Null
[IO.File]::WriteAllText(`$p, [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$b64')), [Text.UTF8Encoding]::new(`$false))
`$action    = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + `$p)
`$trigger   = New-ScheduledTaskTrigger -AtLogOn
`$trigger.Delay = 'PT75S'
`$trigger.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(75) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Minutes 6)).Repetition
`$principal = New-ScheduledTaskPrincipal -UserId '$userEsc' -LogonType Interactive -RunLevel Highest
`$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes $($deadlineMin + 1))
Register-ScheduledTask -TaskName 'SsVmLogDeadDrop' -Action `$action -Trigger `$trigger -Principal `$principal -Settings `$settings -Force | Out-Null
'deaddrop-armed ' + '$userEsc'
"@
    return (Invoke-PhantomGuestScript -Script $s -TimeoutSec $TimeoutSec -AllowFailure)
}

function Set-PhantomGuestLogonScript {
    <#
        Arms a host-supplied check script to run inside the guest at the next interactive
        logon, the way Set-PhantomGuestLogDeadDrop arms its collector: written over the
        still-working pre-reboot channel and started by Task Scheduler, because guest-exec
        does not survive the product's activation (task 390). The script must write its
        own results to the HGFS share; nothing reads them back over VIX.

        Task Scheduler starts it with powershell -File (never -EncodedCommand) as the
        interactive user at the highest run level, DelaySec after the logon so the service
        is up, and ends it after TimeLimitMin: every run has a deadline in the guest too.
        Test VM only - undone by the next revert.
    #>
    param([Parameter(Mandatory)][string]$ScriptPath,
          [string]$Arguments = '',
          [ValidateRange(0, 1800)][int]$DelaySec = 240,
          [ValidateRange(1, 120)][int]$TimeLimitMin = 30,
          [int]$TimeoutSec = 120)
    if (-not $script:Ctx) { throw 'Initialize-PhantomVm has not been called.' }
    if (-not (Test-Path -LiteralPath $ScriptPath)) { throw "Logon script not found: $ScriptPath" }
    $user = $script:Ctx.Guest.UserName
    if ($user -match '\\') { $user = ($user -split '\\')[-1] }
    $userEsc = $user -replace "'", "''"
    $argsEsc = $Arguments -replace "'", "''"
    # The script travels base64-encoded, byte for byte, inside the arming script.
    $b64 = [Convert]::ToBase64String([IO.File]::ReadAllBytes($ScriptPath))
    $s = @"
`$p = 'C:\ProgramData\ss-vm\logon-checks.ps1'
New-Item -ItemType Directory -Force (Split-Path `$p) | Out-Null
[IO.File]::WriteAllBytes(`$p, [Convert]::FromBase64String('$b64'))
`$action    = New-ScheduledTaskAction -Execute 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ' + `$p + ' $argsEsc')
`$trigger   = New-ScheduledTaskTrigger -AtLogOn
`$trigger.Delay = 'PT$($DelaySec)S'
`$principal = New-ScheduledTaskPrincipal -UserId '$userEsc' -LogonType Interactive -RunLevel Highest
`$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeLimitMin)
Register-ScheduledTask -TaskName 'SsVmLogonChecks' -Action `$action -Trigger `$trigger -Principal `$principal -Settings `$settings -Force | Out-Null
'logon-script-armed ' + '$userEsc'
"@
    return (Invoke-PhantomGuestScript -Script $s -TimeoutSec $TimeoutSec -AllowFailure)
}

function Get-PhantomGuestBootTime {
    $r = Invoke-PhantomGuestScript -Script '(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().ToString("o")'
    return [DateTime]::Parse($r.Output.Trim()).ToUniversalTime()
}

function Restart-PhantomGuest {
    <#
        Reboots the guest by a HOST POWER-CYCLE (graceful stop, then start), not an
        in-guest 'shutdown /r' and not 'vmrun reset'. On this guest VMware Tools does
        not re-establish its vmrun guest-exec channel after any warm reboot (in-guest
        or reset), but a full cold power-cycle always brings the channel back - proven
        across the 1.0.134..1.0.137 runs (task 390). That lets the soak/collect phases
        run in-line instead of needing a separate cold-boot grab.

        The stop is graceful so a first-run signature-DB seed can flush; a hard stop
        mid-seed can tear signatures.sdb (task 389). A hard stop is only a bounded
        last resort, and task 389's checksum verify would reseed a torn DB anyway.
    #>
    param([int]$TimeoutSec = 900,
          # Optional VIX-independent liveness evidence: a file the guest writes on the
          # HGFS share after it boots (the dead-drop collector's status file). Once the
          # driver blocks guest-exec, this is the earliest proof the guest is up; the
          # VMware-Tools grace below stays as the fallback when no such file is armed.
          [string]$LivenessFile)
    $before = Get-PhantomGuestBootTime
    $cycleStartUtc = [DateTime]::UtcNow
    Write-VmLog "Power-cycling guest (booted $($before.ToString('HH:mm:ss')) UTC)"

    # 1. CLEAN in-guest shutdown first, THEN fall back to vmrun stop.
    #    'vmrun stop soft' fails immediately (-1) on this encrypted VM, so the old path
    #    always fell through to a HARD power-off. A hard power-off is an UNCLEAN shutdown:
    #    Windows marks the next boot dirty and boot-triggered (ONSTART) tasks do NOT fire -
    #    which is exactly why the driver's Stage-2 install task never ran and the harness
    #    had never once loaded the driver. A real MSI restart is clean and fires ONSTART,
    #    so the harness must shut down cleanly too. Disabling hiberboot makes 'shutdown /s'
    #    a FULL shutdown, so the Start-PhantomVm below is a true cold boot (fires ONSTART)
    #    while remaining a full power-cycle - the thing that restores the guest-exec channel
    #    (task 390) and lets the first-run signature-DB seed flush (task 389).
    $cleanOff = $false
    try {
        $sd = Invoke-PhantomGuestScript -TimeoutSec 60 -AllowFailure -Script @'
& powercfg /h off 2>&1 | Out-Null
Start-Process -FilePath shutdown.exe -ArgumentList '/s','/t','0','/f' -WindowStyle Hidden
'clean-shutdown-issued'
'@
        if ($sd -and ($sd.Output -match 'clean-shutdown-issued')) {
            $cleanOff = $true
            Write-VmLog 'Clean in-guest shutdown issued (hiberboot off -> true cold boot, ONSTART fires)'
        }
    } catch { Write-VmLog "clean in-guest shutdown unavailable: $($_.Exception.Message)" }

    # The clean-shutdown guest-exec OFTEN reports failure even when it worked: 'shutdown
    # /s /t 0 /f' tears down VMware Tools mid-call, so the result file cannot be read back.
    # The shutdown is still issued (Start-Process launched it before Tools died), so wait
    # generously for the power-off regardless of the reported result, and only fall back
    # to vmrun if it genuinely does not power off.
    $stopDeadline = [DateTime]::UtcNow.AddSeconds(120)
    while ((Test-PhantomVmRunning) -and [DateTime]::UtcNow -lt $stopDeadline) { Start-Sleep -Seconds 5 }

    # Fallback 1: vmrun graceful (ACPI) stop, bounded.
    if (Test-PhantomVmRunning) {
        Write-VmLog 'Still running - vmrun graceful stop'
        try { Stop-PhantomVm } catch { Write-VmLog "graceful stop: $($_.Exception.Message)" }
        $g = [DateTime]::UtcNow.AddSeconds(180)
        while ((Test-PhantomVmRunning) -and [DateTime]::UtcNow -lt $g) { Start-Sleep -Seconds 5 }
    }
    # Fallback 2: hard stop (UNCLEAN - ONSTART may not fire; last resort only).
    if (Test-PhantomVmRunning) {
        Write-VmLog 'Still running after graceful window - hard stop (last resort; ONSTART may not fire)'
        try { Stop-PhantomVm -Hard } catch { Write-VmLog "hard stop: $($_.Exception.Message)" }
        $h = [DateTime]::UtcNow.AddSeconds(120)
        while ((Test-PhantomVmRunning) -and [DateTime]::UtcNow -lt $h) { Start-Sleep -Seconds 5 }
    }
    if (Test-PhantomVmRunning) { throw "Guest did not power off within the stop window" }

    # 2. Cold boot. Prefer a working guest-exec channel + a new boot time. But once the
    #    driver loads (it now does, because the boot is clean), it scores and blocks the
    #    SYSTEM-spawned encoded PowerShell that guest-exec uses, so guest-exec can be
    #    unavailable even though the guest is fully up. Use VMware Tools 'running' (no guest
    #    process spawn, so a blocking driver cannot mask it) as a liveness fallback, with a
    #    grace period, rather than mistaking a driver-loaded guest for a hung boot.
    Start-PhantomVm
    $deadline = [DateTime]::UtcNow.AddSeconds($TimeoutSec)
    $toolsFirst = $null
    while ([DateTime]::UtcNow -lt $deadline) {
        if ($LivenessFile -and (Test-Path -LiteralPath $LivenessFile)) {
            $beat = (Get-Item -LiteralPath $LivenessFile).LastWriteTimeUtc
            if ($beat -gt $cycleStartUtc) {
                Write-VmLog "Guest up (dead-drop heartbeat written $($beat.ToString('HH:mm:ss')) UTC) - continuing with file-copy collection"
                return
            }
        }
        try {
            # 20 s, not 60: a working guest-exec channel answers within seconds, and
            # once the driver blocks spawns every pass of this loop spent the full
            # probe timeout, so each liveness check - heartbeat, Tools grace - was
            # only evaluated about once a minute (task 401).
            Wait-PhantomVmGuest -TimeoutSec 20
            $now = Get-PhantomGuestBootTime
            if ($now -gt $before.AddSeconds(5)) { Write-VmLog "Guest back up (booted $($now.ToString('HH:mm:ss')) UTC)"; return }
        } catch { }
        try {
            if ((Invoke-Vmrun -Command checkToolsState -TimeoutSec 30).Output -match 'running') {
                if (-not $toolsFirst) { $toolsFirst = [DateTime]::UtcNow }
                elseif (([DateTime]::UtcNow - $toolsFirst).TotalSeconds -ge 150) {
                    Write-VmLog 'Guest up (VMware Tools running) but guest-exec unavailable - a loaded driver is blocking process spawns; continuing with file-copy collection'
                    return
                }
            }
        } catch { }
        Start-Sleep -Seconds 5
    }
    throw "Guest did not come back from power-cycle within $TimeoutSec s"
}

Export-ModuleMember -Function Initialize-PhantomVm, Invoke-Vmrun, Test-PhantomVmRunning, Restore-PhantomVmSnapshot,
    Start-PhantomVm, Stop-PhantomVm, Wait-PhantomVmGuest, Invoke-PhantomGuestScript, Copy-ToPhantomGuest,
    Copy-FromPhantomGuest, Get-PhantomGuestBootTime, Restart-PhantomGuest, Set-PhantomGuestAutoLogon,
    Set-PhantomGuestLogDeadDrop, Set-PhantomGuestLogonScript, Get-PhantomDeadDropCollector,
    Get-PhantomDeadDropDeadlineMinutes, Write-VmLog
