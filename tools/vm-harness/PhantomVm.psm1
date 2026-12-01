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
    try {
        [void](Invoke-Vmrun -Command createDirectoryInGuest -Guest -Arguments @($dir) -TimeoutSec 60)
        Assert-Vmrun (Invoke-Vmrun -Command CopyFileFromHostToGuest -Guest -Arguments @($hostPs1, $guestPs1) -TimeoutSec 120) 'copy script to guest'
    } finally { Remove-Item -LiteralPath $hostPs1 -Force -ErrorAction SilentlyContinue }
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
'armed ' + `$env:COMPUTERNAME + '\' + '$userEsc'
"@
    return (Invoke-PhantomGuestScript -Script $s -TimeoutSec 90 -AllowFailure)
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
    param([int]$TimeoutSec = 900)
    $before = Get-PhantomGuestBootTime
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
        try {
            Wait-PhantomVmGuest -TimeoutSec 60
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
    Copy-FromPhantomGuest, Get-PhantomGuestBootTime, Restart-PhantomGuest, Set-PhantomGuestAutoLogon, Write-VmLog
