param([Parameter(Mandatory)][string[]]$Files, [Parameter(Mandatory)][string]$MessageFile,
      [string[]]$Verbatim = @())
# Commit exactly $Files with the message in $MessageFile, after the house gates:
# ASCII only, no first-person narration, staged set equals the intended set.
# A file also named in $Verbatim is stored byte-for-byte, without line-ending conversion.
$ErrorActionPreference = 'Continue'
Set-Location (Split-Path $PSScriptRoot -Parent)
$m = [IO.File]::ReadAllText((Resolve-Path $MessageFile).Path)
if ((([char[]]$m) | Where-Object { [int]$_ -gt 127 }).Count -ne 0) { 'REFUSING: not ASCII'; exit 1 }
$fp = @(); foreach ($rx in '\bI\b', '(?i)\bmy\b', '(?i)\bme\b', '(?i)\bmine\b') { if ([regex]::IsMatch($m, $rx)) { $fp += $rx } }
if ($fp.Count) { 'REFUSING: first-person ' + ($fp -join ','); exit 1 }
$subject = ($m -split "`r?`n")[0]
if ($subject.Length -ge 70) { "REFUSING: subject is $($subject.Length) chars"; exit 1 }
git reset -q
git add -A -- $Files
foreach ($v in $Verbatim) {
    # git add converts every CRLF of a file whose stored version it took for binary, so a
    # repaired file would be rewritten line by line (task 414). Its bytes go in as they are.
    if ($Files -notcontains $v) { 'REFUSING: -Verbatim names a file not in -Files: ' + $v; git reset -q; exit 1 }
    $p = $v.Replace('\', '/')
    $mode = ((git ls-files -s -- $p) -split '\s+')[0]
    if (-not $mode) { 'REFUSING: not staged: ' + $p; git reset -q; exit 1 }
    $blob = git hash-object -w --no-filters -- $p
    git update-index --cacheinfo "$mode,$blob,$p"
}
$staged = @(git diff --cached --name-only | Sort-Object -Unique)
$want = @($Files | ForEach-Object { $_.Replace('\', '/') } | Sort-Object -Unique)
if (($staged -join '|') -ne ($want -join '|')) { 'REFUSING staged: ' + ($staged -join ','); git reset -q; exit 1 }
git commit -q -F $MessageFile
Remove-Item $MessageFile
foreach ($v in $Verbatim) {
    $p = $v.Replace('\', '/')
    if ((git rev-parse "HEAD:$p") -ne (git hash-object --no-filters -- $p)) { "WARNING: $p was not stored byte-for-byte" }
}
git log --oneline -1
