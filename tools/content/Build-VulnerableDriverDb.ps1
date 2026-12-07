<#
.SYNOPSIS
  Generate the compiled-in vulnerable-driver (BYOVD) hash table from LOLDrivers.

.DESCRIPTION
  Task 252. DriverAnalyzer's VULNERABLE_DRIVER_DATABASE shipped four hardcoded
  SHA-256 entries and had no ingestion path. This script ingests the LOLDrivers
  dataset (https://www.loldrivers.io, Apache-2.0, redistributable) at BUILD time
  and emits a generated C++ include with every known-vulnerable sample's file
  SHA-256 - the exact hash DriverAnalyzer computes for a loaded driver - plus a
  representative filename and the LOLDrivers category.

  Matching is by file SHA-256 AND by Authenticode hash (authentihash): the
  authentihash is the SHA-256 of the PE's signed content, so it is stable across
  re-signing and data appended after the certificate, and it catches
  renamed/re-signed variants a flat file hash misses. The signing-certificate
  dimension is a documented follow-up.

  Regenerate when LOLDrivers updates:
    .\tools\content\Build-VulnerableDriverDb.ps1 -Download

.PARAMETER InputFile
  A previously downloaded drivers.json. Ignored when -Download is given.

.PARAMETER Download
  Fetch drivers.json fresh from loldrivers.io.

.PARAMETER OutFile
  Destination .inc. Defaults to the DriverAnalyzer source directory.
#>
[CmdletBinding()]
param(
    [string]$InputFile = (Join-Path $env:TEMP 'loldrivers.json'),
    [switch]$Download,
    [string]$OutFile = (Join-Path $PSScriptRoot '..\..\src\PhantomCore\Core\System\VulnerableDriverData.generated.inc')
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$srcUrl = 'https://www.loldrivers.io/api/drivers.json'
if ($Download -or -not (Test-Path $InputFile)) {
    Write-Host "Fetching $srcUrl ..."
    Invoke-WebRequest -Uri $srcUrl -OutFile $InputFile -TimeoutSec 120 -UseBasicParsing
}
$sizeMB = [math]::Round((Get-Item $InputFile).Length / 1MB, 2)
Write-Host "Reading $InputFile ($sizeMB MB)"

# -AsHashtable: the dataset carries case-variant keys (init/INIT in PE sections)
# that the case-insensitive object parser rejects.
$drivers = Get-Content $InputFile -Raw | ConvertFrom-Json -AsHashtable

function Clean-Name([string]$raw, [string]$sha) {
    if ([string]::IsNullOrWhiteSpace($raw)) { return "driver_$($sha.Substring(0,8)).sys" }
    # ASCII-safe for a C++ wide-string literal: keep only filename-safe chars.
    $n = ($raw -replace '[^A-Za-z0-9._ \-]', '')
    if ($n.Length -gt 64) { $n = $n.Substring(0, 64) }
    if ([string]::IsNullOrWhiteSpace($n)) { return "driver_$($sha.Substring(0,8)).sys" }
    return $n
}

$seen = [System.Collections.Generic.HashSet[string]]::new()
$rows = [System.Collections.Generic.List[string]]::new()
$ahCount = 0
$hexRe = '^[0-9a-f]{64}$'

foreach ($d in $drivers) {
    $cat = 'vulnerable'
    if ($d.Category) { $cat = ([string]$d.Category).ToLowerInvariant().Trim() }
    if ($cat -ne 'malicious' -and $cat -ne 'vulnerable') { $cat = 'vulnerable' }

    $tagName = ''
    if ($d.Tags -and $d.Tags.Count -gt 0) { $tagName = [string]$d.Tags[0] }

    foreach ($s in @($d.KnownVulnerableSamples)) {
        if (-not $s) { continue }
        $sha = ''
        if ($s.SHA256) { $sha = ([string]$s.SHA256).ToLowerInvariant().Trim() }
        if ($sha -notmatch $hexRe) { continue }
        if (-not $seen.Add($sha)) { continue }

        $name = ''
        if ($s.Filename) { $name = [string]$s.Filename }
        elseif ($tagName) { $name = $tagName }
        $name = Clean-Name $name $sha

        # Authenticode hash (authentihash): SHA-256 of the PE's signed content,
        # stable across re-signing and data appended after the certificate, so
        # it catches renamed/re-signed variants a file hash misses. "" when the
        # feed carries none for this sample.
        $ah = ''
        if ($s.Authentihash -and $s.Authentihash.SHA256) {
            $ah = ([string]$s.Authentihash.SHA256).ToLowerInvariant().Trim()
            if ($ah -notmatch $hexRe) { $ah = '' }
        }
        if ($ah) { $ahCount++ }

        $rows.Add("    {`"$sha`", L`"$name`", L`"$cat`", `"$ah`"},")
    }
}

$stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$header = @"
// ============================================================================
// VulnerableDriverData.generated.inc - GENERATED FILE, DO NOT EDIT BY HAND.
// ============================================================================
// Source:     LOLDrivers (https://www.loldrivers.io), Apache-2.0, drivers.json.
// Generator:  tools/content/Build-VulnerableDriverDb.ps1
// Generated:  $stamp (UTC)
// Entries:    $($rows.Count) unique file SHA-256 hashes of known vulnerable and
//             malicious drivers (BYOVD), $ahCount of them also carrying the
//             SHA-256 Authenticode hash (authentihash). DriverAnalyzer matches a
//             loaded driver by file SHA-256 and by authentihash.
// Task:       252. Regenerate with -Download when LOLDrivers updates.
// ============================================================================

namespace {
struct GeneratedVulnDriver {
    const char*    sha256;       // lowercase hex, 64 chars - file SHA-256
    const wchar_t* name;         // representative sample/driver filename
    const wchar_t* category;     // LOLDrivers category: "vulnerable" or "malicious"
    const char*    authentihash; // lowercase hex SHA-256 Authenticode hash, "" if absent
};

static constexpr GeneratedVulnDriver kGeneratedVulnDrivers[] = {
"@

$footer = @"
};
} // namespace
"@

$out = $header + "`r`n" + ($rows -join "`r`n") + "`r`n" + $footer + "`r`n"
$outResolved = [System.IO.Path]::GetFullPath($OutFile)
[System.IO.File]::WriteAllText($outResolved, $out, (New-Object System.Text.UTF8Encoding($false)))
Write-Host "Wrote $($rows.Count) entries to $outResolved"
