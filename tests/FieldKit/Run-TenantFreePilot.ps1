#requires -Version 7.2
[CmdletBinding()]
param([switch]$Guided)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$global:PSNativeCommandUseErrorActionPreference = $false

function Get-NativePackageName([string]$Architecture) {
    switch -CaseSensitive ($Architecture) {
        'X64'   { 'Microsoft365AuthRepair-win-x64.zip' }
        'Arm64' { 'Microsoft365AuthRepair-win-arm64.zip' }
        default { throw 'Unsupported OS architecture.' }
    }
}

function Get-VerifiedFile([string]$Name,[string]$Digest) {
    if ($Name -notmatch '\A[A-Za-z0-9][A-Za-z0-9._-]{0,100}\z' -or
        $Digest -cnotmatch '\A[0-9A-F]{64}\z') { throw 'Invalid file manifest.' }
    $path = Join-Path $PSScriptRoot $Name
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -cne $Digest) {
        throw 'Bundle integrity check failed.'
    }
    return $item.FullName
}

try {
    if (-not $IsWindows) { throw 'Windows required.' }
    $dir = [IO.DirectoryInfo]::new($PSScriptRoot)
    if ([IO.DriveInfo]::new($dir.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {throw 'Extract to a local fixed drive.'}
    while ($null -ne $dir) {
        if (-not $dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Redirected bundle directory.'}
        $dir = $dir.Parent
    }
    $manifest = ConvertFrom-Json -AsHashtable -InputObject (Get-Content -LiteralPath (Join-Path $PSScriptRoot 'bundle-manifest.json') -Raw)
    if ($manifest.schema -cne 'm365-auth-repair-field-kit/v1' -or
        $manifest.rc_source -cne '51c2c404d560813f182e5fdf6599326f901b8e8f' -or
        $manifest.pilot_source -cne '7fb3bd143be52db4d39e6af54192c4a80031ef3c') {throw 'Unexpected candidate identity.'}
    $packageName = Get-NativePackageName ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString())
    $package = Get-VerifiedFile $packageName $manifest.files[$packageName]
    $pilot = Get-VerifiedFile 'Test-M365InteractivePilot.ps1' $manifest.files['Test-M365InteractivePilot.ps1']
    $hash = $manifest.files[$packageName]
    Write-Host ('Verified package: '+$packageName)
    Write-Host 'Use only an authorized disposable Windows VM. No elevation or execution-policy override.'
    $reportLine = $null
    $reportCount = 0
    # The existing reviewed script owns the context checks and all operations.
    # Keep its prompts interactive; only retain the categorical report.
    & $pilot -Package $package -ExpectedSha256 $hash -TenantFree -Guided:$Guided |
        ForEach-Object {
            $line = [string]$_
            if ($line.StartsWith('M365_FULL_PILOT_JSON=',[StringComparison]::Ordinal)) {
                $reportCount++
                $reportLine = $line.Substring('M365_FULL_PILOT_JSON='.Length)
            } elseif ($line -cmatch '\A(?:ZIP_SHA256=[0-9A-F]{64}|OS_ARCHITECTURE=(?:X64|Arm64)|M365_PILOT_RESULT=[A-Z_]+|M365_PILOT_EXIT=[0-9]{1,3}|PILOT_PACKAGE_CLEANUP=[A-Z_]+)\z') {
                Write-Host $line
            }
        }
    $resultCode = $LASTEXITCODE
    if ($reportCount -ne 1 -or $null -eq $reportLine -or $reportLine.Length -gt 65536) {throw 'Categorical report not verified.'}
    $report = ConvertFrom-Json -InputObject $reportLine -AsHashtable
    if ($report.schema -cne 'm365-auth-repair-interactive-pilot/v3' -or $report.scope -cne 'TENANT_FREE' -or
        $report.package_sha256 -cnotin @('NOT_VERIFIED',$hash)) {throw 'Unexpected report schema or candidate.'}
    foreach ($key in @('outlook_signin','classic_outlook_signin','teams_signin','onedrive_signin','onedrive_sync','original_outlook_loading')) {
        if ($report.guided[$key] -cne 'NOT_RUN') {throw 'Unexpected cloud observation.'}
    }
    $record = [ordered]@{schema='m365-auth-repair-field-kit-report/v1';rc_source=$manifest.rc_source;pilot_source=$manifest.pilot_source;pilot_exit=$resultCode;pilot=$report}
    $fileName = 'M365-Pilot-Report-' + [guid]::NewGuid().ToString('N') + '.json'
    $reportPath = Join-Path $PSScriptRoot $fileName
    $stream = [IO.File]::Open($reportPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {
        $writer = [IO.StreamWriter]::new($stream,[Text.UTF8Encoding]::new($false))
        try { $writer.WriteLine(($record | ConvertTo-Json -Depth 12)) } finally { $writer.Dispose() }
    } finally { $stream.Dispose() }
    Write-Host ('Report saved next to the launcher: '+$fileName)
    Write-Host ('Pilot exit: '+$resultCode+' (not release certification)')
    exit $resultCode
} catch {
    # No raw exception, identity, private path or diagnostic event output.
    Write-Host 'Field kit refused or report unavailable. Review local bundle, PowerShell 7.2+ and execution policy.'
    exit 3
}
