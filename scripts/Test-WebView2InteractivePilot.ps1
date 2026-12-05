#requires -Version 7.2
<#
.SYNOPSIS
Runs the production WebView2 controller worker from a hash-verified preview ZIP.
Run in an affected standard user's interactive Windows desktop. No elevation,
installation, policy edits, account changes, sign-in or shared cache cleanup.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$archiveStream = $null
$archive = $null
$worker = $null
$scratch = $null
$exe = $null
$code = 1
$stage = 'CONTEXT'
$outcome = 'NOT_VERIFIED'
$ownDirectory = $false
$canClean = $true

function Test-LocalDirectory([string]$Path) {
    $dir = [IO.DirectoryInfo]::new([IO.Path]::GetFullPath($Path))
    if (-not $dir.Exists -or [IO.DriveInfo]::new($dir.Root.FullName).DriveType -ne [IO.DriveType]::Fixed) {
        return $false
    }
    while ($null -ne $dir) {
        if (-not $dir.Exists -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $false }
        $dir = $dir.Parent
    }
    return $true
}

# Worker success does not certify cleanup of the outer package workspace.
# Preserve earlier worker failures; only downgrade a claimed full success.
function Get-WebView2PilotCompletion([int]$Code, [string]$Outcome, [string]$Cleanup) {
    if ($Code -eq 0) {
        if ($Outcome -cne 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED') {
            return [pscustomobject]@{ Code = 17; Outcome = 'WORKER_RESULT_UNVERIFIED' }
        }
        if ($Cleanup -ceq 'UNVERIFIED') {
            return [pscustomobject]@{ Code = 15; Outcome = 'CONTROLLER_INITIALIZED_PACKAGE_CLEANUP_UNVERIFIED' }
        }
        if ($Cleanup -cne 'REMOVED') {
            return [pscustomobject]@{ Code = 17; Outcome = 'WORKER_RESULT_UNVERIFIED' }
        }
    }
    return [pscustomobject]@{ Code = $Code; Outcome = $Outcome }
}

try {
    if (-not $IsWindows -or -not [Environment]::UserInteractive) { throw 'Requires interactive Windows.' }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0) {
            $outcome = 'BLOCKED_ADMIN_OR_NONINTERACTIVE'
            $code = 19
            throw 'Run as the ordinary desktop user without elevation.'
        }
    } finally { $identity.Dispose() }

    $stage = 'PACKAGE'
    $path = (Resolve-Path -LiteralPath $Package).ProviderPath
    $archiveStream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    if ($archiveStream.Length -lt 1 -or $archiveStream.Length -gt 512MB) { throw 'Unexpected package size.' }
    $digest = (Get-FileHash -InputStream $archiveStream -Algorithm SHA256).Hash
    if ($digest -ine $ExpectedSha256) {
        $outcome = 'PACKAGE_HASH_MISMATCH'
        throw 'ZIP digest mismatch.'
    }
    $archiveStream.Position = 0
    $archive = [IO.Compression.ZipArchive]::new($archiveStream, [IO.Compression.ZipArchiveMode]::Read, $true)
    if ($archive.Entries.Count -ne 1 -or $archive.Entries[0].FullName -cne 'Microsoft365AuthRepair.exe' -or
        $archive.Entries[0].Length -lt 1MB -or $archive.Entries[0].Length -gt 512MB) {
        $outcome = 'INVALID_ARCHIVE'
        throw 'Unexpected archive contents.'
    }
    $stage = 'EXTRACTION'
    $temp = [IO.Path]::GetTempPath()
    if (-not (Test-LocalDirectory $temp)) { throw 'Unsafe temporary directory.' }
    $scratch = Join-Path $temp ('M365AuthRepair-Pilot-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
    $ownDirectory = $true
    if (-not (Test-LocalDirectory $scratch)) { throw 'Unsafe scratch directory.' }
    $exe = Join-Path $scratch 'Microsoft365AuthRepair.exe'
    $source = $archive.Entries[0].Open()
    try {
        $dest = [IO.File]::Open($exe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $source.CopyTo($dest) } finally { $dest.Dispose() }
    } finally { $source.Dispose() }
    $archive.Dispose()
    $archive = $null
    $archiveStream.Dispose()
    $archiveStream = $null

    $stage = 'ARCHITECTURE'
    $reader = [IO.BinaryReader]::new([IO.File]::OpenRead($exe))
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) { throw 'Not an MZ image.' }
        $reader.BaseStream.Position = 0x3C
        $offset = $reader.ReadInt32()
        if ($offset -lt 64 -or $offset -gt ($reader.BaseStream.Length - 6)) { throw 'Invalid PE offset.' }
        $reader.BaseStream.Position = $offset
        if ($reader.ReadUInt32() -ne 0x4550) { throw 'Invalid PE signature.' }
        $machine = $reader.ReadUInt16()
    } finally { $reader.Dispose() }
    $arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
    $expectedMachine = switch ($arch) { 'X64' { 0x8664 }; 'Arm64' { 0xAA64 }; default { 0 } }
    if ($expectedMachine -eq 0 -or $machine -ne $expectedMachine) {
        $outcome = 'PACKAGE_ARCHITECTURE_MISMATCH'
        throw 'Use the native package for this OS architecture.'
    }
    Write-Output "ZIP_SHA256=$digest"
    Write-Output "OS_ARCHITECTURE=$arch"

    $stage = 'WORKER'
    $info = [Diagnostics.ProcessStartInfo]::new($exe)
    $info.UseShellExecute = $false
    $info.WorkingDirectory = $scratch
    $info.ArgumentList.Add('--webview2-init-probe')
    $worker = [Diagnostics.Process]::Start($info)
    if ($null -eq $worker) { throw 'Worker did not start.' }
    $canClean = $false
    if (-not $worker.WaitForExit(45000)) {
        $outcome = 'WORKER_TIMEOUT'
        $code = 16
        if (-not $worker.HasExited) { $worker.Kill() }
        $canClean = $worker.WaitForExit(5000)
    } else {
        $canClean = $true
        $code = $worker.ExitCode
        $outcome = switch ($code) {
            0  { 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' }
            10 { 'RUNTIME_NOT_FOUND' }
            11 { 'BLOCKED_CONTEXT_OR_OVERRIDE' }
            12 { 'LOADER_UNAVAILABLE' }
            13 { 'ENVIRONMENT_FAILED' }
            14 { 'CONTROLLER_FAILED' }
            15 { 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED' }
            16 { 'WORKER_TIMEOUT' }
            17 { 'UNVERIFIED' }
            18 { 'PROFILE_MISMATCH' }
            19 { 'BLOCKED_ELEVATED_TOKEN' }
            20 { 'BLOCKED_NONINTERACTIVE_SESSION' }
            21 { 'BLOCKED_USER_CONTEXT_UNVERIFIED' }
            22 { 'BLOCKED_ENVIRONMENT_OVERRIDE' }
            23 { 'BLOCKED_REGISTRY_OVERRIDE' }
            24 { 'BLOCKED_OVERRIDE_CHECK_UNAVAILABLE' }
            25 { 'BLOCKED_SCRATCH_FOLDER' }
            default { 'WORKER_RESULT_UNVERIFIED' }
        }
    }
} catch {
    if ($outcome -eq 'NOT_VERIFIED') { $outcome = "FAILED_$stage" }
    # Do not emit raw exceptions, paths, account data or registry values.
} finally {
    if ($null -ne $worker) { $worker.Dispose() }
    if ($null -ne $archive) { $archive.Dispose() }
    if ($null -ne $archiveStream) { $archiveStream.Dispose() }
    $packageCleanup = 'NOT_CREATED'
    if ($ownDirectory) {
        $packageCleanup = 'UNVERIFIED'
        try {
            if ($canClean -and (Test-LocalDirectory $scratch)) {
                if ($null -ne $exe -and [IO.File]::Exists($exe)) {
                    if ([IO.File]::GetAttributes($exe) -band [IO.FileAttributes]::ReparsePoint) {
                        throw 'Package file is redirected.'
                    }
                    [IO.File]::Delete($exe)
                }
                [IO.Directory]::Delete($scratch, $false)
                $packageCleanup = 'REMOVED'
            }
        } catch { }
    }
    $completion = Get-WebView2PilotCompletion $code $outcome $packageCleanup
    $code = $completion.Code
    $outcome = $completion.Outcome
    Write-Output "M365_PILOT_RESULT=$outcome"
    Write-Output "M365_PILOT_EXIT=$code"
    Write-Output "PILOT_PACKAGE_CLEANUP=$packageCleanup"
}
exit $code
