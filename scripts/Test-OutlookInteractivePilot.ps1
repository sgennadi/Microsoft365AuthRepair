#requires -Version 7.2
<#
.SYNOPSIS
Runs the production read-only Outlook process worker from a hash-verified preview ZIP.
No Microsoft 365 tenant is required. Open the intended Outlook client yourself
before testing if a live window observation is needed. A process observation is
not proof of a sign-in, healthy Outlook, or a reproduced Loading failure.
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
$classic = 'Unverified'
$modern = 'Unverified'
$workerExit = 'NOT_RUN'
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


# Pure protocol classification, exercised independently by CI without launching
# an application or changing the affected user's identity.
function Get-OutlookPilotObservation([string]$Output, [string]$ErrorOutput) {
    $result = [ordered]@{
        Outcome = 'INVALID_WORKER_PROTOCOL'
        Code = 17
        Classic = 'Unverified'
        Modern = 'Unverified'
    }
    if ($ErrorOutput.Length -ne 0 -or $Output.Length -gt 128) { return [pscustomobject]$result }
    $state = 'Unverified|NotObserved|NoMainWindow|Responsive|RepeatedTimeout|MixedOrChanging'
    $pattern = '\AOUTLOOK_PROCESS_V1\|(' + $state + ')\|(' + $state + ')(?:\r?\n)?\z'
    $match = [regex]::Match($Output, $pattern, [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    if (-not $match.Success) { return [pscustomobject]$result }
    $result.Classic = $match.Groups[1].Value
    $result.Modern = $match.Groups[2].Value
    if ($result.Classic -ceq 'Unverified' -or $result.Modern -ceq 'Unverified') {
        $result.Outcome = 'PARTIAL_OR_UNVERIFIED_OBSERVATION'
    } elseif ($result.Classic -ceq 'NotObserved' -and $result.Modern -ceq 'NotObserved') {
        $result.Outcome = 'NO_MATCHING_PROCESS_OBSERVED'
        $result.Code = 0
    } else {
        $result.Outcome = 'CATEGORICAL_WINDOW_OBSERVATION_RECORDED'
        $result.Code = 0
    }
    return [pscustomobject]$result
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
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.ArgumentList.Add('--read-only-outlook-process-health')
    $worker = [Diagnostics.Process]::Start($info)
    if ($null -eq $worker) { throw 'Worker did not start.' }
    $canClean = $false
    # Drain both streams concurrently to avoid waiting on a full pipe.
    # The hash-verified worker has a fixed, categorical protocol. Never
    # print raw stream contents, including unexpected output.
    $stdout = $worker.StandardOutput.ReadToEndAsync()
    $stderr = $worker.StandardError.ReadToEndAsync()
    if (-not $worker.WaitForExit(25000)) {
        $outcome = 'WORKER_TIMEOUT'
        $code = 16
        if (-not $worker.HasExited) { $worker.Kill() }
        $canClean = $worker.WaitForExit(5000)
    } else {
        $canClean = $true
        $workerExit = $worker.ExitCode
        if ($workerExit -ne 0) {
            $outcome = 'WORKER_REFUSED_OR_FAILED'
            $code = 17
        } elseif (-not $stdout.Wait(1000) -or -not $stderr.Wait(1000)) {
            $outcome = 'WORKER_OUTPUT_UNVERIFIED'
            $code = 17
        } else {
            $observation = Get-OutlookPilotObservation $stdout.Result $stderr.Result
            $outcome = $observation.Outcome
            $code = $observation.Code
            $classic = $observation.Classic
            $modern = $observation.Modern
        }
    }
} catch {
    if ($outcome -eq 'NOT_VERIFIED') { $outcome = "FAILED_$stage" }
    if ($code -eq 0) { $code = 17 }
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
    if ($code -eq 0 -and $packageCleanup -ne 'REMOVED') {
        $outcome = 'OBSERVATION_RECORDED_CLEANUP_UNVERIFIED'
        $code = 15
    }
    Write-Output "OUTLOOK_PILOT_RESULT=$outcome"
    Write-Output "OUTLOOK_PILOT_EXIT=$code"
    Write-Output "PRODUCTION_WORKER_EXIT=$workerExit"
    Write-Output "CLASSIC_OUTLOOK_WINDOW=$classic"
    Write-Output "NEW_OUTLOOK_WINDOW=$modern"
    Write-Output "PILOT_PACKAGE_CLEANUP=$packageCleanup"
}
exit $code
