#requires -Version 7.2
<#
.SYNOPSIS
Runs an interactive current-user RC pilot from a hash-verified ZIP.
Automatic checks are read-only except the isolated WebView2 scratch profile.
-Guided opens the real GUI and records operator observations; repair is never
invoked automatically. Use an authorized disposable VM and test accounts only.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}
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

$report = [ordered]@{
    schema = 'm365-auth-repair-interactive-pilot/v1'
    package_sha256 = 'NOT_VERIFIED'
    os_build = [Environment]::OSVersion.Version.ToString()
    architecture = 'UNKNOWN'
    product_version = 'UNKNOWN'
    initial = $null
    webview2 = 'NOT_RUN'
    webview2_exit = $null
    guided = [ordered]@{
        gui = 'NOT_RUN'
        original_outlook_loading = 'NOT_RUN'
        smart_repair_review = 'NOT_RUN'
        outlook_reset = 'NOT_RUN'
        outlook_signin = 'NOT_RUN'
        classic_outlook_signin = 'NOT_RUN'
        teams_signin = 'NOT_RUN'
        onedrive_signin = 'NOT_RUN'
        onedrive_sync = 'NOT_RUN'
    }
    final = $null
    package_cleanup = 'NOT_CREATED'
    harness = 'NOT_VERIFIED'
}

# Fixed caller-owned executable, fixed arguments only. Never print raw stdout
# or stderr. A timeout is not success; leave the scratch if shutdown is unknown.
function Invoke-PilotProbe([string[]]$Arguments,[int]$TimeoutSeconds) {
    $proc = [Diagnostics.Process]::new()
    $info = [Diagnostics.ProcessStartInfo]::new($exe)
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.WorkingDirectory = $scratch
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.StandardOutputEncoding = [Text.Encoding]::UTF8
    $info.StandardErrorEncoding = [Text.Encoding]::UTF8
    foreach ($arg in $Arguments) { $info.ArgumentList.Add($arg) }
    $proc.StartInfo = $info
    $started = $false
    try {
        if (-not $proc.Start()) { throw 'Probe start failed.' }
        $started = $true
        $stdout = $proc.StandardOutput.ReadToEndAsync()
        $stderr = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit($TimeoutSeconds * 1000)) { throw 'Probe timed out.' }
        if (-not $stdout.Wait(5000) -or -not $stderr.Wait(5000)) { throw 'Output timed out.' }
        return [pscustomobject]@{ Code = $proc.ExitCode; Text = $stdout.Result; ErrorLength = $stderr.Result.Length }
    } finally {
        try {
            if ($started -and -not $proc.HasExited) {
                try { $proc.Kill() } catch {}
                if (-not $proc.WaitForExit(5000)) { $script:canClean = $false }
            }
        } catch { $script:canClean = $false }
        $proc.Dispose()
    }
}

function Enum-OrUnknown($value, [string[]]$allowed) {
    if ($value -is [string] -and $allowed -ccontains $value) { return $value }
    return 'UNKNOWN'
}

function Capture-ReadOnly {
    $snapshot = [ordered]@{ check = 'UNVERIFIED'; context = 'UNKNOWN'; wam = 'UNKNOWN'; wam_services = 'UNKNOWN'; appx = [ordered]@{} }
    try {
        $r = Invoke-PilotProbe @('--check','--json') 95
        if ($r.Text.Length -gt 65536) { throw 'Unexpected CLI output.' }
        $j = ConvertFrom-Json -InputObject $r.Text -AsHashtable -ErrorAction Stop
        $statuses = @{ 0='NO_FINDING_IN_CHECKED_SCOPE';10='REVIEW_REQUIRED';20='INCOMPLETE' }
        if ($statuses.ContainsKey($r.Code) -and $j.schema -ceq 'microsoft365-auth-repair-cli/v1' -and
            $j.scope -ceq 'CURRENT_USER' -and $j.read_only -eq $true -and
            $j.sign_in_verified -eq $false -and $j.exit_code -eq $r.Code -and $j.status -ceq $statuses[$r.Code]) {
            $snapshot.check = $j.status
            $snapshot.context = Enum-OrUnknown $j.user_context @('CURRENT_USER','WRONG_USER','UNVERIFIED')
            $snapshot.wam_services = Enum-OrUnknown $j.wam_services @('REVIEW','NO_BLOCKING_CONFIG','UNKNOWN')
            if ($null -ne $j.wam) {
                $snapshot.wam = Enum-OrUnknown $j.wam.level @('Healthy','Warning','Critical','Review','Unknown','NeedsReview','Incomplete')
            }
        }
    } catch { $snapshot.check = 'UNVERIFIED' }
    foreach ($kind in @('broker','cloud','outlook','teams')) {
        $snapshot.appx[$kind] = 'UNVERIFIED'
        try {
            $r = Invoke-PilotProbe @('--read-only-appx',$kind) 40
            $line = $r.Text.Trim()
            if ($r.Code -eq 0 -and $line -cmatch '^PACKAGE\|(PRESENT\|[0-9]{1,5}(\.[0-9]{1,5}){3}\|(OK|ATTENTION)\|00000000|NOT_REGISTERED\|UNKNOWN\|UNKNOWN\|00000000|UNKNOWN\|UNKNOWN\|UNKNOWN\|[0-9A-F]{8})$') {
                $snapshot.appx[$kind] = $line
            }
        } catch {}
    }
    return $snapshot
}

function Read-Observation([string]$question) {
    Write-Host $question
    Write-Host 'P = observed PASS; F = observed FAIL; B = BLOCKED; N = NOT RUN'
    $answer = Read-Host 'Result (P/F/B/N)'
    switch ($answer.ToUpperInvariant()) {
        'P' { return 'OPERATOR_REPORTED_PASS' }
        'F' { return 'OPERATOR_REPORTED_FAIL' }
        'B' { return 'OPERATOR_REPORTED_BLOCKED' }
        default { return 'NOT_RUN' }
    }
}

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
    $report.package_sha256 = $digest
    $report.architecture = $arch
    $metadata = [Diagnostics.FileVersionInfo]::GetVersionInfo($exe)
    if ($metadata.FileVersion -cne '1.0.12.0' -or ($metadata.ProductVersion -split '\+',2)[0] -cne '1.0.12-rc.1') {
        $outcome = 'PACKAGE_VERSION_MISMATCH'
        throw 'Expected v1.0.12-rc.1.'
    }
    $report.product_version = '1.0.12-rc.1'
    $stage = 'INITIAL_CHECK'
    Write-Host 'Read-only current-user diagnostics and AppX checks...'
    $report.initial = Capture-ReadOnly
    if ($report.initial.context -cne 'CURRENT_USER') {
        $outcome = 'BLOCKED_USER_CONTEXT_UNVERIFIED'
        $code = 21
        throw 'Current-user context not verified.'
    }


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
    $report.webview2 = $outcome
    $report.webview2_exit = $code
    if ($Guided -and $canClean) {
        $stage = 'GUIDED'
        Write-Host 'Use ONLY a disposable test VM with authorized test accounts.'
        Write-Host 'No repair is automatic. Do not type any credentials into this console.'
        $report.guided.original_outlook_loading = Read-Observation 'Was the original indefinite Outlook loading issue actually reproduced? P = reproduced, F = attempted but not reproduced, N = not attempted.'
        $confirm = Read-Host 'Open the verified RC GUI in the current desktop? Type YES to continue'
        if ($confirm -ceq 'YES') {
            Write-Host 'In the app: Check, Smart Repair/Recovery Plan, Advanced > Outlook tools.'
            Write-Host 'Only if authorized, perform the optional Outlook reset via the GUI; separately verify sign-in in each installed app. Close Auth Repair when done.'
            $guiInfo = [Diagnostics.ProcessStartInfo]::new($exe)
            $guiInfo.UseShellExecute = $false
            $guiInfo.WorkingDirectory = $scratch
            $gui = [Diagnostics.Process]::Start($guiInfo)
            if ($null -eq $gui) { throw 'GUI failed to start.' }
            $canClean = $false
            try {
                $gui.WaitForExit()
                $canClean = $true
                $report.guided.gui = if ($gui.ExitCode -eq 0) { 'PROCESS_EXITED_0_NOT_UI_VERIFIED' } else { 'PROCESS_NONZERO_EXIT' }
            } finally { $gui.Dispose() }
            $report.guided.smart_repair_review = Read-Observation 'Did Check and Recovery Plan display usable evidence without automatic repair?'
            $report.guided.outlook_reset = Read-Observation 'Was the actual GUI Outlook reset completed and verified?'
            $report.guided.outlook_signin = Read-Observation 'Was New Outlook mailbox access actually verified after the action (not merely app launch)?'
            $report.guided.classic_outlook_signin = Read-Observation 'Was Classic Outlook mailbox access actually verified?'
            $report.guided.teams_signin = Read-Observation 'Was Teams desktop sign-in actually verified?'
            $report.guided.onedrive_signin = Read-Observation 'Was OneDrive desktop sign-in actually verified?'
            $report.guided.onedrive_sync = Read-Observation 'Was actual OneDrive test-file sync verified?'
            Write-Host 'Repeat read-only diagnostics...'
            $report.final = Capture-ReadOnly
        }
    }
    $report.harness = 'COMPLETED_NOT_RELEASE_CERTIFICATION'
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
    Write-Output "M365_PILOT_RESULT=$outcome"
    Write-Output "M365_PILOT_EXIT=$code"
    Write-Output "PILOT_PACKAGE_CLEANUP=$packageCleanup"
    $report.package_cleanup = $packageCleanup
    if ($report.harness -ne 'COMPLETED_NOT_RELEASE_CERTIFICATION') { $report.harness = $outcome }
    Write-Output ('M365_FULL_PILOT_JSON=' + ($report | ConvertTo-Json -Depth 8 -Compress))

}
exit $code
)][string]$ExpectedSha256,
    [switch]$Guided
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
    Write-Output "M365_PILOT_RESULT=$outcome"
    Write-Output "M365_PILOT_EXIT=$code"
    Write-Output "PILOT_PACKAGE_CLEANUP=$packageCleanup"
}
exit $code
