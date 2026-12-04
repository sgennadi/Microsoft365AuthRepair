# Test-only script. Never execute on a production workstation or self-hosted runner.
# Vendor installation on an ephemeral Windows VM, not the app's non-elevated
# GUI setup route. An existing Runtime is not removed. No policy changes.
# https://learn.microsoft.com/microsoft-edge/webview2/concepts/distribution
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or
    $env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
    $env:GITHUB_REF -ne 'refs/heads/feature/v1.0.12-smart-repair') {
    throw 'Requires the dedicated GitHub-hosted x64 development VM.'
}
$keyPath = 'SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$installerName = 'MicrosoftEdgeWebView2RuntimeInstallerX64.exe'
function Read-Registration([Microsoft.Win32.RegistryHive]$hive, [Microsoft.Win32.RegistryView]$view) {
    $root = $key = $null
    try {
        $root = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
        $key = $root.OpenSubKey($keyPath, $false)
        if ($null -eq $key) { return 'ABSENT' }
        $value = $key.GetValue('pv', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($null -eq $value) { return 'ABSENT' }
        if ($key.GetValueKind('pv') -ne [Microsoft.Win32.RegistryValueKind]::String) { return 'UNKNOWN' }
        if ($value -eq '' -or $value -eq '0.0.0.0') { return 'ABSENT' }
        if ($value -notmatch '^\d+\.\d+\.\d+\.\d+$') { return 'UNKNOWN' }
        $parsed = [version]$value
        if ($parsed.ToString() -cne $value -or $parsed -le [version]'0.0.0.0') { return 'UNKNOWN' }
        return $parsed.ToString()
    } catch { return 'UNKNOWN' }
    finally { if ($key) { $key.Dispose() }; if ($root) { $root.Dispose() } }
}
function Read-PeMachine([string]$path) {
    $s = $r = $null
    try {
        $s = [IO.File]::Open($path, 'Open', 'Read', 'ReadWrite')
        $r = [IO.BinaryReader]::new($s)
        if ($s.Length -lt 64 -or $r.ReadUInt16() -ne 0x5A4D) { return 'INVALID_PE' }
        $s.Position = 60
        $offset = $r.ReadInt32()
        if ($offset -lt 64 -or $offset -gt $s.Length - 6) { return 'INVALID_PE' }
        $s.Position = $offset
        if ($r.ReadUInt32() -ne 0x4550) { return 'INVALID_PE' }
        switch ($r.ReadUInt16()) {
            0x8664 { return 'X64' }
            0x014c { return 'X86' }
            0xaa64 { return 'ARM64' }
            default { return 'OTHER' }
        }
    } catch { return 'UNKNOWN' }
    finally { if ($r) { $r.Dispose() } elseif ($s) { $s.Dispose() } }
}
function Read-RuntimeFiles([string]$version, [string[]]$roots) {
    if ($version -eq 'ABSENT') { return 'NOT_APPLICABLE' }
    if ($version -eq 'UNKNOWN') { return 'UNKNOWN' }
    $architectures = @(
        foreach ($root in ($roots | Where-Object { $_ } | Select-Object -Unique)) {
            $exe = Join-Path $root "Microsoft\EdgeWebView\Application\$version\msedgewebview2.exe"
            if (Test-Path -LiteralPath $exe -PathType Leaf) { Read-PeMachine $exe }
        }
    )
    if ($architectures -contains 'X64') { return 'X64_PE_PRESENT' }
    if ($architectures.Count -eq 0) { return 'STANDARD_FILE_NOT_FOUND' }
    return ($architectures | Sort-Object -Unique) -join ','
}
function Capture-Runtime {
    $machine = Read-Registration LocalMachine Registry32
    $user = Read-Registration CurrentUser Default
    [pscustomobject]@{
        Machine = $machine
        User = $user
        MachineFile = Read-RuntimeFiles $machine @([Environment]::GetFolderPath('ProgramFilesX86'), [Environment]::GetFolderPath('ProgramFiles'))
        UserFile = Read-RuntimeFiles $user @([Environment]::GetFolderPath('LocalApplicationData'))
    }
}
function Has-VerifiedLocalRuntime($snapshot) {
    return (($snapshot.Machine -notin @('ABSENT','UNKNOWN') -and $snapshot.MachineFile -eq 'X64_PE_PRESENT') -or
            ($snapshot.User -notin @('ABSENT','UNKNOWN') -and $snapshot.UserFile -eq 'X64_PE_PRESENT'))
}
$before = Capture-Runtime
$after = $null
$exit = 'NOT_RUN'
$outcome = 'NOT_VERIFIED'
$metadataMatchesApp = 'NOT_CHECKED'
$hash = 'NOT_DOWNLOADED'
$signature = 'NOT_CHECKED'
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$folder = Join-Path $env:RUNNER_TEMP ("webview2-vm-" + [guid]::NewGuid().ToString('N'))
try {
    Write-Host "VM: $([Environment]::OSVersion.Version); x64; administrator=$elevated"
    Write-Host "BEFORE: $($before | ConvertTo-Json -Compress)"
    if ($before.Machine -eq 'UNKNOWN' -or $before.User -eq 'UNKNOWN') {
        throw 'Cannot establish installation baseline.'
    }
    New-Item -Path $folder -ItemType Directory | Out-Null
    $installer = Join-Path $folder $installerName
    # Fixed Microsoft distribution link; all redirects must remain HTTPS.
    & curl.exe --fail --silent --show-error --location --max-redirs 5 --proto '=https' --proto-redir '=https' --connect-timeout 20 --max-time 180 --max-filesize 536870912 --output $installer 'https://go.microsoft.com/fwlink/?linkid=2124701'
    if ($LASTEXITCODE -ne 0) { throw 'Official installer download failed.' }
    if ((Get-Item -LiteralPath $installer).Length -lt 1024) { throw 'Invalid installer length.' }

    $pinned = [IO.File]::Open($installer, 'Open', 'Read', 'Read')
    $process = $null
    try {
        $auth = Get-AuthenticodeSignature -LiteralPath $installer
        $signature = [string]$auth.Status
        if ($auth.Status -ne 'Valid' -or $null -eq $auth.SignerCertificate -or
            $auth.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -cne 'Microsoft Corporation' -or
            $auth.SignerCertificate.Subject -notmatch '(?:^|,\s*)O=Microsoft Corporation(?:,|$)') {
            throw 'Windows Authenticode/Microsoft publisher verification failed. Nothing executed.'
        }
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $installer).Hash
        $metadata = [Diagnostics.FileVersionInfo]::GetVersionInfo($installer)
        # Record whether the exact signed identity matches the current app
        # predicate. This separate vendor test trusts the fixed official link
        # plus the verified Microsoft publisher; it does not weaken or bypass
        # the app's stricter product allowlist or native root policy.
        $metadataMatchesApp = [bool]($metadata.OriginalFilename -ieq $installerName -and
            $metadata.ProductName -and $metadata.ProductName.Length -le 128 -and
            $metadata.ProductName -match 'WebView2')
        Write-Host "INSTALLER_SIGNATURE=$signature"
        Write-Host "INSTALLER_SHA256=$hash"
        Write-Host "SIGNED_ORIGINAL_FILENAME=$($metadata.OriginalFilename)"
        Write-Host "SIGNED_PRODUCT_NAME=$($metadata.ProductName)"
        Write-Host "APP_PRODUCT_METADATA_MATCH=$metadataMatchesApp"
        # Documented vendor command, intentionally only on disposable hosted VM.
        # No forced uninstall, repair flags, elevation verb or policy changes.
        $info = [Diagnostics.ProcessStartInfo]::new($installer)
        $info.UseShellExecute = $false
        $info.WorkingDirectory = $folder
        $info.ArgumentList.Add('/silent')
        $info.ArgumentList.Add('/install')
        $process = [Diagnostics.Process]::Start($info)
        if ($null -eq $process) { throw 'Installer process not obtained.' }
    } finally { $pinned.Dispose() }
    try {
        if (-not $process.WaitForExit(180000)) {
            $outcome = 'INSTALLER_TIMEOUT'
            throw 'Installer deadline exceeded; completion unverified. No explicit termination or retry.'
        }
        $exit = $process.ExitCode
        Write-Host "VENDOR_EXIT=$exit"
    } finally { if ($process) { $process.Dispose() } }

    # Installer exit alone is insufficient. Poll a bounded window for actual
    # registration and the corresponding installed x64 executable.
    for ($i = 0; $i -lt 13; $i++) {
        $after = Capture-Runtime
        if ((Has-VerifiedLocalRuntime $after) -and $after.Machine -ne 'UNKNOWN' -and $after.User -ne 'UNKNOWN') { break }
        if ($i -lt 12) { Start-Sleep -Seconds 5 }
    }
    Write-Host "AFTER: $($after | ConvertTo-Json -Compress)"
    if ($exit -ne 0) { $outcome = 'INSTALLER_NONZERO'; throw "Vendor setup exited $exit." }
    if (-not (Has-VerifiedLocalRuntime $after) -or $after.Machine -eq 'UNKNOWN' -or $after.User -eq 'UNKNOWN') {
        $outcome = 'RUNTIME_POSTCHECK_FAILED'
        throw 'Setup exited but installed Runtime registration and x64 PE not verified.'
    }
    if ($before.Machine -eq 'ABSENT' -and $before.User -eq 'ABSENT') {
        $outcome = 'FRESH_INSTALL_OBSERVED'
    } elseif ($before.Machine -ne $after.Machine -or $before.User -ne $after.User) {
        $outcome = 'REGISTRATION_VERSION_OR_SCOPE_CHANGED'
    } else {
        $outcome = 'ALREADY_PRESENT_SETUP_EXITED_ZERO'
    }
} finally {
    Write-Host "VM_INSTALL_RESULT=$outcome"
    $beforeJson = $before | ConvertTo-Json -Compress
    $afterJson = if ($null -eq $after) { 'NOT_CAPTURED' } else { $after | ConvertTo-Json -Compress }
    @(
        '## WebView2 vendor installation - disposable Windows Server 2025 x64 VM'
        ''
        "- Result: $outcome"
        "- Administrator context: $elevated"
        "- Before: $beforeJson"
        "- After: $afterJson"
        "- Installer exit: $exit"
        "- Windows Authenticode: $signature"
        "- SHA256: $hash"
        "- Current app signed product metadata predicate: $metadataMatchesApp"
        ''
        'An existing Runtime was not removed. A zero-exit run on an already-present Runtime is NOT a proven fresh install or repair.'
        'This executes the Microsoft vendor installer on a hosted VM, NOT the app GUI or its native signature/interactive-user gates. SDK controller initialization, actual sign-in, ARM64 and clean non-elevated client VM remain separate tests.'
    ) | Out-File -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
    # Retain files until disposable runner teardown; do not delete active
    # setup files or terminate delegated vendor processes.
}
