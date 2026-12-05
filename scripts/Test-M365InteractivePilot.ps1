#requires -Version 7.2
<#
.SYNOPSIS
Runs the two existing interactive, tenant-free production-worker pilots.
Use the same trusted package and independently verified digest for both.
Console JSON only; no uploads, account changes, app launch or identity repair.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Package,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$ExpectedSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# Expected nonzero native child exits are evidence, not PowerShell exceptions.
$PSNativeCommandUseErrorActionPreference = $false

function New-Unverified([string]$Name, [string]$Outcome) {
    [pscustomobject][ordered]@{
        name = $Name
        outcome = $Outcome
        exit = $null
        package_verified = $false
        package_cleanup = 'UNVERIFIED'
        classic_outlook = 'Unverified'
        new_outlook = 'Unverified'
        complete = $false
    }
}

function Read-PilotResult([string]$Name, [string[]]$Lines, [int]$ChildExit,
                          [string]$Expected, [string]$Architecture) {
    $result = New-Unverified $Name 'INVALID_PILOT_OUTPUT'
    $result.exit = $ChildExit
    $isOutlook = $Name -ceq 'Outlook'
    $prefix = if ($isOutlook) { 'OUTLOOK_PILOT' } else { 'M365_PILOT' }
    $allowed = @('ZIP_SHA256', 'OS_ARCHITECTURE', 'PILOT_PACKAGE_CLEANUP',
        ($prefix + '_RESULT'), ($prefix + '_EXIT'))
    if ($isOutlook) { $allowed += @('PRODUCTION_WORKER_EXIT', 'CLASSIC_OUTLOOK_WINDOW', 'NEW_OUTLOOK_WINDOW') }
    $required = @('PILOT_PACKAGE_CLEANUP', ($prefix + '_RESULT'), ($prefix + '_EXIT'))
    if ($isOutlook) { $required += @('PRODUCTION_WORKER_EXIT', 'CLASSIC_OUTLOOK_WINDOW', 'NEW_OUTLOOK_WINDOW') }
    $fields = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
    if ($Lines.Count -gt $allowed.Count) { return $result }
    foreach ($line in $Lines) {
        if ($null -eq $line -or $line.Length -gt 160) { return $result }
        $m = [regex]::Match($line, '\A([A-Z0-9_]+)=([A-Za-z0-9_]+)\z')
        if (-not $m.Success) { return $result }
        $key = $m.Groups[1].Value
        if ($allowed -cnotcontains $key -or -not $fields.TryAdd($key, $m.Groups[2].Value)) { return $result }
    }
    foreach ($key in $required) { if (-not $fields.ContainsKey($key)) { return $result } }
    $reported = 0
    if (-not [int]::TryParse($fields[$prefix + '_EXIT'], [ref]$reported) -or $reported -ne $ChildExit) { return $result }
    $cleanup = $fields['PILOT_PACKAGE_CLEANUP']
    if ($cleanup -cnotin @('REMOVED','NOT_CREATED','UNVERIFIED')) { return $result }

    $outcome = $fields[$prefix + '_RESULT']
    $shared = @('NOT_VERIFIED','FAILED_CONTEXT','FAILED_PACKAGE','FAILED_EXTRACTION',
        'FAILED_ARCHITECTURE','FAILED_WORKER','BLOCKED_ADMIN_OR_NONINTERACTIVE',
        'PACKAGE_HASH_MISMATCH','INVALID_ARCHIVE','PACKAGE_ARCHITECTURE_MISMATCH','WORKER_TIMEOUT')
    if ($isOutlook) {
        $valid = $shared + @('WORKER_REFUSED_OR_FAILED','WORKER_OUTPUT_UNVERIFIED',
            'INVALID_WORKER_PROTOCOL','PARTIAL_OR_UNVERIFIED_OBSERVATION',
            'NO_MATCHING_PROCESS_OBSERVED','CATEGORICAL_WINDOW_OBSERVATION_RECORDED',
            'OBSERVATION_RECORDED_CLEANUP_UNVERIFIED')
        $states = @('Unverified','NotObserved','NoMainWindow','Responsive','RepeatedTimeout','MixedOrChanging')
        if ($fields['CLASSIC_OUTLOOK_WINDOW'] -cnotin $states -or $fields['NEW_OUTLOOK_WINDOW'] -cnotin $states) { return $result }
        $workerExit = $fields['PRODUCTION_WORKER_EXIT']
        if ($workerExit -cnotmatch '\A(?:NOT_RUN|[0-9]{1,10})\z') { return $result }
    } else {
        $valid = $shared + @('CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED',
            'RUNTIME_NOT_FOUND','BLOCKED_CONTEXT_OR_OVERRIDE','LOADER_UNAVAILABLE','ENVIRONMENT_FAILED',
            'CONTROLLER_FAILED','CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED',
            'CONTROLLER_INITIALIZED_PACKAGE_CLEANUP_UNVERIFIED','UNVERIFIED','PROFILE_MISMATCH',
            'BLOCKED_ELEVATED_TOKEN','BLOCKED_NONINTERACTIVE_SESSION','BLOCKED_USER_CONTEXT_UNVERIFIED',
            'BLOCKED_ENVIRONMENT_OVERRIDE','BLOCKED_REGISTRY_OVERRIDE','BLOCKED_OVERRIDE_CHECK_UNAVAILABLE',
            'BLOCKED_SCRATCH_FOLDER','WORKER_RESULT_UNVERIFIED')
    }
    if ($valid -cnotcontains $outcome) { return $result }
    $hasDigest = $fields.ContainsKey('ZIP_SHA256')
    $hasArch = $fields.ContainsKey('OS_ARCHITECTURE')
    if ($hasDigest -ne $hasArch) { return $result }
    if ($hasDigest) {
        if ($fields['ZIP_SHA256'] -notmatch '\A[a-fA-F0-9]{64}\z' -or
            $fields['ZIP_SHA256'] -ine $Expected -or $fields['OS_ARCHITECTURE'] -cne $Architecture) { return $result }
        $result.package_verified = $true
    }
    # Never retain a successful outcome label alongside an incompatible exit.
    $successLabels = @('NO_MATCHING_PROCESS_OBSERVED','CATEGORICAL_WINDOW_OBSERVATION_RECORDED',
        'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED')
    if (($successLabels -ccontains $outcome) -ne ($ChildExit -eq 0)) { return $result }
    $partialLabels = @('CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED',
        'CONTROLLER_INITIALIZED_PACKAGE_CLEANUP_UNVERIFIED','OBSERVATION_RECORDED_CLEANUP_UNVERIFIED')
    if (($partialLabels -ccontains $outcome) -ne ($ChildExit -eq 15)) { return $result }
    if ($ChildExit -eq 15 -and (-not $result.package_verified -or $cleanup -ceq 'NOT_CREATED')) { return $result }
    if ($outcome -cin @('CONTROLLER_INITIALIZED_PACKAGE_CLEANUP_UNVERIFIED','OBSERVATION_RECORDED_CLEANUP_UNVERIFIED') -and
        $cleanup -cne 'UNVERIFIED') { return $result }
    if ($ChildExit -eq 0) {
        if (-not $result.package_verified -or $cleanup -cne 'REMOVED') { return $result }
        if ($isOutlook) {
            if ($outcome -cnotin @('NO_MATCHING_PROCESS_OBSERVED','CATEGORICAL_WINDOW_OBSERVATION_RECORDED') -or
                $workerExit -cne '0' -or $fields['CLASSIC_OUTLOOK_WINDOW'] -ceq 'Unverified' -or
                $fields['NEW_OUTLOOK_WINDOW'] -ceq 'Unverified') { return $result }
            $bothAbsent = $fields['CLASSIC_OUTLOOK_WINDOW'] -ceq 'NotObserved' -and $fields['NEW_OUTLOOK_WINDOW'] -ceq 'NotObserved'
            if ($bothAbsent -ne ($outcome -ceq 'NO_MATCHING_PROCESS_OBSERVED')) { return $result }
        } elseif ($outcome -cne 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED') { return $result }
    }
    $result.outcome = $outcome
    $result.package_cleanup = $cleanup
    if ($isOutlook) {
        $result.classic_outlook = $fields['CLASSIC_OUTLOOK_WINDOW']
        $result.new_outlook = $fields['NEW_OUTLOOK_WINDOW']
    }
    $result.complete = $ChildExit -eq 0 -and $cleanup -ceq 'REMOVED'
    return $result
}

function Invoke-LocalPilot([string]$Name, [string]$File, [string]$Path, [string]$Digest, [string]$Arch) {
    if (-not (Test-Path -LiteralPath $File -PathType Leaf)) {
        return New-Unverified $Name 'PILOT_SCRIPT_NOT_AVAILABLE'
    }
    try {
        # A separate shell preserves the existing pilot's own exit and safety
        # checks. Only categorical allowlisted fields can reach the report.
        $shell = (Get-Process -Id $PID).Path
        $lines = @(& $shell -NoProfile -NonInteractive -File $File -Package $Path -ExpectedSha256 $Digest 2>$null)
        $childExit = $LASTEXITCODE
        return Read-PilotResult $Name $lines $childExit $Digest $Arch
    } catch {
        return New-Unverified $Name 'PILOT_EXECUTION_UNVERIFIED'
    }
}

function Get-PilotSummary($Outlook, $WebView2) {
    if (-not $Outlook.complete -or -not $WebView2.complete) {
        return [pscustomobject]@{ Outcome = 'INCOMPLETE_OR_BLOCKED'; Code = 17 }
    }
    if ($Outlook.outcome -ceq 'NO_MATCHING_PROCESS_OBSERVED') {
        return [pscustomobject]@{ Outcome = 'WEBVIEW2_VERIFIED_OUTLOOK_NOT_OBSERVED'; Code = 15 }
    }
    return [pscustomobject]@{ Outcome = 'LOCAL_OBSERVATIONS_COMPLETE'; Code = 0 }
}

$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$report = [ordered]@{
    schema = 'm365-auth-repair-local-pilot/v1'
    utc = [DateTimeOffset]::UtcNow.ToString('O')
    architecture = $arch
    expected_package_sha256 = $ExpectedSha256.ToUpperInvariant()
    tenant_required = $false
    sign_in_verified = $false
    outlook = (New-Unverified 'Outlook' 'NOT_RUN')
    webview2 = (New-Unverified 'WebView2' 'NOT_RUN')
    overall = 'NOT_VERIFIED'
}
$exitCode = 17
try {
    if (-not $IsWindows -or -not [Environment]::UserInteractive -or $arch -cnotin @('X64','Arm64')) {
        $report.overall = 'BLOCKED_PLATFORM_OR_CONTEXT'
    } else {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = [Security.Principal.WindowsPrincipal]::new($identity)
            $blocked = $identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
                [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0
        } finally { $identity.Dispose() }
        if ($blocked) {
            $report.overall = 'BLOCKED_ADMIN_OR_NONINTERACTIVE'
            $exitCode = 19
        } else {
            $path = (Resolve-Path -LiteralPath $Package).ProviderPath
            $report.outlook = Invoke-LocalPilot 'Outlook' (Join-Path $PSScriptRoot 'Test-OutlookInteractivePilot.ps1') $path $ExpectedSha256 $arch
            $report.webview2 = Invoke-LocalPilot 'WebView2' (Join-Path $PSScriptRoot 'Test-WebView2InteractivePilot.ps1') $path $ExpectedSha256 $arch
            $summary = Get-PilotSummary $report.outlook $report.webview2
            $report.overall = $summary.Outcome
            $exitCode = $summary.Code
        }
    }
} catch {
    $report.overall = 'PILOT_PREFLIGHT_OR_EXECUTION_UNVERIFIED'
}
[pscustomobject]$report | ConvertTo-Json -Depth 5
exit $exitCode
