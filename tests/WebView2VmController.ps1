# Integration test on a disposable GitHub-hosted VM only.
# Runs the packaged production worker with unchanged guards. Never creates
# accounts, changes UAC, changes policy, or uses another user's desktop.
# Keep harness variables outside WEBVIEW2_* / COREWEBVIEW2_*: the production
# worker intentionally blocks those prefixes. Do not clear actual overrides.
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64' -or
    $env:GITHUB_REPOSITORY -cne 'sgennadi/Microsoft365AuthRepair' -or
    $env:GITHUB_REF -cnotin @('refs/heads/main','refs/heads/feature/v1.0.13-intelligent-diagnostics')) {
    throw 'Requires the dedicated GitHub-hosted x64 development VM.'
}
if ($env:M365AUTHREPAIR_VM_SOURCE_SHA -notmatch '^[a-f0-9]{40}$') { throw 'Source commit not specified.' }
$exe = $env:M365AUTHREPAIR_VM_EXE
if (-not $exe -or -not (Test-Path -LiteralPath $exe -PathType Leaf) -or
    [IO.Path]::GetFileName($exe) -cne 'Microsoft365AuthRepair.exe') { throw 'Verified package not available.' }
$exe = [IO.Path]::GetFullPath($exe)
$temp = [IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($env:RUNNER_TEMP))
if (-not $exe.StartsWith($temp + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Package is outside this VM scratch root.' }
$outcome = 'NOT_VERIFIED'
$mode = 'NOT_STARTED'
$code = 'NOT_RUN'
$task = $null
$registered = $false
$finished = $false
$worker = $null
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$session = [Diagnostics.Process]::GetCurrentProcess().SessionId
$uac = 'UNKNOWN'
$adminFilter = 'UNKNOWN'
try {
    # Read-only, categorical environment evidence. Never alter UAC or log identities.
    try {
        $policy = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction Stop
        if ($policy.EnableLUA -eq 0 -and $null -ne $policy.EnableLUA) { $uac = 'DISABLED' }
        elseif ($policy.EnableLUA -eq 1) { $uac = 'ENABLED' }
        if ($policy.FilterAdministratorToken -eq 0 -and $null -ne $policy.FilterAdministratorToken) { $adminFilter = 'DISABLED' }
        elseif ($policy.FilterAdministratorToken -eq 1) { $adminFilter = 'ENABLED' }
    } catch { }
    Write-Host "RUNNER_UAC_POLICY=$uac; BUILTIN_ADMIN_FILTER_POLICY=$adminFilter"
    Write-Host "RUNNER_CONTEXT: administrator=$elevated; session=$session"
    if (-not $elevated -and $session -ne 0) {
        $mode = 'EXISTING_LIMITED_SESSION'
        $worker = Start-Process -FilePath $exe -ArgumentList '--webview2-init-probe' -WorkingDirectory ([IO.Path]::GetDirectoryName($exe)) -PassThru
        if (-not $worker.WaitForExit(45000)) {
            $outcome = 'WORKER_TIMEOUT'
            if (-not $worker.HasExited) { $worker.Kill() }
            throw 'Production worker timed out. Runtime shutdown unverified.'
        }
        $code = $worker.ExitCode
    } else {
        # Documented Interactive/Limited task mode cannot manufacture a
        # limited token when none exists. Use only the same account's session.
        $ownSessions = @(
            Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" |
                ForEach-Object {
                    $owner = Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid
                    if ($owner.ReturnValue -eq 0 -and $owner.Sid -eq $identity.User.Value -and $_.SessionId -ne 0) {
                        [int]$_.SessionId
                    }
                } | Sort-Object -Unique
        )
        Write-Host "SAME_ACCOUNT_EXPLORER_SESSIONS=$($ownSessions.Count)"
        if ($ownSessions.Count -ne 1) {
            $outcome = 'BLOCKED_NO_UNAMBIGUOUS_INTERACTIVE_SESSION'
            throw 'No unambiguous existing interactive desktop for this runner identity. No worker run.'
        }
        $mode = 'EXISTING_INTERACTIVE_TASK_LIMITED'
        $task = 'M365AuthRepair-VM-Probe-' + [guid]::NewGuid().ToString('N')
        $action = New-ScheduledTaskAction -Execute $exe -Argument '--webview2-init-probe' -WorkingDirectory ([IO.Path]::GetDirectoryName($exe))
        $taskPrincipal = New-ScheduledTaskPrincipal -UserId $identity.Name -LogonType Interactive -RunLevel Limited
        $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 65)
        Register-ScheduledTask -TaskName $task -Action $action -Principal $taskPrincipal -Settings $settings | Out-Null
        $registered = $true
        $initial = Get-ScheduledTaskInfo -TaskName $task
        Start-ScheduledTask -TaskName $task
        $clock = [Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt 80) {
            $info = Get-ScheduledTaskInfo -TaskName $task
            $state = (Get-ScheduledTask -TaskName $task).State
            if ($info.LastRunTime -gt $initial.LastRunTime -and $state -notin @('Running','Queued')) {
                $code = $info.LastTaskResult
                $finished = $true
                break
            }
            Start-Sleep -Seconds 2
        }
        if (-not $finished) {
            $outcome = 'BLOCKED_OR_TIMEOUT_TASK'
            throw 'No completed fresh task execution; context or worker unverified.'
        }
    }
    Write-Host "PRODUCTION_WORKER_EXIT=$code"
    switch ($code) {
        0  { $outcome = 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' }
        15 { $outcome = 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED'; throw 'Controller initialized, but isolated profile cleanup is unverified. Partial evidence, not a full pass.' }
        11 { $outcome = 'BLOCKED_CONTEXT_OR_LOADER_OVERRIDE'; throw 'Production user/override guard refused the test.' }
        10 { $outcome = 'RUNTIME_NOT_FOUND'; throw 'Production worker did not find stable Runtime.' }
        12 { $outcome = 'LOADER_UNAVAILABLE'; throw 'Production SDK loader unavailable.' }
        13 { $outcome = 'ENVIRONMENT_CREATION_FAILED'; throw 'Production environment creation failed.' }
        14 { $outcome = 'CONTROLLER_FAILED'; throw 'Production controller creation or closure failed.' }
        16 { $outcome = 'WORKER_TIMEOUT'; throw 'Production worker reported a timeout; initialization and cleanup unverified.' }
        17 { $outcome = 'UNVERIFIED'; throw 'Production worker could not verify the result.' }
        18 { $outcome = 'PROFILE_MISMATCH'; throw 'Production isolated profile path mismatch.' }
        19 { $outcome = 'BLOCKED_ELEVATED_TOKEN'; throw 'Production worker has an elevated token; no controller created.' }
        20 { $outcome = 'BLOCKED_NONINTERACTIVE_SESSION'; throw 'SYSTEM or session 0; no controller created.' }
        21 { $outcome = 'BLOCKED_USER_CONTEXT_UNVERIFIED'; throw 'Affected user not verified; no controller created.' }
        22 { $outcome = 'BLOCKED_ENVIRONMENT_OVERRIDE'; throw 'WebView2 loader environment override detected; no settings changed.' }
        23 { $outcome = 'BLOCKED_REGISTRY_OVERRIDE'; throw 'WebView2 loader policy override detected; no settings changed.' }
        24 { $outcome = 'BLOCKED_OVERRIDE_CHECK_UNAVAILABLE'; throw 'Could not establish absence of WebView2 overrides.' }
        25 { $outcome = 'BLOCKED_SCRATCH_FOLDER'; throw 'Safe temporary profile unavailable.' }
        default { $outcome = 'WORKER_RESULT_UNVERIFIED'; throw "Production worker returned $code." }
    }
} finally {
    if ($worker) { $worker.Dispose() }
    if ($registered -and $finished) {
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
    # If still executing, leave our task to its own execution time limit and
    # disposable VM teardown. Do not kill shared Runtime processes.
    $identity.Dispose()
    Write-Host "VM_CONTROLLER_RESULT=$outcome"
    @(
        '## Actual packaged controller - Windows Server 2025 x64 VM'
        ''
        "- Source artifact commit: $env:M365AUTHREPAIR_VM_SOURCE_SHA"
        "- Initial runner administrator: $elevated; session: $session"
        "- UAC registry policy: $uac; built-in administrator filter policy: $adminFilter (not proof of token state)"
        "- Execution mode: $mode"
        "- Production worker exit: $code"
        "- Outcome: $outcome"
        ''
        'Success establishes isolated SDK controller creation and closure only. Exit 15 leaves temporary cleanup unverified. A guard refusal is BLOCKED, not PASS. No UAC/policy changes, new accounts, app sign-in or clean Runtime installation.'
    ) | Out-File -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append
    # Emit release evidence only after the completed-task cleanup above.
    # An elevated-token refusal remains a failed controller job.
    if ($env:GITHUB_OUTPUT) {
        if ($code -eq 0 -and $outcome -ceq 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED') {
            'release_evidence=CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append
        } elseif ($code -eq 19 -and $outcome -ceq 'BLOCKED_ELEVATED_TOKEN' -and $elevated -and $session -ne 0 -and $mode -ceq 'EXISTING_INTERACTIVE_TASK_LIMITED' -and $registered -and $finished) {
            'release_evidence=BLOCKED_ELEVATED_TOKEN' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append
        }
    }
}
