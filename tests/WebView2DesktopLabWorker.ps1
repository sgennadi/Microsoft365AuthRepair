param([string]$ExpectedSid,[int]$ExpectedSession,[string]$ExpectedExeHash,[ValidateSet('baseline','hidpi')][string]$LabMode='baseline')
$ErrorActionPreference='Stop'
$receipt=[ordered]@{
    protocol=5; sid_match=$false; session_match=$false; ordinary_token=$false
    desktop_owner_match=$false; package_verified=$false; webview2_exit=-1
    webview2_outcome='NOT_RUN'; dpapi_exit=-1; dpapi_state='NOT_RUN'
    dpapi_error='NA'; dpapi_protocol_verified=$false; dpapi_stderr_empty=$false
    context_reverified=$false; outlook=$null; hidpi=$null; enterprise=$null; outcome='UNVERIFIED'
}
$p=$null; $id=$null
function TestContext {
    $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal=[Security.Principal.WindowsPrincipal]::new($identity)
        $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
        if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            $identity.User.Value -ne $ExpectedSid -or $session -le 0 -or $session -ne $ExpectedSession) {return $false}
        $owners=@(Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe' AND SessionId = $session" | ForEach-Object {
            $o=Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid
            if ($o.ReturnValue -ne 0 -or -not $o.Sid) {throw 'Explorer owner unavailable.'}
            $o.Sid
        } | Sort-Object -Unique)
        return $owners.Count -eq 1 -and $owners[0] -eq $ExpectedSid
    } finally {$identity.Dispose()}
}
# Exit zero alone means only that an observation was returned.
function Parse-Dpapi([string]$Output) {
    if ($null -eq $Output -or $Output.Length -gt 96) {return $null}
    $m=[regex]::Match($Output,'\ADPAPI_V1\|(Passed|ProtectFailed|UnprotectFailed|DataMismatch|Unverified)\|([0-9A-F]{8})(?:\r?\n)?\z')
    if (-not $m.Success) {return $null}
    $state=$m.Groups[1].Value; $code=$m.Groups[2].Value
    if (($state -cin @('ProtectFailed','UnprotectFailed')) -ne ($code -cne '00000000')) {return $null}
    [pscustomobject]@{state=$state;error=$code}
}
try {
    foreach ($sample in @(
        @{line="DPAPI_V1|Passed|00000000";valid=$true;state='Passed'},
        @{line="DPAPI_V1|ProtectFailed|80090016";valid=$true;state='ProtectFailed'},
        @{line="DPAPI_V1|UnprotectFailed|00000005";valid=$true;state='UnprotectFailed'},
        @{line="DPAPI_V1|DataMismatch|00000000";valid=$true;state='DataMismatch'},
        @{line="DPAPI_V1|Unverified|00000000";valid=$true;state='Unverified'},
        @{line="DPAPI_V1|Passed|00000005";valid=$false},
        @{line="DPAPI_V1|ProtectFailed|00000000";valid=$false},
        @{line="DPAPI_V1|passed|00000000";valid=$false},
        @{line=("DPAPI_V1|Passed|00000000"+[Environment]::NewLine+"EXTRA");valid=$false}
    )) {
        $parsed=Parse-Dpapi $sample.line
        if (($null -ne $parsed) -ne $sample.valid -or ($sample.valid -and $parsed.state -cne $sample.state)) {throw 'DPAPI harness parser self-test failed.'}
    }
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($id)
    $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
    $receipt.sid_match=$id.User.Value -eq $ExpectedSid
    $receipt.session_match=$session -gt 0 -and $session -eq $ExpectedSession
    $receipt.ordinary_token=-not $id.IsSystem -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not ($receipt.sid_match -and $receipt.session_match -and $receipt.ordinary_token)) {$receipt.outcome='BLOCKED_CONTEXT'; return}
    $receipt.desktop_owner_match=TestContext
    if (-not $receipt.desktop_owner_match) {$receipt.outcome='BLOCKED_DESKTOP_OWNER'; return}
    $exe=Join-Path $PSScriptRoot 'Microsoft365AuthRepair.exe'
    $receipt.package_verified=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ieq $ExpectedExeHash
    if (-not $receipt.package_verified) {$receipt.outcome='PACKAGE_MISMATCH'; return}
    if ($LabMode -ceq 'hidpi') {
        $receipt.protocol=4
        . (Join-Path $PSScriptRoot 'UiHighDpiDesktopLab.ps1')
        $receipt.hidpi=Invoke-UiHighDpiLab $exe $ExpectedExeHash
        $receipt.context_reverified=(TestContext) -and ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ieq $ExpectedExeHash)
        $receipt.outcome=if ($receipt.hidpi.outcome -ceq 'ACTUAL_192_DPI_FIXTURES_VERIFIED' -and $receipt.context_reverified) {'HIDPI_192_VERIFIED'} else {'HIDPI_NOT_VERIFIED'}
        return
    }
    $p=Start-Process -FilePath $exe -ArgumentList '--webview2-init-probe' -WorkingDirectory $PSScriptRoot -PassThru
    if (-not $p.WaitForExit(45000)) {
        $receipt.webview2_outcome='WORKER_TIMEOUT'
        if (-not $p.HasExited) {$p.Kill();if (-not $p.WaitForExit(5000)) {throw 'WebView2 worker cleanup unverified.'}}
    } else {
        $receipt.webview2_exit=$p.ExitCode
        $receipt.webview2_outcome=if ($p.ExitCode -eq 0) {'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED'} else {'PRODUCTION_WORKER_NOT_PASS'}
    }
    $p.Dispose();$p=$null
    # Fresh disposable ordinary account only. Windows may provision a DPAPI
    # master key normally; no existing credentials or saved samples are read.
    if (-not (TestContext) -or (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ine $ExpectedExeHash) {
        $receipt.outcome='CONTEXT_OR_PACKAGE_CHANGED';return
    }
    $si=[Diagnostics.ProcessStartInfo]::new($exe)
    $si.Arguments='--dpapi-current-user-probe'
    $si.WorkingDirectory=$PSScriptRoot
    $si.UseShellExecute=$false
    $si.RedirectStandardOutput=$true
    $si.RedirectStandardError=$true
    $p=[Diagnostics.Process]::Start($si)
    if (-not $p) {throw 'DPAPI worker failed to start.'}
    $out=$p.StandardOutput.ReadToEndAsync();$err=$p.StandardError.ReadToEndAsync()
    if (-not $p.WaitForExit(30000)) {
        $receipt.dpapi_state='WORKER_TIMEOUT'
        if (-not $p.HasExited) {$p.Kill();if (-not $p.WaitForExit(5000)) {throw 'DPAPI worker cleanup unverified.'}}
        $receipt.outcome='DPAPI_NOT_VERIFIED';return
    }
    $receipt.dpapi_exit=$p.ExitCode
    if (-not $out.Wait(3000) -or -not $err.Wait(3000)) {
        $receipt.dpapi_state='OUTPUT_UNVERIFIED';$receipt.outcome='DPAPI_NOT_VERIFIED';return
    }
    $receipt.dpapi_stderr_empty=$err.Result.Length -eq 0
    $parsed=Parse-Dpapi $out.Result
    if ($parsed) {
        $receipt.dpapi_protocol_verified=$true
        $receipt.dpapi_state=$parsed.state
        $receipt.dpapi_error=$parsed.error
    } else {$receipt.dpapi_state='INVALID_PROTOCOL'}
    $receipt.context_reverified=(TestContext) -and ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ieq $ExpectedExeHash)
    if ($receipt.webview2_exit -eq 0 -and $receipt.webview2_outcome -ceq 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' -and
        $receipt.dpapi_exit -eq 0 -and $receipt.dpapi_protocol_verified -and $receipt.dpapi_stderr_empty -and
        $receipt.dpapi_state -ceq 'Passed' -and $receipt.dpapi_error -ceq '00000000' -and $receipt.context_reverified) {
        $p.Dispose();$p=$null
        # Exercise the production observation worker against isolated test
        # windows only. Genuine Outlook is neither launched nor reset.
        . (Join-Path $PSScriptRoot 'OutlookDesktopLab.ps1')
        $receipt.outlook=Invoke-OutlookDesktopLab $exe $ExpectedExeHash $ExpectedSession
        $receipt.context_reverified=(TestContext) -and ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ieq $ExpectedExeHash)
        if ($receipt.outlook.outlook_outcome -ceq 'SYNTHETIC_WINDOW_OBSERVATIONS_VERIFIED' -and
            $receipt.outlook.fixtures_verified -and $receipt.outlook.fixture_cleanup_verified -and $receipt.context_reverified) {
            . (Join-Path $PSScriptRoot 'EnterpriseDesktopLab.ps1')
            $receipt.enterprise=Invoke-EnterpriseDesktopLab $exe $ExpectedExeHash
            $receipt.context_reverified=(TestContext) -and ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ieq $ExpectedExeHash)
            if ($receipt.enterprise.active -ceq 'ACTIVE_RDP_VERIFIED' -and
                $receipt.enterprise.disconnected -ceq 'DISCONNECTED_RDP_VERIFIED' -and
                $receipt.enterprise.fslogix_scm -ceq 'MISSING_VERIFIED' -and
                $receipt.enterprise.odfc_registry -ceq 'SYNTHETIC_REAL_HKCU_4_PASS' -and
                $receipt.enterprise.registry_cleanup -and $receipt.context_reverified) {
                $receipt.outcome='WEBVIEW2_DPAPI_AND_OUTLOOK_FIXTURES_VERIFIED'
            } else {$receipt.outcome='ENTERPRISE_DESKTOP_NOT_VERIFIED'}
        } else {$receipt.outcome='OUTLOOK_FIXTURE_NOT_VERIFIED'}
    } else {$receipt.outcome='ONE_OR_MORE_WORKERS_NOT_PASS'}
} catch {$receipt.outcome='WORKER_EXCEPTION'}
finally {
    if ($p) {
        try {
            if (-not $p.HasExited) {$p.Kill();if (-not $p.WaitForExit(5000)) {$receipt.outcome='WORKER_CLEANUP_UNVERIFIED'}}
        } catch {$receipt.outcome='WORKER_CLEANUP_UNVERIFIED'}
        $p.Dispose()
    }
    if ($id) {$id.Dispose()}
    $path=Join-Path $PSScriptRoot 'result\receipt.json'
    $receipt | ConvertTo-Json -Compress -Depth 8 | Set-Content -LiteralPath ($path+'.tmp') -Encoding UTF8
    Move-Item -LiteralPath ($path+'.tmp') -Destination $path
}
