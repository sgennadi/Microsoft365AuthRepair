# Only the fresh limited-user RDP lab worker may call this fixture.
# Real WTS and query-only SCM observations; synthetic HKCU ODFC records only. No FSLogix install,
# driver, service, HKLM, profile container or cloud sign-in changes.
function Invoke-EnterpriseDesktopLab([string]$Exe,[string]$ExpectedHash) {
    $r=[ordered]@{
        active='NOT_RUN'; disconnected='NOT_RUN'; fslogix_service='UNKNOWN'; fslogix_scm='UNVERIFIED';
        odfc_registry='NOT_RUN'; registry_cleanup=$false; container_verified=$false
        disconnected_protocol='UNKNOWN'; last_wts_state='UNKNOWN'; disconnected_attempts=0;
        observation_failure='NONE'
    }
    function Observe([bool]$RequireRdp=$true) {
        if (-not (TestContext)) { $r.observation_failure='CONTEXT'; throw 'Context changed or temporarily unavailable.' }
        if ((Get-FileHash -LiteralPath $Exe -Algorithm SHA256).Hash -ine $ExpectedHash) {
            $r.observation_failure='PACKAGE'; throw 'Binary changed.'
        }
        $si=[Diagnostics.ProcessStartInfo]::new($Exe)
        $si.Arguments='--read-only-desktop-environment'
        $si.UseShellExecute=$false
        $si.RedirectStandardOutput=$true
        $si.RedirectStandardError=$true
        $child=[Diagnostics.Process]::Start($si)
        if (-not $child) {$r.observation_failure='START'; throw 'Observation process unavailable.'}
        try {
            $stdout=$child.StandardOutput.ReadToEndAsync(); $stderr=$child.StandardError.ReadToEndAsync()
            if (-not $child.WaitForExit(10000)) {$r.observation_failure='DEADLINE'; throw 'Observation deadline.'}
            if (-not $stdout.Wait(2000) -or -not $stderr.Wait(2000) -or
                $child.ExitCode -ne 0 -or $stderr.Result.Length -ne 0 -or $stdout.Result.Length -gt 1024) {
                $r.observation_failure='WORKER_RESULT'; throw 'Observation unverified.'
            }
            $line=$stdout.Result.TrimEnd([char[]]@(13,10))
            if ($line -cnotmatch '\ADESKTOP_ENV_V3(?:\|[A-Z][A-Z0-9_]{0,63}){22}\z') {
                $r.observation_failure='PROTOCOL_FORMAT'; throw 'Invalid categorical observation.'
            }
            $fields=$line.Split('|')
            if ($fields[1] -cne 'CURRENT_USER' -or $fields[2] -cnotin @('RDP','CONSOLE','LEGACY','UNKNOWN') -or
                $fields[3] -cnotin @('ACTIVE','CONNECTED','CONNECTING','SHADOW','DISCONNECTED','IDLE','LISTEN','RESET','DOWN','INITIALIZING','UNKNOWN') -or
                ($RequireRdp -and $fields[2] -cne 'RDP')) {
                $r.observation_failure='CONTEXT_OR_PROTOCOL'; throw 'Actual user context or required protocol not verified.'
            }
            if ($fields[15] -cnotin @('PRESENT','MISSING','UNKNOWN') -or
                $fields[16] -cnotin @('BOOT','SYSTEM','AUTOMATIC','MANUAL','DISABLED','UNKNOWN') -or
                $fields[17] -cnotin @('STOPPED','START_PENDING','STOP_PENDING','RUNNING','CONTINUE_PENDING','PAUSE_PENDING','PAUSED','UNKNOWN') -or
                $fields[18] -cnotin @('OK','MISSING','ACCESS_DENIED','UNAVAILABLE') -or
                $fields[19] -cnotin @('OK','MISSING','ACCESS_DENIED','UNAVAILABLE') -or
                ($fields[18] -cne 'OK' -and $fields[16] -cne 'UNKNOWN') -or
                ($fields[19] -cne 'OK' -and $fields[17] -cne 'UNKNOWN')) {
                $r.observation_failure='SCM_PROTOCOL'; throw 'Invalid service observation.'
            }
            $errorCategories=@('UNKNOWN','NO_RECORD','NOT_EVALUATED','NOT_SET','UNRECOGNIZED','ZERO_RECORDED',
                'ACCESS_DENIED_RECORDED','SHARING_OR_LOCK_RECORDED','PATH_NOT_FOUND_RECORDED',
                'NETWORK_PATH_RECORDED','NETWORK_INTERRUPTED_RECORDED','CAPACITY_RECORDED','OTHER_ERROR_RECORDED')
            if ($fields[20] -cnotin $errorCategories -or $fields[21] -cnotin $errorCategories -or $fields[22] -cnotin $errorCategories) {
                $r.observation_failure='ERROR_PROTOCOL'; throw 'Invalid categorical error observation.'
            }
            $r.observation_failure='NONE'
            return ,$fields
        } finally {
            if (-not $child.HasExited) {$child.Kill(); [void]$child.WaitForExit(3000)}
            $child.Dispose()
        }
    }
    function TestAbsentScm([string[]]$fields) {
        return ($fields[15] -ceq 'MISSING' -and $fields[16] -ceq 'UNKNOWN' -and
            $fields[17] -ceq 'UNKNOWN' -and $fields[18] -ceq 'MISSING' -and $fields[19] -ceq 'MISSING')
    }
    try {
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            if ($identity.Name -cnotmatch '\\m365lab[a-f0-9]{10}$' -or -not (TestContext)) {throw 'Disposable limited account required.'}
        } finally {$identity.Dispose()}
        $base=Observe
        if ($base[3] -cne 'ACTIVE') {throw 'Active WTS state not verified.'}
        $r.active='ACTIVE_RDP_VERIFIED'
        $r.fslogix_service=$base[5]
        if ($base[5] -cne 'NOT_DETECTED' -or $base[13] -cne 'NO_RECORD' -or $base[22] -cne 'NO_RECORD' -or -not (TestAbsentScm $base)) {
            $r.odfc_registry='BLOCKED_EXISTING_OR_UNKNOWN_FSLOGIX'
            return [pscustomobject]$r
        }
        $r.fslogix_scm='MISSING_VERIFIED'
        $root=[Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryView]::Registry64)
        $key=$null; $created=$false
        try {
            $existing=$root.OpenSubKey('SOFTWARE\FSLogix',$false)
            if ($null -ne $existing) {$existing.Dispose(); throw 'Existing FSLogix user settings.'}
            $key=$root.CreateSubKey('SOFTWARE\FSLogix\ODFC\Sessions')
            $created=$true
            if ($null -eq $key) {throw 'Registry fixture unavailable.'}
            foreach ($sample in @(
                @{Value=0;Kind='DWord';Reason=7;Error=32;ErrorKind='DWord';Status='SUCCESS_RECORDED';ExpectedReason='TEMP_PROFILE_RECORDED';ExpectedError='NOT_EVALUATED'},
                @{Value=11;Kind='DWord';Reason=0;Error=32;ErrorKind='DWord';Status='OPEN_ATTACH_ERROR_RECORDED';ExpectedReason='NOT_EVALUATED';ExpectedError='SHARING_OR_LOCK_RECORDED'},
                @{Value=12;Kind='DWord';Reason=0;Error=5;ErrorKind='DWord';Status='OPEN_ATTACH_ERROR_RECORDED';ExpectedReason='NOT_EVALUATED';ExpectedError='ACCESS_DENIED_RECORDED'},
                @{Value=25;Kind='DWord';Reason=0;Error=$null;ErrorKind='DWord';Status='SESSION_LIMIT_RECORDED';ExpectedReason='NOT_EVALUATED';ExpectedError='NOT_SET'},
                @{Value=27;Kind='DWord';Reason=0;Error=53;ErrorKind='DWord';Status='OTHER_DOCUMENTED_ERROR_RECORDED';ExpectedReason='NOT_EVALUATED';ExpectedError='NETWORK_PATH_RECORDED'},
                @{Value=9;Kind='DWord';Reason=0;Error=112;ErrorKind='DWord';Status='OTHER_DOCUMENTED_ERROR_RECORDED';ExpectedReason='NOT_EVALUATED';ExpectedError='CAPACITY_RECORDED'},
                @{Value=11;Kind='DWord';Reason=0;Error='32';ErrorKind='String';Status='OPEN_ATTACH_ERROR_RECORDED';ExpectedReason='NOT_EVALUATED';ExpectedError='UNRECOGNIZED'},
                @{Value='1';Kind='String';Reason=0;Error=32;ErrorKind='DWord';Status='UNRECOGNIZED';ExpectedReason='NOT_EVALUATED';ExpectedError='NOT_EVALUATED'}
            )) {
                $key.SetValue('Status',$sample.Value,[Microsoft.Win32.RegistryValueKind]$sample.Kind)
                $key.SetValue('Reason',$sample.Reason,[Microsoft.Win32.RegistryValueKind]::DWord)
                if ($null -eq $sample.Error) {$key.DeleteValue('Error',$false)}
                else {$key.SetValue('Error',$sample.Error,[Microsoft.Win32.RegistryValueKind]$sample.ErrorKind)}
                $actual=Observe
                if ($actual[5] -cne 'NOT_DETECTED' -or -not (TestAbsentScm $actual) -or $actual[13] -cne $sample.Status -or
                    $actual[14] -cne $sample.ExpectedReason -or $actual[22] -cne $sample.ExpectedError) {throw 'Production HKCU fixture mismatch.'}
            }
            $r.odfc_registry='SYNTHETIC_REAL_HKCU_8_PASS'
        } finally {
            if ($null -ne $key) {$key.Dispose()}
            if ($created) {
                $root.DeleteSubKeyTree('SOFTWARE\FSLogix',$false)
                $remaining=$root.OpenSubKey('SOFTWARE\FSLogix',$false)
                $r.registry_cleanup=$null -eq $remaining
                if ($null -ne $remaining) {$remaining.Dispose()}
            }
            $root.Dispose()
        }
        $clean=Observe
        if (-not $r.registry_cleanup -or $clean[13] -cne 'NO_RECORD' -or $clean[22] -cne 'NO_RECORD' -or -not (TestAbsentScm $clean)) {throw 'Registry fixture cleanup or service absence not verified.'}
        $ready=Join-Path $PSScriptRoot 'result\disconnect.ready'
        [IO.File]::WriteAllText($ready,'READY')
        $clock=[Diagnostics.Stopwatch]::StartNew()
        # The original active RDP session has already been independently
        # attributed to this disposable user. A disconnected session may
        # report a different/unavailable client protocol. Still require
        # the same limited user context, exact binary, and WTS DISCONNECTED.
        # The parent independently verifies the same owned session state.
        do {
            Start-Sleep -Milliseconds 500
            $r.disconnected_attempts++
            try {
                $sample=Observe $false
                $r.last_wts_state=$sample[3]
                $r.disconnected_protocol=$sample[2]
                if ($sample[3] -ceq 'DISCONNECTED' -and (TestAbsentScm $sample)) {
                    $r.disconnected='DISCONNECTED_RDP_VERIFIED'
                    break
                }
            } catch {
                if ($r.observation_failure -ceq 'PACKAGE') {throw}
                # Allow transient observations during disconnect. Never
                # count a failed or missing sample as a pass.
                if ($r.observation_failure -ceq 'NONE') {$r.observation_failure='EXCEPTION'}
            }
        } while ($clock.Elapsed.TotalSeconds -lt 25)
        if ($r.disconnected -cne 'DISCONNECTED_RDP_VERIFIED') {$r.disconnected='UNVERIFIED'}
    } catch {
        if ($r.active -ceq 'NOT_RUN') {$r.active='UNVERIFIED'}
        if ($r.odfc_registry -ceq 'NOT_RUN') {$r.odfc_registry='UNVERIFIED'}
        if ($r.disconnected -ceq 'NOT_RUN') {$r.disconnected='UNVERIFIED'}
    }
    return [pscustomobject]$r
}
