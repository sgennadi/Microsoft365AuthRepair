param([string]$ExpectedSid,[int]$ExpectedSession,[string]$ExpectedExeHash)
$ErrorActionPreference = 'Stop'
$receipt = [ordered]@{ protocol=1; sid_match=$false; session_match=$false; ordinary_token=$false; desktop_owner_match=$false; package_verified=$false; worker_exit=-1; outcome='UNVERIFIED' }
$p=$null; $id=$null
try {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    $principal=[Security.Principal.WindowsPrincipal]::new($id)
    $session=[Diagnostics.Process]::GetCurrentProcess().SessionId
    $receipt.sid_match=$id.User.Value -eq $ExpectedSid
    $receipt.session_match=$session -gt 0 -and $session -eq $ExpectedSession
    $receipt.ordinary_token=-not $id.IsSystem -and -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not ($receipt.sid_match -and $receipt.session_match -and $receipt.ordinary_token)) { $receipt.outcome='BLOCKED_CONTEXT'; return }
    $owners=@(Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe' AND SessionId = $session" | ForEach-Object {
        $o=Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid
        if ($o.ReturnValue -ne 0 -or -not $o.Sid) { throw 'Explorer owner unavailable.' }
        $o.Sid
    } | Sort-Object -Unique)
    $receipt.desktop_owner_match=$owners.Count -eq 1 -and $owners[0] -eq $ExpectedSid
    if (-not $receipt.desktop_owner_match) { $receipt.outcome='BLOCKED_DESKTOP_OWNER'; return }
    $exe=Join-Path $PSScriptRoot 'Microsoft365AuthRepair.exe'
    $receipt.package_verified=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ieq $ExpectedExeHash
    if (-not $receipt.package_verified) { $receipt.outcome='PACKAGE_MISMATCH'; return }
    $p=Start-Process -FilePath $exe -ArgumentList '--webview2-init-probe' -WorkingDirectory $PSScriptRoot -PassThru
    if (-not $p.WaitForExit(45000)) {
        $receipt.outcome='WORKER_TIMEOUT'
        if (-not $p.HasExited) { $p.Kill(); [void]$p.WaitForExit(5000) }
        return
    }
    $receipt.worker_exit=$p.ExitCode
    $receipt.outcome=if ($p.ExitCode -eq 0) {'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED'} else {'PRODUCTION_WORKER_NOT_PASS'}
} catch { $receipt.outcome='WORKER_EXCEPTION' }
finally {
    if ($p) { $p.Dispose() }
    if ($id) { $id.Dispose() }
    $path=Join-Path $PSScriptRoot 'result\receipt.json'
    $receipt | ConvertTo-Json -Compress | Set-Content -LiteralPath ($path+'.tmp') -Encoding UTF8
    Move-Item -LiteralPath ($path+'.tmp') -Destination $path
}
