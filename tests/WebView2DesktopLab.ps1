# Disposable GitHub-hosted Windows only. Do not alter UAC, listener, firewall,
# certificate trust, logon policy, existing accounts or production guards.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'sgennadi/Microsoft365AuthRepair' -or
    $env:GITHUB_REF -cne 'refs/heads/ci/standard-user-webview2-lab' -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64') { throw 'Isolated hosted lab required.' }
$zip=$env:M365LAB_ZIP
if (-not $zip -or (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine '71c3e218d4b977bad88f8a79995342d7a539dfc97c65ea4513ce019330466565') { throw 'Pinned Stable ZIP required.' }
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$runnerSid=$id.User.Value
$runnerSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
$admin=([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$root=Join-Path $env:ProgramData ('M365AuthRepair-CI-Lab-'+[guid]::NewGuid().ToString('N'))
$task='M365AuthRepair-CI-Lab-'+[guid]::NewGuid().ToString('N')
$user=$null; $testSid=$null; $session=0; $registered=$false; $form=$null; $client=$null
$cleanup=$true; $outcome='NOT_VERIFIED'; $stage='PREFLIGHT'; $secret=$null; $password=$null
$ps51=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
function Owners {
    Get-CimInstance Win32_Process -Filter "Name = 'explorer.exe'" | ForEach-Object {
        $o=Invoke-CimMethod -InputObject $_ -MethodName GetOwnerSid
        if ($o.ReturnValue -eq 0 -and $_.SessionId -gt 0) { [pscustomobject]@{Sid=$o.Sid; Session=[int]$_.SessionId; Pid=[int]$_.ProcessId} }
    }
}
function LabAcl([string]$Path,[string]$Sid,[bool]$Write) {
    $acl=New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true,$false)
    foreach ($owner in @('S-1-5-18','S-1-5-32-544',$runnerSid,$Sid) | Where-Object { $_ } | Select-Object -Unique) {
        $rights=if ($owner -eq $Sid -and $owner -ne $runnerSid) {
            if ($Write) {'Modify'} else {'ReadAndExecute'}
        } else {'FullControl'}
        $rule=[Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new($owner),[Security.AccessControl.FileSystemRights]$rights,
            [Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit',[Security.AccessControl.PropagationFlags]::None,[Security.AccessControl.AccessControlType]::Allow)
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}
function Arguments([string]$Sid,[int]$SessionId) {
    '-NoLogo -NoProfile -NonInteractive -File "'+(Join-Path $root 'WebView2DesktopLabWorker.ps1')+'" -ExpectedSid "'+$Sid+'" -ExpectedSession '+$SessionId+' -ExpectedExeHash "'+$exeHash+'"'
}
function Verify-Receipt {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $path=Join-Path $root 'result\receipt.json'
    while ($clock.Elapsed.TotalSeconds -lt 70) {
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $r=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            Write-Host ('LAB_RECEIPT='+($r | ConvertTo-Json -Compress))
            if ($r.protocol -ne 1 -or $r.sid_match -ne $true -or $r.session_match -ne $true -or
                $r.ordinary_token -ne $true -or $r.desktop_owner_match -ne $true -or $r.package_verified -ne $true -or
                $r.worker_exit -ne 0 -or $r.outcome -cne 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED') { throw 'Production worker or context not verified.' }
            return
        }
        if ($form) { [Windows.Forms.Application]::DoEvents() }
        Start-Sleep -Milliseconds 500
    }
    throw 'No bounded worker receipt.'
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class LabShell {
 [DllImport("user32.dll")] static extern IntPtr GetShellWindow();
 [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr w,out int p);
 [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint r,bool i,int p);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr p,uint r,out IntPtr t);
 [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr t,int c,out int e,int s,out int n);
 [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
 public static int Pid(long w) { int p; return GetWindowThreadProcessId(w==0?GetShellWindow():new IntPtr(w),out p)==0?0:p; }
 public static int Elevation(int pid) {
  IntPtr p=OpenProcess(0x1000,false,pid),t=IntPtr.Zero;
  try { int e,n; return p!=IntPtr.Zero&&OpenProcessToken(p,8,out t)&&GetTokenInformation(t,20,out e,4,out n)&&n==4?e:-1; }
  finally { if(t!=IntPtr.Zero)CloseHandle(t);if(p!=IntPtr.Zero)CloseHandle(p); }
 }
}
'@
try {
    $os=Get-CimInstance Win32_OperatingSystem
    $own=@(Owners | Where-Object Session -eq $runnerSession)
    $pidOfShell=[LabShell]::Pid(0)
    $same=@($own | Where-Object { $_.Pid -eq $pidOfShell -and $_.Sid -eq $runnerSid })
    $elevation=if ($same.Count -eq 1 -and @($own.Sid | Sort-Object -Unique).Count -eq 1) {[LabShell]::Elevation($pidOfShell)} else {-1}
    Write-Host "LAB_OS=$($os.BuildNumber); RUNNER_ADMIN=$admin; RUNNER_SESSION=$runnerSession; SHELL_ELEVATION=$elevation"
    if ($runnerSession -le 0) { $outcome='BLOCKED_RUNNER_SESSION'; throw 'No interactive runner.' }
    New-Item -ItemType Directory -Path $root | Out-Null
    LabAcl $root '' $false
    New-Item -ItemType Directory -Path (Join-Path $root 'result') | Out-Null
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $exe=Join-Path $root 'Microsoft365AuthRepair.exe'
    $z=[IO.Compression.ZipFile]::OpenRead($zip)
    try {
        if ($z.Entries.Count -ne 1 -or $z.Entries[0].FullName -cne 'Microsoft365AuthRepair.exe') { throw 'Unexpected archive.' }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($z.Entries[0],$exe)
    } finally { $z.Dispose() }
    $exeHash=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'WebView2DesktopLabWorker.ps1') -Destination $root
    if ($elevation -eq 0) {
        $stage='SAME_ACCOUNT_SHELL'
        Write-Host 'LAB_MODE=EXISTING_ORDINARY_SHELL'
        $argsForWorker=Arguments $runnerSid $runnerSession
        if ($admin) {
            $shell=New-Object -ComObject Shell.Application
            $windows=$shell.Windows(); $hwnd=0
            $desktop=$windows.FindWindowSW(0,$null,8,[ref]$hwnd,1)
            if (-not $desktop -or [LabShell]::Pid([long]$hwnd) -ne $pidOfShell) { throw 'Exact Explorer shell unavailable.' }
            $desktop.Document.Application.ShellExecute($ps51,$argsForWorker,$root,'open',0)
        } else { Start-Process -FilePath $ps51 -ArgumentList $argsForWorker -WorkingDirectory $root }
        Verify-Receipt
    } else {
        $stage='RDP_PREFLIGHT'
        if (-not $admin -or $os.ProductType -ne 3) { $outcome='BLOCKED_NO_ORDINARY_DESKTOP'; throw 'No safe server session path.' }
        $ts=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $rdp=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $port=[int]$rdp.PortNumber
        $listen=if ($port -ge 1 -and $port -le 65535) { @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue).Count -gt 0 } else {$false}
        Write-Host "LAB_RDP_LISTENING=$listen; ENABLED=$($ts.fDenyTSConnections -eq 0); NLA=$($rdp.UserAuthentication -eq 1)"
        if (-not $listen -or $ts.fDenyTSConnections -ne 0 -or $rdp.UserAuthentication -ne 1 -or (Get-Service TermService).Status -ne 'Running') {
            $outcome='BLOCKED_NO_EXISTING_SECURE_RDP'; throw 'No existing secure RDP listener.'
        }
        $stage='RDP_CLIENT'
        Add-Type -AssemblyName System.Windows.Forms,System.Drawing
        Add-Type -ReferencedAssemblies System.Windows.Forms,System.Drawing -TypeDefinition @'
using System.Windows.Forms;
public sealed class LabRdpHost : AxHost {
 public LabRdpHost():base("8B918B82-7985-4C24-89DF-C33AD2BBFBCD") {}
 public object Client() { return GetOcx(); }
}
'@
        $form=New-Object Windows.Forms.Form
        $form.Text='Disposable local RDP lab'; $form.Width=800; $form.Height=600
        $ax=New-Object LabRdpHost
        $ax.Dock=[Windows.Forms.DockStyle]::Fill
        $form.Controls.Add($ax); $form.Show(); $ax.CreateControl()
        [Windows.Forms.Application]::DoEvents()
        $client=$ax.Client(); $client.Server='127.0.0.1'; $client.Domain=$env:COMPUTERNAME
        $client.AllowCredentialSaving=$false; $client.AllowPromptingForCredentials=$false
        $adv=$client.AdvancedSettings9; $adv.RDPPort=$port; $adv.AuthenticationLevel=1; $adv.EnableCredSspSupport=$true
        $adv.ConnectToAdministerServer=$false; $adv.RedirectDrives=$false; $adv.RedirectPrinters=$false; $adv.RedirectClipboard=$false
        $stage='TEMP_ACCOUNT'
        $rng=[Security.Cryptography.RandomNumberGenerator]::Create()
        try { $bytes=New-Object byte[] 32; $rng.GetBytes($bytes); $password='Aa1!'+[Convert]::ToBase64String($bytes); [Array]::Clear($bytes,0,$bytes.Length) } finally { $rng.Dispose() }
        $secret=ConvertTo-SecureString $password -AsPlainText -Force
        $name='m365lab'+[guid]::NewGuid().ToString('N').Substring(0,10)
        $user=New-LocalUser -Name $name -Password $secret -AccountExpires (Get-Date).AddMinutes(30) -Description 'Disposable CI test account'
        $testSid=$user.SID.Value
        $users=Get-LocalGroup -SID 'S-1-5-32-545'
        $remote=Get-LocalGroup -SID 'S-1-5-32-555'
        if (-not @(Get-LocalGroupMember -Group $users | Where-Object {$_.SID.Value -eq $testSid}).Count) { Add-LocalGroupMember -Group $users -Member $user }
        Add-LocalGroupMember -Group $remote -Member $user
        if (@(Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object {$_.SID.Value -eq $testSid}).Count) { throw 'Unexpected admin membership.' }
        LabAcl $root $testSid $false; LabAcl (Join-Path $root 'result') $testSid $true
        $stage='RDP_LOGON'
        $client.UserName=$name; $adv.ClearTextPassword=$password; $password=$null
        $client.Connect()
        $clock=[Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt 90) {
            [Windows.Forms.Application]::DoEvents()
            $all=@(Owners)
            $matches=@($all | Where-Object {$_.Sid -eq $testSid -and $_.Session -ne $runnerSession})
            $sessions=@($matches.Session | Sort-Object -Unique)
            if ($sessions.Count -eq 1 -and @($all | Where-Object {$_.Session -eq $sessions[0] -and $_.Sid -ne $testSid}).Count -eq 0) { $session=[int]$sessions[0]; break }
            Start-Sleep -Seconds 2
        }
        if ($session -le 0) { $outcome='BLOCKED_RDP_LOGON_NOT_ESTABLISHED'; throw 'No separate standard desktop.' }
        Write-Host 'LAB_DISTINCT_STANDARD_DESKTOP_VERIFIED=true'
        $stage='ORDINARY_INTERACTIVE_TASK'
        $action=New-ScheduledTaskAction -Execute $ps51 -Argument (Arguments $testSid $session) -WorkingDirectory $root
        $principal=New-ScheduledTaskPrincipal -UserId ($env:COMPUTERNAME+'\'+$name) -LogonType Interactive -RunLevel Limited
        $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 85)
        Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
        $registered=$true
        Start-ScheduledTask -TaskName $task
        Verify-Receipt
    }
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -cne $exeHash) { throw 'EXE changed.' }
    $outcome='CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED'
} catch {
    if ($outcome -eq 'NOT_VERIFIED') { $outcome='LAB_INCOMPLETE' }
    Write-Host "LAB_FAILURE_STAGE=$stage; TYPE=$($_.Exception.GetType().Name)"
} finally {
    $password=$null
    if ($secret) {$secret.Dispose()}
    if ($registered) {
        try {
            if ((Get-ScheduledTask -TaskName $task).State -in @('Running','Queued')) { Stop-ScheduledTask -TaskName $task }
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        } catch { $cleanup=$false }
    }
    if ($testSid) {
        try {
            Disable-LocalUser -SID $user.SID
            $sessions=@(Owners | Where-Object {$_.Sid -eq $testSid -and $_.Session -ne $runnerSession} | Select-Object -ExpandProperty Session -Unique)
            foreach ($s in $sessions) { & "$env:WINDIR\System32\logoff.exe" $s | Out-Null; if ($LASTEXITCODE -ne 0) {$cleanup=$false} }
        } catch { $cleanup=$false }
    }
    if ($client) { try { if ($client.Connected -ne 0) {$client.Disconnect()} } catch { $cleanup=$false } }
    if ($form) { try {$form.Close();$form.Dispose()} catch {$cleanup=$false} }
    if ($testSid) {
        try {
            $clock=[Diagnostics.Stopwatch]::StartNew()
            do { $profiles=@(Get-CimInstance Win32_UserProfile -Filter "SID = '$testSid'"); if (-not @($profiles | Where-Object Loaded).Count) {break}; Start-Sleep -Seconds 2 } while ($clock.Elapsed.TotalSeconds -lt 20)
            foreach ($p in $profiles) {if ($p.Loaded) {$cleanup=$false} else {Remove-CimInstance -InputObject $p}}
            Remove-LocalUser -SID $user.SID
        } catch { $cleanup=$false }
    }
    if (Test-Path -LiteralPath $root) { try {Remove-Item -LiteralPath $root -Recurse -Force} catch {$cleanup=$false} }
    $id.Dispose()
    Write-Host "LAB_OUTCOME=$outcome; LAB_CLEANUP_VERIFIED=$cleanup"
    if ($env:GITHUB_STEP_SUMMARY) { @('## Stable 1.0.13 ordinary desktop lab',"- Outcome: $outcome","- Cleanup verified: $cleanup",'- No guard or listener policy changes; only actual worker exit 0 with verified context and cleanup is PASS.') | Out-File -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append }
}
if ($outcome -cne 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' -or -not $cleanup) {exit 1}
exit 0
