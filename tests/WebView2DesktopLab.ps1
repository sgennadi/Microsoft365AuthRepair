# Disposable GitHub-hosted Windows only. Do not alter UAC, listener, firewall,
# logon policy, existing accounts or production guards. Temporarily trust only
# the independently identified local RDP listener leaf in LocalMachine Root
# on this isolated hosted VM only; verify removal in finally.
$ErrorActionPreference='Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
    $env:GITHUB_REPOSITORY -cne 'sgennadi/Microsoft365AuthRepair' -or
    $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_EVENT_NAME -cnotin @('push','workflow_dispatch') -or
    $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64') { throw 'Isolated hosted lab required.' }
# Require the current trusted main build artifact, not an arbitrary download.
$mode=$env:M365LAB_MODE
if ([string]::IsNullOrEmpty($mode)) {$mode='baseline'}
if ($mode -cnotin @('baseline','hidpi')) {throw 'Unknown lab mode.'}
$zip=$env:M365LAB_ZIP
$expected=$env:M365LAB_EXPECTED_SHA256
if ($env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$' -or $env:M365LAB_SOURCE_SHA -cne $env:GITHUB_SHA -or
    $expected -notmatch '^[a-fA-F0-9]{64}$' -or -not $zip -or
    (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ine $expected) { throw 'Verified current-run package required.' }
Write-Host "LAB_SOURCE_COMMIT=$env:GITHUB_SHA; LAB_ZIP_SHA256=$expected"
$id=[Security.Principal.WindowsIdentity]::GetCurrent()
$runnerSid=$id.User.Value
$runnerSession=[Diagnostics.Process]::GetCurrentProcess().SessionId
$admin=([Security.Principal.WindowsPrincipal]::new($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$root=Join-Path $env:ProgramData ('M365AuthRepair-CI-Lab-'+[guid]::NewGuid().ToString('N'))
$task='M365AuthRepair-CI-Lab-'+[guid]::NewGuid().ToString('N')
$user=$null; $testSid=$null; $session=0; $registered=$false; $rdpProcess=$null; $rdpStdout=$null; $rdpStderr=$null; $name=$null
$cleanup=$true; $outcome='NOT_VERIFIED'; $stage='PREFLIGHT'; $secret=$null; $password=$null; $attemptStarted=$null; $labCert=$null; $addedTrust=$false; $serverName=$null; $listenerHash=$null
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
    '-NoLogo -NoProfile -NonInteractive -File "'+(Join-Path $root 'WebView2DesktopLabWorker.ps1')+'" -ExpectedSid "'+$Sid+'" -ExpectedSession '+$SessionId+' -ExpectedExeHash "'+$exeHash+'" -LabMode '+$mode
}
# Only expected render artifacts from the disposable user's fixture.
function Copy-VerifiedHiDpiArtifacts([bool]$Require192) {
    $source=Join-Path $root 'result\hidpi'
    $target=Join-Path $env:GITHUB_WORKSPACE 'hidpi-renders'
    if (Test-Path -LiteralPath $target) {throw 'Artifact target already exists.'}
    $names=@('simple','advanced','advanced-maximized','advanced-apps-layout','advanced-support-layout','updates','updates-maximized','dpapi-ready','dpapi-blocked')
    foreach ($path in @((Join-Path $root 'result'),$source)) {
        $item=Get-Item -LiteralPath $path
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Invalid render root.'}
    }
    New-Item -ItemType Directory -Path $target | Out-Null
    foreach ($language in @('en','ru','he')) {
        $dir=Join-Path $source $language
        $item=Get-Item -LiteralPath $dir
        if (-not $item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {throw 'Invalid language directory.'}
        $files=@(Get-ChildItem -LiteralPath $dir -Force)
        $expected=@($names | ForEach-Object {$_+'.png'})+@('geometry.txt')
        if ($files.Count -ne 10 -or @(Compare-Object -ReferenceObject $expected -DifferenceObject @($files.Name) -CaseSensitive).Count -or
            @($files | Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $_.Length -gt 32MB}).Count) {throw 'Render artifact file set mismatch.'}
        $dest=Join-Path $target $language
        New-Item -ItemType Directory -Path $dest | Out-Null
        $geometry=@(Get-Content -LiteralPath (Join-Path $dir 'geometry.txt'))
        if ($geometry.Count -ne 9 -or @($geometry | Where-Object {$_ -cnotmatch '^[a-z-]+: DPI=[0-9]{1,4}; width=[0-9]{1,4}; height=[0-9]{1,4}; work=[0-9]{1,4}x[0-9]{1,4}; RTL=(True|False); state=(Normal|Maximized|Minimized); visible=(UNVERIFIED|-?[0-9]{1,5},-?[0-9]{1,5},-?[0-9]{1,5},-?[0-9]{1,5})$'}).Count) {throw 'Invalid geometry evidence.'}
        if ($Require192 -and @($geometry | Where-Object {$_ -cnotmatch ': DPI=192;'}).Count) {throw 'Actual DPI geometry mismatch.'}
        foreach ($line in $geometry) {Write-Host ('LAB_HIDPI_'+$language.ToUpperInvariant()+' '+$line)}
        foreach ($file in $files) {Copy-Item -LiteralPath $file.FullName -Destination $dest}
    }
}
function Verify-Receipt {
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $path=Join-Path $root 'result\receipt.json'
    $disconnected=$false
    while ($clock.Elapsed.TotalSeconds -lt 260) {
        if ($mode -ceq 'baseline' -and -not $disconnected -and
            (Test-Path -LiteralPath (Join-Path $root 'result\disconnect.ready') -PathType Leaf)) {
            if ($null -eq $rdpProcess -or $rdpProcess.HasExited) {throw 'Owned RDP client unavailable.'}
            $rdpProcess.Kill()
            if (-not $rdpProcess.WaitForExit(5000)) {throw 'Owned RDP client did not exit.'}
            $disconnected=$true
            Write-Host 'LAB_OWNED_RDP_CLIENT_DISCONNECTED=true'
        }
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            $r=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
            Write-Host ('LAB_RECEIPT='+($r | ConvertTo-Json -Compress -Depth 8))
            $parentDisconnected=$false
            if ($mode -ceq 'baseline' -and $disconnected) {
                try {
                    $state=[LabShell]::OwnedState($session,$name,$env:COMPUTERNAME,$runnerSession)
                    $owned=@(Owners | Where-Object {$_.Session -eq $session})
                    $parentDisconnected=($state -eq 4 -and $owned.Count -gt 0 -and
                        @($owned | Where-Object {$_.Sid -ne $testSid}).Count -eq 0)
                    Write-Host "LAB_PARENT_WTS_STATE=$state; OWNED_DISCONNECTED_VERIFIED=$parentDisconnected"
                } catch {Write-Host 'LAB_PARENT_WTS_STATE=UNKNOWN; OWNED_DISCONNECTED_VERIFIED=False'}
            }
            if ($mode -ceq 'hidpi') {
                # Export complete, bounded synthetic diagnostics even on a
                # failing geometry gate, after verifying context and package.
                if ($r.protocol -eq 4 -and $r.sid_match -eq $true -and $r.session_match -eq $true -and
                    $r.ordinary_token -eq $true -and $r.desktop_owner_match -eq $true -and $r.package_verified -eq $true -and
                    $r.context_reverified -eq $true -and $r.hidpi.render_count -eq 27) {
                    Copy-VerifiedHiDpiArtifacts ($r.hidpi.outcome -ceq 'ACTUAL_192_DPI_FIXTURES_VERIFIED')
                }
                if ($r.protocol -ne 4 -or $r.sid_match -ne $true -or $r.session_match -ne $true -or
                    $r.ordinary_token -ne $true -or $r.desktop_owner_match -ne $true -or $r.package_verified -ne $true -or
                    $r.context_reverified -ne $true -or $r.hidpi.outcome -cne 'ACTUAL_192_DPI_FIXTURES_VERIFIED' -or
                    $r.hidpi.expected_dpi -ne 192 -or $r.hidpi.render_count -ne 27 -or
                    $r.hidpi.geometry_verified -ne $true -or $r.hidpi.en -cne 'PASS' -or
                    $r.hidpi.ru -cne 'PASS' -or $r.hidpi.he -cne 'PASS' -or
                    $r.outcome -cne 'HIDPI_192_VERIFIED') {throw 'Actual 192 DPI evidence not verified.'}
                return
            }
            if ($r.protocol -ne 5 -or $r.sid_match -ne $true -or $r.session_match -ne $true -or
                $r.ordinary_token -ne $true -or $r.desktop_owner_match -ne $true -or $r.package_verified -ne $true -or
                $r.webview2_exit -ne 0 -or $r.webview2_outcome -cne 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' -or
                $r.dpapi_exit -ne 0 -or $r.dpapi_state -cne 'Passed' -or $r.dpapi_error -cne '00000000' -or
                $r.dpapi_protocol_verified -ne $true -or $r.dpapi_stderr_empty -ne $true -or
                $r.context_reverified -ne $true -or $r.outlook.fixtures_verified -ne $true -or
                $r.outlook.fixture_cleanup_verified -ne $true -or
                $r.outlook.genuine_outlook_launched -ne $false -or $r.outlook.sign_in_verified -ne $false -or
                $r.outlook.baseline_classic -cne 'NotObserved' -or $r.outlook.baseline_modern -cne 'NotObserved' -or
                $r.outlook.fixture_a_classic -cne 'Responsive' -or $r.outlook.fixture_a_modern -cne 'NoMainWindow' -or
                $r.outlook.fixture_b_classic -cne 'NoMainWindow' -or $r.outlook.fixture_b_modern -cne 'Responsive' -or
                $r.outlook.fixture_c_classic -cne 'RepeatedTimeout' -or $r.outlook.fixture_c_modern -cne 'RepeatedTimeout' -or
                $r.outlook.final_classic -cne 'NotObserved' -or $r.outlook.final_modern -cne 'NotObserved' -or
                $r.outlook.outlook_outcome -cne 'SYNTHETIC_WINDOW_OBSERVATIONS_VERIFIED' -or
                -not $disconnected -or -not $parentDisconnected -or $r.enterprise.active -cne 'ACTIVE_RDP_VERIFIED' -or
                $r.enterprise.disconnected -cne 'DISCONNECTED_RDP_VERIFIED' -or
                $r.enterprise.fslogix_service -cne 'NOT_DETECTED' -or
                $r.enterprise.fslogix_scm -cne 'MISSING_VERIFIED' -or
                $r.enterprise.odfc_registry -cne 'SYNTHETIC_REAL_HKCU_4_PASS' -or
                $r.enterprise.registry_cleanup -ne $true -or $r.enterprise.container_verified -ne $false -or
                $r.outcome -cne 'WEBVIEW2_DPAPI_AND_OUTLOOK_FIXTURES_VERIFIED') { throw 'Production worker or context not verified.' }
            return
        }
        Start-Sleep -Milliseconds 500
    }
    throw 'No bounded worker receipt.'
}
# Read the current listener before establishing narrow, temporary lab trust.
# Never replace the listener, change global revocation, or approve warnings.
function Read-ListenerCertificateEvidence {
    try {
        $setting=@(Get-WmiObject -Namespace 'root\CIMV2\TerminalServices' -Class Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" -Authentication PacketPrivacy -ErrorAction Stop)
        if ($setting.Count -ne 1) { Write-Host 'LAB_CERT_STATE=LISTENER_UNVERIFIED'; return }
        $hash=([string]$setting[0].SSLCertificateSHA1Hash) -replace '[^a-fA-F0-9]',''
        $type=[int]$setting[0].SSLCertificateSHA1HashType
        Write-Host "LAB_CERT_BINDING_TYPE=$type"
        if ($hash -notmatch '^[a-fA-F0-9]{40}$') { Write-Host 'LAB_CERT_STATE=THUMBPRINT_UNAVAILABLE'; return }
        $certs=@()
        foreach ($storeName in @('My','Remote Desktop')) {
            $store=New-Object Security.Cryptography.X509Certificates.X509Store($storeName,'LocalMachine')
            try {
                $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
                $certs+=@($store.Certificates | Where-Object {$_.Thumbprint -ieq $hash})
            } finally {$store.Close()}
        }
        if (-not $certs.Count) { Write-Host 'LAB_CERT_STATE=CERTIFICATE_NOT_FOUND'; return }
        $cert=$certs[0]
        $chain=New-Object Security.Cryptography.X509Certificates.X509Chain
        try {
            $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
            [void]$chain.ChainPolicy.ApplicationPolicy.Add((New-Object Security.Cryptography.Oid('1.3.6.1.5.5.7.3.1')))
            $trusted=$chain.Build($cert)
            $flags=@($chain.ChainStatus | ForEach-Object {$_.Status.ToString()})
            $now=Get-Date
            $valid=$cert.NotBefore -le $now -and $cert.NotAfter -ge $now
            $dns=$cert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName,$false)
            Write-Host "LAB_CERT_CHAIN_OFFLINE_TRUSTED=$trusted; TIME_VALID=$valid; SELF_ISSUED=$($cert.Subject -ceq $cert.Issuer)"
            Write-Host ('LAB_CERT_CHAIN_FLAGS='+($flags -join ','))
            Write-Host "LAB_CERT_DNS_HINT_MATCHES_LOOPBACK=$($dns -eq '127.0.0.1'); DNS_HINT_MATCHES_LOCAL_HOST=$($dns -ieq $env:COMPUTERNAME)"
        } finally {
            $chain.Dispose()
            foreach ($item in $certs) {$item.Dispose()}
        }
    } catch {
        Write-Host "LAB_CERT_STATE=UNAVAILABLE; TYPE=$($_.Exception.GetType().Name)"
    }
}
# Only this disposable VM's existing default listener certificate may be
# trusted. No certificate from a network response is used to bootstrap trust.
function LocalListenerHash {
    $r=@(Get-WmiObject -Namespace 'root\CIMV2\TerminalServices' -Class Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'" -Authentication PacketPrivacy -ErrorAction Stop)
    if ($r.Count -ne 1 -or [int]$r[0].SSLCertificateSHA1HashType -ne 1) { throw 'Default listener identity unverified.' }
    $h=([string]$r[0].SSLCertificateSHA1Hash) -replace '[^a-fA-F0-9]',''
    if ($h -notmatch '^[a-fA-F0-9]{40}$') { throw 'Listener thumbprint unavailable.' }
    $h.ToUpperInvariant()
}
function AssertLocalName([string]$Name) {
    if ($Name -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' -or $Name -ine $env:COMPUTERNAME) { throw 'Certificate name is not this computer.' }
    $addresses=@([Net.Dns]::GetHostAddresses($Name))
    $local=@(Get-NetIPAddress -ErrorAction Stop | ForEach-Object { try {[Net.IPAddress]::Parse($_.IPAddress)} catch {} })
    if (-not $addresses.Count) { throw 'Local name not resolved.' }
    foreach ($a in $addresses) {
        if (-not [Net.IPAddress]::IsLoopback($a) -and -not @($local | Where-Object {$_.Equals($a)}).Count) { throw 'Name resolves outside lab.' }
    }
}
function InvokeLabCertutil([string]$Arguments) {
    # A certificate-store dialog must not hold the parent indefinitely.
    $si=[Diagnostics.ProcessStartInfo]::new((Join-Path $env:WINDIR 'System32\certutil.exe'))
    $si.Arguments=$Arguments; $si.UseShellExecute=$false
    $si.RedirectStandardOutput=$true; $si.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($si)
    try {
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(15000)) {
            $process.Kill(); [void]$process.WaitForExit(5000)
            Write-Host 'LAB_CERT_STORE_TIMEOUT=true'
            throw 'Certificate-store operation timed out; no prompt approved.'
        }
        if ($process.ExitCode -ne 0) { throw 'Certificate-store operation failed.' }
    } finally {$process.Dispose()}
}
function HasLabTrust {
    return [bool]@(Get-ChildItem Cert:\LocalMachine\Root -ErrorAction Stop | Where-Object {$_.Thumbprint -ieq $listenerHash}).Count
}
function PrepareLabTrust {
    if (-not $admin) { throw 'Administrative disposable runner required for isolated lab trust.' }
    $script:listenerHash=LocalListenerHash
    $store=[Security.Cryptography.X509Certificates.X509Store]::new('Remote Desktop','LocalMachine')
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly)
        $matches=@($store.Certificates | Where-Object {$_.Thumbprint -ieq $listenerHash})
        if ($matches.Count -ne 1) { throw 'Exact local listener certificate unavailable.' }
        $script:labCert=[Security.Cryptography.X509Certificates.X509Certificate2]::new($matches[0].RawData)
    } finally {$store.Close()}
    if ($labCert.HasPrivateKey -or $labCert.Thumbprint -ine $listenerHash -or $labCert.Subject -cne $labCert.Issuer -or
        $labCert.NotBefore -gt (Get-Date) -or $labCert.NotAfter -lt (Get-Date)) { throw 'Unexpected local listener certificate.' }
    $script:serverName=$labCert.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::DnsName,$false)
    AssertLocalName $serverName
    $bc=@($labCert.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.19'})
    if ($bc.Count -gt 1 -or ($bc.Count -eq 1 -and ([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]$bc[0]).CertificateAuthority)) { throw 'CA certificate refused.' }
    $eku=@($labCert.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.37'})
    if ($eku.Count -ne 1) { throw 'Listener leaf EKU unavailable.' }
    $purposes=@(([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$eku[0]).EnhancedKeyUsages | ForEach-Object {$_.Value})
    if (-not $purposes.Count -or @($purposes | Where-Object {$_ -notin @('1.3.6.1.5.5.7.3.1','1.3.6.1.4.1.311.54.1.2')}).Count) { throw 'Unexpected certificate purpose.' }
    $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
        $trusted=$chain.Build($labCert)
        $flags=@($chain.ChainStatus | ForEach-Object {$_.Status.ToString()})
        if (-not $trusted -and ($flags.Count -ne 1 -or $flags[0] -cne 'UntrustedRoot')) { throw 'Other chain errors; trust refused.' }
    } finally {$chain.Dispose()}
    if (-not (HasLabTrust)) {
        $certPath=Join-Path $root 'listener-public.cer'
        [IO.File]::WriteAllBytes($certPath,$labCert.RawData)
        # Use the administrator-managed machine store on the disposable VM.
        # This is explicit trust provisioning of the locally verified leaf,
        # not disabling verification or accepting an unknown remote peer.
        # No force flags or prompt approval. Existing roots are untouched.
        $script:addedTrust=$true
        $script:stage='RDP_CERT_MACHINE_STORE_ADD'
        Write-Host 'LAB_CERT_MACHINE_STORE_ADD_BEGIN=true'
        InvokeLabCertutil ('-addstore Root "'+$certPath+'"')
        Write-Host 'LAB_CERT_TRUST_ADDED=true'
    } else { Write-Host 'LAB_CERT_TRUST_ALREADY_PRESENT=true' }
    $script:stage='RDP_CERT_CHAIN_RECHECK'
    if (-not (HasLabTrust) -or (LocalListenerHash) -cne $listenerHash) { throw 'Exact trust or listener binding changed.' }
    $chain=[Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chain.ChainPolicy.RevocationMode=[Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
        if (-not $chain.Build($labCert)) { throw 'Local listener chain remains invalid.' }
        Write-Host 'LAB_CERT_CHAIN_VALID_AFTER_TRUST=true'
    } finally {$chain.Dispose()}
}
function RemoveLabTrust {
    if ($addedTrust -and $listenerHash) {
        if (HasLabTrust) { InvokeLabCertutil ('-delstore Root '+$listenerHash) }
        if (HasLabTrust) { throw 'Temporary certificate remains in machine trust.' }
        Write-Host 'LAB_CERT_TRUST_REMOVED=true'
    }
}
# Match the newly generated account and the test interval before emitting
# numeric status codes. No event messages, user names, host names or SIDs.
function Read-ScopedLogonEvidence {
    if (-not $name -or -not $attemptStarted) {return}
    $channels=@(
        @{Log='Security';Ids=@(4624,4625);Kind='SECURITY'},
        @{Log='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational';Ids=@(1149);Kind='RDP_AUTH'},
        @{Log='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational';Ids=@(21,22,23,24,25);Kind='RDP_SESSION'}
    )
    foreach ($channel in $channels) {
        $count=0
        try {
            $events=@(Get-WinEvent -FilterHashtable @{LogName=$channel.Log;Id=$channel.Ids;StartTime=$attemptStarted} -MaxEvents 120 -ErrorAction Stop)
            foreach ($ev in $events) {
                $xml=[xml]$ev.ToXml()
                $match=$false
                $data=@{}
                foreach ($node in $xml.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) {
                    $data[$node.GetAttribute('Name')]=$node.InnerText
                }
                if ($channel.Kind -eq 'SECURITY') {
                    $match=$data['TargetUserName'] -ieq $name -and
                        ($data['TargetDomainName'] -ieq $env:COMPUTERNAME -or $data['TargetUserSid'] -eq $testSid)
                } else {
                    foreach ($node in $xml.SelectNodes("//*[local-name()='UserData']//*[local-name()='User' or local-name()='Param1']")) {
                        if ($node.InnerText -ieq ($env:COMPUTERNAME+'\'+$name) -or $node.InnerText -ieq $name) {$match=$true}
                    }
                }
                if (-not $match) {continue}
                $count++
                $status=[string]$data['Status']; $sub=[string]$data['SubStatus']; $logon=[string]$data['LogonType']
                if ($status -notmatch '^0x[0-9a-fA-F]{1,8}$') {$status='NA'}
                if ($sub -notmatch '^0x[0-9a-fA-F]{1,8}$') {$sub='NA'}
                if ($logon -notmatch '^[0-9]{1,2}$') {$logon='NA'}
                Write-Host "LAB_LOGON_EVENT=$($channel.Kind):$($ev.Id); LOGON_TYPE=$logon; STATUS=$status; SUBSTATUS=$sub"
            }
            Write-Host "LAB_LOGON_SAMPLE=$($channel.Kind); MATCHED=$count; SCANNED=$($events.Count); CAP_REACHED=$($events.Count -ge 120)"
        } catch {
            if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {
                Write-Host "LAB_LOGON_SAMPLE=$($channel.Kind); MATCHED=0; SCANNED=0; CAP_REACHED=False"
            } else { Write-Host "LAB_LOGON_SAMPLE=$($channel.Kind); STATE=UNAVAILABLE" }
        }
    }
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Collections.Generic;
public static class LabShell {
 [StructLayout(LayoutKind.Sequential)] struct WtsSession { public int Id; public IntPtr Station; public int State; }
 [DllImport("wtsapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool WTSEnumerateSessions(IntPtr server,int reserved,int version,out IntPtr sessions,out int count);
 [DllImport("wtsapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
 static extern bool WTSQuerySessionInformation(IntPtr server,int session,int field,out IntPtr buffer,out int bytes);
 [DllImport("wtsapi32.dll")] static extern void WTSFreeMemory(IntPtr p);
 [DllImport("wtsapi32.dll",SetLastError=true)] static extern bool WTSLogoffSession(IntPtr server,int session,bool wait);
 static string Query(int id,int field) {
  IntPtr buffer=IntPtr.Zero;int size;
  try {
   if(!WTSQuerySessionInformation(IntPtr.Zero,id,field,out buffer,out size)) throw new System.ComponentModel.Win32Exception();
   return buffer==IntPtr.Zero?"":(Marshal.PtrToStringUni(buffer)??"");
  } finally { if(buffer!=IntPtr.Zero)WTSFreeMemory(buffer); }
 }
 public static int[] OwnedSessions(string name,string domain,int runner) {
  if(String.IsNullOrEmpty(name)||String.IsNullOrEmpty(domain))throw new ArgumentException();
  IntPtr p=IntPtr.Zero; int n;
  try {
   if(!WTSEnumerateSessions(IntPtr.Zero,0,1,out p,out n))throw new System.ComponentModel.Win32Exception();
   List<int> result=new List<int>();int size=Marshal.SizeOf(typeof(WtsSession));
   for(int i=0;i<n;i++) {
    WtsSession s=(WtsSession)Marshal.PtrToStructure(IntPtr.Add(p,i*size),typeof(WtsSession));
    if(s.Id<=0||s.Id==runner||s.Id==65536||s.State==6||s.State==9)continue;
    string user=Query(s.Id,5);
    if(String.Equals(user,name,StringComparison.OrdinalIgnoreCase)&&String.Equals(Query(s.Id,7),domain,StringComparison.OrdinalIgnoreCase))result.Add(s.Id);
   }
   return result.ToArray();
  } finally { if(p!=IntPtr.Zero)WTSFreeMemory(p); }
 }
 public static int OwnedState(int session,string name,string domain,int runner) {
  if(session<=0||session==runner||Array.IndexOf(OwnedSessions(name,domain,runner),session)<0)return -1;
  IntPtr p=IntPtr.Zero; int n;
  try {
   if(!WTSQuerySessionInformation(IntPtr.Zero,session,8,out p,out n)||p==IntPtr.Zero||n!=4)return -1;
   int state=Marshal.ReadInt32(p);
   return Array.IndexOf(OwnedSessions(name,domain,runner),session)>=0?state:-1;
  } finally {if(p!=IntPtr.Zero)WTSFreeMemory(p);}
 }
 public static bool EndOwnedSession(int session,string name,string domain,int runner) {
  if(session<=0||session==runner||Array.IndexOf(OwnedSessions(name,domain,runner),session)<0)return false;
  return WTSLogoffSession(IntPtr.Zero,session,false);
 }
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
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'OutlookDesktopLab.ps1') -Destination $root
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'EnterpriseDesktopLab.ps1') -Destination $root
    if ($mode -ceq 'hidpi') {
        Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'UiHighDpiDesktopLab.ps1') -Destination $root
    } else {
    $stage='SYNTHETIC_OUTLOOK_FIXTURE_BUILD'
    # Compile test-only Win32 windows inside the ACL-protected scratch root.
    # No changes to real Office files, package registration or application ZIP.
    $fixtureDir=Join-Path $root 'fixtures'
    New-Item -ItemType Directory -Path $fixtureDir | Out-Null
    $compiler=Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {throw 'Local Framework C# compiler unavailable.'}
    $classicFixture=Join-Path $fixtureDir 'OUTLOOK.exe'
    $modernFixture=Join-Path $fixtureDir 'olk.exe'
    $fixtureSource=Join-Path $PSScriptRoot 'OutlookDesktopFixture.cs'
    & $compiler '/nologo' '/target:winexe' '/platform:x64' '/reference:System.Windows.Forms.dll' '/reference:System.Drawing.dll' ("/out:$classicFixture") $fixtureSource
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $classicFixture -PathType Leaf)) {throw 'Synthetic Outlook fixture compile failed.'}
    Copy-Item -LiteralPath $classicFixture -Destination $modernFixture
    if ((Get-FileHash -LiteralPath $classicFixture -Algorithm SHA256).Hash -cne (Get-FileHash -LiteralPath $modernFixture -Algorithm SHA256).Hash) {throw 'Fixture copy mismatch.'}
    Write-Host 'LAB_OUTLOOK_SYNTHETIC_FIXTURES_BUILT=true'
    }
    # Active DPAPI must use an isolated fresh standard account, never the runner profile.
    if ($admin -and $os.ProductType -eq 3) {
        $stage='RDP_PREFLIGHT'
        $ts=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
        $rdp=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
        $port=[int]$rdp.PortNumber
        $listen=if ($port -ge 1 -and $port -le 65535) { @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue).Count -gt 0 } else {$false}
        Write-Host "LAB_RDP_LISTENING=$listen; ENABLED=$($ts.fDenyTSConnections -eq 0); NLA=$($rdp.UserAuthentication -eq 1)"
        if (-not $listen -or $ts.fDenyTSConnections -ne 0 -or $rdp.UserAuthentication -ne 1 -or (Get-Service TermService).Status -ne 'Running') {
            $outcome='BLOCKED_NO_EXISTING_SECURE_RDP'; throw 'No existing secure RDP listener.'
        }
        Read-ListenerCertificateEvidence
        $stage='RDP_LOCAL_CERT_TRUST'
        PrepareLabTrust
        $stage='RDP_TYPELIB_IMPORT'
        $sdk=Join-Path (Get-Item Env:'ProgramFiles(x86)').Value 'Microsoft SDKs\Windows\v10.0A\bin'
        $importer=@(Get-ChildItem -LiteralPath $sdk -Filter TlbImp.exe -File -Recurse -ErrorAction Stop |
            Sort-Object @{Expression={if ($_.Directory.Name -eq 'x64') {0} else {1}}},@{Expression={$_.FullName};Descending=$true} |
            Select-Object -First 1)
        if ($importer.Count -ne 1) { throw 'Local SDK type library importer unavailable.' }
        $interopPath=Join-Path $root 'LabRdpInterop.dll'
        & $importer[0].FullName (Join-Path $env:WINDIR 'System32\mstscax.dll') "/out:$interopPath" '/namespace:LabRdpInterop' '/machine:x64' '/nologo' '/silent'
        if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $interopPath -PathType Leaf)) { throw 'RDP type library import failed.' }
        Write-Host 'LAB_RDP_TYPELIB_IMPORTED=true'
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
        $stage='RDP_CHILD_START'
        $helper=Join-Path $PSScriptRoot 'WebView2DesktopLabRdp.ps1'
        $psi=[Diagnostics.ProcessStartInfo]::new($ps51)
        $psi.Arguments='-NoProfile -NonInteractive -STA -File "'+$helper+'" -InteropPath "'+$interopPath+'"'
        $psi.UseShellExecute=$false
        $psi.RedirectStandardInput=$true
        $psi.RedirectStandardOutput=$true
        $psi.RedirectStandardError=$true
        $attemptStarted=Get-Date
        $rdpProcess=[Diagnostics.Process]::Start($psi)
        if ($null -eq $rdpProcess) { throw 'RDP helper could not start.' }
        $rdpStdout=$rdpProcess.StandardOutput.ReadToEndAsync()
        $rdpStderr=$rdpProcess.StandardError.ReadToEndAsync()
        AssertLocalName $serverName
        if ((LocalListenerHash) -cne $listenerHash) {throw 'Listener changed before connection.'}
        $request=@{name=$name;password=$password;port=$port;server=$serverName;mode=$mode} | ConvertTo-Json -Compress
        try { $rdpProcess.StandardInput.WriteLine($request); $rdpProcess.StandardInput.Close() }
        finally { $request=$null; $password=$null }
        $stage='RDP_LOGON_WAIT'
        Write-Host 'LAB_RDP_CHILD_STARTED=true'
        $clock=[Diagnostics.Stopwatch]::StartNew()
        while ($clock.Elapsed.TotalSeconds -lt 90) {
            if ($rdpProcess.HasExited) { $outcome='RDP_HELPER_EXITED_BEFORE_LOGON'; throw 'RDP helper ended without a verified desktop.' }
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
        $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Seconds 285)
        Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Settings $settings | Out-Null
        $registered=$true
        Start-ScheduledTask -TaskName $task
        Verify-Receipt
    } else { $outcome='BLOCKED_NO_ORDINARY_DESKTOP'; throw 'No safe isolated server session path.' }
    if ((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -cne $exeHash) { throw 'EXE changed.' }
    $outcome=if ($mode -ceq 'hidpi') {'HIDPI_192_VERIFIED'} else {'WEBVIEW2_DPAPI_AND_OUTLOOK_FIXTURES_VERIFIED'}
} catch {
    if ($outcome -eq 'NOT_VERIFIED') { $outcome='LAB_INCOMPLETE' }
    $e=$_.Exception
    $types=@()
    while ($null -ne $e -and $types.Count -lt 6) {
        $types+=($e.GetType().Name+':0x'+$e.HResult.ToString('X8'))
        $e=$e.InnerException
    }
    Write-Host "LAB_FAILURE_STAGE=$stage; EXCEPTIONS=$($types -join ',')"
} finally {
    $password=$null
    if ($secret) {$secret.Dispose()}
    # Stop the owned client before disabling/logging off the temporary account.
    # No waiting on a hung COM call, and no termination of shared RDP processes.
    if ($rdpProcess) {
        try {
            if (-not $rdpProcess.HasExited) {
                $rdpProcess.Kill()
                if (-not $rdpProcess.WaitForExit(5000)) { $cleanup=$false }
            }
            if ($rdpStdout -and $rdpStdout.Wait(3000)) {
                # Forward only known categorical records. Never print raw COM
                # exception text, request fields or redirected stderr.
                foreach ($line in ($rdpStdout.Result -split '\r?\n')) {
                    if ($line -cmatch '^LAB_RDP_(PROPERTY_SET=[A-Za-z0-9]+|CONNECT_BEGIN=true|CONNECT_RETURNED=true|CONNECTION_STATE=[0-9]+|EVENT_SUBSCRIBED=[A-Za-z0-9]+|EVENT_UNAVAILABLE=[A-Za-z0-9]+:[A-Za-z0-9]+|EVENT_SOURCE_UNAVAILABLE=true|EVENT=[A-Z_]+(:-?[0-9]+)?|AUTH_WARNING_NOT_APPROVED=true)$' -or
                        $line -cmatch '^LAB_FAILURE_STAGE=[A-Za-z0-9_]+; EXCEPTIONS=[A-Za-z0-9_:,]+$') { Write-Host $line }
                }
            }
            if ($rdpStderr -and $rdpStderr.Wait(3000)) { Write-Host "LAB_RDP_STDERR_PRESENT=$([bool]$rdpStderr.Result.Length)" }
        } catch { $cleanup=$false }
        finally { $rdpProcess.Dispose() }
    }
    try { RemoveLabTrust } catch {$cleanup=$false; Write-Host 'LAB_CERT_TRUST_CLEANUP_FAILED=true'}
    if ($labCert) {$labCert.Dispose()}
    Read-ScopedLogonEvidence
    if ($registered) {
        try {
            if ((Get-ScheduledTask -TaskName $task).State -in @('Running','Queued')) { Stop-ScheduledTask -TaskName $task }
            Unregister-ScheduledTask -TaskName $task -Confirm:$false
        } catch { $cleanup=$false }
    }
    if ($testSid) {
        try {
            Disable-LocalUser -SID $user.SID
            # Include a partially initialized logon even if Explorer never
            # appeared. Identify only the exact new account in WTS.
            $sessions=@([LabShell]::OwnedSessions($name,$env:COMPUTERNAME,$runnerSession))
            foreach ($s in $sessions) { if (-not [LabShell]::EndOwnedSession($s,$name,$env:COMPUTERNAME,$runnerSession)) {$cleanup=$false} }
        } catch { $cleanup=$false }
    }
    if ($testSid) {
        try {
            $clock=[Diagnostics.Stopwatch]::StartNew()
            do { $profiles=@(Get-CimInstance Win32_UserProfile -Filter "SID = '$testSid'"); if (-not @($profiles | Where-Object Loaded).Count) {break}; Start-Sleep -Seconds 2 } while ($clock.Elapsed.TotalSeconds -lt 20)
            foreach ($p in $profiles) {if ($p.Loaded) {$cleanup=$false} else {Remove-CimInstance -InputObject $p}}
            if (@([LabShell]::OwnedSessions($name,$env:COMPUTERNAME,$runnerSession)).Count -ne 0) {$cleanup=$false}
            Remove-LocalUser -SID $user.SID
            if (Get-LocalUser -SID $user.SID -ErrorAction SilentlyContinue) {$cleanup=$false}
            if (@(Get-CimInstance Win32_UserProfile -Filter "SID = '$testSid'").Count -ne 0) {$cleanup=$false}
        } catch { $cleanup=$false }
    }
    if (Test-Path -LiteralPath $root) { try {Remove-Item -LiteralPath $root -Recurse -Force} catch {$cleanup=$false} }
    $id.Dispose()
    Write-Host "LAB_OUTCOME=$outcome; LAB_CLEANUP_VERIFIED=$cleanup"
    if ($env:GITHUB_STEP_SUMMARY) { @('## Current-build ordinary desktop lab',"- Mode: $mode","- Outcome: $outcome","- Cleanup verified: $cleanup",'- Strict RDP authentication; exact temporary machine listener trust on disposable VM must be removed. No UAC, listener policy, or production guard changes. Baseline requires WebView2, DPAPI and Outlook fixture evidence. HiDPI requires 27 actual 192 DPI fixture renders and geometry evidence. Both require verified cleanup. The Outlook fixtures are not Microsoft Outlook and do not verify installation, sign-in or mailbox access.') | Out-File -LiteralPath $env:GITHUB_STEP_SUMMARY -Encoding utf8 -Append }
}
if (-not $cleanup) {exit 1}
if ($mode -ceq 'hidpi') {
    if ($outcome -cne 'HIDPI_192_VERIFIED') {exit 1}
    if ($env:GITHUB_OUTPUT) {'hidpi_evidence=ACTUAL_192_DPI_FIXTURES_VERIFIED' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append}
    exit 0
}
if ($outcome -cne 'WEBVIEW2_DPAPI_AND_OUTLOOK_FIXTURES_VERIFIED') {exit 1}
if ($env:GITHUB_OUTPUT) {
    'release_evidence=CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append
    'dpapi_evidence=DPAPI_CURRENT_USER_PASSED' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append
    'outlook_evidence=SYNTHETIC_WINDOW_OBSERVATIONS_VERIFIED' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append
    'enterprise_evidence=ACTIVE_DISCONNECTED_RDP_AND_SYNTHETIC_HKCU_VERIFIED' | Out-File -LiteralPath $env:GITHUB_OUTPUT -Encoding utf8 -Append
}
exit 0
