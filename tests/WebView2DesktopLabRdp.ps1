# Bounded by the independent disposable-VM controller. No account creation,
# policy or certificate trust changes here. The one-use secret arrives on a
# private redirected stdin pipe; it is never a command argument or file.
param([Parameter(Mandatory=$true)][string]$InteropPath)
$ErrorActionPreference='Stop'
$stage='PREFLIGHT'; $form=$null; $client=$null; $inputJson=$null; $request=$null
try {
    if ($env:GITHUB_ACTIONS -cne 'true' -or $env:RUNNER_ENVIRONMENT -cne 'github-hosted' -or
        $env:GITHUB_REPOSITORY -cne 'sgennadi/Microsoft365AuthRepair' -or
        $env:GITHUB_REF -cne 'refs/heads/main' -or $env:GITHUB_EVENT_NAME -cnotin @('push','workflow_dispatch') -or
        $env:RUNNER_OS -cne 'Windows' -or $env:RUNNER_ARCH -cne 'X64') { throw 'Isolated hosted lab required.' }
    $inputJson=[Console]::ReadLine()
    if (-not $inputJson -or $inputJson.Length -gt 1024) { throw 'Invalid private request.' }
    $request=$inputJson | ConvertFrom-Json
    $inputJson=$null
    if ($request.name -cnotmatch '^m365lab[a-f0-9]{10}$' -or $request.password.Length -ne 48 -or
        $request.mode -cnotin @('baseline','hidpi') -or $request.port -lt 1 -or $request.port -gt 65535 -or $request.server -ine $env:COMPUTERNAME -or
        $request.server -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$') { throw 'Invalid disposable account request.' }
    $local=@(Get-NetIPAddress -ErrorAction Stop | ForEach-Object {try {[Net.IPAddress]::Parse($_.IPAddress)} catch {}})
    $addresses=@([Net.Dns]::GetHostAddresses([string]$request.server))
    if (-not $addresses.Count) {throw 'Local name not resolved.'}
    foreach ($a in $addresses) {if (-not [Net.IPAddress]::IsLoopback($a) -and -not @($local | Where-Object {$_.Equals($a)}).Count) {throw 'Name resolves outside lab.'}}
    $port=[int]$request.port
    $interop=[Reflection.Assembly]::Load([IO.File]::ReadAllBytes($InteropPath))
# Use the locally installed Microsoft COM type library for vtable-only members.
function InteropProperty([string]$Interface,[string]$Name) {
    $type=$interop.GetType('LabRdpInterop.'+$Interface,$true)
    foreach ($candidate in @($type)+@($type.GetInterfaces())) {
        $property=$candidate.GetProperty($Name)
        if ($null -ne $property) { return $property }
    }
    throw "Required COM property unavailable: $Interface.$Name"
}
function Read-Rdp([object]$Target,[string]$Interface,[string]$Name) {
    $script:stage='RDP_GET_'+$Name
    $p=InteropProperty $Interface $Name
    return ,($p.GetValue($Target,$null))
}
function Set-Rdp([object]$Target,[string]$Interface,[string]$Name,[object]$Value) {
    $script:stage='RDP_SET_'+$Name
    $p=InteropProperty $Interface $Name
    if (-not $p.CanWrite) { throw 'Required COM setter unavailable.' }
    $converted=[Convert]::ChangeType($Value,$p.PropertyType,[Globalization.CultureInfo]::InvariantCulture)
    $p.SetValue($Target,$converted,$null)
    Write-Host "LAB_RDP_PROPERTY_SET=$Name"
}
function Invoke-Rdp([object]$Target,[string]$Name) {
    $script:stage='RDP_CALL_'+$Name
    $type=$interop.GetType('LabRdpInterop.IMsTscAx',$true)
    [void]$type.GetMethod($Name).Invoke($Target,[object[]]@())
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
        ([ComponentModel.ISupportInitialize]$ax).BeginInit()
        $form.Controls.Add($ax)
        ([ComponentModel.ISupportInitialize]$ax).EndInit()
        $form.Show(); $ax.CreateControl()
        [Windows.Forms.Application]::DoEvents()
        $client=$ax.Client()
        # Numeric/categorical COM events only; never respond to, dismiss, or
        # override an authentication or certificate warning.
        Add-Type -TypeDefinition @'
using System;
using System.Reflection;
using System.Runtime.InteropServices;
public static class LabRdpEvents {
    private static bool warningDisplayed;
    public static bool WarningDisplayed { get { return warningDisplayed; } }
    private static void Attach(object rcw, Type source, string name, Delegate handler) {
        try {
            MethodInfo method=source.GetMethod(name);
            if(method==null) throw new MissingMethodException();
            DispIdAttribute id=(DispIdAttribute)Attribute.GetCustomAttribute(method,typeof(DispIdAttribute));
            if(id==null) throw new InvalidOperationException();
            ComEventsHelper.Combine(rcw,source.GUID,id.Value,handler);
            Console.WriteLine("LAB_RDP_EVENT_SUBSCRIBED="+name);
        } catch(Exception ex) {
            Console.WriteLine("LAB_RDP_EVENT_UNAVAILABLE="+name+":"+ex.GetType().Name);
        }
    }
    public static void Subscribe(object rcw, Assembly assembly) {
        Type source=null;
        Guid expected=new Guid("336d5562-efa8-482e-8cb3-c5c0fc7a7db6");
        foreach(Type type in assembly.GetTypes()) {
            if(type.IsInterface && type.GUID==expected) { source=type; break; }
        }
        if(source==null) { Console.WriteLine("LAB_RDP_EVENT_SOURCE_UNAVAILABLE=true"); return; }
        Attach(rcw,source,"OnConnecting",(Action)(()=>Console.WriteLine("LAB_RDP_EVENT=CONNECTING")));
        Attach(rcw,source,"OnConnected",(Action)(()=>Console.WriteLine("LAB_RDP_EVENT=CONNECTED")));
        Attach(rcw,source,"OnLoginComplete",(Action)(()=>Console.WriteLine("LAB_RDP_EVENT=LOGIN_COMPLETE")));
        Attach(rcw,source,"OnDisconnected",(Action<int>)(code=>Console.WriteLine("LAB_RDP_EVENT=DISCONNECTED:"+code)));
        Attach(rcw,source,"OnFatalError",(Action<int>)(code=>Console.WriteLine("LAB_RDP_EVENT=FATAL:"+code)));
        Attach(rcw,source,"OnLogonError",(Action<int>)(code=>Console.WriteLine("LAB_RDP_EVENT=LOGON_ERROR:"+code)));
        Attach(rcw,source,"OnWarning",(Action<int>)(code=>Console.WriteLine("LAB_RDP_EVENT=WARNING:"+code)));
        Attach(rcw,source,"OnAuthenticationWarningDisplayed",(Action)(()=>{warningDisplayed=true;Console.WriteLine("LAB_RDP_EVENT=AUTH_WARNING_DISPLAYED");}));
        Attach(rcw,source,"OnAuthenticationWarningDismissed",(Action)(()=>Console.WriteLine("LAB_RDP_EVENT=AUTH_WARNING_DISMISSED")));
    }
}
'@
        [LabRdpEvents]::Subscribe($client,$interop)
        Set-Rdp $client 'IMsTscAx' 'Server' $request.server
        Set-Rdp $client 'IMsTscAx' 'Domain' $env:COMPUTERNAME
        if ($request.mode -ceq 'hidpi') {
            Set-Rdp $client 'IMsTscAx' 'DesktopWidth' 3840
            Set-Rdp $client 'IMsTscAx' 'DesktopHeight' 2160
            $stage='RDP_HIDPI_PROPERTIES'
            # The indexed COM VARIANT property is different from ordinary
            # properties. Use the imported interface, not late-bound IDispatch.
            $property=InteropProperty 'IMsRdpExtendedSettings' 'Property'
            if (-not $property.CanWrite -or -not $property.CanRead) {throw 'Scale property unavailable.'}
            foreach ($scale in @(@{name='DesktopScaleFactor';value=[uint32]200},@{name='DeviceScaleFactor';value=[uint32]180})) {
                $index=[object[]]@([string]$scale.name)
                $property.SetValue($client,[object]$scale.value,$index)
                if ([uint32]$property.GetValue($client,$index) -ne $scale.value) {throw 'Scale property mismatch.'}
                Write-Host ('LAB_RDP_PROPERTY_SET='+$scale.name)
            }
        }
        Set-Rdp $client 'IMsRdpClientNonScriptable4' 'AllowCredentialSaving' $false
        Set-Rdp $client 'IMsRdpClientNonScriptable5' 'AllowPromptingForCredentials' $false
        $adv=Read-Rdp $client 'IMsRdpClient8' 'AdvancedSettings9'
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings' 'RDPPort' $port
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings4' 'AuthenticationLevel' ([uint32]1)
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings6' 'EnableCredSspSupport' $true
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings6' 'ConnectToAdministerServer' $false
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings' 'RedirectDrives' $false
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings' 'RedirectPrinters' $false
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings' 'RedirectPorts' $false
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings' 'RedirectSmartCards' $false
        Set-Rdp $adv 'IMsRdpClientAdvancedSettings5' 'RedirectClipboard' $false
        $auth=Read-Rdp $adv 'IMsRdpClientAdvancedSettings4' 'AuthenticationLevel'
        $nla=Read-Rdp $adv 'IMsRdpClientAdvancedSettings6' 'EnableCredSspSupport'
        if ($auth -ne 1 -or $nla -ne $true) { throw 'Strict server authentication or CredSSP not verified.' }
        $stage='RDP_LOGON'
        Set-Rdp $client 'IMsTscAx' 'UserName' $request.name
        Set-Rdp $client 'IMsTscNonScriptable' 'ClearTextPassword' $request.password
        $request.password=$null
        $request=$null
        Write-Host 'LAB_RDP_CONNECT_BEGIN=true'
        Invoke-Rdp $client 'Connect'
        Write-Host 'LAB_RDP_CONNECT_RETURNED=true'
        # The parent supervises the actual session and terminates only this
        # owned helper after success or timeout. Never wait on Connect there.
        $clock=[Diagnostics.Stopwatch]::StartNew()
        $previous=-1
        while ($clock.Elapsed.TotalSeconds -lt 420) {
            [Windows.Forms.Application]::DoEvents()
            if ([LabRdpEvents]::WarningDisplayed) {
                Write-Host 'LAB_RDP_AUTH_WARNING_NOT_APPROVED=true'
                break
            }
            $state=[int](Read-Rdp $client 'IMsTscAx' 'Connected')
            if ($state -ne $previous) { Write-Host "LAB_RDP_CONNECTION_STATE=$state"; $previous=$state }
            Start-Sleep -Milliseconds 250
        }
} catch {
    $e=$_.Exception
    $types=@()
    while ($null -ne $e -and $types.Count -lt 6) {
        $types+=($e.GetType().Name+':0x'+$e.HResult.ToString('X8'))
        $e=$e.InnerException
    }
    Write-Host "LAB_FAILURE_STAGE=$stage; EXCEPTIONS=$($types -join ',')"
    exit 1
} finally {
    $inputJson=$null
    if ($request) { $request.password=$null }
    if ($client) { try { if ((Read-Rdp $client 'IMsTscAx' 'Connected') -ne 0) { Invoke-Rdp $client 'Disconnect' } } catch {} }
    if ($form) { try {$form.Close();$form.Dispose()} catch {} }
}
exit 0
