#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$WorkerPath)
$ErrorActionPreference='Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $WorkerPath).Path,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw 'Worker syntax invalid.' }
# Load only the two exact candidate functions, never the repair worker.
foreach ($name in @('Resolve-TaskAccountSid','Test-OwnPowerShellTaskDefinition')) {
    $found=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if ($found.Count -ne 1) { throw 'Missing exact candidate function.' }
    . ([scriptblock]::Create($found[0].Extent.Text))
}
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $sid=$identity.User.Value
    $account=$identity.Name
    if ($sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') { throw 'Local/domain user fixture required.' }
    if ($account -ceq $sid -or (Resolve-TaskAccountSid $account) -cne $sid) { throw 'Actual account-name resolution unavailable.' }
    $run='abcdef0123456789abcdef0123456789'
    $task='WAM_'+$sid.Replace('-','_')+'_'+$run.Substring(0,8)
    $exe=Join-Path ([Environment]::GetFolderPath('Windows')) 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script=Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'Microsoft365AuthRepair\WamReregisterWorker.ps1'
    $prefix='-NoLogo -NoProfile -NonInteractive -File "'+$script+'" -RunId '+$run+' -ExpectedSid '+$sid+' -TaskName '+$task
    $good=@{Name=$task; Principal=$account; LogonType=3; RunLevel=0; ActionCount=1; ActionType=0; Path=$exe; Arguments=$prefix+' -Action reregister'; ExpectedTaskName=$task; ExpectedUserSid=$sid; ExpectedRunId=$run; ExpectedAction='reregister'}
    $cases=@(
        @{Label='actual Windows account name'; Expected=$true; Change=@{}}
        @{Label='canonical SID'; Expected=$true; Change=@{Principal=$sid}}
        @{Label='legacy registration'; Expected=$true; Change=@{Arguments=$prefix}}
        @{Label='deep exact'; Expected=$true; Change=@{Arguments=$prefix+' -Action reinstall'; ExpectedAction='reinstall'}}
        @{Label='legacy not deep'; Expected=$false; Change=@{Arguments=$prefix; ExpectedAction='reinstall'}}
        @{Label='different SID'; Expected=$false; Change=@{Principal='S-1-0-0'}}
        @{Label='malformed SID'; Expected=$false; Change=@{Principal='S-not-a-sid'}}
        @{Label='empty principal'; Expected=$false; Change=@{Principal=''}}
        @{Label='elevated runlevel'; Expected=$false; Change=@{RunLevel=1}}
        @{Label='noninteractive'; Expected=$false; Change=@{LogonType=1}}
        @{Label='multiple actions'; Expected=$false; Change=@{ActionCount=2}}
        @{Label='wrong action type'; Expected=$false; Change=@{ActionType=5}}
        @{Label='foreign executable'; Expected=$false; Change=@{Path='C:\Windows\System32\cmd.exe'}}
        @{Label='wrong command'; Expected=$false; Change=@{Arguments=$prefix+' -Action reinstall'}}
        @{Label='extra command text'; Expected=$false; Change=@{Arguments=$good.Arguments+' '}}
        @{Label='wrong name'; Expected=$false; Change=@{Name=$task+'x'}}
        @{Label='wrong run id'; Expected=$false; Change=@{ExpectedRunId='0123456789abcdef0123456789abcdef'}}
        @{Label='unsupported mode'; Expected=$false; Change=@{ExpectedAction='full'}}
    )
    $passed=0
    foreach ($case in $cases) {
        $argsForTest=$good.Clone()
        foreach ($key in $case.Change.Keys) { $argsForTest[$key]=$case.Change[$key] }
        $actual=Test-OwnPowerShellTaskDefinition @argsForTest
        if ($actual -isnot [bool] -or $actual -ne $case.Expected) { throw ('Ownership fixture failed: '+$case.Label) }
        $passed++
        Write-Host ('PASS '+$case.Label)
    }
    if ($passed -ne 18) { throw 'Incomplete fixture execution.' }
    Write-Host ('PS_TASK_OWNERSHIP_FIXTURES='+$passed+'/18')
} finally { $identity.Dispose() }
