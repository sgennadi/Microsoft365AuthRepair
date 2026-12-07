#Requires -Version 5.1
param([Parameter(Mandatory)][string]$WorkerPath)
$ErrorActionPreference = 'Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $WorkerPath).Path,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw 'Worker syntax invalid.' }
$definitions = @()
foreach ($name in @('Get-WamRepairMutexName','Enter-WamRepairMutex','Exit-WamRepairMutex')) {
    $found=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if ($found.Count -ne 1) { throw 'Missing production mutex function.' }
    $definitions += $found[0].Extent.Text
    . ([scriptblock]::Create($found[0].Extent.Text))
}
$expected='Global\Microsoft365AuthRepair.WamRepair.v1.c169ebe52e9c0ba43200ce3a6af1b392219cdaf6006bba3e879ccb699a245fae'
if ((Get-WamRepairMutexName 'S-1-5-21-1-2-3-1001') -cne $expected) { throw 'Native/PowerShell naming mismatch.' }
$bytes=[Guid]::NewGuid().ToByteArray()
$sid='S-1-5-21-'+[BitConverter]::ToUInt32($bytes,0)+'-'+[BitConverter]::ToUInt32($bytes,4)+'-'+[BitConverter]::ToUInt32($bytes,8)+'-1001'
$other=$sid.Substring(0,$sid.Length-4)+'1002'
$lease=$null; $second=$null; $job=$null
try {
    $lease=Enter-WamRepairMutex $sid
    $second=Enter-WamRepairMutex $other
    Exit-WamRepairMutex $second; $second=$null
    $job=Start-Job -ScriptBlock {
        param($source,$fixture)
        $ErrorActionPreference='Stop'
        . ([scriptblock]::Create($source))
        try {
            $h=Enter-WamRepairMutex $fixture
            Exit-WamRepairMutex $h
            'UNEXPECTED_ACQUIRE'
        } catch {
            if ($_.Exception.Message.StartsWith('Another WAM repair',[StringComparison]::Ordinal)) { 'BUSY' }
            else { 'UNEXPECTED_ERROR' }
        }
    } -ArgumentList ($definitions -join [Environment]::NewLine),$sid
    if ($null -eq (Wait-Job -Job $job -Timeout 30)) { throw 'Mutex contention fixture timed out.' }
    $result=@(Receive-Job -Job $job -ErrorAction Stop)
    if ($result.Count -ne 1 -or $result[0] -cne 'BUSY') { throw 'Concurrent worker did not refuse the held lock.' }
    Exit-WamRepairMutex $lease; $lease=$null
    $lease=Enter-WamRepairMutex $sid
    Exit-WamRepairMutex $lease; $lease=$null
    Write-Host 'WAM mutex fixtures: naming, different account, cross-process contention and release/reacquire PASS.'
} finally {
    if ($null -ne $job) { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
    if ($null -ne $second) { Exit-WamRepairMutex $second }
    if ($null -ne $lease) { Exit-WamRepairMutex $lease }
}
