#Requires -Version 5.1
param([Parameter(Mandatory)][string]$WorkerPath)
$ErrorActionPreference = 'Stop'
$tokens=$null; $errors=$null
$ast=[System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath $WorkerPath).Path,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw 'Worker syntax invalid.' }
# Extract the exact candidate functions without executing the repair worker.
foreach ($name in @('Get-SessionConflictCategory','Read-SessionConflictCategory','Assert-NoObservedSessionConflict')) {
    $found=@($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $name},$true))
    if ($found.Count -ne 1) { throw 'Missing candidate session function.' }
    . ([scriptblock]::Create($found[0].Extent.Text))
}
$own='S-1-5-21-1-2-3-1001'; $other='S-1-5-21-1-2-3-1002'
function Row([int]$s,[string]$o) { [pscustomobject]@{SessionId=$s;Sid=$o} }
$one=Row 1 $own; $two=Row 2 $other; $parallel=Row 3 $own; $wrong=Row 1 $other
$cases=@(
    @{Rows=@($one,$two);Incomplete=$false;Expected='NOT_OBSERVED'}
    @{Rows=@($one,$parallel);Incomplete=$false;Expected='SAME_USER_OTHER_SESSION'}
    @{Rows=@($one,$wrong,$parallel);Incomplete=$true;Expected='CURRENT_SHELL_CONFLICT'}
    @{Rows=@($wrong);Incomplete=$false;Expected='CURRENT_SHELL_CONFLICT'}
    @{Rows=@();Incomplete=$false;Expected='NOT_OBSERVED'}
    @{Rows=@();Incomplete=$true;Expected='UNVERIFIED'}
    @{Rows=@($parallel);Incomplete=$true;Expected='SAME_USER_OTHER_SESSION'}
    @{Rows=@((Row 2 'invalid'));Incomplete=$false;Expected='UNVERIFIED'}
)
foreach ($case in $cases) {
    if ((Get-SessionConflictCategory 1 $own $case.Rows $case.Incomplete) -cne $case.Expected) { throw ('Classification mismatch: '+$case.Expected) }
}
if ((Get-SessionConflictCategory 0 $own @($one) $false) -cne 'UNVERIFIED') { throw 'Session zero accepted.' }
$script:mode='distinct'; $script:logged=''
function Get-CimInstance {
    [CmdletBinding()]
    param([string]$ClassName,[string]$Filter,[string[]]$Property,[uint32]$OperationTimeoutSec)
    if ($ClassName -cne 'Win32_Process' -or $Filter -cne "Name = 'explorer.exe'" -or
        ($Property -join ',') -cne 'Name,ProcessId,SessionId' -or $OperationTimeoutSec -ne 3) { throw 'Unexpected CIM query.' }
    if ($script:mode -eq 'querydenied') { throw 'Mock denied.' }
    [pscustomobject]@{SessionId=1;ProcessId=11}
    [pscustomobject]@{SessionId=2;ProcessId=22}
}
function Invoke-CimMethod {
    [CmdletBinding()]
    param([object]$InputObject,[string]$MethodName,[uint32]$OperationTimeoutSec)
    if ($MethodName -cne 'GetOwnerSid' -or $OperationTimeoutSec -ne 3) { throw 'Unexpected method.' }
    if ($script:mode -eq 'ownerdenied' -and $InputObject.SessionId -eq 2) {
        return [pscustomobject]@{ReturnValue=2;Sid=$own}
    }
    $owner=if ($InputObject.SessionId -eq 1 -and $script:mode -eq 'wrong') { $other }
        elseif ($InputObject.SessionId -eq 1 -or $script:mode -eq 'parallel') { $own }
        else { $other }
    [pscustomobject]@{ReturnValue=0;Sid=$owner}
}
function Write-Stage([string]$level,[string]$message) { $script:logged=$message }
foreach ($case in @(
    @{Mode='distinct';Category='NOT_OBSERVED';Stops=$false}
    @{Mode='parallel';Category='SAME_USER_OTHER_SESSION';Stops=$true}
    @{Mode='wrong';Category='CURRENT_SHELL_CONFLICT';Stops=$true}
    @{Mode='querydenied';Category='UNVERIFIED';Stops=$false}
    @{Mode='ownerdenied';Category='UNVERIFIED';Stops=$false}
)) {
    $script:mode=$case.Mode; $script:logged=''
    if ((Read-SessionConflictCategory 1 $own) -cne $case.Category) { throw ('Collector mismatch: '+$case.Mode) }
    $stopped=$false
    try { Assert-NoObservedSessionConflict 1 $own } catch { $stopped=$true }
    if ($stopped -ne $case.Stops -or -not $script:logged.Contains($case.Category) -or
        $script:logged.Contains($own) -or $script:logged.Contains($other)) { throw ('Guard mismatch: '+$case.Mode) }
}
Write-Host 'PS session guard: 14 synthetic classifier/collector/guard scenarios passed. No live mutation or session census.'
