# Only the extracted production read-only verification block is tested.
# No live AppX registration, cache deletion or credential operation.
param([Parameter(Mandatory)][string]$Source)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$text = Get-Content -LiteralPath $Source -Raw
$startMarker = '$stage = ''Final AppX verification'''
$endMarker = 'Write-Stage ''OK'' ''BrokerPlugin registration verified.'
$start = $text.IndexOf($startMarker,[StringComparison]::Ordinal)
if ($start -lt 0) { throw 'Verification start missing.' }
$end = $text.IndexOf($endMarker,$start,[StringComparison]::Ordinal)
if ($end -le $start -or $text.IndexOf($startMarker,$start+1,[StringComparison]::Ordinal) -ge 0) { throw 'Unexpected verification boundaries.' }
$block = $text.Substring($start,$end-$start)
$tokens = $null; $problems = $null
$ast = [System.Management.Automation.Language.Parser]::ParseInput($block,[ref]$tokens,[ref]$problems)
if ($problems.Count -ne 0) { throw 'Extracted production verifier failed parsing.' }
$commands = @($ast.FindAll({param($n) $n -is [System.Management.Automation.Language.CommandAst]},$true))
$allowed = @('Get-AppxPackage','Where-Object','Start-Sleep')
foreach ($command in $commands) {
    if ($command.GetCommandName() -cnotin $allowed) { throw 'Unexpected command in read-only production verifier.' }
}
if (@($commands | Where-Object {$_.GetCommandName() -ceq 'Get-AppxPackage'}).Count -ne 1 -or
    @($commands | Where-Object {$_.GetCommandName() -ceq 'Start-Sleep'}).Count -ne 1) { throw 'Expected fixed query and bounded delay.' }
$verify = [scriptblock]::Create($block)
$script:mode = 'NOT_SET'
$script:queries = 0
$script:sleeps = 0
function New-MockPackage([string]$Status='Ok',[string]$Family='Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy') {
    [pscustomobject]@{PackageFamilyName=$Family;Status=$Status}
}
function Get-AppxPackage {
    [CmdletBinding()]
    param([string]$Name,[string]$PackageTypeFilter)
    if ($Name -cne 'Microsoft.AAD.BrokerPlugin' -or $PackageTypeFilter -cne 'Main' -or
        $PSBoundParameters['ErrorAction'] -ne 'Stop') { throw 'Incorrect query scope.' }
    $script:queries++
    switch ($script:mode) {
        'HEALTHY' { New-MockPackage; break }
        'DELAYED' {
            if ($script:queries -eq 2) { New-MockPackage 'Modified' }
            elseif ($script:queries -ge 3) { New-MockPackage }
            break
        }
        'MISSING' { break }
        'ATTENTION' { New-MockPackage 'Modified'; break }
        'MIXED' { New-MockPackage; New-MockPackage 'Modified'; break }
        'MULTIPLE_HEALTHY' { New-MockPackage; New-MockPackage; break }
        'WRONG_FAMILY' { New-MockPackage 'Ok' 'Unrelated.Package'; break }
        'TOO_MANY' { 1..33 | ForEach-Object { New-MockPackage }; break }
        'DENIED' { throw 'FIXTURE_ACCESS_DENIED' }
        'DELAYED_DENIED' {
            if ($script:queries -gt 1) { throw 'FIXTURE_ACCESS_DENIED' }
            break
        }
        default { throw 'Unknown fixture.' }
    }
}
function Start-Sleep([int]$Seconds) {
    if ($Seconds -ne 2) { throw 'Incorrect observation interval.' }
    $script:sleeps++
    if ($script:sleeps -gt 6) { throw 'Unbounded wait.' }
}
function Test-Case([string]$Mode,[bool]$Pass,[int]$Queries,[int]$Sleeps,[string]$Failure='') {
    $script:mode = $Mode
    $script:queries = 0
    $script:sleeps = 0
    $ok = $false; $detail = ''
    try { & $verify; $ok = $true }
    catch { $detail = $_.Exception.Message }
    if ($ok -ne $Pass -or $script:queries -ne $Queries -or $script:sleeps -ne $Sleeps -or
        (-not $Pass -and -not $detail.StartsWith($Failure,[StringComparison]::Ordinal))) {
        throw ('Fixture ' + $Mode + ': unexpected outcome/query count/delay count/error.')
    }
    Write-Host ("{0}: PASS (queries={1}; waits={2}; expected-success={3})" -f $Mode,$script:queries,$script:sleeps,$Pass)
}
$timeout = 'BrokerPlugin registration/status not verified after bounded observation.'
$identity = 'Unexpected BrokerPlugin package identity.'
Test-Case 'HEALTHY' $true 1 0
Test-Case 'DELAYED' $true 3 2
Test-Case 'MISSING' $false 7 6 $timeout
Test-Case 'ATTENTION' $false 7 6 $timeout
Test-Case 'MIXED' $false 7 6 $timeout
Test-Case 'MULTIPLE_HEALTHY' $true 1 0
Test-Case 'WRONG_FAMILY' $false 1 0 $identity
Test-Case 'TOO_MANY' $false 1 0 $identity
Test-Case 'DENIED' $false 1 0 'FIXTURE_ACCESS_DENIED'
Test-Case 'DELAYED_DENIED' $false 2 1 'FIXTURE_ACCESS_DENIED'
Write-Host 'Exact production PowerShell verification block: 10/10 synthetic fixtures PASS. No live WAM mutation or sign-in tested.'
