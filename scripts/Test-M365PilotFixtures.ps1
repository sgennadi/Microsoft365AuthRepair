#requires -Version 7.2
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$pilot = Join-Path $PSScriptRoot 'Test-M365InteractivePilot.ps1'
$tokens = $null; $errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $pilot).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Combined pilot syntax invalid.' }
foreach ($name in @('New-Unverified','Read-PilotResult','Get-PilotSummary')) {
    $functions = @($ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq $name
    }, $false))
    if ($functions.Count -ne 1) { throw "Expected one production function: $name" }
    . ([scriptblock]::Create($functions[0].Extent.Text))
}

# Exercise the standalone pilot's real completion function without running
# a controller, creating files, or weakening production context guards.
$webPilot = Join-Path $PSScriptRoot 'Test-WebView2InteractivePilot.ps1'
$tokens = $null; $errors = $null
$webAst = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $webPilot).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'WebView2 pilot syntax invalid.' }
$functions = @($webAst.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Get-WebView2PilotCompletion'
}, $false))
if ($functions.Count -ne 1) { throw 'Missing production WebView2 completion function.' }
. ([scriptblock]::Create($functions[0].Extent.Text))
function Assert-WebCompletion([int]$Code, [string]$Outcome, [string]$Cleanup,
    [int]$ExpectedCode, [string]$ExpectedOutcome) {
    $r = Get-WebView2PilotCompletion $Code $Outcome $Cleanup
    if ($r.Code -ne $ExpectedCode -or $r.Outcome -cne $ExpectedOutcome) {
        throw 'Standalone WebView2 completion fixture failed.'
    }
    Write-Host "PASS: WebView2 completion $Code / $Cleanup -> $ExpectedCode"
}
$completeLabel = 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED'
$packagePartial = 'CONTROLLER_INITIALIZED_PACKAGE_CLEANUP_UNVERIFIED'
Assert-WebCompletion 0 $completeLabel 'REMOVED' 0 $completeLabel
Assert-WebCompletion 0 $completeLabel 'UNVERIFIED' 15 $packagePartial
Assert-WebCompletion 0 $completeLabel 'NOT_CREATED' 17 'WORKER_RESULT_UNVERIFIED'
Assert-WebCompletion 0 'UNVERIFIED' 'REMOVED' 17 'WORKER_RESULT_UNVERIFIED'
Assert-WebCompletion 15 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED' 'UNVERIFIED' 15 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED'
Assert-WebCompletion 16 'WORKER_TIMEOUT' 'UNVERIFIED' 16 'WORKER_TIMEOUT'
Assert-WebCompletion 19 'BLOCKED_ADMIN_OR_NONINTERACTIVE' 'NOT_CREATED' 19 'BLOCKED_ADMIN_OR_NONINTERACTIVE'

$hash = 'A' * 64
$verified = @("ZIP_SHA256=$hash", 'OS_ARCHITECTURE=X64', 'PILOT_PACKAGE_CLEANUP=REMOVED')
$outlook = $verified + @('OUTLOOK_PILOT_RESULT=CATEGORICAL_WINDOW_OBSERVATION_RECORDED',
    'OUTLOOK_PILOT_EXIT=0','PRODUCTION_WORKER_EXIT=0','CLASSIC_OUTLOOK_WINDOW=Responsive','NEW_OUTLOOK_WINDOW=NotObserved')
$web = $verified + @('M365_PILOT_RESULT=CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED','M365_PILOT_EXIT=0')
function Change-Line([string[]]$Lines, [string]$Key, [string]$Value) {
    @($Lines | ForEach-Object { if ($_.StartsWith($Key + '=', [StringComparison]::Ordinal)) { "$Key=$Value" } else { $_ } })
}
function Assert-Result([string]$Case, [string]$Name, [string[]]$Lines, [int]$ExitCode,
                       [string]$ExpectedOutcome, [bool]$Complete) {
    $r = Read-PilotResult $Name $Lines $ExitCode $hash 'X64'
    if ($r.outcome -cne $ExpectedOutcome -or $r.complete -ne $Complete) {
        throw "Combined pilot fixture failed: $Case"
    }
    Write-Host "PASS: $Case"
    return $r
}
$invalid = 'INVALID_PILOT_OUTPUT'
$o = Assert-Result 'valid Outlook' 'Outlook' $outlook 0 'CATEGORICAL_WINDOW_OBSERVATION_RECORDED' $true
$w = Assert-Result 'valid controller' 'WebView2' $web 0 'CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED' $true
if (-not $o.package_verified -or -not $w.package_verified -or $o.classic_outlook -cne 'Responsive' -or
    $o.new_outlook -cne 'NotObserved') { throw 'Valid fields lost.' }
$absentLines = Change-Line (Change-Line $outlook 'CLASSIC_OUTLOOK_WINDOW' 'NotObserved') 'OUTLOOK_PILOT_RESULT' 'NO_MATCHING_PROCESS_OBSERVED'
$a = Assert-Result 'both Outlook clients absent' 'Outlook' $absentLines 0 'NO_MATCHING_PROCESS_OBSERVED' $true
$null = Assert-Result 'old contradictory controller success refused' 'WebView2' (Change-Line $web 'PILOT_PACKAGE_CLEANUP' 'UNVERIFIED') 0 $invalid $false
$packagePartialLines = Change-Line (Change-Line (Change-Line $web 'M365_PILOT_EXIT' '15') 'M365_PILOT_RESULT' $packagePartial) 'PILOT_PACKAGE_CLEANUP' 'UNVERIFIED'
$p = Assert-Result 'controller package cleanup unknown' 'WebView2' $packagePartialLines 15 $packagePartial $false
$null = Assert-Result 'package partial with removed scratch rejected' 'WebView2' (Change-Line $packagePartialLines 'PILOT_PACKAGE_CLEANUP' 'REMOVED') 15 $invalid $false
$null = Assert-Result 'package partial with success exit rejected' 'WebView2' (Change-Line $packagePartialLines 'M365_PILOT_EXIT' '0') 0 $invalid $false
$null = Assert-Result 'nonpartial label with partial exit rejected' 'WebView2' (Change-Line (Change-Line $web 'M365_PILOT_EXIT' '15') 'M365_PILOT_RESULT' 'UNVERIFIED') 15 $invalid $false
$partialWeb = Change-Line (Change-Line $web 'M365_PILOT_EXIT' '15') 'M365_PILOT_RESULT' 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED'
$null = Assert-Result 'controller incomplete runtime cleanup' 'WebView2' $partialWeb 15 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED' $false
$partialOl = Change-Line (Change-Line (Change-Line $outlook 'OUTLOOK_PILOT_EXIT' '17') 'OUTLOOK_PILOT_RESULT' 'PARTIAL_OR_UNVERIFIED_OBSERVATION') 'CLASSIC_OUTLOOK_WINDOW' 'Unverified'
$null = Assert-Result 'partial Outlook observation' 'Outlook' $partialOl 17 'PARTIAL_OR_UNVERIFIED_OBSERVATION' $false
$blocked = @('M365_PILOT_RESULT=BLOCKED_ADMIN_OR_NONINTERACTIVE','M365_PILOT_EXIT=19','PILOT_PACKAGE_CLEANUP=NOT_CREATED')
$b = Assert-Result 'blocked context before verification' 'WebView2' $blocked 19 'BLOCKED_ADMIN_OR_NONINTERACTIVE' $false
if ($b.package_verified) { throw 'Blocked context reported verified package.' }

$null = Assert-Result 'duplicate key' 'WebView2' ($web + $web[0]) 0 $invalid $false
$null = Assert-Result 'missing hash' 'WebView2' @($web | Where-Object { $_ -notlike 'ZIP_SHA256=*' }) 0 $invalid $false
$null = Assert-Result 'wrong hash' 'WebView2' (Change-Line $web 'ZIP_SHA256' ('B' * 64)) 0 $invalid $false
$null = Assert-Result 'wrong architecture' 'WebView2' (Change-Line $web 'OS_ARCHITECTURE' 'Arm64') 0 $invalid $false
$null = Assert-Result 'unknown extra field' 'WebView2' ($web + 'USER=example') 0 $invalid $false
$null = Assert-Result 'private path rejected' 'WebView2' (Change-Line $web 'M365_PILOT_RESULT' 'C:\Private') 0 $invalid $false
$null = Assert-Result 'wrong exit' 'WebView2' $web 19 $invalid $false
$null = Assert-Result 'success label with matching failure exit' 'WebView2' (Change-Line $web 'M365_PILOT_EXIT' '19') 19 $invalid $false
$null = Assert-Result 'partial label with success exit' 'WebView2' (Change-Line $web 'M365_PILOT_RESULT' 'CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED') 0 $invalid $false
$null = Assert-Result 'cleanup impossible for success' 'WebView2' (Change-Line $web 'PILOT_PACKAGE_CLEANUP' 'NOT_CREATED') 0 $invalid $false
$null = Assert-Result 'unverified Outlook claimed successful' 'Outlook' (Change-Line $outlook 'CLASSIC_OUTLOOK_WINDOW' 'Unverified') 0 $invalid $false
$null = Assert-Result 'wrong Outlook worker exit' 'Outlook' (Change-Line $outlook 'PRODUCTION_WORKER_EXIT' '3') 0 $invalid $false
$null = Assert-Result 'absence inconsistent with label' 'Outlook' (Change-Line $outlook 'OUTLOOK_PILOT_RESULT' 'NO_MATCHING_PROCESS_OBSERVED') 0 $invalid $false
$null = Assert-Result 'state casing rejected' 'Outlook' (Change-Line $outlook 'CLASSIC_OUTLOOK_WINDOW' 'responsive') 0 $invalid $false

function Assert-Summary($Case, $Ol, $Wv, $Expected, $Code) {
    $r = Get-PilotSummary $Ol $Wv
    if ($r.Outcome -cne $Expected -or $r.Code -ne $Code) { throw "Summary fixture failed: $Case" }
    Write-Host "PASS: $Case"
}
Assert-Summary 'both observations complete' $o $w 'LOCAL_OBSERVATIONS_COMPLETE' 0
Assert-Summary 'Outlook absent is not full acceptance' $a $w 'WEBVIEW2_VERIFIED_OUTLOOK_NOT_OBSERVED' 15
Assert-Summary 'cleanup unknown is incomplete' $o $p 'INCOMPLETE_OR_BLOCKED' 17
Assert-Summary 'blocked controller' $o $b 'INCOMPLETE_OR_BLOCKED' 17

if ($IsWindows -and [Environment]::UserInteractive) {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($id)
        $blockedContext = $id.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or
            [Diagnostics.Process]::GetCurrentProcess().SessionId -eq 0
    } finally { $id.Dispose() }
    if ($blockedContext) {
        $missing = Join-Path ([IO.Path]::GetTempPath()) ('m365-pilot-absent-' + [guid]::NewGuid().ToString('N') + '.zip')
        $shell = (Get-Process -Id $PID).Path
        $lines = @(& $shell -NoProfile -NonInteractive -File $pilot -Package $missing -ExpectedSha256 $hash)
        $childExit = $LASTEXITCODE
        $r = ($lines -join [Environment]::NewLine) | ConvertFrom-Json
        if ($childExit -ne 19 -or $r.schema -cne 'm365-auth-repair-local-pilot/v1' -or
            $r.overall -cne 'BLOCKED_ADMIN_OR_NONINTERACTIVE' -or $r.sign_in_verified -ne $false -or
            $r.outlook.outcome -cne 'NOT_RUN' -or $r.webview2.outcome -cne 'NOT_RUN') {
            throw 'Combined elevated-context refusal failed.'
        }
        Write-Host 'PASS: real combined elevated-context refusal'
        $webLines = @(& $shell -NoProfile -NonInteractive -File $webPilot -Package $missing -ExpectedSha256 $hash)
        $webExit = $LASTEXITCODE
        $webResult = Read-PilotResult 'WebView2' $webLines $webExit $hash ([Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString())
        if ($webExit -ne 19 -or $webResult.outcome -cne 'BLOCKED_ADMIN_OR_NONINTERACTIVE' -or
            $webResult.package_verified -or $webResult.complete -or $webResult.package_cleanup -cne 'NOT_CREATED') {
            throw 'Standalone WebView2 elevated-context refusal failed.'
        }
        Write-Host 'PASS: real standalone WebView2 elevated-context refusal'
    } else { Write-Host 'SKIP: elevated context unavailable' }
} else { Write-Host 'SKIP: interactive Windows context unavailable' }
Write-Host 'Combined pilot protocol and summary fixtures complete.'
exit 0
