#requires -Version 7.2
[CmdletBinding()]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$pilot = Join-Path $PSScriptRoot '../scripts/Test-OutlookInteractivePilot.ps1'
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile(
    (Resolve-Path -LiteralPath $pilot).Path, [ref]$tokens, [ref]$errors)
if ($errors.Count -ne 0) { throw 'Outlook pilot has PowerShell syntax errors.' }
$functions = @($ast.FindAll({
    param($node)
    $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -ceq 'Get-OutlookPilotObservation'
}, $false))
if ($functions.Count -ne 1) { throw 'Expected exactly one production classifier.' }
# Load only the production pure function; do not execute the pilot's main body.
. ([scriptblock]::Create($functions[0].Extent.Text))

function Assert-Observation($Name, $Output, $ErrorOutput, $Outcome, $Code, $Classic, $Modern) {
    $r = Get-OutlookPilotObservation $Output $ErrorOutput
    if ($r.Outcome -cne $Outcome -or $r.Code -ne $Code -or
        $r.Classic -cne $Classic -or $r.Modern -cne $Modern) {
        throw "Outlook pilot fixture failed: $Name"
    }
    Write-Output "PASS: $Name"
}

$invalid = 'INVALID_WORKER_PROTOCOL'
$partial = 'PARTIAL_OR_UNVERIFIED_OBSERVATION'
$valid = 'CATEGORICAL_WINDOW_OBSERVATION_RECORDED'
Assert-Observation 'both absent' 'OUTLOOK_PROCESS_V1|NotObserved|NotObserved' '' 'NO_MATCHING_PROCESS_OBSERVED' 0 'NotObserved' 'NotObserved'
Assert-Observation 'classic responds' "OUTLOOK_PROCESS_V1|Responsive|NotObserved" '' $valid 0 'Responsive' 'NotObserved'
Assert-Observation 'new repeated timeout' "OUTLOOK_PROCESS_V1|NotObserved|RepeatedTimeout" '' $valid 0 'NotObserved' 'RepeatedTimeout'
Assert-Observation 'distinct client observations' "OUTLOOK_PROCESS_V1|NoMainWindow|MixedOrChanging" '' $valid 0 'NoMainWindow' 'MixedOrChanging'
Assert-Observation 'partial classic' 'OUTLOOK_PROCESS_V1|Unverified|Responsive' '' $partial 17 'Unverified' 'Responsive'
Assert-Observation 'partial modern' 'OUTLOOK_PROCESS_V1|Responsive|Unverified' '' $partial 17 'Responsive' 'Unverified'
Assert-Observation 'both unknown' 'OUTLOOK_PROCESS_V1|Unverified|Unverified' '' $partial 17 'Unverified' 'Unverified'
Assert-Observation 'trailing CRLF' ("OUTLOOK_PROCESS_V1|Responsive|NotObserved" + [char]13 + [char]10) '' $valid 0 'Responsive' 'NotObserved'
Assert-Observation 'trailing LF' ("OUTLOOK_PROCESS_V1|Responsive|NotObserved" + [char]10) '' $valid 0 'Responsive' 'NotObserved'
$badOutputs = @(
    '',
    'OUTLOOK_PROCESS_V2|Responsive|NotObserved',
    'OUTLOOK_PROCESS_V1|responsive|NotObserved',
    'OUTLOOK_PROCESS_V1|Responsive|',
    'OUTLOOK_PROCESS_V1|Responsive|NotObserved|Extra',
    'OUTLOOK_PROCESS_V1|Responsive|UnknownState',
    ' OUTLOOK_PROCESS_V1|Responsive|NotObserved',
    ('OUTLOOK_PROCESS_V1|Responsive|NotObserved' + [char]10 + 'extra'),
    ('OUTLOOK_PROCESS_V1|Responsive|NotObserved' + [char]10 + [char]10),
    ('x' * 129)
)
for ($i = 0; $i -lt $badOutputs.Count; $i++) {
    Assert-Observation "invalid output $i" $badOutputs[$i] '' $invalid 17 'Unverified' 'Unverified'
}
Assert-Observation 'nonempty stderr' 'OUTLOOK_PROCESS_V1|Responsive|NotObserved' 'unexpected' $invalid 17 'Unverified' 'Unverified'

if ($IsWindows) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $principal = [Security.Principal.WindowsPrincipal]::new($identity)
        $session = [Diagnostics.Process]::GetCurrentProcess().SessionId
        if ($identity.IsSystem -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) -or $session -eq 0) {
            if ([Environment]::UserInteractive) {
                # No package exists: refusal must happen before package resolution.
                $missing = Join-Path ([IO.Path]::GetTempPath()) ('pilot-missing-' + [guid]::NewGuid().ToString('N') + '.zip')
                $hash = '0' * 64
                $shell = (Get-Process -Id $PID).Path
                $lines = @(& $shell -NoProfile -NonInteractive -File $pilot -Package $missing -ExpectedSha256 $hash)
                $exit = $LASTEXITCODE
                if ($exit -ne 19 -or $lines -cnotcontains 'OUTLOOK_PILOT_RESULT=BLOCKED_ADMIN_OR_NONINTERACTIVE' -or
                    $lines -cnotcontains 'PRODUCTION_WORKER_EXIT=NOT_RUN' -or
                    $lines -cnotcontains 'PILOT_PACKAGE_CLEANUP=NOT_CREATED') {
                    throw 'Elevated-context refusal regression.'
                }
                Write-Output 'PASS: elevated/session-zero context refused before package extraction'
            } else {
                Write-Output 'SKIP: noninteractive Windows host; explicit token refusal not verified'
            }
        } else {
            Write-Output 'SKIP: ordinary user context; elevated refusal not verified'
        }
    } finally { $identity.Dispose() }
} else {
    Write-Output 'SKIP: Windows context check unavailable'
}
Write-Output 'Outlook pilot syntax and protocol fixtures completed.'
# The expected native child refusal has a nonzero exit code. GitHub's pwsh
# wrapper propagates LASTEXITCODE unless we explicitly finish after assertions.
exit 0
