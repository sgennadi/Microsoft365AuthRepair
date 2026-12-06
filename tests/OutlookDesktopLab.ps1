# Disposable standard desktop only. Dot-sourced by the verified lab worker.
# Never start genuine Outlook or perform a sign-in.
function Invoke-OutlookObservation([string]$Executable,[string]$Digest) {
    if (-not (TestContext) -or (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash -ine $Digest) {
        throw 'Outlook observation context or package changed.'
    }
    $si=[Diagnostics.ProcessStartInfo]::new($Executable)
    $si.Arguments='--read-only-outlook-process-health'
    $si.WorkingDirectory=$PSScriptRoot
    $si.UseShellExecute=$false
    $si.RedirectStandardOutput=$true
    $si.RedirectStandardError=$true
    $process=[Diagnostics.Process]::Start($si)
    if (-not $process) {throw 'Outlook worker unavailable.'}
    try {
        $stdout=$process.StandardOutput.ReadToEndAsync()
        $stderr=$process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(25000)) {throw 'Outlook worker timeout.'}
        if ($process.ExitCode -ne 0 -or -not $stdout.Wait(2000) -or -not $stderr.Wait(2000) -or
            $stderr.Result.Length -ne 0 -or $stdout.Result.Length -gt 128) {throw 'Outlook worker output unverified.'}
        $states='(Unverified|NotObserved|NoMainWindow|Responsive|RepeatedTimeout|MixedOrChanging)'
        $m=[regex]::Match($stdout.Result,('\AOUTLOOK_PROCESS_V1\|'+$states+'\|'+$states+'(?:\r?\n)?\z'))
        if (-not $m.Success -or -not (TestContext)) {throw 'Outlook worker protocol or context unverified.'}
        [pscustomobject]@{classic=$m.Groups[1].Value;modern=$m.Groups[2].Value}
    } finally {
        try {if (-not $process.HasExited) {$process.Kill();if (-not $process.WaitForExit(5000)) {throw 'Outlook worker cleanup unverified.'}}}
        finally {$process.Dispose()}
    }
}
function Read-InstalledOutlookHints {
    $classic='Unverified';$modern='Unverified'
    try {
        $roots=@($env:ProgramFiles,[Environment]::GetEnvironmentVariable('ProgramFiles(x86)')) | Where-Object {$_} | Select-Object -Unique
        $found=$false
        foreach ($base in $roots) {
            foreach ($suffix in @('Microsoft Office\root\Office16\OUTLOOK.EXE','Microsoft Office\Office16\OUTLOOK.EXE')) {
                if (Test-Path -LiteralPath (Join-Path $base $suffix) -PathType Leaf) {$found=$true}
            }
        }
        $classic=if ($found) {'FoundCommonPath'} else {'NoCommonPathFound'}
    } catch {}
    try {
        $packages=@(Get-AppxPackage -Name Microsoft.OutlookForWindows -ErrorAction Stop)
        $modern=if ($packages.Count) {'Registered'} else {'NotRegistered'}
    } catch {}
    [pscustomobject]@{classic=$classic;modern=$modern}
}
function AssertNoMatchingLabProcess([int]$Session) {
    if (@(Get-Process -Name OUTLOOK,olk -ErrorAction SilentlyContinue | Where-Object {$_.SessionId -eq $Session}).Count) {
        throw 'A matching process already exists in this session; fixtures refused.'
    }
}
function Invoke-OutlookFixturePair([string]$Executable,[string]$Digest,[string]$ClassicMode,[string]$ModernMode,[int]$Session) {
    $owned=New-Object 'System.Collections.Generic.List[System.Diagnostics.Process]'
    $markers=New-Object 'System.Collections.Generic.List[string]'
    try {
        AssertNoMatchingLabProcess $Session
        foreach ($spec in @(@{name='OUTLOOK';mode=$ClassicMode},@{name='olk';mode=$ModernMode})) {
            $file=Join-Path $PSScriptRoot ('fixtures\'+$spec.name+'.exe')
            $marker=Join-Path $PSScriptRoot ('result\fixture-ready-'+[guid]::NewGuid().ToString('N'))
            $markers.Add($marker)
            $p=Start-Process -FilePath $file -ArgumentList ($spec.mode+' "'+$marker+'"') -WorkingDirectory (Split-Path -Parent $file) -PassThru
            if (-not $p) {throw 'Synthetic process did not start.'}
            $owned.Add($p)
            $clock=[Diagnostics.Stopwatch]::StartNew();$ready=$false
            while ($clock.Elapsed.TotalSeconds -lt 10) {
                $p.Refresh()
                if ($p.HasExited -or $p.SessionId -ne $Session) {throw 'Synthetic process context changed.'}
                if ((Test-Path -LiteralPath $marker -PathType Leaf) -and (Get-Content -LiteralPath $marker -Raw) -ceq 'READY' -and
                    (($p.MainWindowHandle -ne [IntPtr]::Zero) -eq ($spec.mode -cne 'headless'))) {$ready=$true;break}
                Start-Sleep -Milliseconds 150
            }
            if (-not $ready) {throw 'Synthetic window not ready.'}
        }
        $actual=@(Get-Process -Name OUTLOOK,olk -ErrorAction SilentlyContinue | Where-Object {$_.SessionId -eq $Session})
        $ownedIds=@($owned | ForEach-Object Id)
        if ($actual.Count -ne 2 -or @($actual | Where-Object {$_.Id -notin $ownedIds}).Count) {throw 'Unexpected matching process.'}
        $observation=Invoke-OutlookObservation $Executable $Digest
        foreach ($p in $owned) {if ($p.HasExited) {throw 'Synthetic process exited during observation.'}}
        return $observation
    } finally {
        $clean=$true
        foreach ($p in $owned) {
            try {if (-not $p.HasExited) {$p.Kill();if (-not $p.WaitForExit(5000)) {$clean=$false}}} catch {$clean=$false}
            finally {$p.Dispose()}
        }
        foreach ($marker in $markers) {
            try {if (Test-Path -LiteralPath $marker) {Remove-Item -LiteralPath $marker -Force -ErrorAction Stop}} catch {$clean=$false}
        }
        if (-not $clean) {throw 'Synthetic process cleanup unverified.'}
        AssertNoMatchingLabProcess $Session
    }
}
function Invoke-OutlookDesktopLab([string]$Executable,[string]$Digest,[int]$Session) {
    $r=[ordered]@{
        classic_installed_hint='Unverified';modern_registration_hint='Unverified'
        baseline_classic='Unverified';baseline_modern='Unverified'
        fixture_a_classic='Unverified';fixture_a_modern='Unverified'
        fixture_b_classic='Unverified';fixture_b_modern='Unverified'
        fixture_c_classic='Unverified';fixture_c_modern='Unverified'
        final_classic='Unverified';final_modern='Unverified'
        fixtures_verified=$false;fixture_cleanup_verified=$false
        genuine_outlook_launched=$false;sign_in_verified=$false
        outlook_outcome='NOT_VERIFIED'
    }
    try {
        if (-not (TestContext)) {throw 'Invalid ordinary desktop.'}
        $hints=Read-InstalledOutlookHints
        $r.classic_installed_hint=$hints.classic;$r.modern_registration_hint=$hints.modern
        $baseline=Invoke-OutlookObservation $Executable $Digest
        $r.baseline_classic=$baseline.classic;$r.baseline_modern=$baseline.modern
        if ($baseline.classic -cne 'NotObserved' -or $baseline.modern -cne 'NotObserved') {
            $r.outlook_outcome='BASELINE_NOT_EMPTY_OR_UNVERIFIED';return [pscustomobject]$r
        }
        $r.outlook_outcome='FIXTURE_A_NOT_VERIFIED'
        $a=Invoke-OutlookFixturePair $Executable $Digest 'responsive' 'headless' $Session
        $r.fixture_a_classic=$a.classic;$r.fixture_a_modern=$a.modern
        if ($a.classic -cne 'Responsive' -or $a.modern -cne 'NoMainWindow') {return [pscustomobject]$r}
        $r.outlook_outcome='FIXTURE_B_NOT_VERIFIED'
        $b=Invoke-OutlookFixturePair $Executable $Digest 'headless' 'responsive' $Session
        $r.fixture_b_classic=$b.classic;$r.fixture_b_modern=$b.modern
        if ($b.classic -cne 'NoMainWindow' -or $b.modern -cne 'Responsive') {return [pscustomobject]$r}
        $r.outlook_outcome='FIXTURE_C_TIMEOUT_NOT_VERIFIED'
        $c=Invoke-OutlookFixturePair $Executable $Digest 'hung' 'hung' $Session
        $r.fixture_c_classic=$c.classic;$r.fixture_c_modern=$c.modern
        if ($c.classic -cne 'RepeatedTimeout' -or $c.modern -cne 'RepeatedTimeout') {return [pscustomobject]$r}
        $r.fixtures_verified=$true
        $r.outlook_outcome='FINAL_BASELINE_NOT_VERIFIED'
        $final=Invoke-OutlookObservation $Executable $Digest
        $r.final_classic=$final.classic;$r.final_modern=$final.modern
        if ($final.classic -ceq 'NotObserved' -and $final.modern -ceq 'NotObserved' -and (TestContext)) {
            $r.fixture_cleanup_verified=$true
            $r.outlook_outcome='SYNTHETIC_WINDOW_OBSERVATIONS_VERIFIED'
        }
    } catch {}
    return [pscustomobject]$r
}
