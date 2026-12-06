# CI-only real RDP desktop fixture. Never capture a real user's desktop.
function Invoke-UiHighDpiLab([string]$Executable,[string]$Digest) {
    $r=[ordered]@{expected_dpi=192; en='NOT_RUN';ru='NOT_RUN';he='NOT_RUN';render_count=0;geometry_verified=$false;geometry=@();outcome='NOT_VERIFIED'}
    $names=@('simple','advanced','advanced-maximized','advanced-apps-layout','advanced-support-layout','updates','updates-maximized','dpapi-ready','dpapi-blocked')
    $target=Join-Path $PSScriptRoot 'result\hidpi'
    try {
        if (-not (TestContext) -or (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash -ine $Digest) {
            throw 'Context or executable changed.'
        }
        New-Item -ItemType Directory -Path $target -ErrorAction Stop | Out-Null
        Add-Type -AssemblyName System.Drawing
        foreach ($language in @('en','ru','he')) {
            $r[$language]='NOT_VERIFIED'
            if (-not (TestContext)) {throw 'Desktop changed.'}
            $dir=Join-Path ([IO.Path]::GetTempPath()) ('M365AuthRepair-UiVisual-'+$language)
            if (Test-Path -LiteralPath $dir) {throw 'Fixture scratch exists.'}
            $si=[Diagnostics.ProcessStartInfo]::new($Executable)
            $si.Arguments='--ui-visual-self-test '+$language
            $si.WorkingDirectory=$PSScriptRoot
            $si.UseShellExecute=$false
            # A scheduled task does not inherit CI variables. Scope the actual
            # hosted-CI provenance to this one fixture child only; the parent
            # enforces trusted main, disposable VM and exact package identity.
            $si.EnvironmentVariables['GITHUB_ACTIONS']='true'
            $si.EnvironmentVariables['GITHUB_REPOSITORY']='sgennadi/Microsoft365AuthRepair'
            $si.EnvironmentVariables['RUNNER_ENVIRONMENT']='github-hosted'
            $process=[Diagnostics.Process]::Start($si)
            if (-not $process) {throw 'UI fixture unavailable.'}
            try {
                if (-not $process.WaitForExit(60000)) {throw 'UI fixture timed out.'}
                if ($process.ExitCode -ne 0) {
                    $r[$language]='FIXTURE_EXIT_'+$process.ExitCode
                    throw 'UI fixture failed.'
                }
            } finally {
                try {
                    if (-not $process.HasExited) {$process.Kill();if (-not $process.WaitForExit(5000)) {throw 'UI process cleanup unverified.'}}
                } finally {$process.Dispose()}
            }
            if (-not (TestContext)) {throw 'Desktop changed.'}
            $actual=@(Get-ChildItem -LiteralPath $dir -Force)
            if ($actual.Count -ne 10 -or @($actual | Where-Object {$_.PSIsContainer -or ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)}).Count) {throw 'Unexpected fixture files.'}
            if (@(Compare-Object -ReferenceObject (@($names | ForEach-Object {$_+'.png'})+@('geometry.txt')) -DifferenceObject @($actual.Name) -CaseSensitive).Count) {throw 'Fixture file set mismatch.'}
            $geometry=@(Get-Content -LiteralPath (Join-Path $dir 'geometry.txt'))
            if ($geometry.Count -ne 9) {throw 'Geometry count mismatch.'}
            $dest=Join-Path $target $language
            New-Item -ItemType Directory -Path $dest | Out-Null
            $seen=@()
            $allDpi=$true
            $allGeometry=$true
            foreach ($line in $geometry) {
                $m=[regex]::Match($line,'\A([a-z-]+): DPI=([0-9]{1,4}); width=([0-9]{1,4}); height=([0-9]{1,4}); work=([0-9]{1,4})x([0-9]{1,4}); RTL=(True|False)\z')
                if (-not $m.Success) {throw 'Invalid geometry protocol.'}
                $name=$m.Groups[1].Value
                if ($name -cnotin $names -or $name -cin $seen) {throw 'Unexpected window name.'}
                $seen+=@($name)
                $dpi=[int]$m.Groups[2].Value
                $width=[int]$m.Groups[3].Value;$height=[int]$m.Groups[4].Value
                $workW=[int]$m.Groups[5].Value;$workH=[int]$m.Groups[6].Value
                if ($dpi -ne 192) {$allDpi=$false}
                # Maximized WinForms bounds can include invisible frame
                # margins. Check non-maximized bounds strictly; allow only
                # a small measured-frame margin for explicitly maximized views.
                $margin=if ($name -in @('advanced-maximized','updates-maximized')) {32} else {0}
                if ($width -lt 1 -or $height -lt 1 -or $width -gt ($workW+$margin) -or $height -gt ($workH+$margin) -or
                    ($m.Groups[7].Value -ceq 'True') -ne ($language -ceq 'he')) {$allGeometry=$false}
                $png=Join-Path $dir ($name+'.png')
                if ((Get-Item -LiteralPath $png).Length -gt 32MB) {throw 'Render exceeds size bound.'}
                $image=[Drawing.Image]::FromFile($png)
                try {
                    if ($image.RawFormat.Guid -ne [Drawing.Imaging.ImageFormat]::Png.Guid -or $image.Width -ne $width -or $image.Height -ne $height) {throw 'Image dimensions or format mismatch.'}
                } finally {$image.Dispose()}
                Copy-Item -LiteralPath $png -Destination $dest
                $r.render_count++
                # All fields are fixed names, bounded numbers and RTL only.
                $r.geometry+=@([pscustomobject]@{language=$language;window=$name;dpi=$dpi;width=$width;height=$height;work_width=$workW;work_height=$workH;rtl=$m.Groups[7].Value;allowed_margin=$margin})
            }
            Copy-Item -LiteralPath (Join-Path $dir 'geometry.txt') -Destination $dest
            Remove-Item -LiteralPath $dir -Recurse -Force
            if (Test-Path -LiteralPath $dir) {throw 'Render scratch cleanup unverified.'}
            if (-not $allDpi) {$r[$language]='ACTUAL_DPI_NOT_192'}
            elseif (-not $allGeometry) {$r[$language]='GEOMETRY_NOT_VERIFIED'}
            else {$r[$language]='PASS'}
        }
        if ((TestContext) -and (Get-FileHash -LiteralPath $Executable -Algorithm SHA256).Hash -ieq $Digest -and $r.render_count -eq 27 -and $r.en -ceq 'PASS' -and $r.ru -ceq 'PASS' -and $r.he -ceq 'PASS') {
            $r.geometry_verified=$true
            $r.outcome='ACTUAL_192_DPI_FIXTURES_VERIFIED'
        }
    } catch {}
    return [pscustomobject]$r
}
