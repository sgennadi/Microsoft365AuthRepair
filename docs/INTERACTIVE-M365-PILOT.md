# Microsoft 365 Auth Repair — interactive RC pilot

## Verified baseline

- RC source: `186775372b7175d7e8dacbc1a826bb6572315d04`, version 1.0.12-rc.1.
- [Exact x64/ARM64 build artifact](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47327364143/artifacts/15838495173): normal Windows build job PASS; separate WebView2 controller job BLOCKED by elevated runner token.
- [Real New Outlook package/reset laboratory](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47328166059): PASS, including fixed production ResetScript and corrected native AppX observer. This is not a verified GUI repair or mailbox sign-in.
- [Unified interactive pilot validation](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47377070364): PASS for syntax, synthetic categorical evidence/privacy and actual elevated-context refusal. Positive interactive execution remains NOT RUN.

## Run on an authorized Windows 11 VM

1. Take a VM checkpoint. Use a standard local Windows account and sign in at its own interactive desktop. Do not elevate PowerShell. Use authorized Microsoft 365 test accounts, never production credentials in a script.
2. Download and extract the outer CI artifact into a working directory. Keep the architecture-specific inner ZIP intact and keep its SHA256SUMS.txt. Obtain the script from [the reviewed laboratory commit](https://github.com/sgennadi/Microsoft365AuthRepair/blob/16f527e63b4e1bb8e7d79b3fd6f88ebe706ca90e/scripts/Test-M365InteractivePilot.ps1). Review it before running. The checksum from the same artifact verifies package integrity, not independent publisher trust.
3. In PowerShell 7.2 or later, from that working directory, run:

```powershell
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$rid = switch ($arch) { 'X64' { 'win-x64' }; 'Arm64' { 'win-arm64' }; default { throw 'Unsupported architecture' } }
$zip = "Microsoft365AuthRepair-$rid.zip"
$pattern = '^([0-9a-fA-F]{64})\s+' + [regex]::Escape($zip) + '$'
$matchesFound = @(Get-Content -LiteralPath ./SHA256SUMS.txt | Where-Object { $_ -match $pattern })
if ($matchesFound.Count -ne 1) { throw 'Expected exactly one checksum for the native ZIP.' }
$digest = [regex]::Match($matchesFound[0],$pattern).Groups[1].Value
pwsh -NoProfile -File ./Test-M365InteractivePilot.ps1 -Package $zip -ExpectedSha256 $digest -Guided
```

Omit `-Guided` to perform only the package validation, current-user diagnostics, AppX probes and isolated WebView2 controller test. The harness does not automatically reset Outlook, repair WAM, change policies, or sign in. Follow the real application's confirmations for any approved manual repair. Do not bypass execution policy.

## Field acceptance

- First reproduce the actual Outlook loading symptom, if possible. If it cannot be reproduced, record that fact; do not manufacture evidence of the original fault.
- Record pre/post local checks separately from actual New Outlook and Classic Outlook mailbox access, Teams desktop sign-in, and OneDrive sign-in and test-file sync.
- Observe the WebView2 controller result independently. Exit 0 indicates isolated controller initialization and cleanup only; it is not a release certification. Operator answers are explicitly reported as operator observations.
- Copy only the categorical `M365_FULL_PILOT_JSON=` output. No passwords, tokens, SIDs, raw logs or tenant/account identities. Review before sharing.
- Restore the checkpoint when finished. Do not use a production profile for destructive testing.

## Outstanding infrastructure

GitHub-hosted Windows Server 2025 has verified package recovery but does not provide a suitable ordinary-user interactive desktop in this setup. No additional Windows 11 VM or authorized test mailbox has been provisioned. A separately available VM with its own desktop session is required for the remaining acceptance gates. Stable is unchanged.
