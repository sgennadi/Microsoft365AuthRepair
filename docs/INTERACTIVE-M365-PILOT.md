# Microsoft 365 Auth Repair — interactive RC pilot

## Verified baseline

- Verified UI-corrected candidate source: `1625efab18682804b7cbbf616c29d587538ff352`, version 1.0.12-rc.1.
- [Exact x64/ARM64 build artifact](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47438236751/artifacts/15893984432): normal Windows job PASS; separate WebView2 controller job BLOCKED by elevated runner token. See the current [RC acceptance matrix](https://github.com/sgennadi/Microsoft365AuthRepair/blob/feature/v1.0.12-smart-repair/docs/PILOT-1.0.12.md) for newer verified candidates.
- [Real New Outlook package/reset laboratory](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47328166059): PASS, including fixed production ResetScript and corrected native AppX observer. This is not a verified GUI repair or mailbox sign-in.
- [Unified interactive pilot v2 validation](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47426831845): PASS for syntax, synthetic categorical evidence/privacy and actual elevated-context refusal. Positive interactive execution remains NOT RUN.

## Run on an authorized Windows 11 VM

1. Take a VM checkpoint. Use a standard local Windows account and sign in at its own interactive desktop. Do not elevate PowerShell. No tenant or Microsoft account is required for the local-only pilot. Use authorized test accounts only for separately approved cloud sign-in tests, never credentials in the script.
2. Download and extract the outer CI artifact into a working directory. Keep the architecture-specific inner ZIP intact and keep its SHA256SUMS.txt. Obtain the script from [the laboratory script](../scripts/Test-M365InteractivePilot.ps1). Review it before running. The checksum from the same artifact verifies package integrity, not independent publisher trust.
3. In PowerShell 7.2 or later, from that working directory, run:

```powershell
$arch = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
$rid = switch ($arch) { 'X64' { 'win-x64' }; 'Arm64' { 'win-arm64' }; default { throw 'Unsupported architecture' } }
$zip = "Microsoft365AuthRepair-$rid.zip"
$pattern = '^([0-9a-fA-F]{64})\s+' + [regex]::Escape($zip) + '$'
$matchesFound = @(Get-Content -LiteralPath ./SHA256SUMS.txt | Where-Object { $_ -match $pattern })
if ($matchesFound.Count -ne 1) { throw 'Expected exactly one checksum for the native ZIP.' }
$digest = [regex]::Match($matchesFound[0],$pattern).Groups[1].Value
pwsh -NoProfile -File ./Test-M365InteractivePilot.ps1 -Package $zip -ExpectedSha256 $digest -TenantFree
```

The command above runs the tenant-free automatic local-only pilot: package validation, current-user diagnostics, AppX probes, fixed read-only CloudExperienceHost preflight, aggregate-only current-user event provider queries and isolated WebView2 controller initialization. Add `-Guided` only for operator-reviewed GUI cases; `-TenantFree` keeps cloud sign-in and sync outcomes NOT_RUN. Omit `-TenantFree` only for a separately authorized optional sign-in pilot. The harness does not automatically reset Outlook, repair WAM, change policies, or sign in. Follow the real application's confirmations for any approved manual repair. Do not bypass execution policy.

## Tenant-free acceptance

- WebView2 exit 0 means initialization and scratch cleanup verified, not app recovery.
- Cloud preflight READY_NOT_REPAIRED means the read-only prerequisites were verified; no CloudExperienceHost registration occurred. For a positive registration case, use the explicitly approved GUI action on the disposable standard-user profile only.
- The guided local report can record operator-observed CloudExperienceHost registration, PowerShell Deep Repair, and history persistence. Do not mark scheduled Deep Repair PASS unless the actual ordinary-user token and completion receipt are verified. No automatic mutations, scheduled jobs or credential cleanup from the harness.
- Guided mode records distinct operator observations at actual 100% and 200% Windows display scaling, EN/RU/HE including RTL, Live Sign-in Monitor start/stop, and read-only update-channel checks. Do not install an unpublished RC through Updates. No DPI or other system settings are changed by the harness.
- Live-provider evidence contains only status and counts (no event rows, correlation IDs, timestamps or codes). EMPTY does not mean authenticated; ACCESS_DENIED or UNVERIFIED is not a pass.
- All cloud sign-in and sync observations remain NOT_RUN in tenant-free mode. Restore the checkpoint after approved destructive test cases.

## Field acceptance

- First reproduce the actual Outlook loading symptom, if possible. If it cannot be reproduced, record that fact; do not manufacture evidence of the original fault.
- Record pre/post local checks separately from actual New Outlook and Classic Outlook mailbox access, Teams desktop sign-in, and OneDrive sign-in and test-file sync.
- Observe the WebView2 controller result independently. Exit 0 indicates isolated controller initialization and cleanup only; it is not a release certification. Operator answers are explicitly reported as operator observations.
- Copy only the categorical `M365_FULL_PILOT_JSON=` output. No passwords, tokens, SIDs, raw logs or tenant/account identities. Review before sharing.
- Restore the checkpoint when finished. Do not use a production profile for destructive testing.

## Outstanding infrastructure

GitHub-hosted Windows Server 2025 has verified package recovery but does not provide a suitable ordinary-user interactive desktop in this setup. No additional Windows 11 VM or authorized test mailbox has been provisioned. A separately available VM with its own desktop session is required for the remaining acceptance gates. Stable is unchanged.
