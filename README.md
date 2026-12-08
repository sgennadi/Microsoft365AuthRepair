# Microsoft 365 Auth Repair

**Published Stable v1.1.1** · Final CI 5/5 PASS · Verified release assets · Windows x64 / ARM64 · Portable .NET 10 application · English / Русский / עברית

A Windows utility for diagnosing **Microsoft Entra, Windows Account Manager (WAM), Office sign-in and Office licensing**. It explains what needs attention before offering a repair. Read-only checks do not change account, TPM or BitLocker settings.

> v1.1.1 adds Smart Repair history safeguards, Outlook Loading analysis, Authentication Timeline and FSLogix service, storage configuration and recorded error diagnostics. [Release notes](docs/releases/v1.1.1.md) · [Field checklist](docs/PILOT-1.1.1.md). Published after successful [final Windows CI (5/5)](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48075935457) and [independent publication verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48091167062). Download links below always point to the latest actually published Stable.

See [v1.0.13 release notes](docs/releases/v1.0.13.md), [field acceptance](docs/PILOT-1.0.13.md) and [previous Stable v1.0.10](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.0.10) for rollback. The earlier hosted elevated-token WebView2 refusal was resolved for the exact published x64 package: [actual ordinary-user controller initialization and cleanup passed on Windows Server 2022 and 2025](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47583307873). The [integrated main CI]( https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47584353015) subsequently passed both actual WebView2 and DPAPI current-user round trips on newly built x64 packages on both Windows Server images. See the [scope and evidence](docs/WEBVIEW2-PILOT.md); other field acceptance cases remain separate.

The frozen 1.1.0 development source passed [all five Windows CI jobs](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47846481820), including real active/disconnected RDP and four synthetic FSLogix registry cases on both Windows Server images. See [1.1.0 release notes](docs/releases/v1.1.0.md) and [acceptance checklist](docs/PILOT-1.1.0.md). Real FSLogix VHDX and Microsoft 365 cloud sign-in remain unverified; exact final-version CI and asset verification are required before publication.

The exact [Stable v1.1.0 Windows CI](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47852859385) and [independent release publication](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47892104410) passed. The [v1.1.1 Stable](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.1.1) release freezes nine verified development increments, including [ninth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48072751768). The exact final source is `5159315b92663f218e5d4dcd9c193419f9c7ca45`; [final Windows CI (5/5)](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48075935457) and [independent publication verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48091167062) passed. No new repair command in the release promotion. Actual tenant sign-in, real FSLogix storage, native ARM64 execution and updater installation remain field checks. [Development notes](docs/releases/v1.1.1-preview.1.md).

## Download (published Stable)

| Platform | Download |
| --- | --- |
| Windows x64 (Intel / AMD) | [Microsoft365AuthRepair-win-x64.zip](https://github.com/sgennadi/Microsoft365AuthRepair/releases/latest/download/Microsoft365AuthRepair-win-x64.zip) |
| Windows ARM64 | [Microsoft365AuthRepair-win-arm64.zip](https://github.com/sgennadi/Microsoft365AuthRepair/releases/latest/download/Microsoft365AuthRepair-win-arm64.zip) |

[Latest Stable](https://github.com/sgennadi/Microsoft365AuthRepair/releases/latest) · [SHA-256 checksums](https://github.com/sgennadi/Microsoft365AuthRepair/releases/latest/download/SHA256SUMS.txt) · [Release notes](https://github.com/sgennadi/Microsoft365AuthRepair/releases/latest)

Extract the ZIP and run **`Microsoft365AuthRepair.exe`**. No installer or separate .NET runtime is required. The application targets Windows x64/ARM64 with a declared Windows platform floor of 10.0.17763 (Windows 10 LTSC 2019); supported operating-system servicing and actual API availability still matter. The build runs on Windows Server 2025, with actual ordinary-user x64 WebView2 and DPAPI tests on Server 2022 and 2025; Windows client builds and native ARM64 execution require separate validation.

The [ordinary-desktop Outlook observation CI](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47585645010) also passed synthetic process/window tests for both client names on Server 2022 and 2025. No genuine Outlook client or cloud sign-in was verified. See [Outlook tools](docs/OUTLOOK-TOOLS.md) for exact evidence and limits.

## Features

- **Native First:** ordinary Check, native WAM/Office identity repair, Task Scheduler and event-log inspection no longer require PowerShell. Explicit optional PowerShell subscription checks, Outlook reset and legacy scheduled-worker mode remain available in Advanced. No policy bypass or silent fallback.
- **Simple mode:** Check and Repair are the only main action buttons; the installed version and Updates link remain visible. Advanced opens all other tools without starting another repair.
- **Smart Repair 7.8:** Symptom and previous-attempt evidence; read-only Windows event logs, native WAM services and network/time probes; before/after comparison and local repair history. Optional case metadata keeps the existing anonymous report schema.

- **Check & Diagnose:** Entra device trust/PRT, WAM/BrokerPlugin, Office sign-in prerequisites, network and policy hints, with a recommended next action. The offline error guide recognizes `4o6fs`, `2147942405` and `0x80070005` as access-denied variants; if browser Office works but desktop sign-in fails, it prioritizes local WAM/profile diagnosis.
- **Repair:** Confirmed WAM re-registration, Office sign-in reset and separate **Deep WAM Repair**. Current-user operations use the affected account; administrator wizard supports EXE and independent PowerShell workers for existing profiles. Full Office sign-in reset requires EXE.
- **Outlook tools:** Detect Classic/New Outlook and WebView2, inspect local migration settings, switch the local Outlook preference, open native Windows Repair / Reset settings or explicitly select the optional PowerShell reset for New Outlook. No automatic organization-policy changes.
- **OneDrive Repair:** Read-only checks, confirmed restart/reset, pre-sign-in JSON backup, staged progress, automatic post-check, durable operation guard, recent current-user WAM event evidence, delayed recovery reporting and explicitly confirmed verified per-user installation repair; shared Office identity caches remain untouched. See the OneDrive guide for version-specific behavior.
- **Error lookup:** Includes the reported desktop Outlook failure `AADSTS70008` / `0xCAA20003` / `-895352829` / `3399614467`. Deep WAM Repair is a fallback after unsuccessful ordinary repairs, not a universal fix for an expired token.
- **Administrator task logs:** Per-run worker logs and dispatch errors with HRESULT/Win32 details; task registration is not a claim that sign-in works.
- **Office / Visio / Project:** Office 2024 Volume licensing inventory, KMS/MAK assistance and guarded handling of obsolete Preview keys. Native Microsoft 365 subscription indicators are not verified activation; use the optional Microsoft subscription check or Office File > Account for detailed status.
- **TPM & BitLocker:** Independent read-only checks for TPM, TPM 2.0 lockout, system-drive encryption, Secure Boot, Memory Integrity and DPAPI/domain state. TPM 1.2 lockout is not implemented by the native probe. Unknown is not healthy. Advanced device actions require separate administrator approval.
- **Diagnostics & reports:** Local report preview and an optional, explicitly approved anonymous submission of fixed categorical indicators.
- **Usability:** English, Russian and Hebrew (RTL); high-DPI layout, automatic height within the monitor's work area, activity log and an update checker.

## Quick start

1. Run the EXE **as the affected Windows user** for current-user diagnostics; administrator privileges are not needed for the initial check.
2. Select **Check**. Review the concise recommendation. Use **Advanced** for WAM/Office, device security and the full diagnostic details.
3. Try signing in to the affected Word, Outlook or Teams application. A healthy local check alone does **not** prove Microsoft 365 cloud sign-in.
4. Select **Repair**. Without a fresh complete check it only runs diagnosis; targeted WAM repair still requires confirmation. Deep WAM Repair, Office reset and All users jobs remain in Advanced and require explicit review. Test disruptive actions on pilot profiles.

## Safety and privacy

- Diagnosis is read-only. The app does **not** automatically clear TPM, disable BitLocker, run `dsregcmd /leave` or rejoin a device.
- **Reset Office sign-in** and **Deep WAM Repair** remove local identity data and require signing in again. Deep WAM Repair also removes matching Microsoft generic credentials; it may sign the user out of other Microsoft apps. New Outlook reset may discard unsynced local work. BitLocker operations and recovery-key export are separately gated.
- Reports stay local unless you click **Send anonymously**. Approved reports create a **public GitHub Issue**, so review the exact JSON first. Raw logs, recovery/password keys, user/tenant identifiers and hostnames are not included.
- Anonymous sending requires the separately deployed **Google Apps Script Gateway v4** (`microsoft365-auth-repair/v2`). An older receiver cannot accept the expanded report.

## Documentation

[v1.0.13 notes](docs/releases/v1.0.13.md) · [Changelog](CHANGELOG.md) · [Outlook tools](docs/OUTLOOK-TOOLS.md) · [Administrator repair logs](docs/ADMIN-REPAIR-LOGS.md) · [Build, deployment and verification](docs/DEVELOPMENT.md) · [Native First architecture and limitations](docs/NATIVE-FIRST.md)

**Stable** identifies the release channel, not a guarantee of tenant compatibility. Validate on a pilot device before broad deployment.
