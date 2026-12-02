# Smart Repair 3.0 — development for v1.0.8

Base: published Stable v1.0.7. Work in one development branch; do not publish a new Stable until the agreed scope and verification are complete.

## Phase 1 — contextual evidence and fresh diagnostics

- Categorize exact device join flags and current-user workplace registration separately, including AD + Entra registration and on-premises DRS. Contradictory or missing flags remain UNKNOWN. WAM default authority is only an account-type hint.
- Missing dsregcmd Entra PRT is neutral on confirmed non-Entra-device-joined machines, including Entra registered user contexts and on-premises DRS. Microsoft documents that registered devices may ignore the dsregcmd SSO section. This does not verify WAM authentication or rule out a work-account problem. Entra/hybrid joined machines still require contextual review. Device auth is not applicable when a confirmed non-Entra-joined machine lacks a device-auth status. FAILED. ERROR is unverified rather than disabled/deleted device trust. Prior AADSTS50155 PRT attempts are unscoped advisory evidence because they may belong to a different user on shared devices. No auto-join, leave, TPM or policy changes.
- Retain only categorical dsregcmd fields. Reject nonzero command exit and conflicting duplicate fields; never retain authority URLs or arbitrary diagnostic strings. Do not change anonymous telemetry schema.
- Classic Outlook redirecting to New Outlook is a distinct reported symptom, not an independent Classic login failure. Prefer Outlook review unless the exact documented error, prior completed repairs with continued failure, and existing safety gates match the cleanup-first case. Unknown PRT/WAM readiness is not sufficient for Deep repair.
- If a previous native provider remains blocked, mark that section unverified instead of using its stale result as a new measurement. Freshly completed sections still appear. This preserves resource bounds and prevents stale before/after comparisons from authorizing repair.
- Require recognized join context and known core WAM evidence for a complete guided scan; unknown package health is not a successful check. Preserve actual PRT NO in local comparison even if severity is neutral.

References:
- https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd
- https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token

## Phase 2 — User Profile Health

The normal Check preflight now captures current-user profile type through GetProfileType, HKCU loaded/read status, profile/LocalAppData directories and the five fixed WAM/Office cache locations. Directory inspection checks local fixed-drive paths and each ancestor for reparse points, then opens the existing directory with list/read-attribute access only. Missing caches are normal; denied, redirected, wrong-type and unknown are distinct. No ACL writes, ownership changes, token reads, path or account strings cross the bounded worker protocol. Temporary/mandatory profiles, unverified contexts, unreadable or redirected roots prevent guided repair and EXE identity cleanup. The EXE rechecks the current profile before destructive operations and rechecks cache paths immediately before deletion; these are point-in-time guards, not a guarantee against concurrent path changes. Roaming local cached profiles can be eligible when all checks pass. FSLogix/reparse-backed and redirected profiles may be legitimate but are conservatively held for IT review. No test-file creation or write/delete permission claim. The independent explicit legacy PowerShell worker is unchanged in this phase. Detailed results appear in existing Advanced diagnostic details and a compact preflight summary; no new main buttons. CI validates protocol/classification and a bounded read-only worker, not live profile mutation.

References: https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-getprofiletype and https://learn.microsoft.com/en-us/windows/win32/fileio/obtaining-a-handle-to-a-directory.

## Phase 3 — Bounded sign-in error extraction

The guided symptom dialog accepts a code or a pasted error message of at most 4096 characters; an oversized paste is rejected using a sentinel character. Only a canonical error code enters session evidence. The accepted input is replaced with that code. No raw text is saved, logged or sent; users are asked not to paste credentials or tokens. Multiple distinct AADSTS codes or incompatible HRESULT signals are ambiguous and require manual selection. A single AADSTS code may take precedence over the known CAA20003 wrapper. Signed and unsigned access-denied HRESULTs normalize to 80070005. Parsing has an input-size and regex time bound and rejects non-ASCII numeric code spellings. Existing guide code-only search remains unchanged except for the shared parser and signed decimal lookup. No new automated repair eligibility or main-window controls. Regression checks cover mixed codes, duplicate codes, oversized input, normalization, and raw-input disposal.

## Phase 4 — Enterprise configuration diagnostics

Check reads ten fixed DWORD settings for AppX deployment, workplace registration, Office 16.0 sign-in restrictions, legacy WAM overrides, and FSLogix profile/identity roaming. Machine values use the native registry view; HKCU values are skipped in a wrong-user context. Missing, explicit values and unavailable/invalid values remain distinct. Policy and ordinary Office settings are shown separately without claiming effective precedence. The compact summary and existing Advanced technical details contain only categorical local findings. A detected AppX restriction, sign-in block for both Office account types, or legacy WAM override pauses guided repair and its preflight recheck; the missing-broker path now checks this before recommending re-registration. Organization-only or personal-only sign-in, workplace registration restrictions and FSLogix settings are contextual findings, not automatic failures. No GPO, registry values, tenant policies, ACLs or device registration are modified. This is not an RSoP, cloud Office policy, Intune/MDM or Conditional Access evaluation; it does not prove FSLogix attachment or inspect arbitrary policy values. No anonymous payload changes. Explicit manual repair remains subject to the existing safeguards.

References:
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-applicationmanagement#blocknonadminuserinstall
- https://learn.microsoft.com/en-us/entra/identity/devices/faq
- https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/onedrive-for-business-sync-returns-error
- https://learn.microsoft.com/en-us/entra/identity/conditional-access/concept-continuous-access-evaluation
- https://learn.microsoft.com/en-us/fslogix/reference-configuration-settings

## Phase 5 — Read-only Enterprise CLI

The same portable WinExe accepts `--check` (optional `--json`) for the interactive user and `--check --machine` (optional trailing `--json`) for machine-only diagnostics. The latter is intended for device-context Intune/SCCM/GPO inventory and skips user WAM, HKCU, user token files and profile checks. User mode requires an interactive user context under the existing profile guard; SYSTEM and mismatched/unknown elevated desktop contexts return INCOMPLETE without scanning a different account. No repair, UI, elevation, task scheduling, update or report upload is triggered by these flags.

JSON is written as UTF-8 to caller-redirected stdout (no BOM). The executable accepts no arbitrary output path and creates no report file itself; caller controls file path and permissions. For example:

```powershell
$p = Start-Process -FilePath 'C:\Tools\Microsoft365AuthRepair.exe' -ArgumentList '--check','--machine','--json' -RedirectStandardOutput 'C:\Temp\M365Auth.json' -PassThru -Wait
$p.ExitCode
```

Schema `microsoft365-auth-repair-cli/v1` contains fixed state categories, scope, completion status, exit code and unverified sections. No raw diagnostic text, account/device identifiers, tokens, recovery keys, credential contents, file paths or exception details. Normal user check uses existing bounded scan including Microsoft HTTPS reachability (not an authenticated sign-in); machine mode uses fixed isolated device probes, machine service checks, local machine settings and Click-to-Run inventory. User sign-in is never verified by this CLI. Exit 0 means no detected review finding in the checked scope, not a healthy tenant or successful sign-in. 10 means review required; 20 means partial/unverified (takes precedence over 10, with review_required retained); 2 invalid arguments; 3 output/process failure. Provider failures and deadline return a minimal partial JSON, not false success. The caller must capture stdout and wait for the process; the WinExe subsystem is not a conventional attached console executable. Outer diagnostic deadline 75 seconds. Machine scope is tested in Windows x64 CI; ARM64 compilation and live interactive/domain/SYSTEM pilot remain separate verification requirements.

## Phase 6 — Update integrity review

The pinned public UniversalUpdater implementation requires a GitHub API asset SHA-256, exact repository/asset URL, HTTPS and allowed CDN redirects, size limits, ZIP safety and PE architecture checks. It uses File.Replace, a backup, post-install GUI self-test and a persistent failure hold. This is digest integrity relative to the GitHub release source, not independent publisher authentication or Authenticode.

The app handoff now fetches the release metadata again after the parent exits and refuses stale/mismatched version, channel, asset or hash. It checks that both staging files are in the expected local staging directory, rejects reparse points along existing ancestors, holds read-only handles with no write/delete sharing through the transaction, and recomputes the EXE digest directly from the sole verified ZIP entry. The installed EXE is checked before the health-probe process starts and again before restarting either the new or restored version. Regression tests exercise archive/EXE binding with a deliberately modified EXE whose locally supplied hash matches the modified bytes.

Automatic elevated installation and UAC handoff are temporarily disabled: the existing shared module's default staging, state and receipts are user-profile paths, not an independently verified protected machine transaction. Elevated operators may still check and open the release page. Non-elevated updates require a writable local install directory. No elevated helper or automatic backup cleanup runs. Manual admin deployment remains available. This does not eliminate concurrent same-user tampering or establish publisher identity; Authenticode or a separately signed release manifest and an independently reviewed protected staging/ACL design are still needed before restoring privileged automated deployment.

## Phase 7 — Protected machine workspace foundation

Added a separate fixed NTFS workspace under Program Files for a future machine updater, with explicit protected SYSTEM/Administrators-only DACL and trusted ownership at directory creation. Existing directories must already have the expected ACL; never take ownership or reset permissions on an existing directory. Verify all parent directories for reparse points, trusted owners and non-administrator mutation/replacement rights before creating anything. Verify the root and individual state/helpers/receipts subdirectories independently. Strict checks may reject legitimate custom enterprise ACLs; that is intentional fail-closed behavior. No production update path calls the workspace creator yet.

Added a fixed internal CI-only self-test for ACL classification and creation/verification of random empty test directories in Program Files, with nonrecursive cleanup. Non-elevated runners explicitly skip the real filesystem test. Existing user updater receipt I/O now refuses elevated access, rejects linked paths and writes a new receipt atomically; an invalid helper-directory path must not break normal GUI startup.

Machine installation remains disabled until signed publisher evidence and protected staging, transaction, health test and rollback are integrated and exercised end to end. The new workspace alone does not establish trust in an unsigned executable.

## Remaining agreed scope

Pilot verification across Windows versions. Keep Check / Repair / Advanced layout and local-first data handling. Do not add an automatic destructive operation, upload or security policy bypass.

CI checks pure classification, stale-query rejection, redirect scenario and existing regression tests. Live login, repair mutations and actual tenant/device configuration require pilot validation.
