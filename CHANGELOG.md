## 1.1.3 — Smart Repair 9.0 final build candidate (publication pending)

Five increments: combined evidence, adaptive WAM repair history, ten new Entra error guides, evidence-aware recovery plan and directional post-repair review. Existing compact UI, execution safeguards, current-user scope, explicit consent, history format and anonymous report contract remain unchanged. Frozen development source `4ba40655bc9469222fbc31236f691af9ce242a54`; [cumulative Windows CI](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48248965245) must pass all five jobs before this version promotion is integrated. Final promotion changes metadata and updater transition fixtures, not repair commands. Exact final CI and independent publication verification required; published Stable remains 1.1.2 until release verification. [Release notes](docs/releases/v1.1.3.md) · [Pilot checklist](docs/PILOT-1.1.3.md).

## 1.1.2 — Published Stable (2026-12-08)

Stability and performance release, frozen development source `1e7057f8af7b7c84c2fae75b44098d11941391a7`. Five completed development runs passed all five Windows jobs (25/25); one intermediate run was superseded, not counted as a pass. [Frozen source CI](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48135890587). Parallel WAM and network observations, separate Office inventory/activation budgets, single-flight retry guards, frozen diagnostic results and monotonic Activity timings. Direct Repair requires a fresh completed preflight within a 30-second observation budget; unavailable or unfinished preflight stops repair. Final promotion changes version metadata and adds update transition fixtures only. No new repair execution changes. [Final Windows CI (5/5, attempt 2)](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48141209924) on `7c7e58272d291aee022efa249a3acd5ba27acd68` and [Independent publication verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48155300229) passed. Initial Server 2022 baseline WebView2 timeout and unverified lab cleanup passed on repeat of the same build; original failure remains recorded. [v1.1.2 Stable](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.1.2) is published with both ZIPs and SHA256SUMS.txt. Real tenant sign-in, native ARM64 execution, actual updater installation and performance/memory benchmarks remain field checks. [Release notes](docs/releases/v1.1.2.md) · [Pilot checklist](docs/PILOT-1.1.2.md).

## 1.1.1 — Published Stable (2026-12-08)

Version-only promotion and update-transition test fixtures for frozen source `f98e8be24b1f4101a43d74c81ee3f47f68e0c80b`. Smart Repair history review and FSLogix advisory integration, Outlook Loading history/window analysis and Authentication Timeline, read-only SCM/storage metadata and recorded container error diagnostics. All nine development increments passed five-job Windows CI, including [ninth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48072751768). Exact [final Windows CI (5/5)](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48075935457) on `5159315b92663f218e5d4dcd9c193419f9c7ca45` and [independent publication verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48091167062) passed. [v1.1.1 Stable](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.1.1) is published with both native ZIPs and SHA256SUMS.txt. No new repair execution or authorization logic in this promotion. Real tenant sign-in, FSLogix containers/Cloud Cache and native ARM64 execution remain field checks. [Release notes](docs/releases/v1.1.1.md) · [Pilot checklist](docs/PILOT-1.1.1.md).

## 1.1.1-preview.1 — Development (not published)

Outlook Loading history advisory in Recovery Plan: distinguish local operation completion, first recorded failure and later reported sign-in. Only a fresh complete affected-user Check and an unambiguous latest bounded WAM/application record explicitly scoped to the selected Outlook client are accepted. Missing, malformed, overlapping or superseded history is not evidence of recovery. No new automatic repair, polling, persistence, account inference or report upload. EN/RU/HE tests added; [first increment Windows CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47909009663). Second increment adds a bounded Authentication Timeline to the completed Live Sign-in Monitor sample: existing fixed events plus local WAM/application/latest OneDrive history timestamps, chronological ordering, explicit partial coverage and separate user-reported outcomes. No app/identity attribution of events, new logging or repair. [Second-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47911680162). Third increment prioritizes read-only Outlook window/startup review before a separate Runtime finding for four fresh selected-client Loading observations; responsive/unknown and repeated sign-in prompt routes unchanged. The same Recovery Plan order preserves existing higher-priority gates. No new repair action. [Third-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47917123411). Fourth increment adds read-only fixed local FSLogix SCM service configuration/status evidence alongside registration, conservative independent advisory findings and stricter actual ordinary-user lab absence verification. No service actions or repair gate changes; real container test still open. [Fourth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47933398425). Fifth increment adds privacy-preserving Profile/ODFC storage metadata and documented VHD/VHDX/configured access-mode categories; conflicting or missing settings are separate advisories, not live attachment or Cloud Cache health tests. Native registry API self-test added using a disposable HKCU fixture and cleanup verification. [Fifth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47935319289). Sixth increment classifies bounded recorded Win32 errors per existing FSLogix session record, with status pairing, consistency checks, four-byte bounded reads of fixed session and flag fields, no raw values and eight synthetic real HKCU cases. No current lock or storage health assertion. [Sixth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47939635348). Seventh increment adds a bounded independent FSLogix advisory stage to fresh, scoped unresolved Recovery Plans without changing repair decisions, authorization or existing steps. [Seventh-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47986297965). Eighth increment defers repeated guided WAM offers for an unambiguously unresolved latest same-app/same-kind operation in a fresh complete uncapped history, and hardens Loading History against older overlapping or capped records. Manual repair and existing security gates unchanged. [Eighth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47988100266). Ninth increment unifies fresh WAM history review before a guided offer and its pre-confirmation reread; only consecutive unambiguous matching operations justify repeated-failure guidance. Existing execution and manual safety gates retained. [ninth-increment CI passed 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48072751768). [Development notes](docs/releases/v1.1.1-preview.1.md).

## 1.1.0 — Published Stable (2026-12-07)

Final-version promotion of frozen development source `9b0230c8285dfb48585f5b1bff76792ce7f9d6cc`, without repair behavior changes. [Full development CI 5/5](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47846481820): real ordinary-user active and disconnected RDP, independent WTS state 4, four synthetic real HKCU FSLogix ODFC record cases and cleanup, WebView2/DPAPI and Outlook fixtures on both Windows Server 2022/2025; both 192 DPI labs passed. Exact final build and asset verification required. Actual FSLogix containers, genuine cloud sign-in and native ARM64 execution remain field checks. [Release notes](docs/releases/v1.1.0.md). Exact [final CI](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47852859385) and [publication with independent draft asset verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47892104410) passed. v1.1.0 is published Stable.

## 1.1.0-preview.1 — Development (not published)

Smart Repair 8.0 first increment: Outlook review guidance distinguishes all six process-window states, including bounded timeouts, with single-client and reported-trial guards. Real hung-window synthetic fixtures added for both client names. EN/RU/HE regression cases and full Windows CI required. First-increment CI passed all five jobs. Second increment adds typed Classic profile/default-reference and Autodiscover policy guidance, optional selected-scenario Check integration, and interpretation of the existing explicitly approved network sample. Second-increment CI passed all five jobs. Third increment adds localized, scoped Outlook recovery sequences, fresh Check/browser prerequisites and explicit stop conditions in Recovery Plan. Third-increment CI: all five jobs passed. Fourth increment adds Teams and OneDrive recovery sequences with app-specific web prerequisites, separate sync verification, and stop conditions. Fifth increment consolidates app-specific stop gates across targeted and generic recommendations and adds cross-app regression fixtures. Fourth- and fifth-increment CI passed. Enterprise diagnostics first increment adds optional read-only RDP and FSLogix configuration/current-user record categories in Check details. Second increment adds normal-status-only Reason categories and state-specific localized guidance without changing repair eligibility. Third increment adds SCA deployment/policy and token-roaming hints, and bounds default-directory counts to verified local paths. First three enterprise increments passed Windows CI. Fourth increment integrates FSLogix/SCA advisory findings into Root Cause Analyzer separate checks with complete/fresh ordinary-user context and unchanged cause ranking. Fourth enterprise increment passed Windows CI. Fifth/sixth increments pause native EXE and standalone PowerShell WAM operations on positively observed Explorer ownership/parallel-session conflicts. PowerShell 5.1/7 synthetic fixtures and native session guard passed all five CI jobs. Seventh increment adds advisory WTS connection state and visible matching account-label categories; no new repair eligibility. WTS CI passed all five jobs. Eighth increment adds a shared same-host per-SID WAM mutex and synthetic contention tests. Concurrency and stabilization CI passed; real simultaneous-session acceptance remains open. Stabilization adds native lock-refusal logging, exact update-channel transition fixtures and a release acceptance checklist. No new automatic repair action. Stable v1.0.14 remains unchanged.

## 1.0.14 — Stable release build (2026-12-06)

Compact DPAPI and Update Center; actual isolated ordinary-user desktop acceptance for WebView2, synthetic DPAPI and Outlook fixtures; EN/RU/HE 192 DPI on both hosted Windows Server images. The preceding source passed all five jobs; final-version publication requires its own successful complete CI and independent draft asset verification. Existing repair and security guards retained. [Release notes](docs/releases/v1.0.14.md) · [Field checklist](docs/PILOT-1.0.14.md).

## 1.0.13 — Published Stable (2026-12-06)

Smart Repair 7.8 final-version promotion from the frozen, verified preview. No repair behavior or production guard changes. The final Windows build, exact version/architecture/hash checks and draft asset verification passed; the public release was published. The original elevated-token controller refusal was a documented publication limitation, not a pass. Subsequent [real ordinary-user desktop tests](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47583307873) passed for the exact published x64 EXE on Windows Server 2022 and 2025, including verified cleanup. DPAPI, tenant field acceptance, physical ARM64 execution and remaining field cases are separate. See [release notes](docs/releases/v1.0.13.md) and [pilot checklist](docs/PILOT-1.0.13.md).

## 1.0.13-preview.1 — Intelligent Diagnostics (development)

Explicit Outlook Loading and sign-in-loop scenarios, read-only app-specific guidance, preserved policy/history gates and scoped outcome attribution. See [preview notes](docs/releases/v1.0.13-preview.1.md). CI and field verification required; no public release.

## 1.0.12 — Stable build (public release pending)

Final-version build from the frozen and CI-tested v1.0.12 RC lineage. No repair behavior changed in this version promotion; the new package requires its own CI verification. See [release notes](docs/releases/v1.0.12.md), [field acceptance](docs/PILOT-1.0.12.md) and [next roadmap](docs/ROADMAP-1.1.md). The published Stable channel remains v1.0.10 pending separate publication review.

## 1.0.12-rc.1 — Internal release candidate (not published)

1. Smart Repair 6.0 with read-only Root Cause Analyzer, relevant app-specific WebView2 review and a localized Recovery Plan.
2. Bounded current-user Live Sign-in Monitor; isolated WebView2 initialization, registration and file diagnostics, guarded missing Runtime setup with explicit pending review.
3. Unified local repair history, categorical WebView2 operations, seven-day repeat guidance and a fresh common preflight for recommended WAM repairs.
4. Current-user and 15-minute scan guards, scope invalidation, post-consent running-app/context checks, retained independent manual repair confirmation.
5. x64/ARM64 packages, exact metadata and checksums; all 33 normal Windows CI steps passed on the preceding source. RC build and real standard-user Windows tests remain separate gates. Stable publication stays disabled.

[Candidate notes](docs/releases/v1.0.12-rc.1.md) · [Pilot checklist](docs/PILOT-1.0.12.md)

## 1.0.11-rc.1 — Development candidate (not published)

1. Responsive Advanced cards and shared Outlook, OneDrive and Teams Tools layout, common footer and DPI-aware buttons.
2. Native Teams package and WebView2 checks, app-specific Smart Repair guidance and time-limited guarded Windows settings route.
3. Combined repair history, local app-specific before/after observations, explicit sign-in attribution and later reported recovery for Outlook/Teams. Local command completion does not verify sign-in.
4. Updater release-source checks, preserved interrupted-update evidence and RC receipt validation.
5. Node.js 24 CI, separate candidate metadata and disabled Stable publication. Candidate and Windows pilot checks remain distinct release gates.

[Candidate notes](docs/releases/v1.0.11-rc.1.md) · [Pilot checklist](docs/PILOT-1.0.11.md)

## 1.0.10 — Stable (2026-12-02)

1. OneDrive diagnostic continuity: ambiguous/unverified installations block mutations but do not prevent separate account and network checks.
2. Categorized OneDrive installation scope and local account-slot hints; fixed credential-free OneDrive HTTPS transport sample and official reinstall guidance.
3. Recent AAD event 1098 query filters by the process SID before the existing record cap. System/unattributed events are excluded, no successful authentication is implied.
4. Smart Repair routes explicitly selected OneDrive Loading/sign-in/sync symptoms to a fresh read-only app check. The simple view retains two main buttons. Reported web failure disables Reset/Refresh in the guided dialog.
5. Persist the last OneDrive operation and a separate user-reported outcome, including delayed recovery; review before repeating a repair. No artificial waiting period or causal inference.
6. Verified native Authenticode installer preflight, guarded interactive per-user installation repair and durable setup-completion marker; no unattended uninstall or cache deletion.
7. Same-user updater hardening: pinned file handles, parent identity, per-target locks/receipts and exact rollback hash verification. Elevated replacement remains disabled.
8. Windows CI and release package checks passed; real sign-in/sync and physical ARM64 still require field validation.

[Release notes](docs/releases/v1.0.10.md) · [Published release](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.0.10)

## 1.0.9 — Stable (2026-12-02)

1. OneDrive Repair displays progress stages, concise recommendations and clear action outcomes; Copy diagnostics exports only the categorical report.
2. Automatic read-only post-check after repair; current-user process ownership and guarded one-time best-effort start after reset.
3. Per-profile exclusive operation lease and durable pending-reset marker. Uncertain results block further repair until reviewed.
4. No automatic shared identity reset, forced process kill or repeated reset; actual sign-in and sync require field validation.
5. WAM account mismatch CAA100D8/CAA5011E guidance, bounded user-scoped event 1098 diagnostics, before/after samples and Windows Accounts settings. Fresh evidence checked under the repair lease.

6. Incomplete token-event evidence is surfaced in the UI and current-user Enterprise CLI; machine-only mode remains unchanged.

[Release notes](docs/releases/v1.0.9.md) · [Pilot checklist](docs/PILOT-1.0.9.md)

## 1.0.8 — Stable (2026-12-02)

1. Smart Repair 3.0 contextual join/registration diagnostics and safer repair recommendations.
2. Read-only profile health, enterprise settings and bounded pasted-error recognition.
3. Enterprise CLI with machine/user scopes, local JSON and exit codes.
4. Revalidate GitHub metadata and bind EXE to verified ZIP; automatic elevated installation remains disabled.
5. Explicit stable publication gate; packaged x64/ARM64 PE and version checks.
6. Separate OneDrive Repair with fixed-path diagnostics, policy review, restart/reset and pre-sign-in JSON backup.
7. Separate native CloudExperienceHost registration, Microsoft known-issue guidance, OneDrive error codes and read-only Office build/update-channel evidence.

[Release notes](docs/releases/v1.0.8.md) · [Pilot checklist](docs/PILOT-1.0.8.md)

## 1.0.7 — Stable

1. Native First: ordinary Check, WAM re-registration, Full Reset and Deep WAM Repair use C# and Windows APIs instead of launching PowerShell.
2. Native AppX inspection checks the exact current-user BrokerPlugin and New Outlook families. Unverified package status is not healthy. Registration uses the fixed Windows system manifest with bounded execution, HRESULT details and post-registration verification. Full Reset stops before identity cleanup if preparation fails.
3. Task Scheduler registration, launch, inventory and guarded maintenance use native COM. Existing PowerShell tasks remain recognizable; foreign tasks, uncertain states, active instances and child folders protect shared workers from cleanup.
4. Event logs use bounded native Windows Eventing queries. TPM 2.0 lockout uses a fixed read-only capability request; unsupported TPM 1.2 and blocked requests remain UNKNOWN.
5. Outlook tools prefer the Windows Repair / Reset settings page. Optional automatic PowerShell reset still requires separate confirmation. Opening Settings does not verify completion.
6. Ordinary subscription checks report native local indicators only. The optional Microsoft subscription check remains in Advanced > Diagnostics & reports. Local indicators are not verified activation; volume licensing is unchanged.
7. Simple / Advanced UI, EN/RU/HE, explicit approvals, update channels and rollback, read-only security boundaries and anonymous report privacy are retained.

[Stable v1.0.7 notes](docs/releases/v1.0.7.md)

## 1.0.6 — Stable

1. Simple mode opens by default with Check and Repair, concise status, Advanced and a compact Updates link. Back to Simple returns to the current-user scope.
2. Smart Repair 2.0 combines known error codes, Outlook browser/desktop symptoms and earlier repair outcomes. Guided repair requires suitable evidence, fresh preflight and separate consent.
3. Windows Event Log Analyzer reads a bounded selection of AAD, AppX, AppModel and device registration errors. Native WAM service inspection distinguishes disabled, missing, stopped-on-demand and unverified services.
4. Network & time checks DNS, HTTPS/TLS, proxy configuration hints and Windows Time without changing Windows settings or bypassing certificate validation.
5. Before/After comparisons correlate local measurements with direct repair Run IDs. Local Repair History retains up to 100 recent direct records; scheduled administrator jobs remain separate.
6. Opt-in anonymous case metadata adds a known error category, direct repair method and user-reported sign-in result using the existing envelope and 29-signal contract. No history or raw logs are uploaded.
7. Update Center has current release notes and remains available from both views. Stable is the default channel; Preview, explicit installation approval and rollback are preserved. Work-area sizing accounts for high DPI and small monitors.


[Stable v1.0.6 notes](docs/releases/v1.0.6.md)

## 1.0.5 — Stable

1. Add Deep WAM Repair, a cleanup-first recovery for matching cases after ordinary WAM/Office repairs fail. Supports EXE and standalone PowerShell workers for existing user profiles; explicit approval and fresh sign-in are required.
2. Add New Outlook MSIX and WebView2 detection, Outlook tools for local switching/migration preferences, Windows Repair settings and app-only Reset.
3. Record the reported desktop Outlook case with `AADSTS70008`, `0xCAA20003`, signed decimal `-895352829` and unsigned decimal `3399614467` in the EN/RU/HE offline error guide.
4. Keep repair failure details accessible without an initial scan. Correlate per-user worker logs with scheduler history, show HRESULT/Win32 errors, and distinguish task registration from actual repair completion.
5. Preserve the affected-user context, explicit confirmation, bounded diagnostics, report privacy, TPM/BitLocker/Entra safeguards, and existing receiver configuration.
6. Extend Windows CI with Windows PowerShell 5.1 native-helper compilation, pure credential predicate tests and legacy-task compatibility checks. Live Outlook sign-in and disruptive repairs still require field verification.

[Stable v1.0.5 notes](docs/releases/v1.0.5.md)

## 1.0.4 — 2026-12-01 — Stable

1. Add exact offline recognition for Microsoft sign-in tag `4o6fs`, decimal code `2147942405`, and `0x80070005` (E_ACCESSDENIED) without asserting TPM/WAM hardware failure.
2. When the same account signs in successfully in a browser but fails in desktop Office, prioritize affected Windows user WAM/BrokerPlugin/profile inspection before any reset.
3. Provide EN/RU/HE error guidance, reviewed Microsoft Learn links, as-you-type lookup, and strict parser/GUI regression checks.
4. Preserve user consent, Office/Entra security boundaries, BitLocker safeguards and the separate Google receiver deployment requirement.

[Stable v1.0.4 notes](docs/releases/v1.0.4.md)

## 1.0.3 — 2026-11-16 — Stable

1. Automatically fit the main window height to live diagnostics and expanded/collapsed results, within the active monitor's taskbar-aware working area.
2. Preserve maximized or manually resized windows; coalesce layout events and leave width unchanged.
3. Keep scrolling available when Office/WAM and TPM/BitLocker results are taller than the monitor.
4. Add deterministic 100%/200%-DPI window-height tests and a WinForms layout wiring smoke-test. No change to TPM/BitLocker actions or anonymous-report consent.

[Stable v1.0.3 notes](docs/releases/v1.0.3.md)

## 1.0.2 — 2026-11-16 — Stable

1. **Fix GUI clipping:** independent scrollable viewport with content-sized WinForms rows; readable WAM/Office results above TPM/BitLocker; no cut-off lower diagnostic sections on smaller monitors.
2. **Make show/hide functional:** WAM/Office and Activity use explicit expanded state and zero-height collapsed rows, rather than relying on child Visible while nested in a not-yet-shown form. Preserve device-security status when WAM/Office is collapsed.
3. **Fix the report review highlight:** JSON opens unselected at the top, with focus on Keep local. Manual selection, Ctrl+A and Ctrl+C still work. Send requires explicit user action.
4. **Security diagnostics:** independent read-only, bounded TPM/BitLocker WMI/DPAPI/Secure Boot/HVCI/VM status with partial-coverage reporting. Administrator-only BitLocker actions remain separately gated; no automated TPM Clear.
5. **Anonymous reporting:** 29 strictly enumerated Entra/WAM, Office and device statuses. Existing public Google gateway must advertise v4/M365 v2; no silent downgrade to the older six-field contract or upload before consent.
6. **Stable build:** separate Windows x64 and ARM64 self-contained ZIPs, matching SHA-256 manifest, UI and read-only worker regression checks. Live Office sign-in and real EN/RU/HE high-DPI field review remain outside CI.

[Stable v1.0.2 notes](docs/releases/v1.0.2.md)

## 1.0.1 — 2026-11-16 — Stable

1. Smart Repair Center: evidence-based WAM/Entra/Office recommendations and non-destructive preflight.
2. Office/Visio/Project 2024 Volume activation inventory and conservative Preview-key handling; Microsoft 365 subscription state is separate and read-only.
3. Office WMI rows are explicitly identified as licensing records/templates, not additional installed copies. Reports include only allowlisted Office installed/activation categories and coarse record counts, never license keys, endpoints or identity data.
4. Controlled Current user and All users repair workflows; protected task history and explicit selected failed-WAM retry at next sign-in only.
5. Optional audited Microsoft Graph Correlation ID lookup via Device Code or certificate, adapted from BitKeyBridge with AuditLog.Read.All only and process-memory token reuse.
6. Per-user post-repair local recheck, explicit user-reported Office app sign-in status, compact EN/RU/HE HiDPI UI and validated updater flow.
7. Stable Windows x64/ARM64 CI, GUI/self-tests, script parsing, safe background-worker tests and immutable release ZIP/SHA-256 validation. Real tenant/KMS, domain task execution, ARM64 hardware and RTL/200% DPI field tests remain required.

[Stable v1.0.1 notes](docs/releases/v1.0.1.md)

## 1.0.1-preview.18 — 2026-11-16 — Preview

1. Introduced an evidence-based Smart Repair recommendation and read-only preflight (running apps, Microsoft HTTPS transport, clock and AppX policy hints).
2. Added separate 2024 Volume and Microsoft 365 subscription activation health. Optional Microsoft-supplied vnextdiag remains read-only and raw identity/license output is never kept.
3. Explicitly confirmed retry of a selected, verified failed WAM task only at the next sign-in; never auto-retry an Office identity reset.
4. Optional Entra sign-in audit via Graph Correlation ID, Device Code or certificate, adapted from BitKeyBridge. Enforces audit-only Graph permissions and memory-only session reuse.
5. Post-repair local recheck and distinct user-reported application sign-in verification, without claiming a cloud sign-in was proven.
6. Compact localized EN/RU/HE UI, DPI-aware Smart Repair and verification controls.
7. Added pure decision and security-policy self-tests. Stable 1.0.0 unchanged; live Microsoft 365/Entra and 100/150/200% DPI pilot still required.

## 1.0.1-preview.17 — 2026-11-15 — Preview

1. Added a localized read-only All users status viewer with refresh and wrapped HiDPI table.
2. Record per-task metadata in protected local ProgramData and cross-check per-user attempted/success/failure markers against current Task Scheduler state.
3. Treat absent tasks, missing receipts and scheduler-only completion as unconfirmed; a WAM worker success is never proof of Office sign-in.
4. Do not auto-clean error/attention tasks. Preserve queued/running workers and existing administrator-only explicit cleanup.
5. Rename the All users main check to “Check this account only” to avoid confusing account-scoped health diagnostics with bulk task tracking.
6. Add UI/logic smoke tests. Stable 1.0.0 remains untouched; 200% DPI, RTL, and live domain task execution require a Windows pilot.

## 1.0.1-preview.16 — 2026-11-15 — Preview

1. Removed unused Current user wizard, portable EXE self-deletion and cleanup helper command line; current-user repair stays direct.
2. Hid duplicate repair buttons in All users mode; its setup wizard remains the single bulk-operation entry point.
3. Added existing-profile counts and estimated immediate/next-logon task totals to the bulk-action confirmation, using the reviewed profile list for scheduling.
4. Automatically repeat read-only WAM/Office health checks after a successful direct current-user repair, never for queued all-user tasks.
5. Moved Open local logs into compact Diagnostics & reports links, removed one oversized main-screen button.
6. Renamed the wizard's passive choice to accurately describe session-only preferences, and included intended action in the summary.
7. Stable v1.0.0 unchanged. GUI/CI success is not proof of real Office sign-in or Task Scheduler completion.

## 1.0.1-preview.15 — 2026-11-15 — Preview

1. Live, offline error-code and problem-name search removes the oversized Explain button.
2. Show full copyable Office 2024 GVLK in its own row and surface hidden WMI Preview entries, with safe review/cleanup only for strictly identified Preview keys.
3. Replace Settings with scope-aware Setup: Current user includes opt-in portable cleanup; All users retains method, schedule and action in its mini wizard.
4. Add optional administrator-only review and cleanup of verified completed/expired per-user Task Scheduler jobs. Shared PS1/EXE workers can be removed only when no tasks remain; pending and running users stay protected.
5. Preserve independent repair/UAC/destructive-action approvals and Stable v1.0.0.

## 1.0.1-preview.14 — 2026-11-15 — Preview

1. Automatically suggest the official Microsoft KMS Client Setup Key (GVLK) for six verified Office, Visio and Project 2024 Volume editions.
2. Show the public GVLK in a read-only, copyable inline field; select it automatically when KMS mode is used.
3. Block GVLK suggestions for Retail, subscription, unknown Preview 2026 and mismatched Office product identities.
4. Automatically prioritize the activated Office record over unlicensed WMI template entries, and block unnecessary key changes when an edition is already licensed.
5. Make KMS discovery automatic, replace large Refresh/Find KMS buttons with compact links, and reduce unused dialog space.
6. Separate Settings and the labeled Language selector in the main header, with DPI-aware text wrapping.
7. Keep manual KMS configuration and explicit Preview-key removal consent; Stable v1.0.0 untouched.

## 1.0.1-preview.13 — 2026-11-15 — Preview

1. Added source-linked Microsoft Learn troubleshooting paths with a local sign-in-code and symptom browser.
2. Implemented C# read-only vNext, SCA and Click-to-Run licensing checks without VBS/PS1.
3. Added Office/Project/Visio 2024 Volume licensing inventory, optional DNS-based KMS discovery and manual KMS/MAK entry.
4. Added a strict Office-only identity gate, last-five Preview key recognition, explicit removal approval and second confirmation before removing a verified Preview key before KMS/MAK replacement.
5. Protected unrelated Office/Windows products, unsupported 2026 Preview and Microsoft 365 subscriptions from automatic key changes. Stable unchanged.

## 1.0.1-preview.12 — 2026-11-15 — Preview

1. Added a three-step All users setup wizard opened on scope selection, with EXE vs PowerShell, task timing, and a safe optional follow-on action for existing Windows profiles.
2. Continued the chosen action through UAC as a non-executing review intent, requiring the existing separate confirmation.
3. Added Collapse results / Expand results for the main Check & Diagnose panel without losing the last result or technical details.
4. Added an EN/RU/HE offline sign-in error-code explainer for WAM, PRT, MFA, Conditional Access, account, and TPM cases.
5. Preserved established repair, scheduling, updater and reporting paths and Stable 1.0.0.

## 1.0.1-preview.11 — 2026-11-15 — Preview

1. Added six compact diagnostic signal tiles with localized status text, without revealing device or user identifiers.
2. Represented absence of AD/Entra join as neutral (configuration-specific), and unavailable values as unknown rather than healthy.
3. Auto-sized Settings, Diagnostics & Reports, and Send anonymously to the monitor work area; wrapped long RU/HE text and consent.
4. Kept raw technical diagnostics behind Show technical details. No change to repair, reset, updater, Google receiver, or Stable v1.0.0.

## 1.0.1-preview.10 — 2026-11-15 — Preview

1. Make local report capture asynchronous to avoid freezing the WinForms diagnostics screen during AppX or dsregcmd checks.
2. Remove redundant inline raw JSON preview; Send anonymously remains the only exact JSON review screen.
3. Rename saved-report action for clarity and prevent simultaneous collection via the report window controls.
4. Preserve explicit user Send action, Google gateway contract, existing stable release and WAM repair paths.

## 1.0.1-preview.7 — 2026-11-15 — Preview

1. Added EXE versus standalone PowerShell worker choice for scheduled WAM re-registration across existing profiles.
2. Added "Only create tasks — run at next sign-in" mode so active users are not disturbed immediately.
3. PowerShell worker remains functional after deletion of the original EXE, supports only non-destructive re-registration and respects execution policy.
4. UAC handoff preserves task mode and deferred scheduling selection without auto-running.
5. Extended x64 GUI self-test and Windows CI with protected PowerShell resource/syntax checks; stable release unchanged.

## 1.0.1-preview.6 — 2026-11-15 — Preview

1. Restricted All users processing to Windows profiles already present on this PC; no first-ever sign-in repair.
2. Removed the unnecessary new-profile HKLM Run deployment and the --first-logon worker path.
3. Added safe legacy HKLM Run cleanup for administrator-initiated all-users operations.
4. Retained protected ProgramData worker EXE and SID-specific scheduled logon tasks, independent of the user's portable EXE path.
5. Extended CI to verify valid-looking legacy first-logon commands cannot run.

## 1.0.1-preview.5 — 2026-11-15 — Preview

1. Update replaces the EXE automatically with the canonical UniversalUpdater transaction, rollback and health-check before restart.
2. Privileged installations continue through explicit UAC and a protected admin-only helper, rather than forcing manual ZIP extraction.
3. All users supports future first-time sign-ins through an optional 90-day per-machine, one-time-per-new-profile campaign, excluding already-queued existing profiles.
4. Optional portable EXE self-deletion after a successful current-user operation; the protected shared worker remains available for offline users.
5. Added worker argument and safety self-tests, while keeping the stable release, diagnostic consent and normal non-admin current-user repair unchanged.

## 1.0.1-preview.4 — 2026-11-15 — Preview

1. Show the actual current desktop username beside the scope selector.
2. Rename All local Windows profiles to All users on this PC (including locally cached domain profiles).
3. Keep current-user repair/reset non-elevated. Request UAC only on a confirmed all-users operation; never execute immediately after elevation.
4. Clearly identify scope, rights and reauthentication impact in Advanced.
5. Add a read-only Check receiver and actionable reporting errors for missing Google Apps Script configuration; never mark an unconfirmed report as delivered.

## 1.0.1-preview.3 — 2026-11-15 — Preview

1. Replaced Download & verify with a one-click Update and same-user transactional updater helper.
2. Added post-update GUI health check, automatic relaunch and .bak rollback on failure.
3. Unified 16 modern rounded buttons across Main, Updates and Diagnostics, with HiDPI and keyboard accessibility.
4. Simplified channel switching and update checks; current-version changelog is available even without a new update.
5. No change to Stable v1.0.0, WAM recovery, or the consent requirement for diagnostics.

## 1.0.1-preview.2 — 2026-11-15

1. Moved Diagnostics & Reports beside Repair and fixed literal button ampersands.
2. Backward-compatible loading of original pending WAM report format.
3. Improved handling of locally saved GitHub delivery receipts.

## 1.0.1-preview.1 — 2026-11-15 — Preview

1. Added update progress (percentage, transferred MiB and Cancel).
2. Show installed version in title bars and available update on the main button.
3. Simplified Update Center; fixed Preview + Stable checks and short numbered What's New.
4. Integrated shared anonymous diagnostics submission with user consent, strict preview and legacy pending-report support.
5. Stable 1.0.0 remains unchanged.

# Changelog

## 1.0.0 — 2026-11-15 — Stable baseline
- Promoted `0.1.0-preview.2` to the first stable baseline without changing repair/reset behavior.
- Kept .NET 10 self-contained x64/ARM64 packaging and Windows WinForms GUI.
- Kept custom multi-size application icon and DPI-aware UI glyphs.
- Included UniversalUpdater and UniversalDiagnostics through pinned upstream snapshots, with canonical-source option.
- Added release assets and SHA-256 checks via GitHub Actions.
- Known limitations: functional WAM/Entra/domain and ARM64-hardware testing still pending; automatic updates still do not install.

## 0.1.0-preview.2
- Added branded ICO and vector action/status icons; CI GUI/icon smoke test.

## 0.1.0-preview.1
- Initial project with current/all-user repair workflow, diagnostics, updater staging and Windows x64/ARM64 CI.
