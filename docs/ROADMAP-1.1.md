# Roadmap after Stable v1.0.14 — targeted recovery and enterprise readiness

Stable v1.0.14 is published and its exact x64 package passed both ordinary-user Windows Server VM images, including 192 DPI EN/RU/HE. [Release](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.0.14) · [Final CI](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47591559849). Actual tenant, genuine Outlook and native ARM64 acceptance remain open.

## Smart Repair 8.0 development — first increment

- Distinguish all six Outlook local process-window states and give state-specific, localized review guidance. Require a single affected client and no conflicting reported trial; existing repair eligibility, policy and context guards remain unchanged.
- Add actual hung-window synthetic fixture to both Classic and New Outlook process probes in the ordinary-user VM lab. A timeout is not an authentication diagnosis. [CI 47663852704](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47663852704): all five jobs passed; both standard-user labs verified repeated timeouts for both synthetic clients and cleanup.
- Second increment: typed Classic profile/default-reference and local Autodiscover policy evidence enriches the existing review-only decision in the selected Classic scenario, with two-minute freshness and current-user guards. Existing approved transport sample gains status-specific guidance. [All five CI jobs passed](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47669804526).
- Third increment: the existing Recovery Plan now presents separate Classic, New and WebView2 review sequences for a single Outlook scenario. Freshness is checked when the plan is built (two minutes); stale evidence requires Check, unknown browser results require an explicit trial, and history, reported results, ambiguity and policy take precedence. Stop conditions and same-account verification are advisory; no new executable repair. [All five CI jobs passed](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47677740317).
- Fourth increment: localized, single-client Teams and OneDrive sequences with app-specific web trials, fresh Check, explicit stop conditions, and WebView2-first guidance where indicated. OneDrive Loading/sign-in and sync failure are separate; sync verification remains unverified even after reported sign-in. No new command execution or eligibility change. CI pending.
- Fifth increment: consolidate application Recovery Plan stop conditions. A relevant unresolved or unsuccessful operation, awaiting sign-in, or several reported affected clients suppress both the targeted sequence and the generic app recommendation. Administrative/policy decisions remain visible, and OneDrive sync remains separate. Add EN/RU/HE cross-app regression tests. This is advisory presentation, not a change in command eligibility. CI pending.
- Next: review evidence and consolidate Smart Repair 8.0, then genuine-client field acceptance and RDS/VDI profile/session diagnostics. Keep two primary buttons and Advanced; no new automatic disruptive repair.
- Main is a build-only 1.1.0 development line; no public Preview or Stable publication until reviewed.

Version names below are proposed milestones, not promises of release dates. Historical milestones retain their original scope. Use a single consolidated change set per reviewed release. Keep Check / Repair as the main two actions and place specialist workflows in Advanced. Preserve least privilege, explicit confirmations, categorical evidence and fail-closed handling of unknown results.

| Priority | Milestone | Scope | Acceptance |
| --- | --- | --- | --- |
| P0 | 1.0.12 field acceptance | Genuine standard-user Windows 11, WebView2, EN/RU/HE 200% DPI, live monitor, real Outlook/Teams/OneDrive sign-in, ARM64 and GUI updater | Exact binary and recorded local versus cloud outcomes; no bypass of UAC, policy or missing tenant |
| P1 | 1.0.13 servicing | Field regressions and error knowledge base; classify indefinite Loading, sign-in loop, WAM error, account mismatch, policy/MFA and unavailable evidence; map known codes to relevant app and safe next step | Reproduce each issue or explicitly retain unknown status; no new automatic destructive path |
| P2 | 1.1.0 application recovery | New/Classic Outlook profiles and Autodiscover, Teams local session and repair/restart, OneDrive account-slot/sync status, WebView2 prerequisites | Read-only baseline, supported app-specific action with approval, verified local post-check, separate operator-confirmed sign-in. Never kill unrelated apps or remove unsynced user data. |
| P3 | 1.1.x enterprise diagnostics | RDS/VDI/FSLogix profile and session isolation; proxy, DNS, TLS, time, device registration, Conditional Access hints | Distinguish policy/identity/network/installation causes; no proxy/policy edits or tenant-wide inference from local evidence |
| P4 | 1.2.x optional tenant integration | Service Health and sign-in correlation review using an independently approved least-privilege Graph app; support-case workflow | Explicit consent, tenant/admin permissions where necessary, no ROPC, no automatic account changes, privacy-reviewed categorical export |
| Cross-cutting | Each reviewed release | Native-first C# paths, signed packages, hardened UniversalUpdater, CLI/report compatibility, simple multilingual UI | Use documented Windows APIs; keep explicit PowerShell fallback where a safe native equivalent is unavailable; signed publisher verification requires appropriate signing infrastructure |

## Design decisions

- First complete real field validation and fix reproducible cases instead of endlessly adding synthetic tests. Distinguish missing infrastructure from defects.
- Avoid a second full-reset button or a generic repair-all feature. Extend the existing recovery plan and show the expected effect, reason, and stop conditions before any action.
- Add a small opt-in support-report workflow with automatic redaction, exact version, local before/after evidence and user-selected app outcome. Keep receiver deployment separate; no automatic upload.
- Use the existing read-only enterprise CLI as the deployment interface. A future managed workflow must not impersonate interactive users or invoke identity repair from SYSTEM.
- Independent publisher signing and physical architecture/OS coverage are release-quality infrastructure priorities, not user-visible features that require exposing more buttons.
