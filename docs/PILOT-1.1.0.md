# 1.1.0 release acceptance (pre-RC)

Feature freeze. Published stable remains v1.0.14. This is an acceptance checklist, not a report of completed field tests.

| Gate | Required evidence | Status |
| --- | --- | --- |
| Full current Windows CI | All five jobs on the exact candidate source, including PowerShell 5.1/7, x64 and ARM64 build, Windows Server 2022/2025 ordinary-user and 192 DPI tests | Pending candidate |
| WAM concurrency | Native synthetic contention/abandonment, PowerShell separate-process contention, fixed shared mutex name; verify lock-refusal exit/log/receipt before any identity mutation | Pending candidate CI; actual cross-session and mixed-worker execution remains open |
| Update channel | Exact 1.0.14 to 1.1.0 RC (Preview opt-in only), RC to Stable, no downgrade, both asset rules | Synthetic checks added; candidate CI pending |
| Candidate packaging | Exact version, PE architecture, fixed archive layout, independent archive/EXE SHA-256 and matching draft assets | Pending RC |
| Actual updater | Disposable ordinary-user installation of exact 1.0.14, approved RC discovery or test release, restart, rollback/recovery evidence; stable-only must ignore RC | Not tested for 1.1.0 |
| Field acceptance | Genuine Outlook Classic/New, Teams, OneDrive actual cloud sign-in; OneDrive sync separately; real FSLogix and Shared Computer Activation; concurrent/disconnected RDS users, RemoteApp, native ARM64 | Open; no live tenant or production profile used |

Do not publish Stable merely because the preceding development commit passed CI. Review the exact final build and distinguish synthetic/local observations from verified cloud behavior. The per-SID mutex covers only cooperating WAM workers on one host; no distributed lock, legacy worker coverage or general Advanced-tool lock. A missing Explorer or WTS observation is not proof of isolation. Existing scheduled workers require supported maintenance. Preserve consent and current-user guards, never force logoff, detach containers or change licensing policy automatically. Keep existing Stable available until final acceptance and release review.

## Hosted enterprise desktop lab

The existing disposable local RDP lab gates baseline jobs on the actual packaged production desktop observation in the active and disconnected states of the same temporary ordinary user. It verifies real HKCU reads using four explicitly synthetic ODFC record cases on a fresh account with no detected FSLogix service, then removes the fixture. The parent's owned RDP client alone is closed. No FSLogix service, driver, policy, machine registry, VHDX or license is installed or changed; `container_verified=false` is required. This is not an FSLogix product or container acceptance test. Real installed FSLogix requires a licensed reboot-capable lab with supported storage; see [prerequisites](https://learn.microsoft.com/en-us/fslogix/overview-prerequisites) and [installation](https://learn.microsoft.com/en-us/fslogix/how-to-install-fslogix). The updated hosted gate is pending CI.

First run [47753163489](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47753163489): both Server 2022 and 2025 verified actual ordinary-user RDP, ACTIVE WTS, all four synthetic real HKCU cases, cleanup, WebView2/DPAPI/Outlook fixtures and HiDPI jobs. Both baseline jobs failed the disconnected-state gate. Follow-up lab correction accepts the client protocol as a categorical observation after disconnection (active RDP remains mandatory), retries transient failed reads, and independently requires the parent to observe WTS state 4 for the same disposable account/session with matching Explorer SID. No gate is passed by an unavailable observation. Production diagnostics and repair eligibility unchanged. Follow-up CI pending. Actual FSLogix containers still not tested.
