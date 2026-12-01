# Native First migration (development after 1.0.6)

## Phase 1 — Windows Event Log Analyzer

Replaces the embedded Get-WinEvent command with the Windows Desktop .NET 10 System.Diagnostics.Eventing.Reader API. Fixed channels, 24/72-hour windows, newest-first query, 20-record cap, filtered scope, selected error codes, UTC timestamps, and existing read-only UI are retained. No new NuGet package is needed for the Windows Desktop framework.

The main process starts the same EXE with a fixed read-only worker command. The child returns only bounded, typed records; the parent retains the existing process timeout and strict parser. The provider may refuse access or lack a channel; neither is interpreted as healthy. No logs are enabled, cleared, exported, or uploaded. Message rendering takes place only inside the worker after filtering explicitly different users. No PowerShell fallback is invoked.

CI checks pure query and privacy behavior, rejects invalid worker arguments, and exercises the actual worker on the Windows runner without printing event contents. ARM64 is compiled but runtime verification and actual affected-user permissions remain field tests.

## Phase 2a — native task registration and EXE self-removal

Task creation and immediate start use local Task Scheduler COM in a bounded child of the same executable. The registration plan derives the exact protected EXE or explicit PowerShell fallback path, fixed arguments, run ID, SID and task name. Interactive-token logon type 3, limited run level 0, 90-day logon trigger, 15-minute execution/expiry cleanup and ignore-new policy are retained. New random tasks are created without overwriting an existing name. Access errors are not treated as missing folders. No supplied password, remote server, arbitrary command or automatic elevation. A lost or rejected registration response is not proof that no task exists: the GUI exposes the exact run ID/task name and does not automatically retry. Immediate-start rejection retains the queued-task history and HRESULT. The EXE worker checks its own SID and exact registered action before attempting removal. Existing attempt receipts/expiry remain when ACL prevents removal. CI validates pure plans, response classification, invalid arguments and a read-only COM connection; no repair tasks are registered or deleted by CI. Actual scheduling and self-removal require a pilot account.

## Phase 2b — native inventory and conservative maintenance

The dedicated task folder inventory and explicitly approved stale-task cleanup use native COM, without PowerShell. Hidden tasks are included. Exact protected paths, full run ID, principal SID, limited interactive token, single executable action and known arguments are checked; legacy tasks omitting the action parameter remain recognized as re-registration. Queued/running tasks override previous results; unknown/disabled state and unverified triggers require review. Only ready completed or expired tasks qualify for cleanup, with ownership and instance/state rechecked immediately before deletion. This is not an atomic compare-and-delete; concurrent external changes can still race. Foreign tasks, child folders, failed enumeration and malformed output never authorize worker-file removal. Fresh post-cleanup inventory is required. The 512-task limit fails closed. Retry also stops if ownership is incomplete. CI tests recognition and protocol with a read-only runner smoke test when elevated; actual scheduling, deletion and permissions require pilot verification.

References: https://learn.microsoft.com/en-us/windows/win32/taskschd/registeredtask-state and https://learn.microsoft.com/en-us/windows/win32/taskschd/registeredtask-getinstances.

## Phase 3a — native current-user AppX inventory

The BrokerPlugin and New Outlook read-only registration probes now use the Windows Runtime PackageManager API directly. Only their exact Microsoft package families and main packages for the process user are queried, never an alternate SID. Empty successful enumeration means not registered; API errors remain UNKNOWN with a classified HRESULT. PackageStatus.VerifyIsOK checks every returned main package, with the highest version displayed. An explicitly unverified BrokerPlugin status no longer produces a healthy WAM prerequisite. No package full names, paths or account data cross the worker protocol. Queries run in the same EXE with bounded parent-process waits. WebView2 registry checks are unchanged. Registration and reset mutation code is unchanged in this phase. Target framework now references Windows SDK 19041 and declares 17763 as the supported OS platform floor (Windows 10 LTSC 2019); older Windows targets are not validated. This does not require installing a separate .NET runtime. CI builds x64 and ARM64, checks classification and reads actual current-user package state on the Windows runner. A missing package on the runner is not evidence that an affected user's package is missing. Native deployment and older Windows runtime behavior still require pilot verification.

References: https://learn.microsoft.com/en-us/uwp/api/windows.management.deployment.packagemanager.findpackagesforuserwithpackagetypes and https://learn.microsoft.com/en-us/uwp/api/windows.applicationmodel.packagestatus.verifyisok.

## Remaining phases

- Replace AppX queries/registration/reset with equivalent Windows deployment APIs, including actual supported Windows builds and worker security context.
- Retain the independent PowerShell scheduled-worker option only as an explicit Advanced fallback until deployment parity and existing-task migration are verified.

No changes to the published Stable version or release assets. Version and release workflow are not advanced until migration and tests are ready.
