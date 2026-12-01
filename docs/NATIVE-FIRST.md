# Native First migration (development after 1.0.6)

## Phase 1 — Windows Event Log Analyzer

Replaces the embedded Get-WinEvent command with the Windows Desktop .NET 10 System.Diagnostics.Eventing.Reader API. Fixed channels, 24/72-hour windows, newest-first query, 20-record cap, filtered scope, selected error codes, UTC timestamps, and existing read-only UI are retained. No new NuGet package is needed for the Windows Desktop framework.

The main process starts the same EXE with a fixed read-only worker command. The child returns only bounded, typed records; the parent retains the existing process timeout and strict parser. The provider may refuse access or lack a channel; neither is interpreted as healthy. No logs are enabled, cleared, exported, or uploaded. Message rendering takes place only inside the worker after filtering explicitly different users. No PowerShell fallback is invoked.

CI checks pure query and privacy behavior, rejects invalid worker arguments, and exercises the actual worker on the Windows runner without printing event contents. ARM64 is compiled but runtime verification and actual affected-user permissions remain field tests.

## Phase 2a — native task registration and EXE self-removal

Task creation and immediate start use local Task Scheduler COM in a bounded child of the same executable. The registration plan derives the exact protected EXE or explicit PowerShell fallback path, fixed arguments, run ID, SID and task name. Interactive-token logon type 3, limited run level 0, 90-day logon trigger, 15-minute execution/expiry cleanup and ignore-new policy are retained. New random tasks are created without overwriting an existing name. Access errors are not treated as missing folders. No supplied password, remote server, arbitrary command or automatic elevation. A lost or rejected registration response is not proof that no task exists: the GUI exposes the exact run ID/task name and does not automatically retry. Immediate-start rejection retains the queued-task history and HRESULT. The EXE worker checks its own SID and exact registered action before attempting removal. Existing attempt receipts/expiry remain when ACL prevents removal. CI validates pure plans, response classification, invalid arguments and a read-only COM connection; no repair tasks are registered or deleted by CI. Actual scheduling and self-removal require a pilot account.

## Remaining phases

- Phase 2b: replace scheduled task inventory and stale-task maintenance with native COM. Preserve legacy PowerShell task recognition, distinguish missing from inaccessible folders, and recheck ownership before cleanup.
- Replace AppX queries/registration/reset with equivalent Windows deployment APIs, including actual supported Windows builds and worker security context.
- Retain the independent PowerShell scheduled-worker option only as an explicit Advanced fallback until deployment parity and existing-task migration are verified.

No changes to the published Stable version or release assets. Version and release workflow are not advanced until migration and tests are ready.
