# Native First migration (development after 1.0.6)

## Phase 1 — Windows Event Log Analyzer

Replaces the embedded Get-WinEvent command with the Windows Desktop .NET 10 System.Diagnostics.Eventing.Reader API. Fixed channels, 24/72-hour windows, newest-first query, 20-record cap, filtered scope, selected error codes, UTC timestamps, and existing read-only UI are retained. No new NuGet package is needed for the Windows Desktop framework.

The main process starts the same EXE with a fixed read-only worker command. The child returns only bounded, typed records; the parent retains the existing process timeout and strict parser. The provider may refuse access or lack a channel; neither is interpreted as healthy. No logs are enabled, cleared, exported, or uploaded. Message rendering takes place only inside the worker after filtering explicitly different users. No PowerShell fallback is invoked.

CI checks pure query and privacy behavior, rejects invalid worker arguments, and exercises the actual worker on the Windows runner without printing event contents. ARM64 is compiled but runtime verification and actual affected-user permissions remain field tests.

## Remaining phases

- Audit and replace PowerShell-based Task Scheduler operations with COM, preserving ownership, interactive token, and cleanup guards.
- Replace AppX queries/registration/reset with equivalent Windows deployment APIs, including actual supported Windows builds and worker security context.
- Retain the independent PowerShell scheduled-worker option only as an explicit Advanced fallback until deployment parity and existing-task migration are verified.

No changes to the published Stable version or release assets. Version and release workflow are not advanced until migration and tests are ready.
