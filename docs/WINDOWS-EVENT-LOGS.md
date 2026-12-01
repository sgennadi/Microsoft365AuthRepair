# Windows event log analyzer

Open Diagnostics & reports > Windows event logs, select 24 or 72 hours and Scan events. The tool queries AAD/Operational, AppXDeploymentServer/Operational, AppModel-Runtime/Admin and User Device Registration/Admin for at most 20 recent critical/error/warning events per channel, with separate 15-second subprocess deadlines. The worker now uses .NET Windows Eventing APIs (EventLogConfiguration, EventLogQuery and EventLogReader) directly in the same EXE, without launching PowerShell. The parent retains its timeout and strict typed-output parser; no automatic PowerShell fallback.

It shows only UTC timestamp, event ID, numeric severity, coarse account scope, and up to three selected HRESULT/AADSTS-shaped codes. No raw event text, XML, SID, account names, tokens or correlation IDs are shown, persisted or sent. A different explicit user SID is skipped; SYSTEM and UNATTRIBUTED rows may concern other users or unrelated applications. PROCESS_USER means the actual execution token, including an alternate administrator, not the affected desktop profile. This is evidence for investigation and does not establish a causal relationship to the current sign-in failure.

Missing, disabled, access-denied, timeout and unrecognized provider output are distinct from no matching events. The tool does not enable or clear logs or modify Windows, and it does not trigger a repair or upload reports. The 20-event cap is applied before filtering out other users and is not an exhaustive search. Copy summary is local clipboard only.

References:
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/user-profiles-and-logon/event-1098-error-0xcaa5001c
- https://learn.microsoft.com/en-us/windows/win32/appxpkg/troubleshooting
- https://learn.microsoft.com/en-us/troubleshoot/windows-client/shell-experience/modern-inbox-store-apps-troubleshooting-guidance
- https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-5.1

CI tests fixed XPath construction, account scope filtering, code extraction, strict protocol parsing, rejected worker arguments and GUI initialization. A read-only worker smoke test queries the runner's AAD channel without printing event contents; unavailable/disabled channels remain distinct from empty. Runtime availability and permissions on affected profiles still require pilot validation.
