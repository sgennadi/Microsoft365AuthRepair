# OneDrive Repair — current-user only

Advanced > OneDrive Repair. Launch as the affected non-elevated Windows user. Check standard per-user and machine sync-client paths, version, current-session process, selected OneDrive GPO, existence of PreSignInSettingsConfig.json, BrokerPlugin and CloudExperienceHost health, Microsoft login HTTPS reachability. Tenant list values/IDs, user files, config contents and credentials are not read or exported. The check is not a tenant-side policy or authenticated sync test. No anonymous report changes.

Restart issues a best-effort graceful /shutdown request and waits up to 15 seconds for current-session OneDrive to exit. No forced process kill. If unsuccessful, quit OneDrive manually. Reset launches the documented /reset command; do not automatically relaunch while reset is in progress. Start OneDrive after reset completes. Reset disconnects sync relationships and triggers resync. Save pending work before action. Refresh sign-in moves only the existing fixed pre-sign-in JSON to an adjacent unique .authrepair-*.bak file (no overwrite) after shutdown; the backup may contain sensitive configuration and must remain local. Re-launch is requested, not proof of sign-in. Explicit confirmation for each action, no elevated execution, no arbitrary paths, no reparse targets and no policy changes. A subsequent Check is required before another action.

0x8004DEC5 can involve shared Office cached identities. Microsoft documents shared registry/cache cleanup separately; the OneDrive module deliberately does not perform that action because Outlook and other apps could be affected. Check the same account on the web and review with IT first. OneDrive process is now checked before shared WAM/Office identity repair, including the explicit PowerShell Deep WAM fallback.

Sources:
- https://support.microsoft.com/en-us/onedrive/reset-onedrive
- https://support.microsoft.com/en-us/onedrive/clear-onedrive-cached-credentials
- https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/sign-into-onedrive-error-0x8004dec5
- https://learn.microsoft.com/en-us/sharepoint/use-group-policy
- https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-system#disableonedrivefilesync

CI tests are non-mutating. Real restart, reset, backup, sign-in and sync must be tested on a pilot Windows profile. Separate CloudExperienceHost native registration and Microsoft known-issue guidance are available in the sign-in guide; they do not form part of OneDrive Reset.

## Follow-up hardening

The network check reports the classified transport outcome rather than a nullable bool. PreventNetworkTrafficPreUserSignIn and DisableAutoConfig are read from the documented HKLM policy root; the latter distinguishes Entra and MSA auto-sign-in flags (not a manual sign-in ban). See https://learn.microsoft.com/en-us/sharepoint/use-group-policy. Ambiguous stopped installations are refused. A successful JSON backup followed by an unverified launch is reported separately. Constructor-only UI tests exercise action eligibility without actual OneDrive changes.

## Follow-up after v1.0.8 field feedback (development)

The dialog displays a concise recommendation, indeterminate stage progress, a prominent operation outcome, and Copy diagnostics (categorical report only). Restart and JSON refresh observe the same-session same-owner client and run an automatic read-only recheck. Reset monitors the original process for a bounded period, requires a successful exit and an eight-second quiet window before a single best-effort relaunch if no client appears, and automatically rechecks. This is a heuristic, not a documented reset-completion API or proof of sign-in/sync. No kill, no repeated reset or start. An exclusive per-profile operation.lock coordinates repairs by instances of this version. The fixed reset.pending marker is written before /reset and survives window/app exit. It is cleared only after a successful process-observation result or explicit user acknowledgment while holding the lease. Check does not create guard files. BUSY, PENDING and UNVERIFIED disable repairs. This is not an OS-wide guard against external commands or older versions. Process observation is a heuristic and does not establish completion of internal reset or sync. Do not start other repairs while OneDrive is resetting. Actual Windows field validation is still required.

The guard self-test creates only two fixed files in a unique temporary directory and verifies contention, marker persistence and acknowledgment; it does not reset OneDrive.

## WAM account mismatch (field case)

AAD Operational event 1098 contained 0xCAA100D8 (login hint without a matching WebAccount) and 0xCAA5011E (token-task exception). The latter alone does not establish the cause. Check reads at most 20 recent errors/warnings from a fixed 15-minute query, uses only events attributed to the affected non-elevated process user, and prioritizes this code pair in the bounded categorical output. Workgroup, consumers and no Entra PRT are contextual values, not a fault on their own. OneDrive Repair compares observed records before and since the action start; it does not subtract rolling-window counts. An incomplete, capped, skipped or unreadable sample is not a healthy result. Recent matching events lead to account review rather than another reset/refresh; the service rechecks under its operation lease before changes. Manage Windows Accounts opens Windows Settings only; no automatic account addition, disconnect, enrollment or shared credential cleanup. Events may relate to another application of this user. No raw event messages, identities or tokens are copied by the new probe. No matching events do not establish sign-in or sync success. Actual WebAccount enumeration and app attribution are not implemented.

Context: https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd . The specific code pair is derived from field diagnostics, not a claim of a universal Microsoft fix.
