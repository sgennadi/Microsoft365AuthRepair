# Remote desktop / FSLogix evidence (development)

Read-only, optional evidence in Check details for the affected ordinary user. The existing User Profile Health probe remains authoritative for local cache path/access guards. The new section does not authorize repair, modify those guards or extend the required scan deadline.

| Field | Scope and interpretation |
| --- | --- |
| Session protocol | Native WTS query for this process session; RDP, console, legacy or unknown. Not an RDS role, AVD or nonpersistent VDI detector. |
| FSLogix service registration | Presence of the fixed frxsvc service registry key; not running state, installation health or version. |
| Profile Enabled, ODFC Enabled, Profile RoamIdentity | Fixed documented DWORD settings in the native registry view; explicit 0/1, missing, unexpected type/value or unreadable. Not effective configuration or a recommendation to enable identity roaming. |
| Profile and ODFC records | Fixed Status and (for documented normal statuses only) Reason values at the documented current-SID machine keys and current-user ODFC key. Only documented categories leave the probe; a changing Status during the Reason read is unknown. Missing, unset, unreadable and unrecognized remain distinct. No timestamps or proof of current attachment, exclusive lock, active session, access or data integrity. |

No usernames, SIDs, storage paths, raw registry strings, tokens, raw Error values or file contents are returned. The process token SID is used only to address the two fixed local registry keys. No container/share traversal, service control, detach, mount, ACL change, logoff, registry write or other profile action. A late read is discarded; an earlier in-flight read is not reused. The optional result is displayed locally, not added to the anonymous report schema.

Review guidance distinguishes recorded attach/open errors, session limits, pending setup, temporary or failed profile loads, group exclusions/local-profile reasons, and explicitly configured legacy identity roaming. It is advisory only, does not establish a current container fault and does not change repair eligibility. Never enable RoamIdentity automatically; Microsoft advises against enabling it on Intune-managed or Entra-joined devices.

References: [FSLogix configuration](https://learn.microsoft.com/en-us/fslogix/reference-configuration-settings), [FSLogix status codes](https://learn.microsoft.com/en-us/fslogix/troubleshooting-error-codes), [WTS_INFO_CLASS](https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_info_class).

Acceptance remaining: ordinary console/RDP, installed and uninstalled FSLogix, real Profile/ODFC attach and denied registry access on a disposable tenant-independent lab, concurrent same-user sessions, physical ARM64. Synthetic classification is not proof of working containers or cloud sign-in. Do not install FSLogix or alter host configuration in the production repair workflow.
