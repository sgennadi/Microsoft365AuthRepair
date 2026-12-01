# Smart Repair 3.0 — development for v1.0.8

Base: published Stable v1.0.7. Work in one development branch; do not publish a new Stable until the agreed scope and verification are complete.

## Phase 1 — contextual evidence and fresh diagnostics

- Categorize exact device join flags and current-user workplace registration separately, including AD + Entra registration and on-premises DRS. Contradictory or missing flags remain UNKNOWN. WAM default authority is only an account-type hint.
- When a known workgroup or AD-only session has no Entra registration, missing PRT is neutral, not a diagnosis. Entra registered and joined sessions still require contextual review; a missing token alone never proves corruption. Device auth is not applicable when a confirmed non-Entra-joined machine lacks a device-auth status. No auto-join, leave, TPM or policy changes.
- Retain only categorical dsregcmd fields. Reject nonzero command exit and conflicting duplicate fields; never retain authority URLs or arbitrary diagnostic strings. Do not change anonymous telemetry schema.
- Classic Outlook redirecting to New Outlook is a distinct reported symptom, not an independent Classic login failure. Prefer Outlook review unless the exact documented error, prior completed repairs with continued failure, and existing safety gates match the cleanup-first case. Unknown PRT/WAM readiness is not sufficient for Deep repair.
- If a previous native provider remains blocked, mark that section unverified instead of using its stale result as a new measurement. Freshly completed sections still appear. This preserves resource bounds and prevents stale before/after comparisons from authorizing repair.
- Require recognized join context and known core WAM evidence for a complete guided scan; unknown package health is not a successful check. Preserve actual PRT NO in local comparison even if severity is neutral.

References:
- https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd
- https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token

## Remaining agreed scope

User profile health (read-only, profile/ACL/path safety), enterprise policy diagnostics, bounded error extraction, read-only Enterprise CLI, update authenticity review, and pilot verification across Windows versions. Keep Check / Repair / Advanced layout and local-first data handling. Do not add an automatic destructive operation, upload or security policy bypass.

CI checks pure classification, stale-query rejection, redirect scenario and existing regression tests. Live login, repair mutations and actual tenant/device configuration require pilot validation.
