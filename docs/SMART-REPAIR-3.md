# Smart Repair 3.0 — development for v1.0.8

Base: published Stable v1.0.7. Work in one development branch; do not publish a new Stable until the agreed scope and verification are complete.

## Phase 1 — contextual evidence and fresh diagnostics

- Categorize exact device join flags and current-user workplace registration separately, including AD + Entra registration and on-premises DRS. Contradictory or missing flags remain UNKNOWN. WAM default authority is only an account-type hint.
- Missing dsregcmd Entra PRT is neutral on confirmed non-Entra-device-joined machines, including Entra registered user contexts and on-premises DRS. Microsoft documents that registered devices may ignore the dsregcmd SSO section. This does not verify WAM authentication or rule out a work-account problem. Entra/hybrid joined machines still require contextual review. Device auth is not applicable when a confirmed non-Entra-joined machine lacks a device-auth status. FAILED. ERROR is unverified rather than disabled/deleted device trust. Prior AADSTS50155 PRT attempts are unscoped advisory evidence because they may belong to a different user on shared devices. No auto-join, leave, TPM or policy changes.
- Retain only categorical dsregcmd fields. Reject nonzero command exit and conflicting duplicate fields; never retain authority URLs or arbitrary diagnostic strings. Do not change anonymous telemetry schema.
- Classic Outlook redirecting to New Outlook is a distinct reported symptom, not an independent Classic login failure. Prefer Outlook review unless the exact documented error, prior completed repairs with continued failure, and existing safety gates match the cleanup-first case. Unknown PRT/WAM readiness is not sufficient for Deep repair.
- If a previous native provider remains blocked, mark that section unverified instead of using its stale result as a new measurement. Freshly completed sections still appear. This preserves resource bounds and prevents stale before/after comparisons from authorizing repair.
- Require recognized join context and known core WAM evidence for a complete guided scan; unknown package health is not a successful check. Preserve actual PRT NO in local comparison even if severity is neutral.

References:
- https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd
- https://learn.microsoft.com/en-us/entra/identity/devices/concept-primary-refresh-token

## Phase 2 — User Profile Health

The normal Check preflight now captures current-user profile type through GetProfileType, HKCU loaded/read status, profile/LocalAppData directories and the five fixed WAM/Office cache locations. Directory inspection checks local fixed-drive paths and each ancestor for reparse points, then opens the existing directory with list/read-attribute access only. Missing caches are normal; denied, redirected, wrong-type and unknown are distinct. No ACL writes, ownership changes, token reads, path or account strings cross the bounded worker protocol. Temporary/mandatory profiles, unverified contexts, unreadable or redirected roots prevent guided repair and EXE identity cleanup. The EXE rechecks the current profile before destructive operations and rechecks cache paths immediately before deletion; these are point-in-time guards, not a guarantee against concurrent path changes. Roaming local cached profiles can be eligible when all checks pass. FSLogix/reparse-backed and redirected profiles may be legitimate but are conservatively held for IT review. No test-file creation or write/delete permission claim. The independent explicit legacy PowerShell worker is unchanged in this phase. Detailed results appear in existing Advanced diagnostic details and a compact preflight summary; no new main buttons. CI validates protocol/classification and a bounded read-only worker, not live profile mutation.

References: https://learn.microsoft.com/en-us/windows/win32/api/userenv/nf-userenv-getprofiletype and https://learn.microsoft.com/en-us/windows/win32/fileio/obtaining-a-handle-to-a-directory.

## Phase 3 — Bounded sign-in error extraction

The guided symptom dialog accepts a code or a pasted error message of at most 4096 characters; an oversized paste is rejected using a sentinel character. Only a canonical error code enters session evidence. The accepted input is replaced with that code. No raw text is saved, logged or sent; users are asked not to paste credentials or tokens. Multiple distinct AADSTS codes or incompatible HRESULT signals are ambiguous and require manual selection. A single AADSTS code may take precedence over the known CAA20003 wrapper. Signed and unsigned access-denied HRESULTs normalize to 80070005. Parsing has an input-size and regex time bound and rejects non-ASCII numeric code spellings. Existing guide code-only search remains unchanged except for the shared parser and signed decimal lookup. No new automated repair eligibility or main-window controls. Regression checks cover mixed codes, duplicate codes, oversized input, normalization, and raw-input disposal.

## Remaining agreed scope

Enterprise policy diagnostics, read-only Enterprise CLI, update authenticity review, and pilot verification across Windows versions. Keep Check / Repair / Advanced layout and local-first data handling. Do not add an automatic destructive operation, upload or security policy bypass.

CI checks pure classification, stale-query rejection, redirect scenario and existing regression tests. Live login, repair mutations and actual tenant/device configuration require pilot validation.
