# v1.0.11 hardening and Smart Repair 5.0 roadmap

Stable v1.0.10 is published; this branch is development only. Candidate builds are identified as v1.0.11-rc.1; the Stable publication gate is disabled in this branch. Keep the existing Check / Repair main screen, with optional actions in Advanced. Do not change the immutable v1.0.10 release or publish another Stable before the final reviewed CI gate.

## v1.0.11 release gates

- Align published documentation and download links.
- Pin official GitHub Actions with native Node.js 24 support; keep release publication manually approved.
- Audit same-user update transaction, recovery reporting and old backup retention; regression tests for actual before/after bytes, wrong target, unexpected failure, concurrent updates and interrupted startup.
- Verify the release source and package hashes; distinguish GitHub-provided integrity from independent publisher trust. Do not enable automatic elevated updates without independently configured trust and an end-to-end protected transaction.
- Add a focused pilot checklist for OneDrive Loading, WAM/Conditional Access, New/Classic Outlook, x64 and physical ARM64, Windows 10 LTSC and Windows 11, and high DPI/RTL.
- Review the anonymous diagnostics receiver and open historical reports; do not collect tokens, raw identity data or silently deploy the receiver.
- Candidate version metadata is aligned. See [candidate notes](releases/v1.0.11-rc.1.md) and the [pilot checklist](PILOT-1.0.11.md). Final Stable metadata and publication require a separate reviewed decision.

## Smart Repair 5.0 (next major feature cycle)

1. Consistent application-specific evidence and minimal repair recommendations across Office, Outlook, Teams and OneDrive.
2. Shared bounded per-profile before/action/after observation and explicit user-reported outcomes; no retry loops.
3. Read-only WebView2, Teams package and Outlook profile/Autodiscover evidence, with account/policy/network gates.
4. Verified installer acquisition and tenant-specific network diagnosis only with appropriate privacy constraints and explicit consent.
5. Native-first implementation; optional existing fallbacks remain explicit.
6. Separate local command completion, actual application sign-in and sync results.

## Validation limits

CI is not a real Microsoft 365 sign-in test. Physical ARM64, live OneDrive setup and sync, tenant Conditional Access, Windows 10 LTSC and DPI/RTL require pilot testing. No automatic TPM clearing, policy bypass, shared identity reset or unattended reinstall.
