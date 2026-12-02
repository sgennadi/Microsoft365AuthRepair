# v1.0.11 pilot checklist

This is an unexecuted field checklist, not a test report. Use disposable Windows test profiles and a separate writable installation directory. Record OS build, architecture, application version, join type, scenario, local outcome and user-confirmed result. Do not collect account names, raw tokens or document contents.

## Updater

- Start from v1.0.10 in a separate standard-user installation directory. Confirm the stable update is offered only after v1.0.11 is published.
- Verify the release archive SHA-256 and file version independently. Complete the normal update and confirm the new main window opens and the exact previous backup is cleaned only after the verified startup.
- Repeat on an isolated copy with a simulated failed health check or locked target. Confirm the previous executable remains intact or is restored; retain backup and failure evidence. Do not modify production applications to inject failures.
- With an isolated interrupted transaction fixture, confirm old/new/unknown bytes are described accurately, further automatic installation is blocked, and the release page is still reachable.
- Confirm unresolved recovery files are not deleted; a malformed receipt or inaccessible directory blocks automatic installation.
- Confirm another installation's receipt cannot be consumed; exercise concurrent instances and a network-share launch.
- Elevated launch: release check/manual deployment available, automatic replacement disabled. Never enable elevated updates by bypassing trust or policy.
- For manual recovery, retain the complete original folder and recovery record, verify a known release ZIP and extract it to a separate writable folder. Do not delete unexplained .bak, .prior, .new or .restore files to force an update. A shared failure hold requires technician review; no automatic reset of that hold is provided.

## Microsoft 365 application checks

- Standard-user standalone PC: consumers WAM authority and no PRT alone must not trigger a reset.
- AD domain joined, Entra joined and hybrid joined: compare device registration, PRT and user context. Verify Conditional Access errors route to the administrator, not repeated cache resets.
- OneDrive Loading: check first, report web sign-in, preserve unsynced files, verify actual app sign-in and sync separately; record delayed recovery as user-reported, not causal proof.
- Test New Outlook and Classic Outlook separately. Confirm a local healthy check does not claim cloud sign-in success.
- Repeat read-only checks on Windows 10 LTSC 2019, Windows 11 and physical ARM64 where available. Validate EN/RU/HE at 100% and 200% DPI and RTL; keep Check / Repair and Advanced accessible.

## Release gates

- Windows CI success on the final candidate commit, including GUI self-test and isolated transaction tests.
- Package architecture/version and SHA-256 validation for x64/ARM64.
- Explicit manual release publication only; independent publisher trust remains unavailable.
- Record actual pilot results separately from automated tests. Do not claim a cloud repair, live setup or native ARM64 result without running it.
