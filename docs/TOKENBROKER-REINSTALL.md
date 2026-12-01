# Deep WAM Repair: cleanup-first TokenBroker recovery

Reported case, December 2026: Outlook on the web worked, both desktop Outlook variants failed, and classic Outlook showed AADSTS70008 / invalid_grant. Ordinary WAM re-registration and Full Reset did not help; the user's separate TokenBrokerReinstall_AllUsers.ps1 did. This is one reported recovery, not proof that every expired token requires cache deletion.

The separate Deep WAM Repair EXE action adapts the observed sequence: close the user's Office/Outlook/Teams apps, verify read-only AppX prerequisites and cache paths, delete matching Microsoft generic credentials, remove two HKCU identity keys and three LocalAppData cache folders (BrokerPlugin, IdentityCache and OneAuth), then re-register the existing system manifest with ForceApplicationShutdown. No pre-cleanup registration, no package uninstall, no blanket C:\Users traversal, no TPM clearing, no dsregcmd /leave or policy changes. The original credential criterion is limited by generic-only and domain/RDP safeguards. Missing paths are distinguished from errors; partial failure is logged locally.

For All users, an explicitly approved EXE action is queued for reviewed existing profiles. Each worker validates its SID and refuses to begin if relevant apps are running in its session. No automatic destructive retries. A fresh interactive sign-in remains necessary. The independent PowerShell worker remains re-register-only. The original user-provided script is not redistributed.

Windows CI and real interactive repro testing are required before promotion. A healthy package or worker receipt does not prove successful app authentication.
