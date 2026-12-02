# v1.0.9 pilot checklist

All earlier v1.0.8 safety and regression requirements remain in [the previous checklist](PILOT-1.0.8.md).

- Affected non-elevated user: Check, recommendation, version and Copy diagnostics; verify no identifiers, raw logs or config contents in clipboard.
- Restart: graceful exit and same-owner running observation; automatic post-check. No forced kill.
- Refresh sign-in: adjacent JSON backup; relaunch observed or partial failure clearly shown; Outlook/Office identities unchanged.
- Reset: save pending uploads; observe launcher and client; no second start when already running, no reset retry, no automatic start after deadline/nonzero exit. Confirm actual login and sync separately.
- Concurrent instances: second repair refused while lease held; Check reflects BUSY. Pending marker survives exit; acknowledgment cannot clear while busy. Confirm manually before acknowledging an uncertain reset.
- Policy-blocked and wrong-user cases: no mutation. Unknown guard state disables repair.
- EN/RU/HE at normal and 200% DPI, small work area and maximized window; readable stage/outcome and reachable controls.
- CI: x64 and ARM64 package architecture and version checks; isolated guard and decision tests; GUI initialization and read-only workers. Live repair and physical ARM64 are field tests, not CI claims.

- WAM 1098 field case: reproduce the token error and verify both codes, user scoping, incomplete/capped sample handling, fresh-event comparison, service-side account-review guard, and actual sign-in after reviewing Windows Accounts. Standalone + consumers + no PRT alone must not trigger repair. Test Windows Settings opens without changing accounts. Verify behavior when log access is denied or message formatting unavailable.
