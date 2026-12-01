# Smart Repair 2.0 — first increment

The existing recommendation card offers Sign-in symptoms & attempts for the current account. The dialog records browser, Classic Outlook and New Outlook sign-in results for the same account, an optional normalized error code and previous repair outcomes.

- A scheduled task, a failed command, and completed repair with failed app sign-in are distinct states.
- The current window remembers typed outcome categories only. A new repair invalidates earlier app test results. Reporting successful sign-in closes the scenario; no automatic cloud verification is claimed.
- New Outlook-only symptoms route to Outlook Tools, not a blanket Office reset.
- Browser works, both desktop clients fail, AADSTS70008 or CAA20003, and two explicitly completed but unsuccessful ordinary repairs are prerequisites for recommending Deep WAM Repair. The existing confirmation and a new preflight still apply.
- Device trust, TPM, BitLocker, network, account/MFA and policy evidence retain safety priority. Partial scans cannot offer guided repair even after language or view changes.
- Failed commands, queued tasks and unsuccessful repeat attempts require log review, not automatic destructive retries.

No report payload or external endpoint changes. Scope changes discard evidence. Manual actions retain their existing confirmation flow. Durable repair history, Event Log Analyzer, before/after comparison and expanded network checks are not part of this increment.

Published Stable 1.0.5 remains unchanged. This branch is for development/CI, not distribution.
