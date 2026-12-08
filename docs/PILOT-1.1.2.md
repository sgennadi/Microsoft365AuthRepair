# Microsoft 365 Auth Repair 1.1.2 — release acceptance

Frozen development source `1e7057f8af7b7c84c2fae75b44098d11941391a7`.

| Gate | Required evidence | Status |
| --- | --- | --- |
| Frozen development | Exact [run 48135890587](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48135890587), all five jobs successful | PASS 5/5 |
| Exact final build | Final version metadata, self-tests and x64/ARM64 packages; both Server 2022/2025 baseline and 192 DPI | Pending |
| Check lifecycle | Synthetic cancellation, duplicate/late provider refusal, partial Office evidence, frozen timing and bounded repair preflight | Development CI PASS; final build pending |
| Package and release | Immutable artifact, PE machine, fixed ZIP layout, SHA-256; independent draft asset download and comparison | Pending |
| Updater | Both architecture transition fixtures; actual approved installation/rollback from 1.1.1 | Fixtures pending final CI; installation open |
| Real performance | Same-device repeated cold/warm Check, cancellation, per-stage elapsed times, working set and child-process count compared with 1.1.1 | Open |
| Field | Genuine tenant sign-in, OneDrive sync, licensed FSLogix/SCA, concurrent sessions, RemoteApp, native ARM64 | Open |

No synthetic result is proof of real-world authentication or performance improvement. The 60-second Check and 30-second Repair preflight waits are observation budgets, not guaranteed system-wide process lifetime limits. Preserve current-user consent, privacy, execution policy and enterprise security safeguards. Use a pilot device and retain v1.1.1 for rollback.

[Release notes](releases/v1.1.2.md).
