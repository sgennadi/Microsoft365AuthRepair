# Microsoft 365 Auth Repair 1.1.2 — release acceptance

Frozen development source `1e7057f8af7b7c84c2fae75b44098d11941391a7`. Published Stable tag points to exact final build source `7c7e58272d291aee022efa249a3acd5ba27acd68`. Automated acceptance complete; field gates remain open.

| Gate | Required evidence | Status |
| --- | --- | --- |
| Frozen development | Exact [run 48135890587](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48135890587), all five jobs successful | PASS 5/5 |
| Exact final build | Final version metadata, self-tests and x64/ARM64 packages; both Server 2022/2025 baseline and 192 DPI | PASS 5/5; [Final Windows CI (5/5, attempt 2)](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48141209924) |
| Check lifecycle | Synthetic cancellation, duplicate/late provider refusal, partial Office evidence, frozen timing and bounded repair preflight | Development and final CI PASS |
| Package and release | Immutable artifact, PE machine, fixed ZIP layout, SHA-256; independent draft asset download and comparison | PASS; [Independent publication verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48155300229) |
| Updater | Both architecture transition fixtures; actual approved installation/rollback from 1.1.1 | Synthetic fixtures PASS; installation open |
| Real performance | Same-device repeated cold/warm Check, cancellation, per-stage elapsed times, working set and child-process count compared with 1.1.1 | Open |
| Field | Genuine tenant sign-in, OneDrive sync, licensed FSLogix/SCA, concurrent sessions, RemoteApp, native ARM64 | Open |

No synthetic result is proof of real-world authentication or performance improvement. The 60-second Check and 30-second Repair preflight waits are observation budgets, not guaranteed system-wide process lifetime limits. Preserve current-user consent, privacy, execution policy and enterprise security safeguards. Use a pilot device and retain v1.1.1 for rollback.

[Release notes](releases/v1.1.2.md).

Published [v1.1.2 Stable](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.1.2) at 2026-12-08T20:35:32Z. Initial final CI attempt reported Server 2022 WebView2 WORKER_TIMEOUT and unverified lab cleanup. The failed job was rerun with the same x64 ZIP digest, verified ordinary-user context, initialized the WebView2 controller and verified cleanup. No code or acceptance criteria changed between attempts. Root cause of the initial timeout remains undetermined.
