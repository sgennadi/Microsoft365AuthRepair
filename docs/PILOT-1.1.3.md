# Microsoft 365 Auth Repair 1.1.3 — release acceptance

Frozen development source `4ba40655bc9469222fbc31236f691af9ce242a54`. Do not publish until exact-source and exact-final-build checks succeed.

| Gate | Required evidence | Status |
| --- | --- | --- |
| Development increments 1–4 | Four complete Windows CI runs, five jobs each | PASS 20/20 |
| Cumulative frozen source | [48248965245](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48248965245), all five jobs | Required before integration |
| Final version build | Exact 1.1.3 metadata, self-tests and both packages; Server 2022/2025 baseline and 192 DPI | Pending |
| Evidence and history | Fresh/partial scope, conflicting codes, failed/unresolved history, app attribution and manual safety guards | Final CI required |
| Recovery plan and comparison | Read-only recommendation, expired/partial evidence, adverse/favorable/unknown, separate outcome, legacy schema | Final CI required |
| Publication | Pinned immutable build, ZIP/PE/version/SHA-256 and independent uploaded-asset verification | Pending |
| Update policy | Both architectures, 1.1.2 -> 1.1.3 and preview/RC/final; actual updater installation | Fixtures pending final CI; actual installation open |
| Field and performance | Actual app sign-in, OneDrive sync, FSLogix/ODFC/Cloud Cache, native ARM64, concurrent sessions/RemoteApp, benchmarks | Open |

Preserve manual consent, current-user scoping, existing policy and device safety checks. A user report, local command completion or favorable comparison cannot independently establish cloud recovery. Keep v1.1.2 available for rollback. [Release notes](releases/v1.1.3.md).
