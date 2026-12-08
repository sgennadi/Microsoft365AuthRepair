# Microsoft 365 Auth Repair 1.1.1 — release acceptance

Feature freeze, frozen development source `f98e8be24b1f4101a43d74c81ee3f47f68e0c80b`. Automated release acceptance completed; field acceptance remains separate. The published tag points to the exact final-version build source `5159315b92663f218e5d4dcd9c193419f9c7ca45`.

| Gate | Required evidence | Status after publication |
| --- | --- | --- |
| Frozen development | Exact [run 48072751768](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48072751768), all five jobs successful | PASS 5/5 |
| Exact final build | All five jobs on 1.1.1 final source: build/fixtures, both Server 2022/2025 baseline and 192 DPI | PASS 5/5; [final Windows CI (5/5)](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48075935457) |
| Enterprise lab | Ordinary-user active/disconnected RDP, independent WTS state and SID, actual SCM absence, eight synthetic HKCU ODFC records and verified cleanup on both VMs | PASS on both Windows Server VMs; no actual FSLogix installed |
| History and recovery | EN/RU/HE scoped and chronological history cases, repeated/unresolved guided WAM deferral and preserved authorization safeguards | PASS in final CI |
| Package and release | x64/ARM64 product metadata, PE machine, fixed single-EXE ZIP, checksums; independent download/validation of exact CI artifact and draft assets | PASS; [independent publication verification](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/48091167062) |
| Updater | Stable/Preview transition and downgrade fixtures for both architectures | Synthetic PASS; release metadata matches; actual installation open |
| Field pilot | Microsoft 365 actual sign-in and separate OneDrive sync; licensed FSLogix VHDX and Cloud Cache, real SCA; concurrent sessions/RemoteApp; native ARM64; actual approved updater installation/rollback | Open |

Do not mistake SCM, registry records, synthetic fixtures or a local command result for proof of container health or cloud sign-in. Do not weaken UAC, execution policy or existing consent/session guards for a test. Validate in the affected ordinary user session. Preserve unsynced files and never force detach containers or close remote handles. See the previous [1.1.0 pilot checklist](PILOT-1.1.0.md) and [release notes](releases/v1.1.1.md). Retain v1.1.0 for rollback.

Published release: [v1.1.1 Stable](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.1.1). All automated release gates passed. Field checks marked open are not promoted to PASS.
