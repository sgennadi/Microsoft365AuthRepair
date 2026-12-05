# WebView2 interactive Windows VM pilot

## Main CI integration: WebView2 and DPAPI — 2026-12-06

The first integrated [main CI run 47584353015](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47584353015) completed all three jobs successfully. The tested source is `49004ffc0193e6a9d577a5cb207be84e6588949b`; both ordinary desktop jobs verified the current-run x64 ZIP SHA-256 `f1dfca23983fe6ceb7fc1ce0827830e065037351d58debc0dc55396c1da869fd`. This is a newly built CI artifact with the same application source as the published Stable, not a byte-identical copy of its public ZIP.

| Job | WebView2 | DPAPI | Lab cleanup |
| --- | --- | --- | --- |
| [Normal Windows build, 145875810396](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47584353015/job/145875810396) | Build and regression checks PASS | Protocol and guard checks PASS | N/A |
| [Server 2022 x64, 145876491606](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47584353015/job/145876491606) | PASS | PASS | PASS |
| [Server 2025 x64, 145876491628](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47584353015/job/145876491628) | PASS | PASS | PASS |

Both interactive jobs recorded protocol 2, all context/package checks true, `webview2_exit=0`, `webview2_outcome=CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED`, `dpapi_exit=0`, `dpapi_state=Passed`, `dpapi_error=00000000`, `dpapi_protocol_verified=true`, `dpapi_stderr_empty=true`, `context_reverified=true` and `BOTH_WORKERS_VERIFIED`. Both reported removal of temporary certificate trust and verified lab cleanup.

The active DPAPI worker protected and unprotected a generated in-memory sample under a fresh standard local account and verified data equality. Exit zero by itself would not count as a successful round trip. This does not verify recovery of existing DPAPI data, domain master-key backup, damaged profiles, or Microsoft 365 sign-in. No tenant or production accounts were used. Windows 11, native ARM64, missing-Runtime installation, real Outlook/Teams/OneDrive sign-in and sync, actual 200% DPI and independent publisher trust remain separate.

The ongoing trusted-main CI now tests current-build packages on both hosted Windows Server images. The fixed public Stable WebView2 evidence below remains separately applicable to its exact release digest. The published v1.0.13 tag and assets are unchanged; this evidence update does not publish a new release.

## Published Stable x64: hosted ordinary-user controller acceptance — 2026-12-06

The original elevated-token result is superseded for this exact Stable x64 package by a successful separate, real interactive desktop test. The release tag and production EXE have not changed.

- Published release: [v1.0.13](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.0.13), tag commit `3a76835a0dfc572356e016e35bfb33d7707444df`.
- Exact downloaded x64 ZIP SHA-256: `71c3e218d4b977bad88f8a79995342d7a539dfc97c65ea4513ce019330466565`. Both lab jobs verified the published ZIP, its single EXE and the unchanged production worker; this verifies the expected package, not independent publisher trust.
- Separate hosted [CI run 47583307873](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47583307873), harness commit [3b31d9b](https://github.com/sgennadi/Microsoft365AuthRepair/tree/3b31d9bbb9e30d76da8c026ad7faac8c023239ea), completed both jobs successfully.

| Actual Windows VM | Job | Result |
| --- | --- | --- |
| Server 2022 x64, build 20348 | [145872494495](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47583307873/job/145872494495) | PASS |
| Server 2025 x64, build 26100 | [145872494797](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47583307873/job/145872494797) | PASS |

Both receipts recorded `sid_match=true`, `session_match=true`, `ordinary_token=true`, `desktop_owner_match=true`, `package_verified=true`, `worker_exit=0`, and `CONTROLLER_INITIALIZED_AND_CLEANUP_VERIFIED`. Security event 4624 logon type 10 and RDP session logon/shell events corroborated the new desktop. The COM client reported LOGIN_COMPLETE; the numeric LOGON_ERROR:-2 notification did not prevent logon or worker success. The test used the original production --webview2-init-probe worker and verified its isolated controller/profile cleanup.

The administrator's original Explorer was elevated. RDP had an untrusted default self-issued certificate. The successful isolated lab validated the exact existing local listener certificate, the local hostname and certificate purpose; temporarily added that specific leaf to LocalMachine Root on the disposable hosted VM; verified the chain; and kept strict server authentication and NLA. It created a unique expiring standard local account and a separate actual RDP desktop, ran the worker there, then removed the temporary trust and account/profile/task/scratch data. Both jobs reported `LAB_CERT_TRUST_REMOVED=true` and `LAB_CLEANUP_VERIFIED=True`. This is test infrastructure only, not a repair to apply on production PCs.

Scope: actual packaged x64 WebView2 controller initialization/closure and cleanup now PASS on these two Windows Server images. This historical fixed-release lab is distinct from the subsequently integrated main CI described above; it does not certify future binaries. Windows 11 field validation, native ARM64 execution, clean missing-Runtime installation in a standard-user desktop, DPAPI positive round trip, actual Outlook/Teams/OneDrive/tenant sign-in and sync, 200% display scaling and independent publisher trust remain separate acceptance cases.

## Historical hosted negative coverage

The original hosted Windows Server 2025 x64 runner returned worker exit 19 in Interactive/Limited task mode. The exact x64 and ARM64 package build and its normal checks succeeded, but that controller job was blocked, not passed. Do not change UAC, remove production guards, substitute a different user's profile or count the blocked test as successful.

## Genuine interactive desktop test

1. Use an isolated Windows 11 or Windows Server Desktop Experience VM, preferably a checkpointed clean VM. Sign in through the console as a standard local user, not an elevated administrator. PowerShell 7.2+ is needed only for the optional pilot harness.
2. Transfer the ZIP for the native OS architecture and independently obtain its matching SHA-256 from the exact GitHub Actions build's SHA256SUMS.txt. This proves package equality with the build, not independent publisher trust. Only run an artifact you trust.
3. In the standard user's non-elevated PowerShell session execute:

```powershell
pwsh -NoProfile -File .\Test-WebView2InteractivePilot.ps1 -Package .\Microsoft365AuthRepair-win-x64.zip -ExpectedSha256 '<64-character ZIP digest>'
```

The harness verifies the ZIP, permits exactly one EXE, checks PE architecture, invokes the unchanged production worker with a deadline, and reports categorical evidence only. It does not install or remove the Runtime, change an account, policy, UAC, or shared app cache. It does not suppress genuine WebView2 overrides. Any incomplete cleanup is recorded. On ARM64 use the native ARM64 package.

## Acceptance

- Exit 0: isolated controller creation/closure, worker profile cleanup, and outer package scratch removal verified.
- Exit 15: controller initialization succeeded but at least one cleanup remains unverified. CONTROLLER_INITIALIZED_CLEANUP_UNVERIFIED identifies the worker's profile cleanup; CONTROLLER_INITIALIZED_PACKAGE_CLEANUP_UNVERIFIED identifies a successful worker with unverified outer scratch removal. Read PILOT_PACKAGE_CLEANUP separately. Neither is a full pass.
- Older standalone pilot versions could return 0 despite unverified outer scratch cleanup. Such evidence is incomplete; use the corrected same-commit kit and do not reinterpret an older result as accepted.
- Any other exit: failure, blocked context, or unavailable evidence. Do not treat it as a pass.
- Retain source commit, ZIP digest, OS build and architecture, and the categorical harness result. Do not attach raw user profile paths, SID, credentials or event messages.

## Separate clean-installation and app tests

On a disposable snapshot that genuinely lacks a registered supported WebView2 Runtime, use the application's guided Runtime installation from the standard user's desktop. If the VM already has WebView2, do not remove a shared runtime merely to manufacture a clean-install result. Record before/after scope and version, verified installer identity, installer exit, and a subsequent successful initialization test. Verify real Teams, Outlook and OneDrive sign-in separately with authorized test accounts. Controller success alone proves none of those outcomes.

Status: the separate hosted ordinary-user x64 controller lab passed for published Stable v1.0.13 as documented above. The manual Windows 11/ARM64 and clean-installation/app pilots remain unexecuted; the old elevated-guard rejection remains negative coverage only.
