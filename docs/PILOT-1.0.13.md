# v1.0.13-preview.1 — Intelligent Diagnostics field acceptance

Evidence checkpoint: 2026-12-06. This is a test plan and record, not a release certification. The v1.0.12 acceptance cases in [PILOT-1.0.12.md](PILOT-1.0.12.md) remain applicable.

## Ordinary-user Outlook process observation CI — 2026-12-06

[Main CI run 47585645010](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47585645010) passed all three jobs for source `47c930b0b7e7d993ab2f7dde8f38578e207dc837`. Both ordinary desktop jobs tested current-run x64 ZIP SHA-256 `1ed2c31c3bf5541e556462b4d701e6edb06edea3fe7ab1951c54f0c44d804d4b`.

| Tested case | [Server 2022](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47585645010/job/145880799683) | [Server 2025](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47585645010/job/145880799633) |
| --- | --- | --- |
| No matching processes (before and after) | NotObserved / NotObserved | NotObserved / NotObserved |
| Synthetic Classic responsive / New headless | Responsive / NoMainWindow | Responsive / NoMainWindow |
| Synthetic Classic headless / New responsive | NoMainWindow / Responsive | NoMainWindow / Responsive |
| Production WebView2 controller and DPAPI round trip | PASS | PASS |
| Fixture and lab cleanup | PASS | PASS |

Both ordinary-user receipts reported protocol 3, all identity/session/package checks true, `SYNTHETIC_WINDOW_OBSERVATIONS_VERIFIED`, `genuine_outlook_launched=false`, `sign_in_verified=false` and `LAB_CLEANUP_VERIFIED=True`. Both returned installation hints `NoCommonPathFound` for Classic and `NotRegistered` for New in the fresh test user's context. These limited hints are not definitive machine-wide absence.

The test-only Win32 fixture is compiled in protected temporary storage from tests/OutlookDesktopFixture.cs. Its two process names are recognized by the unchanged production process-health worker. This verifies real Win32 window observation under a standard-user desktop, not Microsoft Outlook health. Neither genuine client was launched or repaired. Actual Outlook Loading, hang/timeouts, configured profile behavior, authorized sign-in and synchronization remain separate field tests. The published Stable tag and ZIPs are unchanged.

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

## Final Stable publication and subsequent WebView2 checkpoint — 2026-12-06

- [Public Stable v1.0.13](https://github.com/sgennadi/Microsoft365AuthRepair/releases/tag/v1.0.13) is published at commit `3a76835a0dfc572356e016e35bfb33d7707444df`.
- [Final release CI 47578109410](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47578109410): normal Windows job 145856068544 and release publication job 145856967416 succeeded; original controller job 145856837643 failed with the explicitly permitted elevated-token refusal. This is historical release evidence, not a controller pass.
- [Subsequent actual interactive desktop CI 47583307873](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47583307873): both jobs passed for the exact published x64 package, with ordinary user and verified desktop ownership, actual production worker exit 0, controller/profile cleanup and separate lab cleanup. Details and limits: [WebView2 pilot](WEBVIEW2-PILOT.md).
- The frozen preview below remains historical. Stable binaries/tag were not changed by this evidence update. The x64 hosted ordinary-user controller case is closed for these two tested OS images; DPAPI, Windows 11/ARM64, tenant/app field tests, 200% DPI and independent publisher trust still require evidence.

## Historical Stable promotion decision — 2026-12-06

The maintainer explicitly requested public v1.0.13 Stable. This changes the previous build-only release authorization, not the field-test results. The final-version build must pass the normal Windows CI and package checks. The exact previously observed hosted administrator-token refusal (exit 19, same-account completed limited task, cleanup complete) may be accepted as a known limitation, not a successful controller test; any other controller failure blocks publication. Production guards remain unchanged. The new release becomes public only after its draft assets are downloaded and independently checked by the release job. Until that succeeds, v1.0.10 remains the previous published Stable. Follow the exact release's CI evidence, not the preview ZIP, for final-version validation.

## Frozen field-test candidate (Smart Repair 7.8)

- Exact build source: `115e8e91b3793136e0a9ec8cd5dd137ae9b32898`; runtime version `1.0.13-preview.1`.
- [CI run 47576423343](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47576423343): normal Windows job 145850889268 succeeded, 42 steps.
- [Candidate archive 15956541138](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47576423343/artifacts/15956541138). Downloaded outer archive SHA-256: `8bb0f2e1b1cd9427ac20681f0479342dc2a2c7b30fb58e403dab97f9d0338571`. Independently checked ZIP integrity, both inner ZIP digests, each single EXE's PE machine (x64 0x8664, ARM64 0xAA64), all three pilot script digests, and the matching SOURCE-COMMIT.txt. This verifies package consistency, not independent publisher trust.
- [UI artifact 15957010078](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47576423343/artifacts/15957010078): ZIP integrity and all 27 expected PNGs (nine per language), plus geometry reports verified. Automated viewport checks passed. Actual CI DPI is 96; the full Advanced tools layout is a disabled-controls fixture, not a standard-user execution test. Sampled screenshots were visually inspected.
- Both Actions artifacts expire 2026-12-19 UTC.
- Separate [controller job 145851732501](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47576423343/job/145851732501) ended with administrator=True, session=2, production worker exit 19 and BLOCKED_ELEVATED_TOKEN. Overall workflow failed; no controller initialized. Stable publication skipped.
- Candidate contains the corrected WebView2 package-cleanup protocol from 86138d3, updated What's New and the expanded Advanced layout checks. Freeze this exact archive for Stage A/B instead of continually changing code before field validation. This documentation-only checkpoint does not create a new binary, certify a release candidate, or authorize Stable publication.

Remaining acceptance: actual limited-user WebView2, DPAPI round trip and Outlook process observations; authorized tenant sign-in and sync; native ARM64 execution; 200% display-scale check; independent publisher trust. No new feature work or relaxation of security guards is needed to perform those tests. Earlier build observations below are historical, not substitutes for the frozen candidate.

## Earlier verified preview package (Smart Repair 7.7)

- Exact source: `dfb1efa48833739b46f73bbab50a09dc4b833e7b`.
- [Windows build 47573930587](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573930587): normal Windows job `145843716450`, 42 successful steps. Includes DPAPI Test, profile diagnosis and the Entra/Hello/TPM changes; package version remains `1.0.13-preview.1`.
- [Download native x64/ARM64 ZIPs, SHA256SUMS and InteractivePilot](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573930587/artifacts/15955199321). [Synthetic EN/RU/HE renders](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573930587/artifacts/15955726957). Artifacts expire 2026-12-19 UTC.
- Verified from the job log: DPAPI fixed result protocol and elevated-context refusal PASS; DPAPI explicit-test UI and wrong-context guard PASS; Local-only Entra key evidence PASS; WAM event 1098 comparison PASS; Root Cause Analyzer PASS. No positive native DPAPI round trip is claimed.
- Separate [controller job 145845079500](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573930587/job/145845079500): `RUNNER_UAC_POLICY=ENABLED`, `BUILTIN_ADMIN_FILTER_POLICY=UNKNOWN`, `administrator=True`, session 2, one same-account Explorer session, `PRODUCTION_WORKER_EXIT=19`, `VM_CONTROLLER_RESULT=BLOCKED_ELEVATED_TOKEN`. The overall workflow failed, as intended for missing positive controller evidence. No controller initialization or Stable publication.

The later release-candidate preparation source `7079a4bed951471b7eec99a8f47db4312a37bc82` adds DPAPI ready/blocked window renders and revised pilot instructions, and has its own [CI run 47574912806](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47574912806). At this checkpoint that run has not completed. Do not substitute the older archive or its evidence for the later commit.

| Acceptance area | Evidence at checkpoint |
| --- | --- |
| Native x64/ARM64 package construction, hashes | PASS at exact 7.7 source |
| x64 automated Windows regression suite | PASS at exact 7.7 source |
| DPAPI result protocol and wrong/elevated user refusal | PASS at exact 7.7 source |
| Positive ordinary-user DPAPI round trip | NOT RUN |
| Positive ordinary-user WebView2 controller | BLOCKED by hosted runner token |
| Actual Classic/New Outlook, Teams and OneDrive sign-in | NOT RUN (authorized tenant needed) |
| Actual native ARM64 execution | NOT RUN |
| Real 200% display-scale acceptance | NOT RUN |
| Independent publisher signing | NOT VERIFIED |
| Final 7.8 candidate CI | NOT COMPLETE |
| Stable publication | NOT AUTHORIZED by acceptance gate; unchanged |

For field testing, use a clean disposable Windows desktop with an actual local standard account (not merely an elevated administrator with UAC enabled). The runner's refusal is a useful negative security test, not a successful initialization. Do not change UAC or use another user's token. First test without a tenant using Stage A; reserve Stage B for authorized accounts. Verify package hashes against the exact trusted artifact and retain the commit and digest with results.

## Completed 7.8 normal build and visual review

- Source `7079a4bed951471b7eec99a8f47db4312a37bc82`: [run 47574912806](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47574912806), all 42 normal Windows steps passed. [Packages](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47574912806/artifacts/15956096237), [21 UI renders](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47574912806/artifacts/15955542375), expire 2026-12-19 UTC.
- The downloaded UI archive contains seven PNGs per language plus geometry, actual 96 DPI and 1024x720 working area, correct LTR/RTL metadata. Visual review of Simple, Advanced, maximized Advanced, DPAPI ready/blocked and Updates shows that the administrator fixture omits OneDrive, Teams and DPAPI entry points. Support may be below the initial viewport. DPAPI ready/blocked buttons and warnings are visible in EN/RU/HE. This is not a genuine standard-user or 200% DPI test.
- Follow-up fixture improvements expose all app tools with disabled controls, separate screenshots of Applications and Support with viewport checks, and update the local What's new text. These are presentation-only changes; actual privilege/identity and action guards are not substituted. New source CI is still required.
- Standalone pilot package-cleanup fix `86138d316f0e8dd0a18ee69ae328914d9b3425ea` has its own [run 47576088994](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47576088994). Older packages are not evidence of that fix. Positive limited-user Windows execution, authorized tenant cases, physical DPI and native ARM64 execution remain outstanding.

## Earlier preview evidence (historical)

- Source: `778210d98db21097956abb454c2b1dc612456f62`.
- [Build 47555069307](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47555069307): normal Windows job succeeded, including x64 and ARM64 package verification, x64 GUI smoke, EN/RU/HE window renders, native read-only probes, PowerShell fixture suites and installer trust checks.
- [Verified candidate packages and SHA256SUMS](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47555069307/artifacts/15948025740) (Actions artifact, expires 2026-12-19 UTC; not a Stable release).
- [Synthetic UI renders](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47555069307/artifacts/15948045464).
- Separate actual WebView2 controller job: BLOCKED_ELEVATED_TOKEN, worker exit 19; overall workflow failed. The package hash check and extraction succeeded; the controller was never created.
- Follow-up source `e34b9fe1e9513deec5bf683dc042c3370c01f204` changes the VM test harness only. [Build 47560437051](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47560437051): all 39 normal Windows job steps succeeded; [newest verified candidate packages and SHA256SUMS](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47560437051/artifacts/15949942875). [Controller job](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47560437051/job/145801526828) reported UAC policy ENABLED, built-in administrator filter policy UNKNOWN, administrator=True, session=2, exactly one same-account Explorer session, worker exit 19 / BLOCKED_ELEVATED_TOKEN. Overall workflow failed; no actual controller initialization or Stable publication.
- Outlook pilot protocol fixtures: [47561341095](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47561341095) logged all 20 protocol cases and actual elevated-context refusal PASS; workflow step failed because the expected native child exit 19 propagated through the PowerShell runner. Corrected in `1fbdd92778b09b3b54d2cb35cd33c401ec6f9b0a`. [47561412459](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47561412459) now reports the Outlook pilot step SUCCESS. Its full normal Windows job subsequently passed 40 steps, with [verified candidate packages](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47561412459/artifacts/15949204784). The separate controller job failed; no Stable publication.

### Historical normal Windows evidence (before DPAPI)

- Source `f5790972de6b52db9c06669c2f5a3573d21bd93a`: [run 47573143342](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573143342), all 42 steps of the normal Windows job passed. [Native packages and pilot kit](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573143342/artifacts/15955212340), [UI fixtures](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47573143342/artifacts/15955700400). Artifacts expire 2026-12-19 UTC.
- Covers the post-app-tool scan, history-based repeat deferral, mixed symptom handling, WAM sample reporting, full Entra catalog grouping and profile diagnostics. Does not contain DPAPI Test or the later Entra/Hello/TPM changes.
- The separate WebView2 controller integration job failed at the actual production worker step; no positive limited-user controller result. The workflow is not a full PASS.
- Later commits must be verified against their own exact artifacts. Do not substitute this older package for a newer candidate.

### Combined interactive pilot

Use the three scripts from the same reviewed repository commit, placed together in a local folder:

- [Test-M365InteractivePilot.ps1](../scripts/Test-M365InteractivePilot.ps1)
- [Test-OutlookInteractivePilot.ps1](../scripts/Test-OutlookInteractivePilot.ps1)
- [Test-WebView2InteractivePilot.ps1](../scripts/Test-WebView2InteractivePilot.ps1)

Obtain the native ZIP and matching SHA256SUMS independently from the exact verified CI artifact. In the ordinary affected user's non-elevated PowerShell 7.2+ console, run the combined launcher. It verifies the package separately in each child, runs the original production workers sequentially, and writes categorical JSON to the console. To retain the report locally, redirect stdout to a new file; review it before sharing. No upload, app launch, sign-in, repair, elevation, or execution-policy change is performed.

```powershell
pwsh -NoProfile -File .\Test-M365InteractivePilot.ps1 -Package .\Microsoft365AuthRepair-win-x64.zip -ExpectedSha256 '<64-character ZIP digest>' > .\PilotResult.json
$LASTEXITCODE
```

For ARM64, use the native ARM64 ZIP and its own digest. Run once with Outlook closed, then manually open the affected client and repeat. The output records each client independently; it cannot establish that a particular Outlook symptom was reproduced.

| Combined exit | Interpretation |
| --- | --- |
| 0 | Both local pilot observations complete; at least one Outlook process observed. Not cloud sign-in or repair verification. |
| 15 | WebView2 controller verified, neither Outlook client observed. Repeat with the intended client open. |
| 17 | One or both pilots incomplete, unavailable, blocked, or invalid; inspect each categorical outcome. |
| 19 | Elevated or inappropriate user context; no child pilot run. |

The standalone WebView2 pilot requires both worker profile cleanup and outer package scratch removal for exit 0. Unverified outer scratch cleanup after worker success is exit 15, and combined acceptance is incomplete (17). Older contradictory success/cleanup combinations are refused by the corrected combined parser. Test this only with the matching corrected kit; earlier verified EXE artifacts are unchanged.

The ZIP checksum confirms equality to the selected build, not publisher identity. Keep the ZIP and scripts from trusted sources. No positive standard-user field result has been recorded. Do not count missing Outlook or cleanup uncertainty as a full pass.

## Stage A — no tenant, ordinary desktop user

Use a clean/checkpointed Windows 11 VM, a local standard account, the exact native architecture ZIP and the matching SHA256SUMS. Record the Windows build, architecture, UI language and scale, application version, commit, ZIP digest and categorical result. No account changes, TPM clear, UAC or policy edits are needed. Do not deliberately damage a production profile to manufacture a failure.

| Case | Procedure | Acceptance |
| --- | --- | --- |
| A01 | Launch from ordinary desktop; Check twice | No elevation prompt required for read-only check, four core sections, no optional observation extends the core deadline. |
| A02 | Use [WebView2 interactive pilot](WEBVIEW2-PILOT.md) with verified package | Exit 0 and cleanup verified; exit 15 partial, other exits blocked/unverified/failure. |
| A03 | Open Outlook Tools with both clients closed | No matching process is advisory; no identity repair authorized by absence alone. |
| A04 | If installed, open Classic Outlook, then Check and Outlook Tools | Same-user Classic observations only; no main window, response or timeout is not an authentication diagnosis. |
| A05 | If installed, open New Outlook and repeat A04 | New Outlook evidence stays separate; no attribution of shared WebView2 processes. |
| A06 | Select a Classic symptom, then switch to a New symptom | Old trial results are invalidated; Classic window evidence never attributed to New. |
| A07 | Change scan scope, close Outlook Tools, or run a fresh Check | Stale optional evidence is not reused; no new repair eligibility from window observations. |
| A08 | Run the live monitor without signing in | Empty or unavailable channels explicitly distinguished; no invented error repetitions or success. |
| A09 | Look up supported codes e.g. AADSTS530035, AADSTS53003 and CAA5011E | Local explanation and safe next step; no additional anonymous report code permitted. |
| A10 | Inspect existing repair history; close and reopen | Local observations persist only if actually recorded; no fabricated successful sign-in. |
| A11 | Use EN/RU/HE at 100% and 200% display scale | Check/Repair remain accessible, Advanced tools use consistent layout, no clipping or hidden confirmation. |
| A12 | Run read-only check from an elevated session | Affected-user-only worker refuses the elevated context; no cross-user evidence or policy bypass. |
| A13 | In a checkpointed standard-user Windows VM, open Advanced / Support / DPAPI test; first cancel confirmation, then explicitly accept if authorized | Cancel does not execute the probe. On acceptance, the 32-byte current-user round trip returns a bounded categorical result. Windows may provision/back up a master key. Record actual Passed, ProtectFailed, UnprotectFailed, DataMismatch or Unverified, never infer existing-data or cloud sign-in recovery. |
| A14 | Open Advanced / Support as an elevated user and in All users scope | The DPAPI entry point is unavailable, no active test occurs. No token impersonation or policy relaxation. |
| A15 | Open both synthetic and actual ordinary-user DPAPI UI in EN/RU/HE at 100% and actual 200% display scale | The warning, test status, Copy details and Close are accessible; blocked context cannot run. UI fixture alone is not positive native execution. |

### Release-candidate acceptance

Keep the version at preview.1 until the exact final candidate passes the normal Windows build, all regression fixtures, package hashes and UI renders. Record the candidate commit and exact artifact, native x64 and ARM64 execution, positive limited-user WebView2 controller and explicit DPAPI round trip, actual display scale and remaining authorized tenant cases. Missing applications, blocked or unverified results cannot be counted as passed. The existing public Stable and publication gate remain unchanged; this section is not a release authorization.

### Automated local Outlook worker check (A03–A05)

From the ordinary user's non-elevated PowerShell 7.2+ console, with a trusted matching ZIP and SHA-256:

```powershell
pwsh -NoProfile -File .\Test-OutlookInteractivePilot.ps1 -Package .\Microsoft365AuthRepair-win-x64.zip -ExpectedSha256 '<64-character ZIP digest>'
```

Use [the pilot script](../scripts/Test-OutlookInteractivePilot.ps1). First run with both Outlook clients closed; then open the desired installed client yourself and repeat. The script runs the exact packaged production worker, validates the bounded categorical protocol, prints only the two client states, worker exit, package hash/architecture and cleanup status. It never opens or closes Outlook, signs in, resets identity or modifies policy.

- Exit 0: valid observation and package scratch cleanup; `NO_MATCHING_PROCESS_OBSERVED` is a negative observation, not proof of installation or recovery.
- Exit 15: valid observation, package scratch cleanup unverified.
- Exit 16: worker timed out; exit 17: worker refused, partial/unverified observation or invalid output. Other nonzero exits: preflight failure or blocked context.
- A `Responsive` state confirms only the bounded window response; `RepeatedTimeout` does not prove the Loading symptom or an authentication loop.

PowerShell parsing, 20 production-classifier fixtures, and actual elevated-context refusal are verified by Windows CI. Positive limited-user Outlook observation, actual Loading reproduction, and cloud sign-in are still NOT RUN.

Record missing application/runtime as NOT AVAILABLE; do not count absence as a successful reproduction. A deliberately hanging fixture window is not a genuine Outlook hang. No positive standard-user field results are claimed here.

## Stage B — authorized tenant and affected application

| Case | Procedure | Acceptance |
| --- | --- | --- |
| B01 | Reproduce actual Classic Outlook Loading or repeated sign-in | Compare same-account browser/desktop sign-in; check profile, Autodiscover, transport and local advisory observations. |
| B02 | Reproduce actual New Outlook Loading or repeated sign-in | Compare same-account browser/desktop sign-in; check package registration, WebView2 prerequisites and local advisory observations. |
| B03 | Reproduce with Live Sign-in Monitor | Repeated recognized primary AAD codes require three distinct timestamps spanning at least ten seconds. Report them as event observations only, not attempts or app attribution. |
| B04 | Where an approved, eligible repair is used | Record before/after local result, separately record actual app sign-in, and review history before repeating any failed or unresolved operation. |
| B05 | If recovery occurs later | Record first reported failure and latest reported working outcome, not an inferred exact recovery time or repair causation. |
| B06 | Teams and OneDrive actual sign-in/sync | Verify independently using authorized accounts; do not infer recovery from Outlook or WAM registration. |

Stage B remains NOT RUN. Native ARM64 execution and independently trusted publisher signing also remain outstanding. Do not publish a Stable candidate merely because normal CI succeeded. Keep existing release gates and current-user safety guards.
