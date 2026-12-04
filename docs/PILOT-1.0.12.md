# v1.0.12-rc.1 — consolidated RC acceptance matrix

Evidence checkpoint: 2026-12-04. This is a field-test checklist, not a release or a certification. Existing [v1.0.11 cases](PILOT-1.0.11.md) remain applicable.

## Exact commits and artifacts

| Evidence | Commit / run | Result |
| --- | --- | --- |
| Public Stable | v1.0.10 / main 48d781d7 | Unchanged |
| Draft v1.0.11-rc.1 | 1aebd52f / [47166287579](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47166287579) | Windows CI success |
| Smart Repair, merged history and recent repeat advisory | de0dbe01 / [47303329468](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47303329468) | Normal Windows job: 33 successful steps. Separate controller job failed. |
| Recovery Plan | b064722c / [47304102236](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47304102236) | Normal Windows job: 33 successful steps; separate controller test failed. |
| Common guided WAM safety gates | aad2210f / [47314775129](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47314775129) | Normal Windows job: 33 successful steps including the new common preflight regression; separate controller test failed. |

Latest verified pre-RC package: [artifact 15829529083](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47314775129/artifacts/15829529083). This includes Recovery Plan and the common guided WAM gate. It is not the new RC package.

The verified earlier [CI artifact](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47303329468/artifacts/15825443487) contains x64/ARM64 ZIP packages and checksums. GitHub Actions artifact access may require sign-in; retention is 14 days. This artifact does not include Recovery Plan. It is not a published release. Independent publisher signing remains outstanding.

The current branch was verified as a descendant of both main and the v1.0.11 draft head. No need to cherry-pick the older features. Do not merge, close the older PR or publish until the release decision. Record the final exact candidate source SHA and package SHA256 before any pilot.

## Verified Outlook VM evidence (2026-12-04)

- Exact corrected RC source: `186775372b7175d7e8dacbc1a826bb6572315d04`. [Windows build 47327364143](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47327364143): main build job PASS, x64 and ARM64 package verification, GUI self-tests and native read-only checks PASS. Separate WebView2 controller job BLOCKED (exit 19); overall workflow is not green.
- [Exact corrected RC artifact 15838495173](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47327364143/artifacts/15838495173), not a release.
- [Initial successful OS recovery lab 47326914412](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47326914412): official New Outlook 1.2026.1026.100 on Windows Server 2025 x64; reset returned in 409 ms, both providers reported NOT_REGISTERED at 766 ms and PRESENT/OK at 6120 ms. Immediate verification could produce a false failure.
- [Fixed production ResetScript lab 47327616687](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47327616687): exact generated script exit 0, verified at 5927 ms.
- [Corrected binary + fixed script lab 47328166059](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47328166059): official MSIX installation, missing registration, reinstall, corrected RC native probe, exact ResetScript, post-reset PRESENT/OK and cleanup all PASS. ResetScript elapsed 6504 ms, exit 0, stderr classified PROGRESS_ONLY (no error stream).
- Scope: package registration/reset evidence only. The laboratory compiles the exact ResetScript method from the pinned production source, executes it in Windows PowerShell 5.1 and uses the corrected packaged EXE as the independent native observer. Full GUI Execute action, actual mailbox sign-in, original indefinite-loading failure, genuine standard-user WebView2 controller and ARM64 hardware remain NOT RUN/BLOCKED. Do not claim cloud authentication recovery from these results.

## WAM bounded observation and CI evidence (2026-12-04)

- Source `43fde2ea3b8efb51a91829f90c060d3593b60ab1`: one native registration followed by up to seven read-only observations, two seconds apart; stop on unknown/error and preserve HRESULT. PowerShell fallback checks expected family and all main package statuses in both modes. No repeated registration or new identity-cleanup path.
- [Exact PowerShell production-block fixtures](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47382306670): 10/10 Windows PowerShell 5.1 and 10/10 PowerShell 7 synthetic cases PASS. Tests do not execute AppX mutation or sign-in. Native observation fixtures included in GUI self-tests.
- [Build 47377548119](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47377548119): compile and GUI PASS, artifact blocked by truncated OneDrive ARM64 fixture download (curl 18).
- Source `1be9af6c429f8abe06b898ce4cbb94e7f08747d4`, [build 47382444614](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47382444614): full normal Windows job PASS, both official OneDrive fixture trust/tamper tests PASS, [verified RC artifact 15863269426](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47382444614/artifacts/15863269426). Separate controller job still BLOCKED (elevated token), overall workflow failed. The retry change affects CI fixture transport only, not runtime installer trust.
- New permanent CI checks run the exact PowerShell verification-block fixtures on both shells. The exact current candidate build and tenant-free live evidence are recorded below. Delayed WAM query visibility itself has not been reproduced; the bounded observation change remains preventive.

## Tenant-free Windows laboratory evidence (2026-12-04)

Exact candidate source: `d97148a8307efdb0e15a470e83c47b20a7ea964e`. [Build 47384511503](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47384511503): normal Windows job PASS, x64/ARM64 packages and both PowerShell fixture suites PASS; WebView2 controller job BLOCKED by elevated token (overall workflow failed). [Exact RC artifact 15865339573](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47384511503/artifacts/15865339573). This is not a published release.

| Lab | Actual observed result | Scope limitation |
| --- | --- | --- |
| [Native WAM 47384997887](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47384997887) | PASS, registration 903 ms, HRESULT 0, native and PS package PRESENT/OK | Earlier RC source 1be9af6c; healthy existing BrokerPlugin, elevated same-user context |
| [Deep WAM 47385518647](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47385518647) | PASS, 2069 ms, synthetic caches and HKCU markers removed; unrelated file preserved; success receipt and replay guard | Elevated disposable local profile; zero matching credentials in this run |
| [Credential Manager 47387109722](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47387109722) | PASS, 2/2 matching generic entries removed, 4/4 unrelated/protected entries preserved, cleanup and replay verified, 1799 ms | Six real synthetic entries. Domain:target generic fixture rejected by Windows (Win32 87 in run 47386843964); predicate self-test only. Earlier two-entry fixture run 47386468353 did not cover all planned cases. |
| [CloudExperienceHost 47402503217](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47402503217) | PASS for read-only observation, wrong SID rejection, elevated refusal 0x80070005; before/after package unchanged | No registration was performed. Positive standard-user repair NOT RUN. |
| [PowerShell WAM 47402705890](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47402705890) | Exact pinned worker on Windows PowerShell 5.1: ordinary registration PASS, 6127 ms, exit 0, verified receipt and replay, elevated deep refusal | No positive PowerShell Deep Repair, actual standard-user run or scheduler dispatch. |

All live tests used disposable Windows Server 2025 x64 hosted VMs with elevated interactive runner accounts. No actual tenant, mailbox, MFA, PRT, device join, real credential or affected cloud sign-in was tested. Do not infer recovery of a damaged broker or successful Microsoft 365 authentication from registration success. Native and PowerShell timings are separate single runs, not a benchmark.

## Task Scheduler integration finding (2026-12-04)

[Real COM laboratory 47421777928](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47421777928): create-only registration and duplicate rejection PASS. Both principal and logon trigger resolved to the exact intended SID, but neither COM field contained the literal SID string. The production own-task delete worker returned 2 because it compared the account name to the SID. The inventory code had the same literal comparison. The correction resolves Windows account identities to canonical SIDs at the native COM boundary for deletion and inventory (principal and trigger); unresolved or malformed identities remain unverified. Exact task name, expected SID, action, arguments, executable, run level and logon type checks remain unchanged. [Corrected scheduler lab 47422563152](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47422563152) PASS on 8a042d0: queue definition, pending inventory, duplicate refusal, wrong-action deletion refusal, exact deletion, immediate execution, success receipt, package health, automatic self-delete and empty inventory. Actual scheduled worker elevated=True despite configured RunLevel 0; no standard-user or next-logon execution demonstrated. [Build 47422335087](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47422335087) normal Windows job PASS, [artifact 15889826553](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47422335087/artifacts/15889826553); separate controller job failed. No Stable changes.

PowerShell self-delete previously used task name alone. [Exact ownership fixtures 47423427012](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47423427012) from 9b295fe: 18/18 on Windows PowerShell 5.1 and 18/18 on PowerShell 7. New guard requires canonical principal SID, interactive logon type, least-privilege definition, exact action count/type, fixed executable and worker path, full Run ID, task name and action. Legacy action-less definitions only permit ordinary re-registration. Unresolved/mismatched definitions remain untouched. Mandatory dual-shell checks added to normal CI. [Actual scheduled PowerShell laboratory 47424242365](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47424242365) PASS on source bcd97c3: pinned script staged with SHA-256 comparison, create-only registration, PowerShell task inventory, duplicate refusal, EXE deletion refusal for a PowerShell definition, scheduled ordinary registration, success receipt and completion log, independent healthy package observations, actual self-deletion, final empty inventory. No execution-policy override. Actual worker elevation was not measured; positive limited-user Deep Repair remains untested.

[Expired-task cleanup laboratory 47424483354](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47424483354) PASS on source 8a042d0: three real fixtures (own pending, own expired, foreign expired). Inspect reported 3 total / 1 foreign; cleanup removed precisely the owned expired task; independent COM checks verified pending and foreign tasks unchanged and never executed. Repeat cleanup removed zero tasks. No package or account change. Completed-task cleanup and active-task races remain untested.

Latest tested RC source: `bcd97c363fceb649910aaed24dcf2d2686f444aa`. [Build 47424110729](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47424110729): normal Windows job PASS including both new ownership fixture suites, GUI initialization, x64/ARM64 packages and checksum artifact upload. [Exact RC artifact 15887954047](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47424110729/artifacts/15887954047). Separate controller job returned BLOCKED_ELEVATED_TOKEN; overall workflow failed and Stable publication was skipped. Do not rerun the same elevated hosted VM expecting a limited-user PASS. The next positive controller, CloudExperienceHost and PowerShell Deep Repair tests require a real standard-user desktop. Keep UAC and context guards intact.

## History and tenant-free pilot evidence (2026-12-04)

- [Build 47426423908](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47426423908), exact source `237b97db495a767a80f7f0cff0b3905f861324a6`: normal Windows job PASS, x64/ARM64 build, PowerShell ownership 18/18 on each shell, GUI self-test PASS. [Verified RC artifact 15889264543](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47426423908/artifacts/15889264543). Separate WebView2 controller job returned BLOCKED_ELEVATED_TOKEN; Stable publication skipped.
- Exact packaged EXE self-test: isolated HKCU history persistence across processes, malformed rows, stale app report refusal and cleanup PASS. Both WAM and app-operation fixture records were written to a random isolated registry subtree, read by a separate child EXE and cleaned up. WAM before/after evidence and the user-reported app result remained distinct. App-operation history retained the first failure and later report, and refused the stale update. Actual production history read guards refused the elevated runner. This does not demonstrate positive standard-user production history persistence or an actual successful sign-in.
- [Tenant-free pilot validation 47426831845](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47426831845), source `04883dae52a83e2638a7f6fded1af19fdc8bd11d`: PowerShell syntax, six CloudExperienceHost preflight protocol fixtures, categorical privacy and actual elevated refusal all PASS. [Reviewed script](https://github.com/sgennadi/Microsoft365AuthRepair/blob/04883dae52a83e2638a7f6fded1af19fdc8bd11d/scripts/Test-M365InteractivePilot.ps1) supports TenantFree and optional Guided mode; no automatic package repair, task registration, identity deletion or cloud sign-in. Positive ordinary-user execution remains outstanding.

## Event provider integration evidence (2026-12-04)

[Actual Windows event-provider lab 47427401104](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47427401104) PASS on packaged source 237b97d: four enabled event channels queried in both 24- and 72-hour windows. AAD returned six events (five PROCESS_USER, one SYSTEM); AppX returned four PROCESS_USER events; AppModel Runtime and User Device Registration were EMPTY. The fixed 15-minute current-user AAD 1098 query was EMPTY. All outputs matched the bounded categorical protocol. Elevated live-monitor worker refused execution, and all six invalid provider/window requests were rejected. No raw event messages, SIDs, tokens or log mutations. Other-user exclusion under actual matching event load, positive ordinary-user live capture, GUI start/stop, provider failures on a restricted desktop and actual sign-in remain untested. EMPTY is not proof of successful sign-in.

The final controller result of build 47426423908 was BLOCKED_ELEVATED_TOKEN, not a controller initialization failure. The normal Windows job and the verified RC artifact remain valid; Stable publication was skipped.

## Acceptance gates

| Gate | Current evidence | Remaining acceptance |
| --- | --- | --- |
| Build and package | RC 237b97d: normal Windows job PASS; separate controller job BLOCKED | Genuine standard-user integration, field verification, independent publisher signing |
| Root Cause Analyzer / Smart Repair | Synthetic ranking, scope and unknown-evidence tests passed | Workstation scenarios with affected app and actual account; no cross-account assumptions |
| Live Sign-in Monitor | Fixed provider reads on actual Windows VM, bounded protocol, six invalid requests and elevated live refusal PASS; synthetic scope/attribution checks PASS | Positive ordinary-user live capture and GUI start/stop, other-user event load, actual sign-in |
| WebView2 official x64 installer | Real vendor update on hosted Windows Server 2025; existing machine Runtime updated, not clean installation | Clean missing-Runtime standard-user installation through app on disposable authorized Windows VM; no unrequested UAC, no unsafe retries |
| WebView2 controller | BLOCKED: hosted elevated token (exit 19), safety guard correct | Exact package, genuinely interactive limited user, worker exit 0 plus cleanup verified; see [pilot](WEBVIEW2-PILOT.md) |
| Teams / New Outlook / OneDrive | Local diagnostics and synthetic routing covered; real Outlook package recovery and corrected ResetScript PASS on hosted VM | Real same-account web versus desktop sign-in; OneDrive sync separately; no assumption that local action equals recovery |
| Local history and repeat guidance | Schema, viewer, scope and supersession tests PASS; isolated real HKCU cross-process persistence, malformed values, stale app report refusal, elevated production read guard and cleanup PASS | Positive ordinary-user production history and actual GUI workflow across restarts |
| Recovery Plan | New source, synthetic and viewer checks registered | Exact CI result and EN/RU/HE layout at normal and high DPI; partial scan stops, failed command review, explicit app result and separate policy finding |
| UI and updates | Existing CI checks | Windows 10/11 and native ARM64 workstation where supported; 100/125/150/200% DPI; update/rollback with verified exact package; keyboard/high contrast |
| Diagnostics receiver | Separate draft PR #33 | Authorized test deployment and sanitized delivery verification; never assume source changes deploy a receiver |

## First field session

1. Use an isolated Windows 11 VM with a real standard local user and a checkpoint. Download exact artifact 15889264543 for the scheduler-, WAM- and history-corrected RC (or a later explicitly recorded candidate), verify its contained SHA256SUMS.txt against the ZIP and check native architecture. Do not substitute a different build.
2. Run the main Check, examine the Smart Repair recommendation, open Recovery Plan and compare local evidence without executing a repair. Repeat in EN/RU/HE and 200% display scaling.
3. Exercise WebView2 Tools with the explicit isolated initialization test. Record categorical result, cleanup outcome and Windows build. Do not change loader overrides, UAC or shared Runtime merely to obtain a pass. On a genuinely missing-Runtime snapshot, separately test the approved installation path and post-check.
4. With authorized test accounts, confirm the actual affected app's sign-in. Do not count successful web login as desktop recovery. For OneDrive also verify real sync.
5. Test history after restarting the program; verify a reported failure and later reported success remain distinct from command completion. Check that an advisory does not automatically execute or authorize another repair.

Record PASS / FAIL / BLOCKED / NOT RUN for each test and exact package digest, source SHA, Windows build, architecture and DPI. Do not collect tokens, raw account identities, passwords, recovery keys or raw private event logs. No fabricated pass. An RC can be prepared only with the remaining gates explicitly documented; Stable remains disabled until reviewed.

### RC regression additions

- [ ] Recommended WAM re-registration and Deep Repair: verify new Check required after scope changes (including cancelling the All users wizard), after scan expiry, and when a fresh preflight or recommendation no longer permits repair. Keep confirmation open until the 15-minute scan lifetime expires, or launch an Office app while it is open; no guided command should start. Manual Repair remains separately confirmed. Test on an authorized disposable standard-user profile.

The RC designation is a feature-freeze and test-candidate designation only. Verify the exact RC source and artifact again before testing. Do not equate successful CI with successful user-context controller initialization or sign-in.
