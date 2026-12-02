# v1.0.8 pilot acceptance

Record exact commit, Windows build, architecture and test outcome. Never publish user identifiers, recovery keys, tokens or raw diagnostics. A skipped test is not a pass.

| Case | Expected |
| --- | --- |
| x64 and ARM64 package | Correct PE architecture and version 1.0.8.0; one EXE; SHA-256 matches build |
| CI GUI and native read-only workers | Pass on x64, no mutation |
| Machine CLI | JSON schema and exit codes; no user WAM/profile data |
| Protected workspace | ACL checks pass; explicit non-elevated skip requires admin pilot |
| AD-only/workgroup | Missing PRT not automatically a fault |
| Entra/hybrid | Contextual device trust and PRT |
| Alternate administrator | No repair of wrong profile |
| FSLogix/RDS/redirected profile | Contextual flags; unverified paths prevent cleanup |
| Outlook web works, desktop fails | App-specific evidence and no repeated blind reset |
| OneDrive Loading / 0x8004DEC5 | Separate current-user Check, Restart, Reset and JSON backup; no shared Office changes; verify real sign-in and sync; policy block and wrong-user refusal |
| CloudExperienceHost / 1001 | Fixed package and separate registration; wrong-user/elevated refusal; close Office/Outlook/Teams/OneDrive; verify real sign-in |
| Known issues / Office channel | Check official links, local build/channel and application-specific guidance; no automatic shared reset or channel/key change |
| Cleanup-first recovery | On affected disposable profile, verify stage results and actual app sign-in |
| SYSTEM vs interactive CLI | Machine scope only under SYSTEM; user scope incomplete |
| 200% DPI and Hebrew RTL | All actions and details accessible |
| Physical ARM64 | Launch/check on actual hardware |
| Portable update/rollback | Test on expendable copy; preserve previous executable |
| Elevated update | No automatic replacement, use manual approved deployment |

Do not run destructive repairs solely to complete the checklist. Merge only reviewed code. Normal PR and main builds do not publish; after acceptance explicitly dispatch workflow on main with publish_stable=true. Verify both assets and checksums; never overwrite published assets. Update README download links and changelog status after publication.
