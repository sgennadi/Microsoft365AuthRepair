# Smart Repair 6.0 — v1.0.12 development

Branch based on the validated v1.0.11-rc.1 commit `1aebd52f4ee5fd5b43a6640ffa3e1fd8a32de113`. Keep the v1.0.11 release branch and public v1.0.10 unchanged. Use distinct preview version and CI artifacts; Stable publication stays disabled. No new pull request until the v1.0.11 release decision.

## First increment: Root Cause Analyzer

- [x] Deterministic read-only grouping and priority of existing observations and explicit app symptoms, with separate evidence sources. No statistical confidence score, asserted cause or new execution path.
- [x] Use language-independent WAM/AppX evidence; app-only hints require the relevant reported symptom. Neutral/unknown PRT is not a fault, missing optional caches are normal, and licensing/BitLocker/attestation observations stay separate.
- [x] Add explanatory output at the top of Advanced technical details without extra primary buttons. Existing Smart Repair decision, confirmation and scope guards remain authoritative.
- [x] Localized EN/RU/HE, synthetic regression cases for wrong user, partial results, explicit policy errors, no false cloud outage and reported recovery.
- [ ] Exact preview CI and workstation validation. This is not a verified service-health or real sign-in test.

## Next increments

1. Live Sign-in Monitor: first implementation in Advanced > Diagnostics & reports. Explicit application selection and Start/Stop; up to 120 seconds, current process-user SID filter before event cap, four fixed warning/error channels, periodic bounded isolated reads. Display time, codes, Windows Activity ID and provider-named CorrelationId when available, with distinct labels. No attribution to an app or session from timing alone, no persisted/exported data except explicit local clipboard copy. CI and live workstation validation pending.
2. WebView2: first increment in Diagnostics & reports: separate documented HKLM/HKCU registration, standard fixed local Runtime file/PE evidence, WebView2-specific EdgeUpdate policy hints, official recovery/settings links, and bounded read-only selected installer verification using the existing native Microsoft signature verifier. The verifier is conservative about signed product metadata; no installer execution, cache deletion, policy edits or elevation. The explicit initialization test uses a pinned official WebView2 SDK (1.0.4370.26), a bounded non-elevated child process, stable Runtime channel, a newly allocated isolated local temporary profile, no external navigation or sign-in and no SSO request. Refuses detected loader environment/registry overrides without changing them; does not promise zero Runtime background network traffic. Cleanup only after controller closure and verified browser-process exit, with a bounded non-reparse tree check; otherwise retain the generated scratch directory. CI adds a packaged x64 loader smoke test, distinct from a controller or sign-in test. Full automatic installer execution and positive official installer fixtures remain outstanding, along with Windows/ARM64 initialization and package validation.
3. Teams: safe app-specific restart and scoped package repair; any cache deletion or reinstall requires reviewed prerequisites and consent.
4. Later: Service Health (opt-in Graph permission), network details, observation-only recovery verification, RDS/VDI/FSLogix, licensing and enterprise scan extensions.

Independent publisher signing and physical Windows/ARM64 pilot validation remain separate release gates. Avoid broad resets or automatic repeated repair.
