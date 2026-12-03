# Smart Repair 6.0 — v1.0.12 development

Branch based on the validated v1.0.11-rc.1 commit `1aebd52f4ee5fd5b43a6640ffa3e1fd8a32de113`. Keep the v1.0.11 release branch and public v1.0.10 unchanged. Use distinct preview version and CI artifacts; Stable publication stays disabled. No new pull request until the v1.0.11 release decision.

## First increment: Root Cause Analyzer

- [x] Deterministic read-only grouping and priority of existing observations and explicit app symptoms, with separate evidence sources. No statistical confidence score, asserted cause or new execution path.
- [x] Use language-independent WAM/AppX evidence; app-only hints require the relevant reported symptom. Neutral/unknown PRT is not a fault, missing optional caches are normal, and licensing/BitLocker/attestation observations stay separate.
- [x] Add explanatory output at the top of Advanced technical details without extra primary buttons. Existing Smart Repair decision, confirmation and scope guards remain authoritative.
- [x] Localized EN/RU/HE, synthetic regression cases for wrong user, partial results, explicit policy errors, no false cloud outage and reported recovery.
- [ ] Exact preview CI and workstation validation. This is not a verified service-health or real sign-in test.

## Next increments

1. Live Sign-in Monitor: explicit start/stop, short bounded current-user event window, event ID/code/time correlation without tokens or raw logs. Never assume temporal correlation proves application identity.
2. WebView2: bounded local runtime inspection; later verified official installer and confirmed repair, no security bypass.
3. Teams: safe app-specific restart and scoped package repair; any cache deletion or reinstall requires reviewed prerequisites and consent.
4. Later: Service Health (opt-in Graph permission), network details, observation-only recovery verification, RDS/VDI/FSLogix, licensing and enterprise scan extensions.

Independent publisher signing and physical Windows/ARM64 pilot validation remain separate release gates. Avoid broad resets or automatic repeated repair.
