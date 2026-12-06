# v1.0.14 acceptance and field checklist

The pre-version-bump source `eca7fff82ca832bf9a3e3dbbca83f41a59322a4f` passed all five jobs in [47590010270](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47590010270) on 2026-12-06. Current-run x64 ZIP SHA-256: `8b715a17d7a7ee5ba114148a3aa27ebaed4016622c79cb8a9da6f4980866a1e4`. This is evidence for the preceding source, not the final-version ZIP.

| Test | Server 2022 | Server 2025 |
| --- | --- | --- |
| Ordinary-user baseline: WebView2, DPAPI, Outlook fixtures | [PASS](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47590010270/job/145894931601) | [PASS](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47590010270/job/145894931587) |
| Actual 192 DPI, EN/RU/HE, 27 renders, DWM visible frames | [PASS](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47590010270/job/145894931623) | [PASS](https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47590010270/job/145894931589) |
| DPAPI initial size, physical px | 1600 × 964 | 1600 × 956 |
| Update Center initial size, physical px | 2000 × 1220 | 2000 × 1220 |
| Cleanup verified | PASS | PASS |

The final version has its own gated CI evidence in the release notes. See [prior detailed pilot](PILOT-1.0.13.md), [WebView2 scope](WEBVIEW2-PILOT.md) and [Outlook scope](OUTLOOK-TOOLS.md).

Outstanding: authorized real Microsoft 365 tenant and affected profile, actual Outlook Classic/New Loading and sign-in, genuine Outlook hung-window tests, Teams/OneDrive sign-in/sync, native ARM64 and Windows client execution, actual physical mixed-DPI monitors, independent publisher trust. Do not weaken execution policy, UAC, TPM or identity guards to run tests.
