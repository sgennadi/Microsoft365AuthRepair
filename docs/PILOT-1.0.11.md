# v1.0.11 candidate pilot checklist

Prepared checklist, not evidence of passed field tests. Record exact commit, architecture, Windows build, DPI, language and observed PASS / FAIL / BLOCKED / NOT RUN. Do not include account identifiers, passwords, tokens or recovery keys.

- [ ] Exact candidate commit passes build, regression tests and x64/ARM64 package verification; confirm RC title and metadata. Native ARM64 hardware execution is separate from x64 CI.
- [ ] Simple Check / Repair, Advanced, Updates and return to current-user scope. No hidden All users execution.
- [ ] Advanced cards and all three app tools at 100/125/150/200% DPI, EN/RU/HE, small work area and maximized window; no clipped controls, accessible fixed footer, keyboard navigation and high contrast.
- [ ] Teams installed/missing/unknown, unhealthy package, WebView2 unavailable, Loading, same-account web works/fails/unknown and policy/network failures. Wrong user, elevation or an expired 15-minute scan never opens guided settings. Keep Teams Tools open beyond expiry and confirm read-only Check and reporting remain usable. Confirm actual desktop sign-in separately.
- [ ] Outlook Classic/New, local migration policy, closed-app safeguards, native settings and explicit fallback Reset. Classic profile presence/default reference: no profiles, one/multiple, unset, matching, missing and malformed default, inaccessible registry and enumeration cap. Check user and Group Policy Autodiscover hints independently (unset, DWORD 0/1, wrong type, unreadable, on-premises intentional exclusions). Confirm Check and Copy disclose no profile names, email addresses or URLs from these new fields and make no changes. Verify Autodiscover connectivity and mailbox access independently.
- [ ] OneDrive loading, sign-in and sync, delayed recovery, interrupted operations, scoped event checks and no blind retries. Verify sync independently.
- [ ] Repair History: legacy records remain readable, Outlook/Teams settings request is not a successful repair, first failure then later sign-in report persists after reopening; reject mismatched, stale or malformed records and wrong-user access. No automatic repair on viewing history.
- [ ] Standalone personal-account WAM and Entra/hybrid Windows, Conditional Access, no automatic TPM clear, policy bypass or destructive reset.
- [ ] Updater wrong tag/channel/architecture/hash, interrupted update, preserved backups, rollback and RC metadata. No automatic elevated installation; independent publisher signing is outstanding.
- [ ] Windows 10 LTSC where supported, Windows 11 and physical ARM64 pilot. Review anonymous receiver with approved sanitized test data only.

Earlier [v1.0.9 pilot cases](PILOT-1.0.9.md) remain applicable. Review blocked and untested cases before final Stable publication. Public v1.0.10 remains unchanged.

- [ ] Outlook Tools > Autodiscover network: no request until Check and explicit consent; reject email addresses, IP literals, URLs, ports and malformed domains; blank uses the fixed Microsoft sample. Review approved-domain root/subdomain DNS and HTTPS, redirects not followed, HTTP 401/403/404/405/407/5xx, standard TLS errors, proxy behavior and timeout. No raw hostname, resolved addresses, response headers/body, account data or credentials in copied results; no history/upload. Check on approved Exchange Online/On-Premises/Hybrid test domains only. Not an SCP/SRV or mailbox authentication test.
