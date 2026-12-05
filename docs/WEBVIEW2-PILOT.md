# WebView2 interactive Windows VM pilot

The hosted Windows Server 2025 x64 runner has returned worker exit 19 in Interactive/Limited task mode. The exact x64 and ARM64 package build and its normal checks succeeded, but the controller test is blocked, not passed. Do not change UAC, remove production guards, substitute a different user's profile or count the blocked test as successful.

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

Status: manual interactive pilot prepared; not yet executed. Hosted elevated-guard rejection is useful negative coverage only.
