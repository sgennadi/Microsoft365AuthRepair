# Outlook tools

Open the Current user scope and select Outlook tools. The dialog detects a registered New Outlook package, Edge WebView2, Classic Outlook from common Office locations and machine App Paths, and local redirection/migration preferences. A missing Classic detection is not a definitive uninstall result. Registry policy evidence is local only.

- **Switch to Classic / Switch to New:** change and verify only HKCU Office 16.0 Outlook Preferences UseNewOutlook (0 / 1). Both clients must be closed. New redirection requires both clients to be detected and no detected restriction on the toggle. Open Outlook normally after the change. Policy or server access restrictions may still affect behavior.
- **Stop local auto-migration:** set only the ordinary HKCU DoNewOutlookAutoMigration value to 0 when no conflicting managed migration policy is detected. This does not disable every migration mechanism. Use authorized GPO/Cloud Policy administration for organization-wide policy.
- **Repair / Reset in Windows:** recheck native current-user package registration and open the supported Windows Advanced options URI for the exact New Outlook package family. The user selects Repair first or Reset if necessary. Reset may remove unsynced work. The tool does not simulate either operation or claim completion.
- **PowerShell reset (optional):** after explicit approval and Outlook shutdown, run Reset-AppxPackage against the single current-user Microsoft.OutlookForWindows package of the expected family; verify the package status afterwards. This deletes local app data and may require signing in again. No other package, PST, OST, Office identity cache, TPM or tenant policy is modified by the tool.

The dialog operates only in the affected user's Windows account. A verified same-account administrator can use it; an alternate administrator must open the tool in the user's own session. No automatic elevation or execution under an unrelated HKCU. No all-users Outlook reset. Action results and bounded errors are recorded locally. Successful commands do not prove mailbox access.

Deep WAM Repair remains independent. Current-user cache and credential operations ordinarily need no elevation. Microsoft documents an elevated PowerShell registration procedure for WAM; AppX, ACL or enterprise restrictions can make registration fail. All-users scheduling requires an administrator, but each worker uses the selected user's own interactive token. A failed limited-token registration must not trigger automatic destructive retry or another-account elevation.

References:
- https://support.microsoft.com/en-us/outlook/toggle-out-of-the-new-outlook-for-windows
- https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/get-started/start-users-new-outlook
- https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/manage/admin-controlled-migration-policy
- https://learn.microsoft.com/en-us/windows/msix/desktop/managing-your-msix-reset-and-repair
- https://learn.microsoft.com/en-us/windows/apps/develop/launch/launch-settings-app

The UI and command-plan tests are non-destructive. Actual repair/reset and switching require a Windows workstation with the relevant Outlook installations.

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

