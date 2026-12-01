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
