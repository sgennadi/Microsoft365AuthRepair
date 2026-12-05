using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

internal enum OutlookAction { Classic, New, StopLocalMigration, ResetNew }

internal sealed record OutlookLocalSnapshot(
    bool ClassicDetected, string NewOutlook, string AppEvidence,
    string Redirection, string Migration, string ManagedEvidence,
    bool CanSwitchNew, bool CanStopLocalMigration)
{
    // Local-only fixed categories. Never used to authorize a mutation,
    // included in the anonymous report or copied into operation history.
    internal string ClassicProfileReport { get; init; } = "";
    internal OutlookProcessSnapshot ProcessHealth { get; init; } = OutlookProcessSnapshot.Unknown;
}

internal static class OutlookToolsService
{
    internal const string Family = "Microsoft.OutlookForWindows_8wekyb3d8bbwe";
    internal const string SettingsUri = "ms-settings:appsfeatures-app?" + Family;
    private const string Preferences = @"Software\Microsoft\Office\16.0\Outlook\Preferences";
    private const string General = @"Software\Microsoft\Office\16.0\Outlook\Options\General";
    private static readonly string[] PolicyRoots =
    [
        @"Software\Policies\Microsoft\Office\16.0\Outlook\",
        @"Software\Policies\Microsoft\Cloud\Office\16.0\Outlook\"
    ];

    internal static bool ContextAllowed(bool elevated, bool verified, bool sameAccount) =>
        sameAccount && (!elevated || verified);

    internal static void RequireTarget(string expectedSid)
    {
        Identity.RequireInteractiveUser();
        var actual = Identity.CurrentSid();
        var desktop = UserScopeSupport.Resolve();
        if (!string.Equals(expectedSid, actual, StringComparison.OrdinalIgnoreCase) ||
            !ContextAllowed(Identity.IsElevated(), desktop.Verified,
                desktop.SameAsProcess && string.Equals(desktop.Sid, expectedSid, StringComparison.OrdinalIgnoreCase)))
            throw new UnauthorizedAccessException("Open Outlook tools as the affected desktop user. A different administrator's HKCU and AppX registration cannot be used.");
    }

    private static bool IsClassicPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        var path = Environment.ExpandEnvironmentVariables(value.Trim().Trim('"'));
        return Path.IsPathFullyQualified(path) &&
            !path.StartsWith(@"\\", StringComparison.Ordinal) &&
            string.Equals(Path.GetFileName(path), "OUTLOOK.EXE", StringComparison.OrdinalIgnoreCase) &&
            File.Exists(path);
    }

    // For detection only: never execute an executable obtained from a registry value.
    private static bool ClassicDetected()
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE");
            if (IsClassicPath(key?.GetValue(null) as string)) return true;
        }
        foreach (var folder in new[] { Environment.SpecialFolder.ProgramFiles, Environment.SpecialFolder.ProgramFilesX86 })
        {
            var path = Environment.GetFolderPath(folder);
            if (string.IsNullOrWhiteSpace(path)) continue;
            foreach (var office in new[] { @"Microsoft Office\root\Office16", @"Microsoft Office\Office16" })
                if (IsClassicPath(Path.Combine(path, office, "OUTLOOK.EXE"))) return true;
        }
        return false;
    }

    private static string ValueState(RegistryKey root, string path, string name)
    {
        using var key = root.OpenSubKey(path);
        var value = key?.GetValue(name);
        if (value is null) return "NOT_SET";
        return value is int number && key!.GetValueKind(name) == RegistryValueKind.DWord
            ? number switch { 0 => "0", 1 => "1", _ => "OTHER" } : "OTHER";
    }

    // These are local policy hints, not a query of tenant-side Cloud Policy
    // or Exchange authorization. Never write to a policy key.
    private static string[] ManagedValues(string relative, string name)
    {
        var values = new List<string>();
        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        foreach (var prefix in PolicyRoots)
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            var value = ValueState(root, prefix + relative, name);
            if (value != "NOT_SET") values.Add(value);
        }
        return values.Distinct(StringComparer.Ordinal).ToArray();
    }

    private static string DisplayPolicy(string[] values) =>
        values.Length == 0 ? "NOT_SET" : string.Join("/", values);

    private static string ProbeValue(string report, string name)
    {
        var prefix = name + ": ";
        return report.Split('\n', StringSplitOptions.TrimEntries)
            .FirstOrDefault(x => x.StartsWith(prefix, StringComparison.Ordinal))?[prefix.Length..] ?? "UNKNOWN";
    }

    internal static OutlookLocalSnapshot Capture(string expectedSid)
    {
        RequireTarget(expectedSid);
        var snapshot = CaptureCore();
        var profile = ClassicOutlookProfileProbe.Capture();
        var processHealth = OutlookProcessHealth.Capture(expectedSid);
        RequireTarget(expectedSid);
        return snapshot with { ClassicProfileReport = profile, ProcessHealth = processHealth };
    }

    private static OutlookLocalSnapshot CaptureCore()
    {
        var app = NewOutlookProbe.Capture();
        var migrationPolicy = ManagedValues(@"Options\General", "DoNewOutlookAutoMigration");
        var migrationPreferencePolicy = ManagedValues("Preferences", "NewOutlookMigrationUserSetting");
        var togglePolicy = ManagedValues(@"Options\General", "HideNewOutlookToggle");
        return new OutlookLocalSnapshot(ClassicDetected(), ProbeValue(app, "NewOutlook"), app,
            ValueState(Registry.CurrentUser, Preferences, "UseNewOutlook"),
            ValueState(Registry.CurrentUser, General, "DoNewOutlookAutoMigration"),
            "DoNewOutlookAutoMigration: " + DisplayPolicy(migrationPolicy) + "\n" +
            "NewOutlookMigrationUserSetting: " + DisplayPolicy(migrationPreferencePolicy) + "\n" +
            "HideNewOutlookToggle: " + DisplayPolicy(togglePolicy),
            togglePolicy.All(x => x == "0") &&
                ValueState(Registry.CurrentUser, General, "HideNewOutlookToggle") is "0" or "NOT_SET",
            migrationPolicy.All(x => x == "0"));
    }

    internal static bool Allowed(OutlookLocalSnapshot evidence, OutlookAction action) => action switch
    {
        OutlookAction.Classic => evidence.ClassicDetected,
        OutlookAction.New => evidence.ClassicDetected && evidence.NewOutlook == "PRESENT" && evidence.CanSwitchNew,
        OutlookAction.StopLocalMigration => evidence.ClassicDetected && evidence.CanStopLocalMigration,
        OutlookAction.ResetNew => evidence.NewOutlook == "PRESENT",
        _ => false
    };

    private static void RequireOutlookClosed()
    {
        var session = Identity.SessionId();
        foreach (var name in new[] { "OUTLOOK", "olk" })
        {
            var processes = Process.GetProcessesByName(name);
            try
            {
                if (processes.Any(p => p.SessionId == session))
                    throw new InvalidOperationException("Close both Outlook variants in this Windows session before changing Outlook settings.");
            }
            finally { foreach (var process in processes) process.Dispose(); }
        }
    }

    private static (string Path, string Name, int Value) PreferencePlan(OutlookAction action) => action switch
    {
        OutlookAction.Classic => (Preferences, "UseNewOutlook", 0),
        OutlookAction.New => (Preferences, "UseNewOutlook", 1),
        OutlookAction.StopLocalMigration => (General, "DoNewOutlookAutoMigration", 0),
        _ => throw new ArgumentException("Invalid Outlook preference action.")
    };

    // Windows Settings provides the supported OS-native Repair / Reset flow.
    // The automatic legacy PowerShell reset is a separate explicit action.
    internal static bool CanOpenRepairSettings(OutlookLocalSnapshot evidence) =>
        evidence.NewOutlook == "PRESENT";

    internal static AppOperationEntry? OpenWindowsRepairSettings(string expectedSid)
    {
        RequireTarget(expectedSid);
        var package = NativeAppxProbe.Capture("outlook", 12);
        if (package.State != "PRESENT")
            throw new InvalidOperationException("New Outlook registration is not verified. Refresh the package check before opening its settings.");
        RequireTarget(expectedSid);
        var before = AppOperationEvidence.FromPackage(package, NewOutlookProbe.ReadRuntime().State);
        var history = AppOperationHistory.TryStart(expectedSid, AppOperationKind.OutlookSettings, before);
        try
        {
            RequireTarget(expectedSid);
            using var process = Process.Start(new ProcessStartInfo(SettingsUri) { UseShellExecute = true });
            // Shell launch is not a receipt for Repair or Reset.
            return AppOperationHistory.TryFinish(expectedSid, history, AppOperationOutcome.SettingsRequested);
        }
        catch
        {
            AppOperationHistory.TryFinish(expectedSid, history, AppOperationOutcome.NotVerified);
            throw;
        }
    }

    internal static string ResetScript() =>
        "$ErrorActionPreference='Stop';try{" +
        "$null=Get-Command Reset-AppxPackage -ErrorAction Stop;" +
        "$p=@(Get-AppxPackage -Name Microsoft.OutlookForWindows -PackageTypeFilter Main -ErrorAction Stop);" +
        "if($p.Count -ne 1 -or $p[0].PackageFamilyName -cne '" + Family + "'){throw 'Expected a single current-user New Outlook package.'};" +
        "Reset-AppxPackage -Package $p[0].PackageFullName -ErrorAction Stop;" +
        // Reset can return while the package is temporarily unregistered.
        // Observed on Windows Server 2025 with Outlook 1.2026.1026.100.
        // Wait for evidence only; never repeat the destructive reset.
        "for($i=0;$i -lt 13;$i++){" +
        "$q=@(Get-AppxPackage -Name Microsoft.OutlookForWindows -PackageTypeFilter Main -ErrorAction Stop);" +
        "if($q.Count -gt 1 -or ($q.Count -eq 1 -and $q[0].PackageFamilyName -cne '" + Family + "')){throw 'Unexpected post-reset package identity.'};" +
        "if($q.Count -eq 1 -and [string]$q[0].Status -eq 'Ok'){'OUTLOOK_RESET_VERIFIED';exit 0};" +
        "if($i -lt 12){Start-Sleep -Seconds 5}};" +
        "throw 'Post-reset registration/status not verified after bounded observation. No second reset was attempted.'}catch{[Console]::Error.WriteLine(('{0} (0x{1:X8}): {2}; ErrorId={3}' -f $_.Exception.GetType().Name,$_.Exception.HResult,$_.Exception.Message,$_.FullyQualifiedErrorId));exit 2}";

    internal static (string Message, AppOperationEntry? History) Execute(string expectedSid, OutlookAction action)
    {
        RequireTarget(expectedSid);
        using var log = new RepairLog(quiet: true, runId: Guid.NewGuid().ToString("N"));
        log.Info("Outlook tools: " + action + "; this account only.");
        AppOperationEntry? history = null;
        try
        {
            var evidence = CaptureCore();
            if (!Allowed(evidence, action))
                throw new InvalidOperationException("Required Outlook installation was not detected, or a managed setting requires review.");
            RequireTarget(expectedSid);
            RequireOutlookClosed();
            history = AppOperationHistory.TryStart(expectedSid, AppOperationHistory.OutlookKind(action),
                AppOperationEvidence.FromOutlook(evidence));
            RequireTarget(expectedSid);
            if (action == OutlookAction.ResetNew)
            {
                log.Warn("Explicit PowerShell fallback: reset New Outlook. Local app data, preferences and sign-in state can be lost.");
                var result = ExternalCommand.RunPowerShell(ResetScript(), 180);
                if (result.ExitCode != 0 ||
                    !result.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                        .Contains("OUTLOOK_RESET_VERIFIED", StringComparer.Ordinal))
                    throw new IOException($"New Outlook reset not verified (exit {result.ExitCode}, 0x{result.ExitCode:X8}): {result.StdErr.Trim()} {result.StdOut.Trim()}");
                RequireTarget(expectedSid);
                var native = NativeAppxProbe.Capture("outlook", 15);
                if (native.State != "PRESENT" || native.Status != "OK")
                    throw new IOException("New Outlook reset returned, but native package health could not be verified: " +
                        native.State + "/" + native.Status + "; " + native.Detail);
                log.Ok("New Outlook reset and post-reset package status verified by PowerShell and Windows Deployment API. App authentication still requires a fresh sign-in.");
            }
            else
            {
                var plan = PreferencePlan(action);
                log.Info("HKCU " + plan.Path + " | " + plan.Name + " before=" +
                    ValueState(Registry.CurrentUser, plan.Path, plan.Name));
                using var key = Registry.CurrentUser.CreateSubKey(plan.Path);
                if (key is null) throw new IOException("Could not open the current-user Outlook preference key.");
                key.SetValue(plan.Name, plan.Value, RegistryValueKind.DWord);
                if (ValueState(Registry.CurrentUser, plan.Path, plan.Name) != plan.Value.ToString())
                    throw new IOException("Outlook preference write could not be verified.");
                log.Ok("Local preference verified. Start Outlook normally to verify behavior; managed or cloud policy can override local settings.");
            }
            return ("SUCCESS (local operation only; Outlook sign-in not verified)." +
                Environment.NewLine + "Local log: " + log.PathName,
                AppOperationHistory.TryFinish(expectedSid, history, AppOperationOutcome.LocalCommandVerified));
        }
        catch (Exception ex)
        {
            var detail = RepairLog.ExceptionDetail(ex);
            log.Error(detail);
            return ("NOT VERIFIED / FAILED: " + detail + Environment.NewLine + "Local log: " + log.PathName,
                AppOperationHistory.TryFinish(expectedSid, history, AppOperationOutcome.NotVerified));
        }
    }

    internal static bool SelfTest()
    {
        var evidence = new OutlookLocalSnapshot(true, "PRESENT", "", "1", "1", "", true, true);
        var reset = ResetScript();
        return ContextAllowed(false, false, true) && ContextAllowed(true, true, true) &&
            !ContextAllowed(true, false, true) && !ContextAllowed(false, true, false) &&
            !ContextAllowed(true, true, false) &&
            Allowed(evidence, OutlookAction.Classic) && Allowed(evidence, OutlookAction.New) &&
            Allowed(evidence, OutlookAction.ResetNew) && Allowed(evidence, OutlookAction.StopLocalMigration) &&
            CanOpenRepairSettings(evidence) &&
            !CanOpenRepairSettings(evidence with { NewOutlook = "UNKNOWN" }) &&
            !CanOpenRepairSettings(evidence with { NewOutlook = "NOT_REGISTERED" }) &&
            SettingsUri == "ms-settings:appsfeatures-app?Microsoft.OutlookForWindows_8wekyb3d8bbwe" &&
            !Allowed(evidence with { ClassicDetected = false }, OutlookAction.Classic) &&
            !Allowed(evidence with { NewOutlook = "UNKNOWN" }, OutlookAction.ResetNew) &&
            !Allowed(evidence with { CanSwitchNew = false }, OutlookAction.New) &&
            !Allowed(evidence with { CanStopLocalMigration = false }, OutlookAction.StopLocalMigration) &&
            PreferencePlan(OutlookAction.Classic) == (Preferences, "UseNewOutlook", 0) &&
            PreferencePlan(OutlookAction.New) == (Preferences, "UseNewOutlook", 1) &&
            PreferencePlan(OutlookAction.StopLocalMigration) == (General, "DoNewOutlookAutoMigration", 0) &&
            reset.Contains("Reset-AppxPackage -Package $p[0].PackageFullName", StringComparison.Ordinal) &&
            reset.Contains("OUTLOOK_RESET_VERIFIED", StringComparison.Ordinal) &&
            reset.Contains("for($i=0;$i -lt 13;$i++)", StringComparison.Ordinal) &&
            reset.Contains("if($i -lt 12){Start-Sleep -Seconds 5}", StringComparison.Ordinal) &&
            reset.Contains("Unexpected post-reset package identity.", StringComparison.Ordinal) &&
            reset.Contains("No second reset was attempted.", StringComparison.Ordinal) &&
            reset.Split("Reset-AppxPackage -Package ", StringSplitOptions.None).Length == 2 &&
            !reset.Contains("Add-AppxPackage", StringComparison.OrdinalIgnoreCase) &&
            reset.Contains(Family, StringComparison.Ordinal) &&
            !reset.Contains("-AllUsers", StringComparison.OrdinalIgnoreCase) &&
            !reset.Contains("Remove-AppxPackage", StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class OutlookToolsForm : Form
{
    private readonly DesktopUser target;
    private readonly bool allowedContext;
    private bool working;
    // Mark an attempt before invoking any potentially changing operation.
    // A refusal or exception is not proof that nothing changed.
    internal bool LocalChangeAttempted { get; private set; }
    private OutlookLocalSnapshot? snapshot;
    private AppOperationEntry? pendingHistoryObservation;
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new()
    {
        Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
        ScrollBars = ScrollBars.Both, WordWrap = false, BackColor = SystemColors.Window
    };
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly Button check = AppToolsLayout.CheckButton();
    private readonly Button classic = UiTheme.CreateActionButton(T("Switch to Classic", "Вернуть Classic Outlook", "מעבר ל-Classic"));
    private readonly Button modern = UiTheme.CreateActionButton(T("Switch to New", "Перейти на New Outlook", "מעבר ל-New"));
    private readonly Button migration = UiTheme.CreateActionButton(T("Stop local auto-migration", "Отключить локальную миграцию", "עצור מעבר מקומי"));
    private readonly Button repair = UiTheme.CreateActionButton(T("Repair / Reset in Windows", "Repair / Reset в Windows", "תיקון / איפוס ב-Windows"));
    private readonly LinkLabel reset = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(0, 9, 10, 5),
        Text = T("PowerShell reset (optional)", "Сброс через PowerShell (опция)", "איפוס PowerShell (אופציונלי)")
    };
    private readonly Button autodiscover = UiTheme.CreateActionButton(
        T("Autodiscover network", "Сеть Autodiscover", "רשת Autodiscover"));
    private readonly Button reportSignIn = AppOperationSignInUi.CreateButton();
    private readonly Button copy = AppToolsLayout.CopyButton();
    private readonly Button close = AppToolsLayout.CloseButton();

    internal OutlookToolsForm(DesktopUser target, bool elevated)
    {
        this.target = target;
        allowedContext = OutlookToolsService.ContextAllowed(elevated, target.Verified, target.SameAsProcess);
        AppToolsLayout.Configure(this, "Outlook");
        description.Text = allowedContext
            ? T("Target: ", "Пользователь: ", "משתמש: ") + target.Name + Environment.NewLine +
              T("Use Repair / Reset in Windows first (no PowerShell). Repair keeps app data; Reset deletes local app data. The optional PowerShell reset is a separate fallback. Local migration settings cannot override organizational policy.",
                "Сначала используйте Repair / Reset в Windows (без PowerShell). Repair сохраняет данные приложения, Reset удаляет локальные данные. Сброс через PowerShell — отдельный резервный вариант. Локальные настройки не отменяют политики организации.",
                "תחילה השתמש בתיקון / איפוס ב-Windows (ללא PowerShell). תיקון שומר נתונים; איפוס מוחק נתונים מקומיים. איפוס PowerShell הוא אפשרות נפרדת. הגדרות מקומיות אינן עוקפות מדיניות ארגונית.")
            : T("Open this tool normally as the affected desktop user. It will not read or modify the unrelated administrator's Outlook profile.",
                "Откройте программу без повышения прав от имени проблемного пользователя. Профиль Outlook другого администратора не будет прочитан или изменён.",
                "פתח את הכלי כמשתמש שולחן העבודה המושפע. לא ייקרא ולא ישונה פרופיל Outlook של מנהל אחר.");
        var actions = AppToolsLayout.Actions(repair, classic, modern, migration, autodiscover, reportSignIn, reset);
        UiIcons.Assign(autodiscover, UiGlyph.Search);
        UiIcons.Assign(reportSignIn, UiGlyph.Success);
        AppToolsLayout.Mount(this, "Outlook", description, output, status, actions,
            check, copy, close);
        UiIcons.Assign(repair, UiGlyph.Repair);
        UiIcons.Assign(classic, UiGlyph.Link);
        UiIcons.Assign(modern, UiGlyph.Link);
        UiIcons.Assign(migration, UiGlyph.Settings);
        reset.AccessibleDescription = T("Optional destructive PowerShell reset; separate confirmation required.",
            "Необязательный сброс с удалением данных через PowerShell; требуется подтверждение.",
            "איפוס PowerShell אופציונלי המוחק נתונים; נדרש אישור.");
        UiIcons.TrackDpi(this);
        check.Click += async (_, _) => await RefreshAsync();
        classic.Click += async (_, _) => await RunAsync(OutlookAction.Classic);
        modern.Click += async (_, _) => await RunAsync(OutlookAction.New);
        migration.Click += async (_, _) => await RunAsync(OutlookAction.StopLocalMigration);
        reset.LinkClicked += async (_, _) => await RunAsync(OutlookAction.ResetNew);
        repair.Click += async (_, _) => await OpenRepairSettingsAsync();
        autodiscover.Click += (_, _) =>
        {
            if (working || !allowedContext || !autodiscover.Enabled) return;
            using var viewer = new OutlookAutodiscoverForm(target, Identity.IsElevated());
            viewer.ShowDialog(this);
        };
        reportSignIn.Click += async (_, _) => await ReportSignInAsync();
        copy.Click += (_, _) =>
        {
            try { if (output.Text.Length != 0) Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException ex) { status.Text = RepairLog.ExceptionDetail(ex); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (working) e.Cancel = true; };
        Shown += async (_, _) => await RefreshAsync();
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        bool ready = !working && allowedContext;
        check.Enabled = ready;
        autodiscover.Enabled = ready;
        classic.Enabled = ready && snapshot is not null && OutlookToolsService.Allowed(snapshot, OutlookAction.Classic);
        modern.Enabled = ready && snapshot is not null && OutlookToolsService.Allowed(snapshot, OutlookAction.New);
        migration.Enabled = ready && snapshot is not null && OutlookToolsService.Allowed(snapshot, OutlookAction.StopLocalMigration);
        repair.Enabled = ready && snapshot is not null && OutlookToolsService.CanOpenRepairSettings(snapshot);
        reset.Enabled = ready && snapshot is not null && OutlookToolsService.Allowed(snapshot, OutlookAction.ResetNew);
        reportSignIn.Enabled = !working && allowedContext && pendingHistoryObservation?.CanReportSignIn == true;
        close.Enabled = !working;
        copy.Enabled = !working && output.Text.Length > 0;
    }

    private async Task ReportSignInAsync()
    {
        if (working || !reportSignIn.Enabled || pendingHistoryObservation is not { } record) return;
        working = true;
        UpdateButtons();
        try
        {
            var updated = await AppOperationSignInUi.ReportAsync(this, target.Sid, record);
            if (updated is not null)
            {
                pendingHistoryObservation = updated;
                status.Text = AppOperationSignInUi.SavedText(updated);
            }
        }
        finally { working = false; UpdateButtons(); }
    }

    private async Task RefreshAsync(string? operation = null)
    {
        if (working || !allowedContext) return;
        working = true;
        snapshot = null;
        UpdateButtons();
        status.Text = T("Checking local Outlook state...", "Проверка Outlook...", "בודק Outlook...");
        try
        {
            snapshot = await Task.Run(() => OutlookToolsService.Capture(target.Sid));
            string historyNote = "";
            if (pendingHistoryObservation is { After: null } previous)
            {
                var evidence = AppOperationEvidence.FromOutlook(snapshot);
                var observed = await Task.Run(() => AppOperationHistory.TryObserve(target.Sid, previous, evidence));
                if (observed is not null) pendingHistoryObservation = observed;
                historyNote = Environment.NewLine + Environment.NewLine + (observed is null
                    ? T("History: post-check not saved.", "История: повторная проверка не сохранена.", "היסטוריה: בדיקה חוזרת לא נשמרה.")
                    : T("History: local post-check saved; sign-in not verified.", "История: повторная проверка сохранена; вход не подтверждён.", "היסטוריה: הבדיקה נשמרה; הכניסה לא אומתה."));
            }
            output.Text = "Classic Outlook: " + (snapshot.ClassicDetected ? "DETECTED" : "NOT_DETECTED") +
                Environment.NewLine + snapshot.AppEvidence.Replace("\n", Environment.NewLine) +
                Environment.NewLine + "UseNewOutlook: " + snapshot.Redirection +
                Environment.NewLine + "Local DoNewOutlookAutoMigration: " + snapshot.Migration +
                Environment.NewLine + Environment.NewLine + "Managed settings (local evidence):" +
                Environment.NewLine + snapshot.ManagedEvidence.Replace("\n", Environment.NewLine) +
                Environment.NewLine + Environment.NewLine + snapshot.ProcessHealth.Format() +
                Environment.NewLine + Environment.NewLine + snapshot.ClassicProfileReport +
                (operation is null ? "" : Environment.NewLine + Environment.NewLine + operation) + historyNote;
            status.Text = T("Read-only check finished. Actual Outlook sign-in is not verified.",
                "Проверка завершена. Вход в Outlook не проверен.", "הבדיקה הסתיימה. הכניסה ל-Outlook לא אומתה.");
        }
        catch (Exception ex)
        {
            output.Text = RepairLog.ExceptionDetail(ex) +
                (operation is null ? "" : Environment.NewLine + operation);
            status.Text = T("Outlook evidence not available.", "Не удалось получить состояние Outlook.", "מצב Outlook אינו זמין.");
        }
        finally { working = false; UpdateButtons(); }
    }

    private async Task OpenRepairSettingsAsync()
    {
        if (working || !repair.Enabled) return;
        LocalChangeAttempted = true;
        working = true;
        // Settings is external and may change package state after launch.
        // Require a fresh Check before enabling another local operation.
        snapshot = null;
        pendingHistoryObservation = null;
        UpdateButtons();
        status.Text = T("Verifying New Outlook before opening Windows Settings...",
            "Проверяю New Outlook перед открытием параметров Windows...", "בודק New Outlook לפני פתיחת הגדרות Windows...");
        try
        {
            pendingHistoryObservation = await Task.Run(() => OutlookToolsService.OpenWindowsRepairSettings(target.Sid));
            status.Text = T(
                "In Windows choose Repair first. Reset deletes local data and requires fresh sign-in. Close Outlook before either action. Return here and Refresh afterward; opening Settings does not verify repair completion.",
                "В Windows сначала выберите Repair. Reset удаляет локальные данные и требует повторного входа. Закройте Outlook перед действием. Затем вернитесь и нажмите Refresh; открытие настроек не подтверждает восстановление.",
                "ב-Windows בחר תחילה תיקון. איפוס מוחק נתונים מקומיים ודורש כניסה מחדש. סגור Outlook לפני הפעולה. לאחר מכן חזור ורענן; פתיחת ההגדרות אינה אישור לתיקון.");
            if (pendingHistoryObservation is null)
                status.Text += Environment.NewLine + T("History not recorded.", "История не записана.", "ההיסטוריה לא נשמרה.");
        }
        catch (Exception ex)
        {
            snapshot = null;
            status.Text = RepairLog.ExceptionDetail(ex);
        }
        finally { working = false; UpdateButtons(); }
    }

    private async Task RunAsync(OutlookAction action)
    {
        if (working || !allowedContext || snapshot is null || !OutlookToolsService.Allowed(snapshot, action)) return;
        var prompt = action switch
        {
            OutlookAction.ResetNew => T("Use the optional PowerShell reset for New Outlook? Windows Repair / Reset is the preferred method. Local app data, preferences, unsynced work and sign-in state may be lost. Close both Outlook apps and confirm you can sign in again.",
                "Использовать резервный сброс New Outlook через PowerShell? Предпочтительны Repair / Reset в Windows. Локальные данные, настройки, несинхронизированные изменения и авторизация могут быть потеряны. Закройте оба Outlook и убедитесь, что сможете войти снова.",
                "להשתמש באיפוס PowerShell האופציונלי עבור New Outlook? תיקון / איפוס ב-Windows עדיף. נתונים מקומיים, העדפות, שינויים שלא סונכרנו וכניסה עלולים להימחק. סגור את שני היישומים וודא שתוכל להיכנס שוב."),
            OutlookAction.StopLocalMigration => T("Set the local automatic migration setting to off? Organizational policy and other migration mechanisms are not changed.",
                "Отключить локальную автоматическую миграцию? Политики организации и другие механизмы миграции не изменяются.",
                "לכבות את הגדרת המעבר המקומית? מדיניות הארגון ומנגנוני מעבר אחרים לא ישתנו."),
            OutlookAction.Classic => T("Switch back to Classic Outlook for this Windows user? Close both Outlook apps. No mail profile is deleted.",
                "Вернуть Classic Outlook для этого пользователя? Закройте оба Outlook. Почтовые профили не удаляются.",
                "לחזור ל-Classic Outlook למשתמש זה? סגור את שני היישומים. פרופילי הדואר לא יימחקו."),
            _ => T("Enable redirection from Classic to New Outlook for this Windows user? Close both Outlook apps. Access policy still applies.",
                "Включить перенаправление из Classic в New Outlook для этого пользователя? Закройте оба Outlook. Политики доступа сохраняются.",
                "להפעיל מעבר מ-Classic ל-New Outlook למשתמש זה? סגור את שני היישומים. מדיניות הגישה עדיין חלה.")
        };
        if (MessageBox.Show(this, target.Name + Environment.NewLine + Environment.NewLine + prompt,
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        LocalChangeAttempted = true;
        working = true;
        UpdateButtons();
        status.Text = action == OutlookAction.ResetNew
            ? T("Resetting and verifying package registration...", "Сброс и проверка регистрации приложения...", "מאפס ומאמת את רישום היישום...")
            : T("Applying confirmed action...", "Выполнение подтверждённого действия...", "מבצע פעולה שאושרה...");
        string result;
        pendingHistoryObservation = null;
        try
        {
            var operation = await Task.Run(() => OutlookToolsService.Execute(target.Sid, action));
            result = operation.Message;
            pendingHistoryObservation = operation.History;
            if (operation.History is null)
                result += Environment.NewLine + T("No new history record available.", "Новая запись истории недоступна.", "אין רשומת היסטוריה חדשה.");
        }
        catch (Exception ex) { result = RepairLog.ExceptionDetail(ex); }
        finally { working = false; }
        await RefreshAsync(result);
    }

    internal bool SelfTest() => rootControlsPresent() && !allowedContext && !LocalChangeAttempted &&
        !check.Enabled && !classic.Enabled && !modern.Enabled && !migration.Enabled &&
        !repair.Enabled && !autodiscover.Enabled && !reportSignIn.Enabled && !reset.Enabled && reset is LinkLabel &&
        !string.IsNullOrWhiteSpace(reset.AccessibleDescription) &&
        UiIcons.Verify(this) && UiTheme.VerifyButtons(this, 9);

    private bool rootControlsPresent() =>
        AppToolsLayout.Verify(this, check, copy, close, output) &&
        output.ReadOnly && output.Parent is not null && classic.Parent is not null &&
        repair.Parent is not null && reset.Parent == repair.Parent &&
        close.Parent is not null && !string.IsNullOrWhiteSpace(description.Text);
}
