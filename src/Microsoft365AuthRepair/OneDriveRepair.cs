using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

internal enum OneDriveAction { Restart, Reset, RefreshSignIn }
internal sealed record OneDriveSnapshot(string Installation, string Version, string Running,
    string SyncBlocked, string PersonalBlocked, string AllowedTenants, string BlockedTenants,
    string PreSignInNetwork, string AutoSignIn, string PreSignInConfig, string Broker, string Cloud, string Network);

internal static class OneDriveRepairService
{
    internal const string ResetUrl = "https://support.microsoft.com/en-us/onedrive/reset-onedrive";
    internal const string CacheUrl = "https://support.microsoft.com/en-us/onedrive/clear-onedrive-cached-credentials";
    internal const string ErrorUrl = "https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/sign-into-onedrive-error-0x8004dec5";
    internal const string ConfigName = "PreSignInSettingsConfig.json";
    private const string Policies = @"SOFTWARE\Policies\Microsoft\OneDrive";

    internal static bool ContextAllowed(bool elevated, string context) =>
        !elevated && context == "CURRENT_USER";

    private static void RequireContext()
    {
        if (!ContextAllowed(Identity.IsElevated(), UserProfileHealth.CurrentContext()))
            throw new UnauthorizedAccessException("Run as the affected Windows user without elevation.");
    }

    // No arbitrary path, no registry-supplied executable, no UNC/reparse target.
    // Same-user point-in-time checks, not an elevated security boundary.
    private static bool SafePath(string path, bool directory)
    {
        if (!Path.IsPathFullyQualified(path)) throw new IOException("Local absolute path required.");
        path = Path.GetFullPath(path);
        var root = Path.GetPathRoot(path);
        if (root is null || root.Length != 3 || root[1] != ':' ||
            path[root.Length..].Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
            throw new IOException("Local fixed drive required.");
        string current = root;
        var parts = path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            current = Path.Combine(current, parts[i]);
            FileAttributes a;
            try { a = File.GetAttributes(current); }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
            if ((a & FileAttributes.ReparsePoint) != 0 ||
                ((a & FileAttributes.Directory) != 0) != (i < parts.Length - 1 || directory))
                throw new IOException("Redirected or unexpected file type.");
        }
        return true;
    }

    private static string LocalRoot()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!Path.IsPathFullyQualified(profile) || !Path.IsPathFullyQualified(local))
            throw new IOException("Profile folder unavailable.");
        profile = Path.GetFullPath(profile);
        local = Path.GetFullPath(local);
        if (!local.StartsWith(Path.TrimEndingDirectorySeparator(profile) + "\\", StringComparison.OrdinalIgnoreCase) ||
            !SafePath(profile, true) || !SafePath(local, true))
            throw new IOException("Current-user local profile path not verified.");
        return local;
    }

    private static string ConfigPath() => Path.Combine(LocalRoot(), "Microsoft", "OneDrive", "settings", ConfigName);
    private static string[] Candidates() =>
        new[] {
            Path.Combine(LocalRoot(), "Microsoft", "OneDrive", "OneDrive.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft OneDrive", "OneDrive.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft OneDrive", "OneDrive.exe")
        }.Where(x => Path.IsPathFullyQualified(x)).Distinct(StringComparer.OrdinalIgnoreCase)
         .Where(x => SafePath(x, false)).ToArray();

    private static string[] ActivePaths()
    {
        var found = Process.GetProcessesByName("OneDrive");
        try
        {
            return found.Where(p => p.SessionId == Identity.SessionId())
                .Select(p => p.MainModule?.FileName ?? throw new IOException("Running OneDrive path unverified."))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }
        finally { foreach (var p in found) p.Dispose(); }
    }

    private static string? SelectExecutable(string[] candidates, string[] active)
    {
        if (active.Length == 0)
        {
            if (candidates.Length > 1)
                throw new IOException("Multiple OneDrive installations; start the intended client from Start, then Check again.");
            return candidates.FirstOrDefault();
        }
        if (active.Length != 1 || !candidates.Contains(active[0], StringComparer.OrdinalIgnoreCase))
            throw new IOException("Running OneDrive installation is ambiguous or not at a supported path.");
        return candidates.First(x => x.Equals(active[0], StringComparison.OrdinalIgnoreCase));
    }

    private static string Policy(RegistryHive hive, string key, string name, bool bitmask = false)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var k = root.OpenSubKey(key, writable: false);
            var v = k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return v is null ? "NOT_CONFIGURED" : v is int i && k!.GetValueKind(name) == RegistryValueKind.DWord
                ? PolicyValue(i, bitmask) : "UNKNOWN";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    internal static string PolicyValue(int value, bool bitmask = false) => value switch
    {
        0 => "0", 1 => "1", 2 when bitmask => "2", 3 when bitmask => "3", _ => "UNKNOWN"
    };

    internal static string AutoSignInLabel(string value) => value switch
    {
        "0" => "NOT_BLOCKED",
        "1" => "ENTRA_AUTO_SIGNIN_BLOCKED",
        "2" => "MSA_AUTO_SIGNIN_BLOCKED",
        "3" => "BOTH_AUTO_SIGNIN_BLOCKED",
        "NOT_CONFIGURED" => value,
        _ => "UNKNOWN"
    };

    internal static string NetworkState(string outcome) =>
        MicrosoftNetworkProbe.IsKnownOutcome(outcome) ? outcome : "UNKNOWN";

    private static string TenantList(string name)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var k = root.OpenSubKey(Policies + "\\" + name, writable: false);
            // Only presence/count category, never tenant IDs or raw policy values.
            return k is null ? "NOT_CONFIGURED" : k.ValueCount > 0 ? "CONFIGURED" : "EMPTY";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static string SyncBlocked() => Policy(RegistryHive.LocalMachine,
        @"SOFTWARE\Policies\Microsoft\Windows\OneDrive", "DisableFileSyncNGSC");

    private static string PackageState(NativeAppxEvidence p) =>
        p.State == "PRESENT" ? p.Status : p.State;

    internal static async Task<OneDriveSnapshot> CaptureAsync()
    {
        RequireContext();
        var candidates = Candidates();
        var active = ActivePaths();
        var exe = SelectExecutable(candidates, active);
        string version = "UNKNOWN";
        if (exe is not null)
        {
            var v = FileVersionInfo.GetVersionInfo(exe);
            version = new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart, v.FilePrivatePart).ToString();
        }
        var broker = Task.Run(() => NativeAppxProbe.Capture("broker", 12));
        var cloud = Task.Run(() => NativeAppxProbe.Capture("cloud", 12));
        var transport = MicrosoftNetworkProbe.CheckLoginAsync(default);
        var config = SafePath(ConfigPath(), false) ? "PRESENT" : "MISSING";
        var sync = SyncBlocked();
        var personal = Policy(RegistryHive.CurrentUser, Policies, "DisablePersonalSync");
        var allow = TenantList("AllowTenantList");
        var block = TenantList("BlockTenantList");
        var preNetwork = Policy(RegistryHive.LocalMachine, Policies, "PreventNetworkTrafficPreUserSignIn");
        var autoSignIn = AutoSignInLabel(Policy(RegistryHive.LocalMachine, Policies, "DisableAutoConfig", bitmask: true));
        var net = await transport.ConfigureAwait(false);
        return new(exe is null ? "NOT_DETECTED" : candidates.Length > 1 ? "MULTIPLE_SUPPORTED_PATHS" : "DETECTED",
            version, active.Length == 0 ? "STOPPED" : "RUNNING", sync, personal, allow, block,
            preNetwork, autoSignIn, config, PackageState(await broker.ConfigureAwait(false)),
            PackageState(await cloud.ConfigureAwait(false)), NetworkState(net.Outcome));
    }

    internal static bool CanAct(string syncBlocked, bool installed) =>
        installed && syncBlocked is ("0" or "NOT_CONFIGURED");

    private static string RequireExecutable()
    {
        RequireContext();
        var exe = SelectExecutable(Candidates(), ActivePaths());
        if (!CanAct(SyncBlocked(), exe is not null))
            throw new UnauthorizedAccessException("OneDrive missing, blocked by policy, or policy not verified.");
        return exe!;
    }

    private static string Argument(OneDriveAction action) => action switch
    {
        OneDriveAction.Restart or OneDriveAction.RefreshSignIn => "",
        OneDriveAction.Reset => "/reset",
        _ => throw new ArgumentOutOfRangeException(nameof(action))
    };

    private static void Launch(string exe, string arg)
    {
        RequireContext();
        if (!Candidates().Contains(exe, StringComparer.OrdinalIgnoreCase) ||
            !CanAct(SyncBlocked(), true))
            throw new IOException("OneDrive installation or policy changed.");
        var info = new ProcessStartInfo(exe) { UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(exe)! };
        if (arg.Length != 0) info.ArgumentList.Add(arg);
        using var process = Process.Start(info) ?? throw new IOException("OneDrive launch not confirmed.");
    }

    private static void Stop(string exe)
    {
        var active = ActivePaths();
        if (active.Length == 0) return;
        if (active.Length != 1 || !active[0].Equals(exe, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Running OneDrive changed.");
        // A graceful request, never taskkill, Kill or another user's process.
        Launch(exe, "/shutdown");
        var until = Stopwatch.StartNew();
        while (until.Elapsed < TimeSpan.FromSeconds(15))
        {
            if (ActivePaths().Length == 0) return;
            Thread.Sleep(300);
        }
        throw new IOException("OneDrive did not exit. Quit OneDrive from its tray icon and try again.");
    }

    private static string BackupName(string path, Guid id) =>
        path + ".authrepair-" + id.ToString("N") + ".bak";

    internal static string Execute(OneDriveAction action)
    {
        _ = Argument(action); // Reject invalid modes before any mutation.
        RequireContext();
        using var log = new RepairLog(true, null);
        bool backedUp = false;
        try
        {
            var exe = RequireExecutable();
            if (action == OneDriveAction.RefreshSignIn && !SafePath(ConfigPath(), false))
            {
                log.Info("OneDrive pre-sign-in configuration absent; no mutation requested.");
                return "CONFIG_ABSENT";
            }
            if (action == OneDriveAction.RefreshSignIn)
            {
                var p = UserProfileHealth.CaptureAsync(true).GetAwaiter().GetResult();
                if (p.Context != "CURRENT_USER" || p.ProfileType is not ("LOCAL" or "ROAMING") ||
                    p.Hive != "LOADED" || p.ProfileRoot != "ACCESSIBLE" || p.LocalAppData != "ACCESSIBLE")
                    throw new IOException("Current-user profile prerequisites not verified.");
            }
            Stop(exe);
            if (action == OneDriveAction.RefreshSignIn)
            {
                RequireContext();
                if (!CanAct(SyncBlocked(), true) || ActivePaths().Length != 0)
                    throw new IOException("Policy or running OneDrive changed.");
                var path = ConfigPath();
                if (!SafePath(path, false)) return "CONFIG_ABSENT";
                var backup = BackupName(path, Guid.NewGuid());
                File.Move(path, backup, overwrite: false);
                backedUp = true;
                log.Ok("OneDrive pre-sign-in JSON renamed to adjacent .authrepair-*.bak; no credentials or shared Office caches touched.");
            }
            Launch(exe, Argument(action));
            // /reset is asynchronous. No automatic second launch while reset
            // is in progress. User restarts via Start when the reset finishes.
            log.Info("OneDrive " + action + " request launched; sign-in and sync not verified.");
            return action == OneDriveAction.Reset ? "RESET_REQUESTED" :
                action == OneDriveAction.RefreshSignIn ? "CONFIG_BACKED_UP_START_REQUESTED" : "START_REQUESTED";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            log.Error("OneDrive request not verified: " + RepairLog.ExceptionDetail(ex));
            return backedUp ? "CONFIG_BACKED_UP_START_UNVERIFIED" : "NOT_VERIFIED";
        }
    }

    private static bool RejectsAmbiguousInstall()
    {
        try { _ = SelectExecutable(["A", "B"], []); return false; }
        catch (IOException) { return true; }
    }

    internal static bool SelfTest()
    {
        var id = Guid.Parse("00000000-0000-0000-0000-000000000001");
        return ContextAllowed(false, "CURRENT_USER") && !ContextAllowed(true, "CURRENT_USER") &&
            !ContextAllowed(false, "WRONG_USER") && !ContextAllowed(false, "UNVERIFIED") &&
            PolicyValue(2) == "UNKNOWN" && PolicyValue(2, true) == "2" &&
            PolicyValue(3, true) == "3" && PolicyValue(4, true) == "UNKNOWN" &&
            AutoSignInLabel("1") == "ENTRA_AUTO_SIGNIN_BLOCKED" &&
            AutoSignInLabel("2") == "MSA_AUTO_SIGNIN_BLOCKED" &&
            AutoSignInLabel("3") == "BOTH_AUTO_SIGNIN_BLOCKED" &&
            AutoSignInLabel("UNKNOWN") == "UNKNOWN" &&
            NetworkState("HTTPS_RESPONSE") == "HTTPS_RESPONSE" &&
            NetworkState("PROXY_AUTH_REQUIRED") == "PROXY_AUTH_REQUIRED" &&
            NetworkState("untrusted input") == "UNKNOWN" &&
            RejectsAmbiguousInstall() &&
            CanAct("0", true) && CanAct("NOT_CONFIGURED", true) &&
            !CanAct("1", true) && !CanAct("UNKNOWN", true) && !CanAct("0", false) &&
            Argument(OneDriveAction.Reset) == "/reset" && Argument(OneDriveAction.Restart) == "" &&
            Argument(OneDriveAction.RefreshSignIn) == "" &&
            BackupName(ConfigName, id) == ConfigName + ".authrepair-00000000000000000000000000000001.bak" &&
            SelectExecutable(["A", "B"], ["B"]) == "B" && SelectExecutable(["A"], []) == "A" &&
            SelectExecutable([], []) is null;
    }
}

internal sealed class OneDriveRepairForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label heading = UiTheme.Caption(T("OneDrive: sign-in and sync", "OneDrive: вход и синхронизация", "OneDrive: כניסה וסנכרון"), heading: true);
    private readonly TextBox output = new() { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
        WordWrap = true, ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window };
    private readonly Label status = UiTheme.Caption("");
    private readonly Button check = UiTheme.CreateActionButton(T("Check", "Проверить", "בדוק"), primary: true);
    private readonly Button restart = UiTheme.CreateActionButton(T("Restart", "Перезапустить", "הפעל מחדש"));
    private readonly Button reset = UiTheme.CreateActionButton(T("Reset OneDrive", "Сбросить OneDrive", "אפס OneDrive"));
    private readonly Button refresh = UiTheme.CreateActionButton(T("Refresh sign-in", "Обновить данные входа", "רענן נתוני כניסה"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private bool busy;
    private OneDriveSnapshot? snapshot;

    internal OneDriveRepairForm()
    {
        Text = "Microsoft 365 Auth Repair v" + Repair.Version + " - OneDrive Repair";
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(520, 420);
        Size = new Size(850, 600);
        ResponsiveLayout.FitInitialWindow(this, new Size(850, 600), new Size(1100, 780),
            widthFraction: 0.8, heightFraction: 0.78);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(16),
            ColumnCount = 1, RowCount = 5 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        for (int i = 0; i < 3; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(heading, 0, 0);
        root.Controls.Add(output, 0, 1);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([check, restart, reset, refresh, close]);
        root.Controls.Add(actions, 0, 2);
        var links = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        void Link(string title, string url)
        {
            var link = new LinkLabel { Text = title, AutoSize = true, Margin = new Padding(3, 6, 10, 3) };
            link.LinkClicked += (_, _) =>
            {
                try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { status.Text = T("Cannot open browser.", "Не удалось открыть браузер.", "לא ניתן לפתוח דפדפן."); }
            };
            links.Controls.Add(link);
        }
        Link("Microsoft: Reset", OneDriveRepairService.ResetUrl);
        Link("Microsoft: Cached credentials", OneDriveRepairService.CacheUrl);
        Link("Microsoft: 0x8004DEC5", OneDriveRepairService.ErrorUrl);
        root.Controls.Add(links, 0, 3);
        root.Controls.Add(status, 0, 4);
        Controls.Add(ResponsiveLayout.Center(this, root, 1050));
        root.SizeChanged += (_, _) => status.MaximumSize = new Size(Math.Max(180, root.ClientSize.Width - 36), 0);
        UiIcons.SetWindowIcon(this);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        check.Click += async (_, _) => await RefreshDiagnosticsAsync();
        restart.Click += async (_, _) => await Run(OneDriveAction.Restart);
        reset.Click += async (_, _) => await Run(OneDriveAction.Reset);
        refresh.Click += async (_, _) => await Run(OneDriveAction.RefreshSignIn);
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (busy) e.Cancel = true; };
        Shown += async (_, _) => await RefreshDiagnosticsAsync();
        SetBusy(false);
    }

    private void SetBusy(bool value)
    {
        busy = value;
        UseWaitCursor = value;
        check.Enabled = close.Enabled = !value;
        bool allowed = !value && snapshot is not null &&
            OneDriveRepairService.CanAct(snapshot.SyncBlocked, snapshot.Installation != "NOT_DETECTED");
        restart.Enabled = reset.Enabled = allowed;
        refresh.Enabled = allowed && snapshot?.PreSignInConfig == "PRESENT";
    }

    private async Task RefreshDiagnosticsAsync()
    {
        if (busy) return;
        SetBusy(true);
        snapshot = null;
        status.Text = T("Checking…", "Проверка…", "בודק…");
        try
        {
            var s = await Task.Run(OneDriveRepairService.CaptureAsync);
            snapshot = s;
            output.Text = string.Join(Environment.NewLine, new[] {
                "OneDrive: " + s.Installation, "Version: " + s.Version, "Current session: " + s.Running,
                "DisableFileSyncNGSC: " + s.SyncBlocked, "DisablePersonalSync: " + s.PersonalBlocked,
                "AllowTenantList: " + s.AllowedTenants, "BlockTenantList: " + s.BlockedTenants,
                "PreventNetworkTrafficPreUserSignIn: " + s.PreSignInNetwork,
                "DisableAutoConfig: " + s.AutoSignIn,
                "PreSignInSettingsConfig.json: " + s.PreSignInConfig,
                "AAD BrokerPlugin: " + s.Broker, "CloudExperienceHost: " + s.Cloud,
                "Microsoft login HTTPS: " + s.Network, "",
                T("DisableAutoConfig concerns automatic sign-in, not all manual sign-ins. Personal/tenant restrictions may be intentional; consult IT.",
                  "DisableAutoConfig ограничивает автоматический, но не весь ручной вход. Ограничения организаций могут быть намеренными; согласуйте с IT.",
                  "DisableAutoConfig מגביל כניסה אוטומטית ולא כל כניסה ידנית. פנה ל-IT."),
                "",
                T("Loading / sign-in hangs: first check the same account in OneDrive web. Restart, then consider Reset or Refresh sign-in if needed.",
                  "Зависание Loading: сначала проверьте тот же аккаунт в OneDrive Web. Затем Restart; при необходимости Reset или обновление данных входа.",
                  "טעינה נתקעת: בדוק את אותו חשבון ב-OneDrive Web. הפעל מחדש ובמידת הצורך אפס או רענן נתוני כניסה."),
                "",
                T("0x8004DEC5: Microsoft documents shared Office identity cleanup. This tool does NOT perform it; review with IT if Office/Outlook already work.",
                  "0x8004DEC5: Microsoft описывает очистку общей авторизации Office. Здесь она НЕ выполняется; согласуйте с IT, если Outlook/Office уже работают.",
                  "0x8004DEC5: Microsoft מתארת ניקוי זהות Office משותפת. הכלי אינו מבצע זאת; פנה ל-IT אם Office עובד."),
                "",
                T("Selected local settings and HTTPS transport only; no tenant policy, cloud sign-in or actual sync test. No policy changes.",
                  "Только локальные параметры и HTTPS; вход, синхронизация и политики tenant не проверены. Политики не изменяются.",
                  "רק הגדרות מקומיות ו-HTTPS; אין אימות כניסה, סנכרון או מדיניות דייר.")
            });
            status.Text = T("Check completed; actual sign-in not verified.", "Проверка завершена; вход не подтверждён.", "הבדיקה הושלמה; כניסה לא אומתה.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            output.Text = T("Unable to verify OneDrive. Use the affected non-elevated user; check installation and local profile paths.",
                "OneDrive не проверен. Запустите от проблемного пользователя без прав администратора; проверьте установку и пути профиля.",
                "לא ניתן לאמת OneDrive. הפעל כמשתמש הרלוונטי ללא הרשאות מנהל.");
            status.Text = "NOT_VERIFIED (" + ex.GetType().Name + ")";
        }
        finally { SetBusy(false); }
    }

    internal static bool SelfTest()
    {
        using var form = new OneDriveRepairForm();
        if (!form.check.Enabled || form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled)
            return false;
        form.snapshot = new("DETECTED", "1.0.0.0", "STOPPED", "0", "0",
            "NOT_CONFIGURED", "NOT_CONFIGURED", "0", "NOT_BLOCKED", "PRESENT", "OK", "OK", "HTTPS_RESPONSE");
        form.SetBusy(false);
        if (!form.restart.Enabled || !form.reset.Enabled || !form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { SyncBlocked = "1" };
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { SyncBlocked = "0", PreSignInConfig = "MISSING" };
        form.SetBusy(false);
        if (!form.restart.Enabled || !form.reset.Enabled || form.refresh.Enabled) return false;
        form.SetBusy(true);
        return !form.check.Enabled && !form.restart.Enabled && !form.reset.Enabled &&
            !form.refresh.Enabled && !form.close.Enabled;
    }

    private async Task Run(OneDriveAction action)
    {
        if (busy || snapshot is null) return;
        string question = action switch
        {
            OneDriveAction.Reset => T("Reset disconnects all sync connections and triggers full resync. Save files, confirm pending uploads are safe and continue?",
                "Reset отключит все подключения синхронизации и запустит полную пересинхронизацию. Сохраните файлы и проверьте ожидающие загрузки. Продолжить?",
                "איפוס מנתק סנכרון ומבצע סנכרון מלא מחדש. שמור קבצים ובדוק העלאות ממתינות. להמשיך?"),
            OneDriveAction.RefreshSignIn => T("Quit OneDrive, rename only its pre-sign-in JSON to a local backup, and start OneDrive? Sign-in may be required again.",
                "Закрыть OneDrive, переименовать только его JSON входа в резервную копию и запустить? Может потребоваться повторный вход.",
                "לסגור OneDrive, לשנות שם של קובץ הכניסה לגיבוי מקומי ולהפעיל? ייתכן צורך בכניסה מחדש."),
            _ => T("Restart OneDrive in this session? Save your work and check pending uploads first.",
                "Перезапустить OneDrive в этом сеансе? Сохраните работу и проверьте ожидающие загрузки.",
                "להפעיל מחדש את OneDrive? שמור עבודה ובדוק העלאות ממתינות.")
        };
        if (MessageBox.Show(this, question, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        SetBusy(true);
        try
        {
            var result = await Task.Run(() => OneDriveRepairService.Execute(action));
            status.Text = result switch
            {
                "RESET_REQUESTED" => T("Reset requested. After it finishes, start OneDrive from Start and test sign-in.",
                    "Reset запущен. После завершения откройте OneDrive через Start и проверьте вход.",
                    "האיפוס התבקש. בסיום הפעל OneDrive מתפריט התחל ובדוק כניסה."),
                "CONFIG_BACKED_UP_START_REQUESTED" => T("JSON backed up; start requested. Test sign-in.", "JSON сохранён; запуск запрошен. Проверьте вход.", "JSON גובה; בדוק כניסה."),
                "CONFIG_BACKED_UP_START_UNVERIFIED" => T("JSON backup created, but start not verified. Open OneDrive from Start; review the local log.",
                    "Резервная копия JSON создана, но запуск не подтверждён. Откройте OneDrive через Start; проверьте журнал.",
                    "גיבוי JSON נוצר אך ההפעלה לא אומתה. הפעל OneDrive ובדוק יומן."),
                "START_REQUESTED" => T("Start requested. Test sign-in and sync.", "Запуск запрошен. Проверьте вход и синхронизацию.", "הפעלה התבקשה; בדוק כניסה וסנכרון."),
                "CONFIG_ABSENT" => T("Configuration absent; nothing to rename.", "JSON отсутствует; переименовывать нечего.", "הקובץ חסר; אין מה לשנות."),
                _ => T("Not verified. Review local repair logs; quit OneDrive manually if still running.",
                    "Не подтверждено. Проверьте локальный журнал; закройте OneDrive вручную, если он ещё запущен.",
                    "לא אומת. בדוק יומן מקומי וסגור OneDrive ידנית אם עדיין פועל.")
            };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { status.Text = "NOT_VERIFIED (" + ex.GetType().Name + ")"; }
        finally
        {
            // No stale action eligibility and no automatic repeat after reset.
            snapshot = null;
            SetBusy(false);
        }
    }
}
