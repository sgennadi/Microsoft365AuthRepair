using System.Drawing;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

internal sealed record LocalRepairHistoryResult(RepairComparison[] Entries, string State, int Skipped);

// A separate current-user registry key, deliberately never read or written
// by an elevated process. No arbitrary path, account selection or log text.
// The records are user-writable local evidence, not an audit/security boundary.
internal static class LocalRepairHistory
{
    private const string KeyPath = @"Software\Microsoft365AuthRepair\RepairHistoryV1";
    internal const int MaxEntries = 100;
    private const int MaxValueNames = 512;
    internal const int MaxChars = 16384;
    private sealed record Envelope(int Schema, RepairComparison Entry);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    private static bool AllowedState(string field, string value)
    {
        if (value == "UNKNOWN") return true;
        return field switch
        {
            "BrokerPlugin" => value is "PRESENT" or "MISSING",
            "AzureAdJoined" or "DomainJoined" or "AzureAdPrt" or "WamDefaultSet" or
            "NgcSet" or "OfficeInstalled" or "MicrosoftLoginHTTPS" or "ClockAlignment" or
            "AppxDeploymentRestricted" or "TpmPresent" or "TpmReady" => value is "YES" or "NO",
            "DeviceAuthStatus" => value is "SUCCESS" or "FAILED",
            "EntraDeviceKey" or "OfficeActivation" => value is "VERIFIED" or "REVIEW",
            "NewOutlook" or "NewTeams" => value is "PRESENT" or "NOT_REGISTERED",
            "NewOutlookPackageStatus" or "NewTeamsPackageStatus" => value is "OK" or "ATTENTION",
            "WebView2Runtime" => value is "PRESENT" or "NOT_DETECTED",
            "OfficeLicenseHints" => value is "PRESENT" or "NOT_OBSERVED",
            "BitLockerProtection" => value is "ON" or "OFF",
            "CoreWamServices" => value is "REVIEW" or "NO_BLOCKING_CONFIG",
            "LoginTransportOutcome" => MicrosoftNetworkProbe.IsKnownOutcome(value),
            _ => false
        };
    }

    private static bool ValidId(string? id) => id is { Length: 32 } && RepairLog.ValidRunId(id);
    private static bool ValidSnapshot(RepairComparisonSnapshot? value)
    {
        if (value is null) return true;
        if (value.CapturedUtc == default || value.States is null) return false;
        var fields = value.States.Count == RepairComparisonSnapshot.LegacyFields.Length
            ? RepairComparisonSnapshot.LegacyFields : RepairComparisonSnapshot.Fields;
        if (value.States.Count != fields.Length || !fields.All(field =>
            value.States.TryGetValue(field, out var state) && state is { Length: <= 40 } &&
            AllowedState(field, state))) return false;
        return value.Value("NewTeams") == "PRESENT" || value.Value("NewTeamsPackageStatus") == "UNKNOWN";
    }

    internal static bool Valid(RepairComparison? entry)
    {
        if (entry is null || !ValidId(entry.RunId) ||
            !Enum.IsDefined(entry.Kind) || !Enum.IsDefined(entry.Result) ||
            !Enum.IsDefined(entry.TargetApplication) || !Enum.IsDefined(entry.ReportedApplication) ||
            (entry.ReportedApplication != SignInApplication.Unspecified &&
                (!AppSignInAttribution.IsSpecific(entry.ReportedApplication) ||
                 entry.AppSignIn == SignInTrial.Unknown ||
                 (entry.TargetApplication != SignInApplication.Unspecified &&
                  entry.TargetApplication != entry.ReportedApplication))) ||
            entry.AppSignIn is not (SignInTrial.Unknown or SignInTrial.Works or SignInTrial.Fails) ||
            entry.StartedUtc == default || !ValidSnapshot(entry.Before) || !ValidSnapshot(entry.After) ||
            !RecoveryObservation.ValidWam(entry))
            return false;
        if (entry.Before is { } before && !before.CanUseBefore(entry.StartedUtc)) return false;
        if (entry.Result == RepairComparisonResult.Running)
            return entry.FinishedUtc is null && entry.After is null && entry.AppSignIn == SignInTrial.Unknown;
        return entry.FinishedUtc is { } finished && finished >= entry.StartedUtc &&
            (entry.After is null || entry.After.CapturedUtc >= finished);
    }

    internal static string Encode(RepairComparison entry)
    {
        if (!Valid(entry)) throw new ArgumentException("Invalid local repair history record.");
        var value = JsonSerializer.Serialize(new Envelope(1, entry), JsonOptions);
        if (value.Length > MaxChars) throw new ArgumentException("History record too large.");
        return value;
    }

    internal static RepairComparison? Decode(string name, string? value)
    {
        if (!ValidId(name) || value is null || value.Length is < 80 or > MaxChars) return null;
        try
        {
            var envelope = JsonSerializer.Deserialize<Envelope>(value, JsonOptions);
            return envelope is { Schema: 1, Entry: { } entry } &&
                entry.RunId == name && Valid(entry) ? entry : null;
        }
        catch (JsonException) { return null; }
        catch (NotSupportedException) { return null; }
    }

    private static bool OwnLimitedAccount()
    {
        return UserProfileHealth.IsLimitedCurrentUser();
    }

    private static RepairComparison? ReadEntry(RegistryKey key, string name)
    {
        if (!ValidId(name)) return null;
        try
        {
            if (key.GetValueKind(name) != RegistryValueKind.String) return null;
            return Decode(name, key.GetValue(name, null,
                RegistryValueOptions.DoNotExpandEnvironmentNames) as string);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or
            System.Security.SecurityException or ArgumentException) { return null; }
    }

    private static RepairComparison[] Order(IEnumerable<RepairComparison> entries) =>
        entries.OrderByDescending(entry => entry.StartedUtc)
            .ThenByDescending(entry => entry.RunId, StringComparer.Ordinal).ToArray();

    internal static LocalRepairHistoryResult ReadCurrent()
    {
        try
        {
            if (!OwnLimitedAccount()) return new([], "LIMITED_USER_REQUIRED", 0);
            using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: false);
            return key is null ? new([], "OK", 0) : ReadKey(key);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new([], "UNAVAILABLE", 0); }
    }

    private static LocalRepairHistoryResult ReadKey(RegistryKey key)
    {
        // Refuse an anomalously large key rather than processing unlimited
        // user-controlled records. Only fixed-name values are interpreted.
        if (key.ValueCount > MaxValueNames) return new([], "LIMIT_EXCEEDED", 0);
        var names = key.GetValueNames();
        if (names.Length > MaxValueNames) return new([], "LIMIT_EXCEEDED", 0);
        var rows = names.Select(name => ReadEntry(key, name)).OfType<RepairComparison>().ToArray();
        return new(Order(rows).Take(MaxEntries).ToArray(), "OK", names.Length - rows.Length);
    }

    // All production WAM history writers use the same account-scoped lease.
    // The expected prior record prevents a stale main window or history
    // viewer from replacing a newer post-check or sign-in observation.
    // This coordinates this application's writers; HKCU is not an audit log.
    internal static bool TrySave(RepairComparison entry, RepairComparison? previous = null)
    {
        try
        {
            if (!OwnLimitedAccount() || !Valid(entry) ||
                (previous is not null && (!Valid(previous) || previous.RunId != entry.RunId))) return false;
            string sid = Identity.CurrentSid();
            string suffix = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(sid.ToUpperInvariant())));
            using var lease = new Mutex(false, @"Global\Microsoft365AuthRepair.WamHistory." + suffix);
            bool held = false;
            try
            {
                try { held = lease.WaitOne(TimeSpan.FromSeconds(2)); }
                catch (AbandonedMutexException) { held = true; }
                if (!held || !OwnLimitedAccount() ||
                    !string.Equals(sid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase)) return false;
                // An update of a selected row must not recreate a removed key.
                using var key = previous is null
                    ? Registry.CurrentUser.CreateSubKey(KeyPath, writable: true)
                    : Registry.CurrentUser.OpenSubKey(KeyPath, writable: true);
                return key is not null && SaveKey(key, entry, previous);
            }
            finally { if (held) lease.ReleaseMutex(); }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    internal static RepairComparison? TryReportSignIn(RepairComparison previous,
        SignInApplication app, SignInTrial trial)
    {
        if (!previous.CanReportSignIn || !OwnLimitedAccount()) return null;
        var updated = previous.TryReportApplication(app, trial);
        return updated is not null && TrySave(updated, previous) ? updated : null;
    }

    private static bool SaveKey(RegistryKey key, RepairComparison entry, RepairComparison? previous)
    {
        if (!Valid(entry) || key.ValueCount > MaxValueNames) return false;
        if (previous is null)
        {
            // Do not overwrite an existing malformed or different-kind value.
            if (key.ValueCount >= MaxValueNames ||
                key.GetValueNames().Contains(entry.RunId, StringComparer.OrdinalIgnoreCase)) return false;
        }
        else
        {
            if (!Valid(previous) || previous.RunId != entry.RunId) return false;
            var existing = ReadEntry(key, entry.RunId);
            // Snapshots contain dictionaries; compare validated serialized
            // values instead of reference equality on deserialized maps.
            if (existing is null || Encode(existing) != Encode(previous)) return false;
        }
        key.SetValue(entry.RunId, Encode(entry), RegistryValueKind.String);
        if (key.ValueCount > MaxEntries)
        {
            var names = key.GetValueNames();
            if (names.Length > MaxValueNames) return false;
            var rows = Order(names.Select(name => ReadEntry(key, name)).OfType<RepairComparison>());
            foreach (var old in rows.Skip(MaxEntries))
            {
                // Do not delete another currently running session's record
                // or unrelated/invalid values. Normal completed history is
                // bounded; anomalous stores fail closed at MaxValueNames.
                if (old.RunId != entry.RunId && old.Result != RepairComparisonResult.Running)
                    key.DeleteValue(old.RunId, throwOnMissingValue: false);
            }
        }
        return true;
    }

    // Explicit self-test data only. The caller supplies an isolated, newly
    // created fixture key, never the production history key.
    internal static bool WriteRegistryFixture(RegistryKey key)
    {
        var sample = RepairComparison.Sample();
        var failed = sample.TryReportApplication(SignInApplication.Teams, SignInTrial.Fails, sample.FinishedUtc!.Value.AddMinutes(5));
        var works = failed?.TryReportApplication(SignInApplication.Teams, SignInTrial.Works, sample.FinishedUtc!.Value.AddHours(2));
        if (failed is null || works is null || !SaveKey(key, sample, null) ||
            SaveKey(key, sample, null) || !SaveKey(key, failed, sample) ||
            !SaveKey(key, works, failed) || SaveKey(key, failed, sample) ||
            SaveKey(key, failed, failed) || SaveKey(key, sample, null)) return false;
        key.SetValue("bad-name", "{invalid", RegistryValueKind.String);
        key.SetValue("abcdefabcdefabcdefabcdefabcdefab", 17, RegistryValueKind.DWord);
        var wrongKind = sample with { RunId = "abcdefabcdefabcdefabcdefabcdefab" };
        var absent = sample with { RunId = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" };
        return !SaveKey(key, wrongKind, null) && !SaveKey(key, wrongKind, wrongKind) &&
            !SaveKey(key, absent, absent) && ReadEntry(key, works.RunId)?.ReportedUtc == works.ReportedUtc;
    }

    internal static bool VerifyRegistryFixture(RegistryKey key)
    {
        var read = ReadKey(key);
        return read is { State: "OK", Skipped: 2 } && read.Entries.Length == 1 &&
            read.Entries[0] is { Result: RepairComparisonResult.Completed,
                AppSignIn: SignInTrial.Works, ReportedApplication: SignInApplication.Teams } row &&
            row.RunId == RepairComparison.Sample().RunId &&
            row.FirstFailureReportedUtc == row.FinishedUtc!.Value.AddMinutes(5) &&
            row.ReportedUtc == row.FinishedUtc!.Value.AddHours(2) &&
            row.Before?.Value("BrokerPlugin") == "MISSING" &&
            row.After?.Value("BrokerPlugin") == "PRESENT" &&
            key.GetValueKind("abcdefabcdefabcdefabcdefabcdefab") == RegistryValueKind.DWord &&
            key.GetValue("bad-name") is string value && value == "{invalid";
    }

    internal static string CommandLabel(RepairComparison entry) => entry.Result switch
    {
        RepairComparisonResult.Completed => "COMPLETED",
        RepairComparisonResult.Failed => "FAILED",
        _ => "NOT VERIFIED"
    };

    internal static string ActionLabel(GuidedRepairKind kind) => kind switch
    {
        GuidedRepairKind.Reregister => "Re-register WAM",
        GuidedRepairKind.Reset => "Reset Office sign-in",
        _ => "Deep WAM Repair"
    };

    internal static bool SelfTest()
    {
        var entry = RepairComparison.Sample();
        string data = Encode(entry);
        var decoded = Decode(entry.RunId, data);
        var started = RepairComparison.Start(entry.Kind, entry.RunId, entry.Before, entry.StartedUtc);
        var states = entry.Before!.States.ToDictionary(pair => pair.Key, pair => pair.Value);
        states["BrokerPlugin"] = "private@example.test";
        var malformed = entry with { Before = entry.Before with { States = states } };
        RepairComparisonSnapshot Legacy(RepairComparisonSnapshot snapshot) => snapshot with
        {
            States = snapshot.States.Where(pair =>
                RepairComparisonSnapshot.LegacyFields.Contains(pair.Key, StringComparer.Ordinal))
                .ToDictionary(pair => pair.Key, pair => pair.Value, StringComparer.Ordinal)
        };
        var legacy = entry with { Before = Legacy(entry.Before!), After = Legacy(entry.After!) };
        var legacyRoundTrip = Decode(legacy.RunId, Encode(legacy));
        var invalidTeams = entry.Before!.States.ToDictionary(pair => pair.Key, pair => pair.Value);
        invalidTeams["NewTeams"] = "NOT_REGISTERED";
        invalidTeams["NewTeamsPackageStatus"] = "OK";
        var targeted = entry with { TargetApplication = SignInApplication.Teams };
        var observed = targeted.TryReportApplication(SignInApplication.Teams, SignInTrial.Works);
        var attributed = observed is null ? null : Decode(entry.RunId, Encode(observed));
        return observed is not null && attributed?.ReportedApplication == SignInApplication.Teams &&
            attributed.AppSignIn == SignInTrial.Works &&
            observed.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Fails) is null &&
            targeted.TryReportApplication(SignInApplication.OneDrive, SignInTrial.Works) is null &&
            started.TryReportApplication(SignInApplication.Teams, SignInTrial.Works) is null &&
            !Valid(targeted with { ReportedApplication = SignInApplication.NewOutlook, AppSignIn = SignInTrial.Works }) &&
            !Valid(targeted with { ReportedApplication = SignInApplication.Teams }) &&
            !Valid(targeted with { TargetApplication = (SignInApplication)999 }) &&
            legacyRoundTrip?.ReportedApplication == SignInApplication.Unspecified &&
            legacyRoundTrip?.Before?.Value("NewTeams") == "UNKNOWN" &&
            legacyRoundTrip.After?.Value("BrokerPlugin") == "PRESENT" &&
            !Valid(entry with { Before = entry.Before with { States = invalidTeams } }) &&
            decoded is not null && decoded.RunId == entry.RunId &&
            decoded.After?.Value("BrokerPlugin") == "PRESENT" &&
            Decode(started.RunId, Encode(started))?.Result == RepairComparisonResult.Running &&
            CommandLabel(started) == "NOT VERIFIED" &&
            Decode(entry.RunId, data.Replace("\"Schema\":1", "\"Schema\":2", StringComparison.Ordinal)) is null &&
            Decode(new string('a', 32), data) is null &&
            Decode(entry.RunId + "\n", data) is null &&
            Decode(entry.RunId, new string('x', MaxChars + 1)) is null &&
            Decode(entry.RunId, "{invalid") is null &&
            !Valid(malformed) && !Valid(started with { AppSignIn = SignInTrial.Works }) &&
            !Valid(entry with { FinishedUtc = entry.StartedUtc.AddMinutes(-1) }) &&
            !Valid(entry with { AppSignIn = SignInTrial.NotAvailable }) &&
            !Valid(entry with { Kind = (GuidedRepairKind)999 }) &&
            Decode(entry.RunId, Encode(entry with { AppSignIn = SignInTrial.Fails }))?.AppSignIn == SignInTrial.Fails &&
            !data.Contains("example.test", StringComparison.Ordinal) && MaxEntries == 100;
    }
}

internal sealed class LocalRepairHistoryForm : Form
{
    // Merge presentation only. Do not copy OneDrive records into the WAM
    // registry key, change its recovery guard, or acquire its write lease.
    private sealed record ListEntry(DateTimeOffset StartedUtc, string Label, string Details,
        AppOperationEntry? Operation = null, RepairComparison? Repair = null)
    {
        internal bool CanReportSignIn => Operation?.CanReportSignIn == true || Repair?.CanReportSignIn == true;
        public override string ToString() =>
            StartedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") + " | " + Label;

        internal static ListEntry FromRepair(RepairComparison value) =>
            new(value.StartedUtc, LocalRepairHistory.ActionLabel(value.Kind) + " | " +
                LocalRepairHistory.CommandLabel(value) + " | " + value.ReportedApplication +
                " sign-in: " + value.AppSignIn, value.Format(), Repair: value);

        internal static ListEntry FromAppOperation(AppOperationEntry value) =>
            new(value.StartedUtc, value.Label + " | " + value.Outcome +
                (value.IsRuntime ? " | " + (value.RuntimeResult ?? "NOT VERIFIED") : " | Sign-in: " + value.AppSignIn),
                value.Format(), value);

        internal static ListEntry FromOneDrive(OneDriveRecoveryEntry value)
        {
            // This view does not sample the current event log. Preserve the
            // stored before evidence and the user-reported outcome separately.
            var detail = "OneDrive: " + value.Action +
                Environment.NewLine + "Started UTC: " + value.StartedUtc.ToString("u") +
                Environment.NewLine + "Finished UTC: " + (value.FinishedUtc?.ToString("u") ?? "UNVERIFIED") +
                Environment.NewLine + "Command/process outcome: " + value.CommandOutcome +
                Environment.NewLine + "App result (user reported): " + value.Report +
                Environment.NewLine + "Report UTC: " + (value.ReportedUtc?.ToString("u") ?? "NOT_REPORTED") +
                Environment.NewLine + "Before token sample: " + value.BeforeTokenState +
                "; CAA100D8=" + value.BeforeMismatch + "; CAA5011E alone=" + value.BeforeWrapper +
                Environment.NewLine + "Current token sample: NOT CHECKED (open OneDrive Repair)." +
                Environment.NewLine + "User-reported recovery is not independent proof of sign-in, sync, causality or exact recovery time.";
            return new(value.StartedUtc, "OneDrive / " + value.Action + " | " +
                value.CommandOutcome + " | App result: " + value.Report, detail);
        }
    }

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly ListBox entries = new()
    {
        Dock = DockStyle.Fill, IntegralHeight = false, HorizontalScrollbar = true
    };
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = false,
        ScrollBars = ScrollBars.Both, BackColor = SystemColors.Window
    };
    private readonly Button refresh = UiTheme.CreateActionButton(T("Refresh", "Обновить", "רענן"), primary: true);
    private readonly Button reportSignIn = AppOperationSignInUi.CreateButton();
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy selected", "Копировать выбранное", "העתק נבחר"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private bool reading;

    internal LocalRepairHistoryForm()
    {
        Text = T("Repair history", "История восстановления", "היסטוריית תיקונים");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(500, 420);
        ResponsiveLayout.FitInitialWindow(this, new Size(1000, 760), new Size(1280, 880),
            widthFraction: 0.86, heightFraction: 0.80);
        description.Text = T(
            "Local history: up to 100 WAM/Office repairs, up to 100 Outlook/Teams operations and the latest OneDrive operation for this Windows user. Select a record to review evidence. Not an audit log; scheduled jobs remain in Task status & user logs.",
            "Локальная история: до 100 ремонтов WAM/Office, до 100 операций Outlook/Teams и последняя операция OneDrive текущего пользователя. Выберите запись. Это не журнал аудита; задания смотрите в Task status & user logs.",
            "היסטוריה מקומית: עד 100 תיקוני WAM/Office, עד 100 פעולות Outlook/Teams ופעולת OneDrive האחרונה של המשתמש. בחר רשומה לעיון. לא יומן ביקורת; משימות מתוזמנות מוצגות ביומני המשימות.");
        entries.AccessibleName = T("Previous repairs", "Предыдущие восстановления", "תיקונים קודמים");
        copy.Enabled = reportSignIn.Enabled = false;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 5 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 34));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 66));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(description, 0, 0);
        root.Controls.Add(entries, 0, 1);
        root.Controls.Add(output, 0, 2);
        root.Controls.Add(status, 0, 3);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([refresh, reportSignIn, copy, close]);
        UiIcons.Assign(reportSignIn, UiGlyph.Success);
        root.Controls.Add(actions, 0, 4);
        root.SizeChanged += (_, _) => description.MaximumSize = status.MaximumSize =
            new Size(Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 14), 0);
        Controls.Add(ResponsiveLayout.Center(this, root, 1200));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(refresh, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
        UiIcons.TrackDpi(this);
        entries.SelectedIndexChanged += (_, _) => ShowSelected();
        refresh.Click += async (_, _) => await ReloadAsync();
        reportSignIn.Click += async (_, _) => await ReportSelectedAsync();
        Shown += async (_, _) => await ReloadAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        copy.Click += (_, _) =>
        {
            try { if (entries.SelectedItem is ListEntry selected) Clipboard.SetText(selected.Details); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable", "Буфер обмена недоступен", "הלוח אינו זמין"); }
        };
        FormClosing += (_, e) => { if (reading) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        entries.RightToLeft = output.RightToLeft = RightToLeft.No;
    }

    private void ShowSelected()
    {
        output.Text = entries.SelectedItem is ListEntry entry ? entry.Details : "";
        copy.Enabled = !reading && entries.SelectedItem is ListEntry;
        reportSignIn.Enabled = !reading && entries.SelectedItem is ListEntry { CanReportSignIn: true };
    }

    private async Task ReportSelectedAsync()
    {
        if (reading || !reportSignIn.Enabled ||
            entries.SelectedItem is not ListEntry { CanReportSignIn: true } selected ||
            !UserProfileHealth.IsLimitedCurrentUser()) return;
        int index = entries.SelectedIndex;
        reading = true;
        refresh.Enabled = close.Enabled = copy.Enabled = reportSignIn.Enabled = entries.Enabled = false;
        try
        {
            if (selected.Operation is { } record)
            {
                var updated = await AppOperationSignInUi.ReportAsync(this, Identity.CurrentSid(), record);
                if (updated is not null)
                {
                    entries.Items[index] = ListEntry.FromAppOperation(updated);
                    entries.SelectedIndex = index;
                    status.Text = AppOperationSignInUi.SavedText(updated);
                }
            }
            else if (selected.Repair is { } repair)
            {
                var updated = await WamHistorySignInUi.ReportAsync(this, repair);
                if (updated is not null)
                {
                    entries.Items[index] = ListEntry.FromRepair(updated);
                    entries.SelectedIndex = index;
                    status.Text = WamHistorySignInUi.SavedText(updated);
                }
            }
        }
        finally
        {
            reading = false;
            refresh.Enabled = close.Enabled = entries.Enabled = true;
            ShowSelected();
        }
    }

    private void ShowRows(LocalRepairHistoryResult result, OneDriveRecoveryRead? oneDrive = null,
        AppOperationHistoryRead? apps = null)
    {
        entries.Items.Clear();
        var rows = result.State == "LIMITED_USER_REQUIRED"
            ? new List<ListEntry>() : result.Entries.Select(ListEntry.FromRepair).ToList();
        if (result.State != "LIMITED_USER_REQUIRED" && apps is { State: "OK" })
            rows.AddRange(apps.Entries.Select(ListEntry.FromAppOperation));
        if (result.State != "LIMITED_USER_REQUIRED" && oneDrive is { State: "PRESENT", Entry: { } operation })
            rows.Add(ListEntry.FromOneDrive(operation));
        foreach (var row in rows.OrderByDescending(row => row.StartedUtc))
            entries.Items.Add(row);
        if (entries.Items.Count > 0) entries.SelectedIndex = 0;
        else ShowSelected();
        status.Text = result.State switch
        {
            "LIMITED_USER_REQUIRED" => T("Open the program without elevation as the affected user. No administrator profile history was read.",
                "Откройте программу без повышения прав от нужного пользователя. История администратора не читалась.",
                "פתח את הכלי ללא העלאת הרשאות כמשתמש הרלוונטי. היסטוריית המנהל לא נקראה."),
            "OK" => T("Records: ", "Записей: ", "רשומות: ") + result.Entries.Length +
                " | " + T("Invalid/unreadable skipped: ", "Некорректных пропущено: ", "רשומות לא תקינות שדולגו: ") + result.Skipped,
            _ => T("History unavailable: ", "История недоступна: ", "היסטוריה אינה זמינה: ") + result.State
        };
        if (result.State != "LIMITED_USER_REQUIRED" && oneDrive is not null)
            status.Text += " | OneDrive: " + oneDrive.State;
        if (result.State != "LIMITED_USER_REQUIRED" && apps is not null)
            status.Text += " | Outlook/Teams/WebView2: " + apps.State + " (" + apps.Entries.Length + "; skipped " + apps.Skipped + ")";
    }

    private async Task ReloadAsync()
    {
        if (reading) return;
        reading = true;
        refresh.Enabled = close.Enabled = copy.Enabled = reportSignIn.Enabled = false;
        status.Text = T("Reading history...", "Чтение истории...", "קורא היסטוריה...");
        try
        {
            var data = await Task.Run(() =>
            {
                var history = LocalRepairHistory.ReadCurrent();
                return (History: history, OneDrive: history.State == "LIMITED_USER_REQUIRED"
                    ? null : OneDriveRecoveryHistory.Read(),
                    Apps: history.State == "LIMITED_USER_REQUIRED" ? null : AppOperationHistory.ReadCurrent());
            });
            ShowRows(data.History, data.OneDrive, data.Apps);
        }
        finally
        {
            reading = false;
            refresh.Enabled = close.Enabled = true;
            ShowSelected();
        }
    }

    internal static bool SelfTest()
    {
        using var form = new LocalRepairHistoryForm();
        form.CreateControl();
        form.ShowRows(new([RepairComparison.Sample()], "OK", 0));
        bool selected = form.entries.Items.Count == 1 && form.copy.Enabled && form.reportSignIn.Enabled &&
            form.output.ReadOnly && form.output.Text.Contains("MISSING -> PRESENT", StringComparison.Ordinal);
        var pending = RepairComparison.Start(GuidedRepairKind.Reset, Guid.NewGuid().ToString("N"),
            null, RepairComparison.Sample().StartedUtc);
        form.ShowRows(new([pending], "OK", 0));
        bool runningBlocked = !form.reportSignIn.Enabled;
        var multiple = RepairComparison.Sample() with { TargetApplication = SignInApplication.Multiple };
        form.ShowRows(new([multiple], "OK", 0));
        bool multiBlocked = !form.reportSignIn.Enabled;
        var now = RepairComparison.Sample().StartedUtc.AddHours(1);
        var sample = new WamTokenSample("EMPTY", false, now, []);
        var oneDrive = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, now, sample)
            .Complete("RESET_CLIENT_RUNNING", now.AddMinutes(1))
            .WithReport(OneDriveReportedResult.DelayedRecovery, now.AddHours(2));
        form.ShowRows(new([RepairComparison.Sample()], "OK", 0), new("PRESENT", oneDrive));
        bool combined = form.entries.Items.Count == 2 &&
            form.output.Text.Contains("DelayedRecovery", StringComparison.Ordinal) &&
            form.output.Text.Contains("Current token sample: NOT CHECKED", StringComparison.Ordinal);
        var appEvidence = AppOperationEvidence.FromPackage(new("PRESENT", "1.2.3.4", "OK", 0), "PRESENT");
        var teams = AppOperationEntry.Start(AppOperationKind.TeamsSettings, appEvidence, now.AddHours(2))
            .Finish(AppOperationOutcome.SettingsRequested, now.AddHours(2).AddSeconds(1));
        var apps = new AppOperationHistoryRead([teams], "OK", 0);
        form.ShowRows(new([RepairComparison.Sample()], "OK", 0), new("PRESENT", oneDrive), apps);
        bool appCombined = form.entries.Items.Count == 3 && form.reportSignIn.Enabled &&
            form.output.Text.Contains("SettingsRequested", StringComparison.Ordinal) &&
            form.output.Text.Contains("Actual app sign-in: NOT VERIFIED", StringComparison.Ordinal);
        var runtime = AppOperationEntry.Start(AppOperationKind.WebView2Setup,
            AppOperationEvidence.FromWebView2(null, "PENDING"), now.AddHours(3))
            .FinishRuntime("SETUP_EXITED_ZERO_REVIEW_REQUIRED", now.AddHours(3).AddSeconds(1));
        var merged = apps with { Entries = [teams, runtime] };
        form.ShowRows(new([RepairComparison.Sample()], "OK", 0), new("PRESENT", oneDrive), merged);
        bool runtimeCombined = form.entries.Items.Count == 4 && !form.reportSignIn.Enabled &&
            form.output.Text.Contains("SETUP_EXITED_ZERO_REVIEW_REQUIRED", StringComparison.Ordinal) &&
            form.output.Text.Contains("do not prove actual app sign-in", StringComparison.Ordinal);
        form.ShowRows(new([], "LIMITED_USER_REQUIRED", 0), new("PRESENT", oneDrive), merged);
        return selected && runningBlocked && multiBlocked && combined && appCombined && runtimeCombined && form.entries.Items.Count == 0 && !form.copy.Enabled &&
            !form.reportSignIn.Enabled && form.output.TextLength == 0 && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 4);
    }
}
