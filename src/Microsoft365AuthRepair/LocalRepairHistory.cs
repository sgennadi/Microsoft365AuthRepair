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
            "NewOutlook" => value is "PRESENT" or "NOT_REGISTERED",
            "NewOutlookPackageStatus" => value is "OK" or "ATTENTION",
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
        if (value.CapturedUtc == default || value.States is null ||
            value.States.Count != RepairComparisonSnapshot.Fields.Length) return false;
        return RepairComparisonSnapshot.Fields.All(field =>
            value.States.TryGetValue(field, out var state) && state is { Length: <= 40 } &&
            AllowedState(field, state));
    }

    internal static bool Valid(RepairComparison? entry)
    {
        if (entry is null || !ValidId(entry.RunId) ||
            !Enum.IsDefined(entry.Kind) || !Enum.IsDefined(entry.Result) ||
            entry.AppSignIn is not (SignInTrial.Unknown or SignInTrial.Works or SignInTrial.Fails) ||
            entry.StartedUtc == default || !ValidSnapshot(entry.Before) || !ValidSnapshot(entry.After))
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
        Identity.RequireInteractiveUser();
        return !Identity.IsElevated();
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
            if (key is null) return new([], "OK", 0);
            // Refuse an anomalously large key rather than processing unlimited
            // user-controlled records. Only fixed-name values are interpreted.
            if (key.ValueCount > MaxValueNames) return new([], "LIMIT_EXCEEDED", 0);
            var names = key.GetValueNames();
            if (names.Length > MaxValueNames) return new([], "LIMIT_EXCEEDED", 0);
            var rows = names.Select(name => ReadEntry(key, name)).OfType<RepairComparison>().ToArray();
            return new(Order(rows).Take(MaxEntries).ToArray(), "OK", names.Length - rows.Length);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new([], "UNAVAILABLE", 0); }
    }

    internal static bool TrySave(RepairComparison entry)
    {
        try
        {
            if (!OwnLimitedAccount() || !Valid(entry)) return false;
            string encoded = Encode(entry);
            using var key = Registry.CurrentUser.CreateSubKey(KeyPath, writable: true);
            if (key is null || key.ValueCount >= MaxValueNames) return false;
            // One atomic value per Run ID; concurrent independent runs do
            // not rewrite each other's history. No old record is executed.
            key.SetValue(entry.RunId, encoded, RegistryValueKind.String);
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
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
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
        return decoded is not null && decoded.RunId == entry.RunId &&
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
    private sealed record ListEntry(RepairComparison Value)
    {
        public override string ToString() =>
            Value.StartedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") + " | " +
            LocalRepairHistory.ActionLabel(Value.Kind) + " | " +
            LocalRepairHistory.CommandLabel(Value) + " | Sign-in: " + Value.AppSignIn;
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
            "Up to 100 latest direct repairs in this Windows user's local history. Select an entry to see the recorded before/after evidence. User-writable records are not an audit log. Administrator-scheduled jobs remain in Task status & user logs.",
            "До 100 последних непосредственных восстановлений в истории текущего пользователя Windows. Выберите запись для просмотра сравнения до/после. История доступна пользователю для изменения и не является аудитом. Назначенные задания смотрите в Task status & user logs.",
            "עד 100 תיקונים ישירים אחרונים בהיסטוריה המקומית של משתמש Windows זה. בחר רשומה להשוואת לפני ואחרי. הרשומות ניתנות לשינוי ואינן יומן ביקורת. משימות מתוזמנות נמצאות במצב משימות ויומני משתמשים.");
        entries.AccessibleName = T("Previous repairs", "Предыдущие восстановления", "תיקונים קודמים");
        copy.Enabled = false;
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
        actions.Controls.AddRange([refresh, copy, close]);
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
        Shown += async (_, _) => await ReloadAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        copy.Click += (_, _) =>
        {
            try { if (entries.SelectedItem is ListEntry selected) Clipboard.SetText(selected.Value.Format()); }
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
        output.Text = entries.SelectedItem is ListEntry entry ? entry.Value.Format() : "";
        copy.Enabled = !reading && entries.SelectedItem is ListEntry;
    }

    private void ShowRows(LocalRepairHistoryResult result)
    {
        entries.Items.Clear();
        foreach (var value in result.Entries) entries.Items.Add(new ListEntry(value));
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
    }

    private async Task ReloadAsync()
    {
        if (reading) return;
        reading = true;
        refresh.Enabled = close.Enabled = copy.Enabled = false;
        status.Text = T("Reading history...", "Чтение истории...", "קורא היסטוריה...");
        try { ShowRows(await Task.Run(LocalRepairHistory.ReadCurrent)); }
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
        bool selected = form.entries.Items.Count == 1 && form.copy.Enabled && form.output.ReadOnly &&
            form.output.Text.Contains("MISSING -> PRESENT", StringComparison.Ordinal);
        form.ShowRows(new([], "LIMITED_USER_REQUIRED", 0));
        return selected && form.entries.Items.Count == 0 && !form.copy.Enabled &&
            form.output.TextLength == 0 && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 3);
    }
}
