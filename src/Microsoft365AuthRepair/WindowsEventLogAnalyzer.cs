using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security.Principal;
using System.Drawing;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed record AuthEvent(DateTimeOffset Utc, int EventId, int Level,
    string Scope, string Codes);
internal sealed record AuthEventChannel(string Name, string State,
    IReadOnlyList<AuthEvent> Events, int SkippedOtherUsers, bool Capped);

internal static class WindowsEventLogProbe
{
    private static readonly string[] Channels =
    [
        "Microsoft-Windows-AAD/Operational",
        "Microsoft-Windows-AppXDeploymentServer/Operational",
        "Microsoft-Windows-AppModel-Runtime/Admin",
        "Microsoft-Windows-User Device Registration/Admin"
    ];
    internal const int MaxEvents = 20;
    internal const int TimeoutSeconds = 15;
    private const string CodePattern =
        @"(?i)\b(?:AADSTS[0-9]{5,6}|0x(?:CAA[0-9A-F]{5}|8007[0-9A-F]{4}|8009[0-9A-F]{4}|801C[0-9A-F]{4}|8004[0-9A-F]{4}|80004005))\b";
    private static readonly Regex ExactCode = new(@"\A(?:" + CodePattern.Replace("(?i)","") + @")\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly string[] States =
        ["OK", "EMPTY", "DISABLED", "MISSING", "ACCESS_DENIED", "UNAVAILABLE", "TIMEOUT"];

    private static AuthEventChannel Unavailable(string channel, string reason = "UNAVAILABLE") =>
        new(channel, reason, [], 0, false);

    // Local log names and time windows are fixed. No caller-controlled XPath,
    // remote session, log file or provider name. The read-only child process
    // contains any blocking Windows API call, including message formatting.
    private static bool ValidRequest(string channel, int hours) =>
        Channels.Contains(channel, StringComparer.Ordinal) &&
        (hours is (24 or 72) || (hours == 0 && channel == Channels[0]));

    internal static string BuildQuery(string channel, int hours)
    {
        if (!ValidRequest(channel, hours))
            throw new ArgumentException("Invalid event log query.");
        if (hours == 0)
            return "*[System[EventID=1098 and (Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= 900000]]]";
        var milliseconds = (hours * 3600000L).ToString(CultureInfo.InvariantCulture);
        return "*[System[(Level=1 or Level=2 or Level=3) and " +
            "TimeCreated[timediff(@SystemTime) <= " + milliseconds + "]]]";
    }

    // Filter before the record cap, not after it: another account's busy
    // AAD log should not starve the affected user's recent sample. Only the
    // canonical SID read from the worker token can enter this predicate.
    internal static string BuildRecentUserQuery(string own)
    {
        if (own.Length > 184 || new SecurityIdentifier(own).Value != own)
            throw new ArgumentException("Invalid process SID.");
        var query = BuildQuery(Channels[0], 0);
        return query[..^2] + " and Security[@UserID='" + own + "']]]";
    }

    private static string ScopeOf(string? sid, string own) =>
        sid is null ? "UNATTRIBUTED" :
        sid == own ? "PROCESS_USER" :
        sid is "S-1-5-18" or "S-1-5-19" or "S-1-5-20" ? "SYSTEM" : "SKIP";

    internal static string ExtractCodes(string? message, bool preferWamCodes = false)
    {
        if (string.IsNullOrEmpty(message)) return "-";
        if (message.Length > 16384) message = message[..16384];
        try
        {
            var found = new HashSet<string>(StringComparer.Ordinal);
            var ordered = new List<string>(3);
            // Preserve the primary/wrapper pair even if other HRESULTs
            // appear earlier in a long provider message. The general viewer
            // retains its existing order. No raw text crosses the worker.
            if (preferWamCodes)
            {
                foreach (Match match in Regex.Matches(message,
                    @"\b(?:0x)?(?<code>CAA100D8|CAA5011E)\b",
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)))
                {
                    string code = "0X" + match.Groups["code"].Value.ToUpperInvariant();
                    if (found.Add(code)) ordered.Add(code);
                    if (ordered.Count == 2) break;
                }
            }
            foreach (Match match in Regex.Matches(message, CodePattern,
                RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100)))
            {
                string code = match.Value.ToUpperInvariant();
                if (found.Add(code)) ordered.Add(code);
                if (ordered.Count == 3) break;
            }
            return ordered.Count == 0 ? "-" : string.Join(",", ordered);
        }
        catch (RegexMatchTimeoutException) { return "-"; }
    }

    internal static string FailureState(Exception ex) => ex switch
    {
        EventLogNotFoundException => "MISSING",
        UnauthorizedAccessException or System.Security.SecurityException => "ACCESS_DENIED",
        EventLogException when unchecked((uint)ex.HResult) == 0x80070005u => "ACCESS_DENIED",
        System.ComponentModel.Win32Exception { NativeErrorCode: 5 } => "ACCESS_DENIED",
        TimeoutException => "TIMEOUT",
        _ => "UNAVAILABLE"
    };

    private static AuthEventChannel ReadNative(string channel, int hours)
    {
        if (!ValidRequest(channel, hours)) throw new ArgumentException("Invalid event log query.");
        try
        {
            using var config = new EventLogConfiguration(channel);
            if (!config.IsEnabled) return Unavailable(channel, "DISABLED");
            using var identity = WindowsIdentity.GetCurrent();
            var own = identity.User?.Value;
            if (string.IsNullOrWhiteSpace(own)) return Unavailable(channel);
            var query = new EventLogQuery(channel, PathType.LogName,
                hours == 0 ? BuildRecentUserQuery(own) : BuildQuery(channel, hours))
            {
                ReverseDirection = true,
                TolerateQueryErrors = false
            };
            using var reader = new EventLogReader(query) { BatchSize = MaxEvents };
            var rows = new List<AuthEvent>(MaxEvents);
            int scanned = 0, skipped = 0;
            while (scanned < MaxEvents)
            {
                using var record = reader.ReadEvent(TimeSpan.FromSeconds(3));
                if (record is null) break;
                scanned++;
                string scope = ScopeOf(record.UserId?.Value, own);
                if (scope == "SKIP" || (hours == 0 && scope != "PROCESS_USER")) { skipped++; continue; }
                if (record.TimeCreated is not DateTime created ||
                    record.Level is not byte level || level is < 1 or > 3 ||
                    record.Id is < 0 or > 65535)
                { skipped++; continue; }
                // Only render messages after account-scope filtering. The
                // rendered text never leaves the worker or enters its logs.
                string codes = "-";
                try { codes = ExtractCodes(record.FormatDescription(), preferWamCodes: hours == 0); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
                rows.Add(new(new DateTimeOffset(created).ToUniversalTime(), record.Id,
                    level, scope, codes));
            }
            return scanned == 0 ? Unavailable(channel, "EMPTY") :
                new(channel, "OK", rows, skipped, scanned == MaxEvents);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // A failure partway through a channel is not an empty/healthy log.
            // Discard incomplete rows rather than presenting them as complete.
            return Unavailable(channel, FailureState(ex));
        }
    }

    private static string Encode(AuthEventChannel channel)
    {
        var text = new StringBuilder();
        foreach (var row in channel.Events)
            text.AppendLine(FormattableString.Invariant(
                $"EVENT|{row.Utc:O}|{row.EventId}|{row.Level}|{row.Scope}|{row.Codes}"));
        text.AppendLine(FormattableString.Invariant(
            $"STATUS|{channel.State}|{channel.SkippedOtherUsers}|{(channel.Capped ? 1 : 0)}"));
        return text.ToString();
    }

    internal static int RunReadOnlyWorker(string channel, string window)
    {
        int hours = window switch { "24" => 24, "72" => 72, "15m-1098" => 0, _ => -1 };
        if (!ValidRequest(channel, hours)) return 2;
        try
        {
            var snapshot = ReadNative(channel, hours);
            using var writer = new StreamWriter(Console.OpenStandardOutput(),
                new UTF8Encoding(false), 1024, leaveOpen: true);
            writer.Write(Encode(snapshot));
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    // Strict typed protocol. Never show child stderr or unexpected output
    // in the GUI, even if the provider included paths, user names or tokens.
    internal static AuthEventChannel Parse(string channel, string output, bool recentWam = false)
    {
        if (!Channels.Contains(channel, StringComparer.Ordinal))
            throw new ArgumentException("Invalid channel.");
        if (output.Length > 16000) return Unavailable(channel, "INVALID_OUTPUT");
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0 || lines.Length > MaxEvents + 1)
            return Unavailable(channel, "INVALID_OUTPUT");
        var rows = new List<AuthEvent>();
        string? state = null;
        int skipped = 0;
        bool capped = false;
        foreach (string line in lines)
        {
            if (line.Length > 220 || state is not null) return Unavailable(channel, "INVALID_OUTPUT");
            var p = line.Split('|');
            if (p.Length == 4 && p[0] == "STATUS")
            {
                if (!States.Contains(p[1], StringComparer.Ordinal) ||
                    !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out skipped) ||
                    skipped < 0 || skipped > MaxEvents || p[3] is not ("0" or "1"))
                    return Unavailable(channel, "INVALID_OUTPUT");
                state = p[1];
                capped = p[3] == "1";
                continue;
            }
            if (p.Length != 6 || p[0] != "EVENT" ||
                !DateTimeOffset.TryParseExact(p[1], "O", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var utc) || utc.Offset != TimeSpan.Zero ||
                !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out var eventId) ||
                eventId is < 0 or > 65535 ||
                !int.TryParse(p[3], NumberStyles.None, CultureInfo.InvariantCulture, out var level) ||
                level is < 1 or > 3 ||
                p[4] is not ("PROCESS_USER" or "SYSTEM" or "UNATTRIBUTED"))
                return Unavailable(channel, "INVALID_OUTPUT");
            if (recentWam && (channel != Channels[0] || eventId != 1098 || p[4] != "PROCESS_USER"))
                return Unavailable(channel, "INVALID_OUTPUT");
            if (p[5] != "-")
            {
                var codes = p[5].Split(',');
                if (codes.Length > 3 || codes.Any(x => !ExactCode.IsMatch(x)))
                    return Unavailable(channel, "INVALID_OUTPUT");
            }
            rows.Add(new(utc, eventId, level, p[4], p[5]));
        }
        if (state is null || rows.Count + skipped > MaxEvents ||
            (state != "OK" && (rows.Count != 0 || skipped != 0 || capped)))
            return Unavailable(channel, "INVALID_OUTPUT");
        return new(channel, state, rows, skipped, capped);
    }

    private static AuthEventChannel ReadChannel(string channel, int hours)
    {
        try
        {
            if (!ValidRequest(channel, hours)) throw new ArgumentException("Invalid event log query.");
            var response = ExternalCommand.Run(Application.ExecutablePath,
                ["--read-only-event-log", channel, hours == 0 ? "15m-1098" : hours.ToString(CultureInfo.InvariantCulture)],
                TimeoutSeconds);
            return response.ExitCode == 0 ? Parse(channel, response.StdOut, recentWam: hours == 0) : Unavailable(channel);
        }
        catch (TimeoutException) { return Unavailable(channel, "TIMEOUT"); }
        catch (UnauthorizedAccessException) { return Unavailable(channel, "ACCESS_DENIED"); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Unavailable(channel); }
    }

    internal static Task<AuthEventChannel> ScanRecentWamAsync() =>
        Task.Run(() => ReadChannel(Channels[0], 0));

    internal static async Task<AuthEventChannel[]> ScanAsync(int hours)
    {
        if (hours is not (24 or 72)) throw new ArgumentException("Invalid time window.");
        return await Task.WhenAll(Channels.Select(channel => Task.Run(() => ReadChannel(channel, hours))));
    }

    internal static string Format(IReadOnlyList<AuthEventChannel> channels)
    {
        var sb = new StringBuilder();
        foreach (var channel in channels)
        {
            sb.AppendLine(channel.Name);
            sb.AppendLine($"  {channel.State} | shown={channel.Events.Count}; other-user records skipped={channel.SkippedOtherUsers}; query cap reached={channel.Capped}");
            foreach (var e in channel.Events.OrderByDescending(x => x.Utc))
            {
                var level = e.Level switch { 1 => "CRITICAL", 2 => "ERROR", _ => "WARNING" };
                sb.AppendLine($"  {e.Utc:yyyy-MM-dd HH:mm:ss}Z | Event {e.EventId} | {level} | {e.Scope} | {e.Codes}");
            }
            sb.AppendLine();
        }
        return sb.ToString();
    }

    internal static bool SelfTest()
    {
        var log = Channels[0];
        const string evt = "EVENT|2026-12-01T14:35:09.0000000+00:00|1098|2|PROCESS_USER|AADSTS70008,0XCAA20003\n";
        var ok = Parse(log, evt + "STATUS|OK|1|0");
        var query = BuildQuery(log, 24);
        bool rejected = false;
        try { _ = BuildQuery("Application';invalid", 24); }
        catch (ArgumentException) { rejected = true; }
        bool sidRejected = false;
        try { _ = BuildRecentUserQuery("S-1-5-21-1' or 1=1"); }
        catch (ArgumentException) { sidRejected = true; }
        return rejected && sidRejected &&
            BuildRecentUserQuery("S-1-5-21-1-2-3-1001") ==
                "*[System[EventID=1098 and (Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= 900000] and Security[@UserID='S-1-5-21-1-2-3-1001']]]" &&
            Channels.Length == 4 && MaxEvents == 20 && TimeoutSeconds == 15 &&
            ok.State == "OK" && ok.Events.Count == 1 && ok.SkippedOtherUsers == 1 &&
            Format([ok]).Contains("Event 1098", StringComparison.Ordinal) &&
            Parse(log, "STATUS|EMPTY|0|0").State == "EMPTY" &&
            Parse(log, "STATUS|ACCESS_DENIED|0|0").State == "ACCESS_DENIED" &&
            Parse(log, "STATUS|DISABLED|0|0").State == "DISABLED" &&
            Parse(log, evt.Replace("PROCESS_USER", "OTHER_USER") + "STATUS|OK|0|0").State == "INVALID_OUTPUT" &&
            Parse(log, evt.Replace("AADSTS70008,0XCAA20003", "person@example.test") + "STATUS|OK|0|0").State == "INVALID_OUTPUT" &&
            Parse(log, evt + "STATUS|EMPTY|0|0").State == "INVALID_OUTPUT" &&
            Parse(log, "STATUS|OK|21|1").State == "INVALID_OUTPUT" &&
            Parse(log, evt).State == "INVALID_OUTPUT" &&
            query == "*[System[(Level=1 or Level=2 or Level=3) and TimeCreated[timediff(@SystemTime) <= 86400000]]]" &&
            BuildQuery(log, 72).Contains("259200000", StringComparison.Ordinal) &&
            RunReadOnlyWorker("Application", "24") == 2 &&
            BuildQuery(log, 0).Contains("EventID=1098", StringComparison.Ordinal) &&
            BuildQuery(log, 0).Contains("900000", StringComparison.Ordinal) &&
            RunReadOnlyWorker(Channels[1], "15m-1098") == 2 &&
            RunReadOnlyWorker(log, "0") == 2 &&
            ExtractCodes("Error: 0xCAA100D8 Log: 0xcaa5011e") == "0XCAA100D8,0XCAA5011E" &&
            ExtractCodes("0x80070005 AADSTS70008 0x80090016 0xcaa100d8 CAA5011E", true) ==
                "0XCAA100D8,0XCAA5011E,0X80070005" &&
            ExtractCodes("xCAA100D8 0xCAA5011E0", true) == "-" &&
            Parse(log, evt + "STATUS|OK|0|0", recentWam: true).State == "OK" &&
            Parse(log, evt.Replace("|1098|", "|1099|") + "STATUS|OK|0|0", recentWam: true).State == "INVALID_OUTPUT" &&
            Parse(log, evt.Replace("PROCESS_USER", "SYSTEM") + "STATUS|OK|0|0", recentWam: true).State == "INVALID_OUTPUT" &&
            RunReadOnlyWorker(log, "25") == 2 &&
            RunReadOnlyWorker(log, "024") == 2 &&
            RunReadOnlyWorker(log + " ", "24") == 2 &&
            ScopeOf("S-1-5-21-1", "S-1-5-21-1") == "PROCESS_USER" &&
            ScopeOf("S-1-5-18", "S-1-5-21-1") == "SYSTEM" &&
            ScopeOf(null, "S-1-5-21-1") == "UNATTRIBUTED" &&
            ScopeOf("S-1-5-21-2", "S-1-5-21-1") == "SKIP" &&
            ExtractCodes("private@example.test AADSTS70008 0xcaa20003 AADSTS70008 0x80070005 0x80090016") ==
                "AADSTS70008,0XCAA20003,0X80070005" &&
            ExtractCodes(new string('x', 16384) + " AADSTS70008") == "-" &&
            ExtractCodes("private@example.test") == "-" &&
            FailureState(new EventLogNotFoundException()) == "MISSING" &&
            FailureState(new UnauthorizedAccessException()) == "ACCESS_DENIED" &&
            Parse(log, "STATUS|TIMEOUT|0|0").State == "TIMEOUT" &&
            Parse(log, Encode(ok)).Events.SequenceEqual(ok.Events) &&
            !Encode(ok).Contains("private@example.test", StringComparison.Ordinal);
    }
}

internal sealed class WindowsEventLogForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly ComboBox period = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 160 };
    private readonly Button refresh = UiTheme.CreateActionButton(T("Scan events", "Проверить события", "סרוק אירועים"), primary: true);
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy summary", "Копировать сводку", "העתק סיכום"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox results = new()
    {
        Dock = DockStyle.Fill, ReadOnly = true, Multiline = true,
        ScrollBars = ScrollBars.Both, WordWrap = false, BackColor = SystemColors.Window
    };
    private bool scanning;

    internal WindowsEventLogForm()
    {
        Text = T("Windows event logs", "Журналы событий Windows", "יומני אירועים של Windows");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(480, 350);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        ResponsiveLayout.FitInitialWindow(this, new Size(920, 640),
            new Size(1200, 850), widthFraction: 0.84, heightFraction: 0.78);
        description.Text = T(
            "Read-only scan of recent AAD, AppX and device registration errors. PROCESS_USER means the account running this program, not necessarily the desktop user. SYSTEM and UNATTRIBUTED events may relate to other apps or users. No raw messages, identities or tokens are shown or sent. Empty/disabled/inaccessible logs do not prove healthy sign-in.",
            "Проверка недавних ошибок AAD, AppX и регистрации устройства только для чтения. PROCESS_USER — аккаунт запуска программы, не обязательно пользователь рабочего стола. SYSTEM и UNATTRIBUTED могут относиться к другим приложениям или пользователям. Исходные сообщения, идентификаторы и токены не выводятся и не отправляются. Пустые или недоступные журналы не доказывают исправность входа.",
            "בדיקה לקריאה בלבד של שגיאות AAD, AppX ורישום מכשיר. PROCESS_USER הוא החשבון שמפעיל את הכלי, לא בהכרח משתמש שולחן העבודה. אירועי SYSTEM ו-UNATTRIBUTED עשויים להשתייך ליישומים או משתמשים אחרים. הודעות גולמיות, מזהים ואסימונים אינם מוצגים או נשלחים. יומנים ריקים או חסומים אינם מעידים על כניסה תקינה.");
        period.Items.AddRange([T("Last 24 hours", "Последние 24 часа", "24 שעות"), T("Last 72 hours", "Последние 72 часа", "72 שעות")]);
        period.SelectedIndex = 0;
        period.AccessibleName = T("Time window", "Период", "טווח זמן");
        copy.Enabled = false;
        status.Text = T("Ready. Up to 20 recent errors/warnings per channel, UTC timestamps.", "Готово. До 20 последних ошибок/предупреждений на журнал, время UTC.", "מוכן. עד 20 שגיאות ואזהרות אחרונות בכל יומן, בזמן UTC.");
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 4 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(description, 0, 0);
        root.Controls.Add(results, 0, 1);
        root.Controls.Add(status, 0, 2);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        buttons.Controls.AddRange([period, refresh, copy, close]);
        root.Controls.Add(buttons, 0, 3);
        root.SizeChanged += (_, _) =>
        {
            int width = Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 14);
            description.MaximumSize = status.MaximumSize = new Size(width, 0);
        };
        Controls.Add(ResponsiveLayout.Center(this, root, 1150));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(refresh, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
        UiIcons.TrackDpi(this);
        refresh.Click += async (_, _) => await RefreshAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        copy.Click += (_, _) =>
        {
            try { if (!string.IsNullOrEmpty(results.Text)) Clipboard.SetText(results.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        FormClosing += (_, e) => { if (scanning) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
    }

    private async Task RefreshAsync()
    {
        if (scanning) return;
        scanning = true;
        int hours = period.SelectedIndex == 1 ? 72 : 24;
        refresh.Enabled = period.Enabled = close.Enabled = copy.Enabled = false;
        results.Clear();
        status.Text = T("Reading Windows event channels...", "Чтение журналов Windows...", "קורא יומני Windows...");
        try
        {
            var data = await WindowsEventLogProbe.ScanAsync(hours);
            results.Text = $"Recent Windows event summary ({hours}h; UTC; max 20 queried per channel)" +
                Environment.NewLine + "Scope: process account or system/unattributed; no attribution of root cause." +
                Environment.NewLine + Environment.NewLine + WindowsEventLogProbe.Format(data);
            status.Text = data.All(x => x.State is "OK" or "EMPTY")
                ? T("Scan completed. Event presence is evidence, not proof of the sign-in cause.",
                    "Проверка завершена. События не доказывают причину ошибки входа.", "הסריקה הסתיימה; אירוע אינו הוכחה לסיבת הכשל.")
                : T("Some logs could not be verified. Review their individual states.",
                    "Часть журналов не проверена. Смотрите состояние каждого журнала.", "חלק מהיומנים לא אומתו. בדוק את מצבם.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            status.Text = T("Event scan unavailable.", "Проверка событий недоступна.", "סריקת אירועים אינה זמינה.");
        }
        finally
        {
            scanning = false;
            refresh.Enabled = period.Enabled = close.Enabled = true;
            copy.Enabled = results.TextLength > 0;
        }
    }

    internal static bool SelfTest()
    {
        using var form = new WindowsEventLogForm();
        form.CreateControl();
        return form.period.Items.Count == 2 && form.period.SelectedIndex == 0 &&
            form.results.ReadOnly && form.results.TextLength == 0 && !form.copy.Enabled &&
            form.refresh.Enabled && form.results.Parent is not null &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 3);
    }
}
