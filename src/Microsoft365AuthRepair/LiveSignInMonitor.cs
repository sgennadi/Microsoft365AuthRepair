using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;
using System.Xml;
using System.Xml.Linq;

namespace Microsoft365AuthRepair;

// Bounded samples from the existing local Windows logs. No ETW subscription,
// browser interception, new logging channels, token inspection, or mutations.
internal sealed record LiveAuthEvent(DateTimeOffset Utc, int EventId, int Level,
    string Codes, Guid? ActivityId, Guid? ProviderCorrelationId);
internal sealed record LiveAuthChannel(string Name, string State, LiveAuthEvent[] Events,
    int Skipped, bool Capped);

internal static class LiveSignInProbe
{
    private static readonly string[] Channels =
    [
        "Microsoft-Windows-AAD/Operational",
        "Microsoft-Windows-AppXDeploymentServer/Operational",
        "Microsoft-Windows-AppModel-Runtime/Admin",
        "Microsoft-Windows-User Device Registration/Admin"
    ];
    internal static readonly TimeSpan Duration = TimeSpan.FromMinutes(2);
    private static readonly TimeSpan Freshness = TimeSpan.FromMinutes(4);
    internal const int MaxEvents = 20;
    private const int MaxOutput = 16000;
    private const int MaxXml = 65536;
    private static readonly string[] States =
        ["OK", "EMPTY", "DISABLED", "MISSING", "ACCESS_DENIED", "UNAVAILABLE", "TIMEOUT"];

    private static LiveAuthChannel Failure(string channel, string state = "UNAVAILABLE") =>
        new(channel, state, [], 0, false);

    internal static bool ValidWindow(DateTimeOffset start, DateTimeOffset end, DateTimeOffset now) =>
        start.Offset == TimeSpan.Zero && end.Offset == TimeSpan.Zero &&
        start != default && end >= start && end - start <= Duration &&
        end <= now && now - start <= Freshness;

    private static string Stamp(DateTimeOffset utc) => utc.ToString("O", CultureInfo.InvariantCulture);
    private static bool ParseStamp(string text, out DateTimeOffset value) =>
        DateTimeOffset.TryParseExact(text, "O", CultureInfo.InvariantCulture, DateTimeStyles.None, out value) &&
        value.Offset == TimeSpan.Zero;

    // Both timestamps are generated from typed UTC values, never supplied as
    // an arbitrary query. Match the token SID before the record limit.
    internal static string BuildQuery(string channel, string sid, DateTimeOffset start,
        DateTimeOffset end, DateTimeOffset now)
    {
        if (!Channels.Contains(channel, StringComparer.Ordinal) ||
            !ValidWindow(start, end, now) || sid.Length > 184 ||
            new SecurityIdentifier(sid).Value != sid)
            throw new ArgumentException("Invalid live event query.");
        string Time(DateTimeOffset value) =>
            value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ss.fffffffZ", CultureInfo.InvariantCulture);
        return "*[System[(Level=1 or Level=2 or Level=3) and " +
            "TimeCreated[@SystemTime >= '" + Time(start) + "' and @SystemTime <= '" + Time(end) +
            "'] and Security[@UserID='" + sid + "']]]";
    }

    internal static bool ContextAllowed(bool elevated, bool sameUser, string profileContext) =>
        sameUser && UserProfileHealth.LimitedUserContextAllowed(elevated, profileContext);

    private static void RequireContext(string expectedSid, int session)
    {
        Identity.RequireInteractiveUser();
        if (Identity.SessionId() != session ||
            !string.Equals(expectedSid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase) ||
            !UserProfileHealth.IsLimitedCurrentUser())
            throw new UnauthorizedAccessException("Current user required.");
    }

    private static Guid? NonEmpty(Guid? value) => value is { } id && id != Guid.Empty ? id : null;

    // Only an explicitly named structured EventData field. ActivityId is
    // NOT interchangeable with the Entra sign-in Correlation ID. Do not
    // guess from arbitrary GUIDs in messages or return raw event XML.
    internal static Guid? ReadProviderCorrelation(string? xml)
    {
        if (string.IsNullOrEmpty(xml) || xml.Length > MaxXml) return null;
        try
        {
            using var text = new StringReader(xml);
            using var reader = XmlReader.Create(text, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null,
                MaxCharactersInDocument = MaxXml
            });
            var doc = XDocument.Load(reader);
            XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            if (doc.Root?.Name != ns + "Event") return null;
            var candidates = doc.Root.Elements(ns + "EventData").Elements(ns + "Data")
                .Where(node => string.Equals((string?)node.Attribute("Name"), "CorrelationId",
                    StringComparison.OrdinalIgnoreCase)).Take(2).ToArray();
            if (candidates.Length != 1 || candidates[0].HasElements) return null;
            var value = candidates[0].Value.Trim();
            return (Guid.TryParseExact(value, "D", out var guid) ||
                    Guid.TryParseExact(value, "B", out guid)) ? NonEmpty(guid) : null;
        }
        catch (XmlException) { return null; }
    }

    private static LiveAuthChannel ReadNative(string channel, DateTimeOffset start, DateTimeOffset end)
    {
        try
        {
            string sid = Identity.CurrentSid();
            RequireContext(sid, Identity.SessionId());
            string xpath = BuildQuery(channel, sid, start, end, DateTimeOffset.UtcNow);
            using var config = new EventLogConfiguration(channel);
            if (!config.IsEnabled) return Failure(channel, "DISABLED");
            var query = new EventLogQuery(channel, PathType.LogName, xpath)
            { ReverseDirection = true, TolerateQueryErrors = false };
            using var reader = new EventLogReader(query) { BatchSize = MaxEvents };
            var rows = new List<LiveAuthEvent>();
            int scanned = 0, skipped = 0;
            while (scanned < MaxEvents)
            {
                using var record = reader.ReadEvent(TimeSpan.FromSeconds(3));
                if (record is null) break;
                scanned++;
                if (record.UserId?.Value != sid || record.TimeCreated is not DateTime time ||
                    record.Level is not byte level || level is < 1 or > 3 ||
                    record.Id is < 0 or > 65535)
                { skipped++; continue; }
                var utc = new DateTimeOffset(time).ToUniversalTime();
                if (utc < start || utc > end) { skipped++; continue; }

                string codes = "-";
                Guid? activity = null, correlation = null;
                try { codes = WindowsEventLogProbe.ExtractCodes(record.FormatDescription(),
                    preferWamCodes: channel == Channels[0]); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
                try { activity = NonEmpty(record.ActivityId); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
                // Optional Entra-related structured field only in AAD log.
                if (channel == Channels[0])
                {
                    try { correlation = ReadProviderCorrelation(record.ToXml()); }
                    catch (Exception ex) when (ex is not OutOfMemoryException) { }
                }
                rows.Add(new(utc, record.Id, level, codes, activity, correlation));
            }
            return scanned == 0 ? Failure(channel, "EMPTY") :
                new(channel, "OK", rows.ToArray(), skipped, scanned == MaxEvents);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Failure(channel, WindowsEventLogProbe.FailureState(ex)); }
    }

    private static string GuidText(Guid? value) => value?.ToString("D") ?? "-";

    private static bool TryGuid(string text, out Guid? value)
    {
        value = null;
        if (text == "-") return true;
        if (!Guid.TryParseExact(text, "D", out var parsed) || parsed == Guid.Empty ||
            parsed.ToString("D") != text) return false;
        value = parsed;
        return true;
    }

    private static bool ValidCodes(string text) =>
        text == "-" || (text.Length <= 48 &&
            WindowsEventLogProbe.ExtractCodes(text) == text);

    private static string Encode(LiveAuthChannel channel)
    {
        var sb = new StringBuilder();
        foreach (var row in channel.Events)
            sb.AppendLine(FormattableString.Invariant(
                $"LIVE|{row.Utc:O}|{row.EventId}|{row.Level}|{row.Codes}|{GuidText(row.ActivityId)}|{GuidText(row.ProviderCorrelationId)}"));
        sb.AppendLine(FormattableString.Invariant(
            $"STATUS|{channel.State}|{channel.Skipped}|{(channel.Capped ? 1 : 0)}"));
        return sb.ToString();
    }

    internal static int RunWorker(string channel, string startText, string endText)
    {
        if (!Channels.Contains(channel, StringComparer.Ordinal) ||
            !ParseStamp(startText, out var start) || !ParseStamp(endText, out var end) ||
            !ValidWindow(start, end, DateTimeOffset.UtcNow)) return 2;
        try
        {
            var sid = Identity.CurrentSid();
            int session = Identity.SessionId();
            RequireContext(sid, session);
            var result = ReadNative(channel, start, end);
            // Do not publish previously captured rows if the desktop changed
            // while the Windows event provider was reading or formatting.
            RequireContext(sid, session);
            using var writer = new StreamWriter(Console.OpenStandardOutput(),
                new UTF8Encoding(false), 1024, leaveOpen: true);
            writer.Write(Encode(result));
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    internal static LiveAuthChannel Parse(string channel, string output, DateTimeOffset start, DateTimeOffset end)
    {
        if (!Channels.Contains(channel, StringComparer.Ordinal) || output.Length > MaxOutput)
            return Failure(channel, "INVALID_OUTPUT");
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length is < 1 or > MaxEvents + 1) return Failure(channel, "INVALID_OUTPUT");
        var rows = new List<LiveAuthEvent>();
        string? state = null;
        int skipped = 0;
        bool capped = false;
        foreach (var line in lines)
        {
            if (line.Length > 240 || state is not null) return Failure(channel, "INVALID_OUTPUT");
            var p = line.Split('|');
            if (p.Length == 4 && p[0] == "STATUS")
            {
                if (!States.Contains(p[1], StringComparer.Ordinal) ||
                    !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out skipped) ||
                    skipped is < 0 or > MaxEvents || p[3] is not ("0" or "1"))
                    return Failure(channel, "INVALID_OUTPUT");
                state = p[1];
                capped = p[3] == "1";
                continue;
            }
            if (p.Length != 7 || p[0] != "LIVE" ||
                !ParseStamp(p[1], out var utc) || utc < start || utc > end ||
                !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out int id) ||
                id is < 0 or > 65535 ||
                !int.TryParse(p[3], NumberStyles.None, CultureInfo.InvariantCulture, out int level) ||
                level is < 1 or > 3 || !ValidCodes(p[4]) ||
                !TryGuid(p[5], out var activity) || !TryGuid(p[6], out var correlation) ||
                (channel != Channels[0] && correlation is not null))
                return Failure(channel, "INVALID_OUTPUT");
            rows.Add(new(utc, id, level, p[4], activity, correlation));
        }
        int total = rows.Count + skipped;
        if (state is null || total > MaxEvents ||
            (state == "OK" && (total == 0 || capped != (total == MaxEvents))) ||
            (state != "OK" && (total != 0 || capped)))
            return Failure(channel, "INVALID_OUTPUT");
        return new(channel, state, rows.ToArray(), skipped, capped);
    }

    private static LiveAuthChannel ReadChannel(string channel, DateTimeOffset start, DateTimeOffset end)
    {
        try
        {
            var response = ExternalCommand.Run(Application.ExecutablePath,
                ["--read-only-live-signin", channel, Stamp(start), Stamp(end)],
                WindowsEventLogProbe.TimeoutSeconds);
            return response.ExitCode == 0 ? Parse(channel, response.StdOut, start, end) : Failure(channel);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Failure(channel, WindowsEventLogProbe.FailureState(ex)); }
    }

    internal static async Task<LiveAuthChannel[]> CaptureAsync(string expectedSid, int session,
        DateTimeOffset start, DateTimeOffset end)
    {
        RequireContext(expectedSid, session);
        if (!ValidWindow(start, end, DateTimeOffset.UtcNow)) throw new InvalidOperationException("Invalid capture time.");
        var rows = await Task.WhenAll(Channels.Select(channel =>
            Task.Run(() => ReadChannel(channel, start, end)))).ConfigureAwait(false);
        RequireContext(expectedSid, session);
        return rows;
    }

    // The history snapshot is taken once, after the final bounded event read.
    // It is still the same interactive Windows user/session. No new queries
    // or history writes; subsequent timestamps are excluded by the timeline.
    internal static RecentRepairSnapshot CaptureTimelineHistory(DesktopUser target, int session)
    {
        RequireContext(target.Sid, session);
        var history = RecentRepairAdvice.Capture(target);
        RequireContext(target.Sid, session);
        return history;
    }

    internal static string Format(SignInApplication app, DateTimeOffset start, DateTimeOffset end,
        LiveAuthChannel[] channels)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Live sign-in monitor");
        sb.AppendLine("Application selected for reproduction: " + AppSignInAttribution.Label(app));
        sb.AppendLine("Window UTC: " + Stamp(start) + " — " + Stamp(end));
        sb.AppendLine("Current Windows user only. Events are not attributed to the selected application or a particular desktop session.");
        sb.AppendLine();
        sb.AppendLine(SignInRepetitionAnalyzer.Format(start, end, channels));
        foreach (var channel in channels)
        {
            sb.AppendLine();
            sb.AppendLine(channel.Name + " | " + channel.State +
                " | events=" + channel.Events.Length + " | skipped=" + channel.Skipped +
                " | cap=" + channel.Capped);
            foreach (var row in channel.Events.OrderByDescending(x => x.Utc))
            {
                sb.AppendLine($"  {row.Utc:HH:mm:ss.fff}Z | Event {row.EventId} | Level {row.Level} | {row.Codes}");
                if (row.ActivityId is { } activity)
                    sb.AppendLine("    Windows Activity ID: " + activity.ToString("D"));
                if (row.ProviderCorrelationId is { } correlation)
                    sb.AppendLine("    Provider CorrelationId: " + correlation.ToString("D"));
                foreach (var code in row.Codes.Split(',').Select(SignInIssueAdvisor.ExtractCode)
                    .Where(SignInIssueAdvisor.IsKnownCode).Distinct(StringComparer.Ordinal))
                    sb.AppendLine("    " + code + " — " + SignInIssueAdvisor.Explain(code).Title);
            }
        }
        if (channels.All(c => c.Events.Length == 0))
            sb.AppendLine("\nNo matching warnings/errors observed in the available sample. This is not a successful sign-in test.");
        sb.AppendLine("\nOnly a bounded sample. Disabled/unavailable/capped logs, SYSTEM/unattributed records and other users are not covered.");
        sb.Append("Windows Activity ID is local event metadata. Provider CorrelationId must be verified against the actual Entra sign-in record. Timing alone is not causality. No repair performed; no automatic persistence or upload.");
        return sb.ToString();
    }

    internal static bool SelfTest()
    {
        var start = new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero);
        var end = start.AddMinutes(1);
        var now = end.AddSeconds(1);
        var sid = "S-1-5-21-1-2-3-1001";
        var id = Guid.Parse("10000000-0000-4000-8000-000000000001");
        var other = Guid.Parse("10000000-0000-4000-8000-000000000002");
        string Xml(string data) => "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><EventData>" +
            data + "</EventData></Event>";
        string named = "<Data Name='CorrelationId'>" + id.ToString("D") + "</Data>";
        var item = new LiveAuthEvent(start.AddSeconds(10), 1098, 2, "AADSTS70008,0XCAA20003", other, id);
        var snapshot = new LiveAuthChannel(Channels[0], "OK", [item], 0, false);
        string encoded = Encode(snapshot);
        var round = Parse(Channels[0], encoded, start, end);
        string report = Format(SignInApplication.Teams, start, end, [round]);
        bool badSid = false;
        try { _ = BuildQuery(Channels[0], sid + "' or 1=1", start, end, now); }
        catch (ArgumentException) { badSid = true; }
        return badSid && ValidWindow(start, end, now) &&
            ValidWindow(start, start.AddMinutes(2), start.AddMinutes(2)) &&
            !ValidWindow(start, start.AddMinutes(2).AddTicks(1), start.AddMinutes(3)) &&
            !ValidWindow(start, end, start) && !ValidWindow(end, start, now) &&
            !ValidWindow(start, end, start.AddMinutes(5)) &&
            ContextAllowed(false, true, "CURRENT_USER") &&
            !ContextAllowed(true, true, "CURRENT_USER") &&
            !ContextAllowed(false, false, "CURRENT_USER") &&
            !ContextAllowed(false, true, "WRONG_USER") &&
            !ContextAllowed(false, true, "UNVERIFIED") &&
            BuildQuery(Channels[0], sid, start, end, now).Contains("Security[@UserID='" + sid + "']", StringComparison.Ordinal) &&
            BuildQuery(Channels[0], sid, start, end, now).Contains("2026-12-03T12:00:00.0000000Z", StringComparison.Ordinal) &&
            ReadProviderCorrelation(Xml(named)) == id &&
            ReadProviderCorrelation(Xml(named + named)) is null &&
            ReadProviderCorrelation(Xml("<Data Name='Token'>" + id.ToString("D") + "</Data>")) is null &&
            ReadProviderCorrelation(Xml("<Data Name='CorrelationId'>person@example.invalid</Data>")) is null &&
            ReadProviderCorrelation(Xml("<Data Name='CorrelationId'><Other>" + id.ToString("D") + "</Other></Data>")) is null &&
            ReadProviderCorrelation("<!DOCTYPE Event [<!ENTITY x SYSTEM 'file:///private.txt'>]>" + Xml(named)) is null &&
            ReadProviderCorrelation(new string('x', MaxXml + 1)) is null &&
            round.State == "OK" && round.Events.SequenceEqual(snapshot.Events) &&
            Parse(Channels[1], encoded, start, end).State == "INVALID_OUTPUT" &&
            Parse(Channels[0], encoded, start.AddSeconds(11), end).State == "INVALID_OUTPUT" &&
            Parse(Channels[0], encoded.Replace("AADSTS70008,0XCAA20003", "person@example.invalid"), start, end).State == "INVALID_OUTPUT" &&
            Parse(Channels[0], encoded.Replace(id.ToString("D"), "person@example.invalid"), start, end).State == "INVALID_OUTPUT" &&
            Parse(Channels[0], encoded.Replace("STATUS|OK|0|0", "STATUS|OK|0|1"), start, end).State == "INVALID_OUTPUT" &&
            Parse(Channels[0], "STATUS|EMPTY|0|0", start, end).State == "EMPTY" &&
            Parse(Channels[0], "STATUS|TIMEOUT|0|0", start, end).State == "TIMEOUT" &&
            Parse(Channels[0], "STATUS|OK|0|0", start, end).State == "INVALID_OUTPUT" &&
            Parse(Channels[0], new string('x', MaxOutput + 1), start, end).State == "INVALID_OUTPUT" &&
            RunWorker("Application", Stamp(start), Stamp(end)) == 2 &&
            RunWorker(Channels[0], "raw", "raw") == 2 &&
            report.Contains("Windows Activity ID: " + other.ToString("D"), StringComparison.Ordinal) &&
            report.Contains("Provider CorrelationId: " + id.ToString("D"), StringComparison.Ordinal) &&
            report.Contains("not attributed", StringComparison.Ordinal) &&
            !report.Contains(sid, StringComparison.Ordinal);
    }
}

internal sealed class LiveSignInMonitorForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly DesktopUser target;
    private readonly bool allowed;
    private readonly int session;
    private readonly SignInApplication[] choices = Enum.GetValues<SignInApplication>()
        .Where(app => app == SignInApplication.Unspecified || AppSignInAttribution.IsSpecific(app)).ToArray();
    private readonly ComboBox apps = new() { Dock = DockStyle.Top, DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new()
    { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, BackColor = SystemColors.Window };
    private readonly Button start = UiTheme.CreateActionButton(
        T("Start monitoring", "Начать наблюдение", "התחל ניטור"), primary: true);
    private readonly Button stop = UiTheme.CreateActionButton(
        T("Stop monitoring", "Остановить наблюдение", "עצור ניטור"));
    private readonly Button copy = AppToolsLayout.CopyButton();
    private readonly Button close = AppToolsLayout.CloseButton();
    private bool running;
    private DateTimeOffset? stopUtc;
    private DateTimeOffset startedUtc;
    private CancellationTokenSource? delayCancel;

    internal LiveSignInMonitorForm(DesktopUser target, bool elevated)
    {
        this.target = target;
        session = Identity.SessionId();
        allowed = !elevated && target.SameAsProcess && session != 0 &&
            UserProfileHealth.IsLimitedCurrentUser();
        AppToolsLayout.Configure(this, "Live Sign-in Monitor");
        description.Text = allowed
            ? T("Select the affected app, start monitoring, then reproduce the sign-in problem. Reads current-user warnings and errors for up to two minutes; no raw logs, account names, passwords or tokens are exported. Events are not proven to belong to the selected app.",
                "Выберите приложение, начните наблюдение и повторите ошибку входа. Читаются предупреждения и ошибки текущего пользователя за период до двух минут; исходные журналы, аккаунты, пароли и токены не экспортируются. Принадлежность события приложению не доказана.",
                "בחר יישום, התחל ניטור ושחזר את בעיית הכניסה. נקראות שגיאות ואזהרות של המשתמש הנוכחי במשך עד שתי דקות. יומנים גולמיים, חשבונות, סיסמאות ואסימונים אינם מיוצאים. שיוך ליישום אינו מוכח.")
            : T("Run without elevation as the affected Windows user.", "Запустите без повышения прав от проблемного пользователя.", "הפעל ללא הרשאות מנהל כמשתמש המושפע.");
        apps.AccessibleName = T("Application to reproduce", "Приложение для проверки", "יישום לשחזור");
        apps.Items.AddRange(choices.Select(AppSignInAttribution.Label).Cast<object>().ToArray());
        apps.SelectedIndex = 0;
        var input = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 1, RowCount = 2 };
        input.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        input.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        input.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        input.Controls.Add(UiTheme.Caption(apps.AccessibleName!), 0, 0);
        input.Controls.Add(apps, 0, 1);
        AppToolsLayout.Mount(this, "Live Sign-in Monitor", description, output, status,
            AppToolsLayout.Actions(stop), start, copy, close, progress: input);
        UiIcons.Assign(stop, UiGlyph.Working);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        status.Text = IdleText();
        apps.SelectedIndexChanged += (_, _) =>
        {
            if (!running) { output.Clear(); status.Text = IdleText(); UpdateButtons(); }
        };
        start.Click += async (_, _) => await MonitorAsync();
        stop.Click += (_, _) => RequestStop();
        copy.Click += (_, _) =>
        {
            if (!copy.Enabled) return;
            try { Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) =>
        {
            if (!running) return;
            e.Cancel = true;
            RequestStop();
        };
        UpdateButtons();
    }

    private static string IdleText() => T("Not monitoring. No event query has started for this selection.",
        "Наблюдение не запущено. Для этого выбора запросы не выполнялись.", "הניטור לא החל עבור הבחירה הזאת.");

    private void UpdateButtons()
    {
        start.Enabled = allowed && !running && apps.SelectedIndex > 0 && apps.SelectedIndex < choices.Length;
        stop.Enabled = allowed && running && stopUtc is null;
        apps.Enabled = allowed && !running;
        copy.Enabled = allowed && !running && output.TextLength > 0;
        close.Enabled = !running;
    }

    private void RequestStop()
    {
        if (!running || stopUtc is not null) return;
        stopUtc = DateTimeOffset.UtcNow;
        delayCancel?.Cancel();
        status.Text = T("Stopping; finishing bounded event read.", "Остановка; завершается чтение событий.", "עוצר; מסיים קריאת אירועים.");
        UpdateButtons();
    }

    private async Task MonitorAsync()
    {
        if (running || !start.Enabled) return;
        if (!target.SameAsProcess || Identity.SessionId() != session ||
            !UserProfileHealth.IsLimitedCurrentUser())
        {
            output.Clear();
            status.Text = T("Current-user context changed or is unverified. Reopen this tool.",
                "Контекст пользователя изменился или не подтверждён. Откройте инструмент заново.",
                "הקשר המשתמש השתנה או אינו מאומת. פתח את הכלי מחדש.");
            start.Enabled = copy.Enabled = false;
            return;
        }
        var app = choices[apps.SelectedIndex];
        if (!AppSignInAttribution.IsSpecific(app)) return;
        running = true;
        stopUtc = null;
        startedUtc = DateTimeOffset.UtcNow;
        var clock = Stopwatch.StartNew();
        using var cancel = new CancellationTokenSource();
        delayCancel = cancel;
        output.Clear();
        status.Text = T("Monitoring. Reproduce the sign-in problem now.", "Наблюдение запущено. Повторите ошибку входа.", "הניטור החל. שחזר את בעיית הכניסה כעת.");
        UpdateButtons();
        try
        {
            // A single in-flight group. Each update replaces the same bounded
            // time-window sample, rather than appending duplicate events.
            while (true)
            {
                var now = DateTimeOffset.UtcNow;
                // A substantial wall-clock adjustment invalidates the time
                // correlation. Never silently include another time window.
                if (Math.Abs((now - startedUtc - clock.Elapsed).TotalSeconds) > 5)
                    throw new InvalidOperationException("Clock changed during capture.");
                var deadline = startedUtc + LiveSignInProbe.Duration;
                var cutoff = stopUtc ?? now;
                if (cutoff > deadline) cutoff = deadline;
                if (cutoff < startedUtc) throw new InvalidOperationException("Invalid capture time.");
                bool final = stopUtc is not null || clock.Elapsed >= LiveSignInProbe.Duration || cutoff >= deadline;
                if (final && stopUtc is null)
                {
                    stopUtc = cutoff;
                    UpdateButtons();
                }
                var rows = await Task.Run(() => LiveSignInProbe.CaptureAsync(target.Sid, session, startedUtc, cutoff));
                if (final)
                {
                    var history = await Task.Run(() => LiveSignInProbe.CaptureTimelineHistory(target, session));
                    var captured = DateTimeOffset.UtcNow;
                    if (!LiveSignInProbe.ValidWindow(startedUtc, cutoff, captured) ||
                        Math.Abs((captured - startedUtc - clock.Elapsed).TotalSeconds) > 5)
                        throw new InvalidOperationException("Clock changed during final capture.");
                    output.Text = AuthenticationTimeline.Format(startedUtc, cutoff, captured, rows, history) +
                        Environment.NewLine + Environment.NewLine + LiveSignInProbe.Format(app, startedUtc, cutoff, rows);
                    status.Text = T("Monitoring ended. Review channel coverage and test actual sign-in separately.",
                        "Наблюдение завершено. Проверьте полноту журналов и фактический вход отдельно.",
                        "הניטור הסתיים. בדוק כיסוי יומנים וכניסה בפועל בנפרד.");
                    break;
                }
                output.Text = LiveSignInProbe.Format(app, startedUtc, cutoff, rows);
                if (stopUtc is not null || clock.Elapsed >= LiveSignInProbe.Duration) continue;
                var remaining = LiveSignInProbe.Duration - clock.Elapsed;
                if (remaining <= TimeSpan.Zero) continue;
                var wait = remaining < TimeSpan.FromSeconds(8) ? remaining : TimeSpan.FromSeconds(8);
                status.Text = T("Monitoring; next bounded refresh.", "Наблюдение; следующее обновление журнала.", "מנטר; רענון יומן נוסף.");
                try { await Task.Delay(wait, cancel.Token); }
                catch (OperationCanceledException) when (stopUtc is not null) { }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Discard partial old results if the context or window could not
            // be checked. Do not leak exception messages or raw event data.
            output.Clear();
            status.Text = T("Capture unavailable or time/user context changed. Start a new check.",
                "Наблюдение недоступно или изменился контекст времени/пользователя. Начните заново.",
                "הניטור אינו זמין או שהשתנו הזמן/המשתמש. התחל מחדש.");
        }
        finally
        {
            delayCancel = null;
            running = false;
            stopUtc = null;
            UpdateButtons();
        }
    }

    internal static bool SelfTest()
    {
        using var form = new LiveSignInMonitorForm(new DesktopUser("UI self-test", "", false), true);
        form.CreateControl();
        form.apps.SelectedIndex = 1;
        return AppToolsLayout.Verify(form, form.start, form.copy, form.close, form.output) &&
            !form.start.Enabled && !form.stop.Enabled && !form.apps.Enabled &&
            !form.copy.Enabled && form.close.Enabled && !form.running &&
            form.output.TextLength == 0 && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 4);
    }
}
