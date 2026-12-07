using System.Globalization;

namespace Microsoft365AuthRepair;

// Presentation only. The Windows-user log filter is not a session or app
// filter. History is mutable, bounded per-profile evidence, not an audit log.
internal static class AuthenticationTimeline
{
    internal const int MaxRows = 120;
    private const int HistoryLimit = 100;
    private static readonly (string Channel, string Label)[] Sources =
    [
        ("Microsoft-Windows-AAD/Operational", "AAD"),
        ("Microsoft-Windows-AppXDeploymentServer/Operational", "AppX Deployment"),
        ("Microsoft-Windows-AppModel-Runtime/Admin", "AppModel Runtime"),
        ("Microsoft-Windows-User Device Registration/Admin", "Device Registration")
    ];
    internal sealed record Item(DateTimeOffset Utc, string Source, string Detail);
    internal sealed record Sample(bool Valid, Item[] Items, string[] LimitedSources, int Omitted);
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    private static bool Canonical(LiveAuthChannel c, DateTimeOffset start, DateTimeOffset end)
    {
        if (c.State is not ("OK" or "EMPTY") || c.Events is null ||
            c.Events.Length > LiveSignInProbe.MaxEvents || c.Skipped is < 0 or > LiveSignInProbe.MaxEvents)
            return false;
        int count = c.Events.Length + c.Skipped;
        return count <= LiveSignInProbe.MaxEvents &&
            (c.State == "EMPTY" ? count == 0 && !c.Capped :
                count > 0 && c.Capped == (count == LiveSignInProbe.MaxEvents)) &&
            c.Events.All(x => x.Utc.Offset == TimeSpan.Zero && x.Utc >= start && x.Utc <= end &&
                x.EventId is >= 0 and <= 65535 && x.Level is >= 1 and <= 3 &&
                x.Codes is { Length: <= 48 } && WindowsEventLogProbe.ExtractCodes(x.Codes) == x.Codes);
    }

    private static bool Times(DateTimeOffset captured, DateTimeOffset started,
        params DateTimeOffset?[] rest) =>
        started != default && started.Offset == TimeSpan.Zero && started <= captured &&
        rest.All(t => t is null || (t.Value.Offset == TimeSpan.Zero && t.Value >= started && t.Value <= captured));

    internal static Sample Build(DateTimeOffset start, DateTimeOffset end, DateTimeOffset captured,
        LiveAuthChannel[] channels, RecentRepairSnapshot? history)
    {
        if (!LiveSignInProbe.ValidWindow(start, end, captured) || captured.Offset != TimeSpan.Zero || channels.Length > Sources.Length)
            return new(false, [], [], 0);

        var rows = new List<Item>();
        var limited = new List<string>();
        void Add(DateTimeOffset? utc, string source, string detail)
        {
            if (utc is { } time && time >= start && time <= end)
                rows.Add(new(time, source, detail));
        }

        foreach (var (channel, label) in Sources)
        {
            var matches = channels.Where(c => c.Name == channel).ToArray();
            if (matches.Length != 1 || !Canonical(matches[0], start, end))
            { limited.Add(label); continue; }
            var sample = matches[0];
            if (sample.Capped || sample.Skipped != 0) limited.Add(label);
            foreach (var row in sample.Events)
                Add(row.Utc, label, FormattableString.Invariant($"Event {row.EventId} | Level {row.Level} | {row.Codes}"));
        }

        string startedLabel = T("recorded start", "зафиксированное начало", "התחלה מתועדת");
        string finishedLabel = T("recorded local outcome", "локальный результат операции", "תוצאה מקומית מתועדת");
        string failedLabel = T("first failure reported", "первое сообщение о сбое", "דיווח ראשון על כשל");
        string reportLabel = T("user-reported result", "результат со слов пользователя", "תוצאה לפי דיווח המשתמש");

        void Operation(string source, string label, DateTimeOffset started, DateTimeOffset? finished,
            string outcome, DateTimeOffset? firstFailure, DateTimeOffset? reported, string result)
        {
            Add(started, source, label + " | " + startedLabel);
            Add(finished, source, label + " | " + finishedLabel + ": " + outcome);
            // If the first failure and latest failure are the same report,
            // show one row. A later report outside the window cannot replace
            // an earlier observed failure or imply a recovery in the window.
            if (firstFailure is not null && firstFailure != reported)
                Add(firstFailure, source, label + " | " + failedLabel);
            Add(reported, source, label + " | " + reportLabel + ": " + result);
        }

        if (history?.Wam is not { State: "OK", Skipped: 0 } wam || wam.Entries.Length > HistoryLimit)
            limited.Add("WAM history");
        else
        {
            if (wam.Entries.Length == HistoryLimit) limited.Add("WAM history");
            foreach (var row in wam.Entries)
            {
                if (!LocalRepairHistory.Valid(row) || !Times(captured, row.StartedUtc, row.FinishedUtc,
                    row.ReportedUtc, row.FirstFailureReportedUtc, row.After?.CapturedUtc))
                { limited.Add("WAM history"); continue; }
                string label = LocalRepairHistory.ActionLabel(row.Kind) + " / " +
                    AppSignInAttribution.Label(row.TargetApplication);
                // Never use a later app report to retroactively scope a
                // legacy/unscoped command. The report has its own app label.
                Operation("WAM history", label, row.StartedUtc, row.FinishedUtc,
                    row.Result.ToString(), null, null, "");
                if (row.FirstFailureReportedUtc is { } failure && failure != row.ReportedUtc)
                    Add(failure, "WAM history", AppSignInAttribution.Label(row.ReportedApplication) + " | " + failedLabel);
                if (row.ReportedUtc is { } report)
                    Add(report, "WAM history", AppSignInAttribution.Label(row.ReportedApplication) + " | " + reportLabel + ": " + row.AppSignIn);
            }
        }
        if (history?.Apps is not { State: "OK", Skipped: 0 } apps || apps.Entries.Length > HistoryLimit)
            limited.Add("App history");
        else
        {
            if (apps.Entries.Length == HistoryLimit) limited.Add("App history");
            foreach (var row in apps.Entries)
            {
                if (!row.Valid() || !Times(captured, row.StartedUtc, row.FinishedUtc, row.ReportedUtc,
                    row.FirstFailureReportedUtc, row.ObservedUtc))
                { limited.Add("App history"); continue; }
                Operation("App history", row.Label, row.StartedUtc, row.FinishedUtc,
                    row.IsRuntime && row.RuntimeResult is { } runtime ? runtime : row.Outcome.ToString(),
                    row.FirstFailureReportedUtc, row.ReportedUtc, row.AppSignIn.ToString());
            }
        }
        if (history?.OneDrive is { State: "PRESENT", Entry: { } one } &&
            OneDriveRecoveryHistory.Valid(one) && Times(captured, one.StartedUtc, one.FinishedUtc, one.ReportedUtc))
            Operation("OneDrive history", "OneDrive / " + one.Action, one.StartedUtc,
                one.FinishedUtc, one.CommandOutcome, null, one.ReportedUtc, one.Report.ToString());
        else if (history?.OneDrive is not { State: "NONE", Entry: null })
            limited.Add("OneDrive history");

        // Ties have a deterministic display order, NOT a causal order.
        var sorted = rows.OrderBy(x => x.Utc).ThenBy(x => x.Source, StringComparer.Ordinal)
            .ThenBy(x => x.Detail, StringComparer.Ordinal).ToArray();
        int omitted = Math.Max(0, sorted.Length - MaxRows);
        return new(true, sorted.Skip(omitted).ToArray(), limited.Distinct(StringComparer.Ordinal).ToArray(), omitted);
    }

    internal static string Format(DateTimeOffset start, DateTimeOffset end, DateTimeOffset captured,
        LiveAuthChannel[] channels, RecentRepairSnapshot? history)
    {
        var sample = Build(start, end, captured, channels, history);
        var lines = new List<string> { T("Authentication timeline", "Хронология авторизации", "ציר זמן אימות") };
        if (!sample.Valid)
        {
            lines.Add(T("Timeline window is unverified.", "Интервал хронологии не подтверждён.", "חלון הזמן לא אומת."));
            return string.Join(Environment.NewLine, lines);
        }
        lines.Add(T("UTC, oldest first. Selected capture window only.", "UTC, от ранних к поздним. Только интервал наблюдения.", "UTC, מהמוקדם למאוחר. חלון הניטור בלבד."));
        lines.Add(sample.LimitedSources.Length == 0
            ? T("Bounded sources readable; not exhaustive.", "Ограниченные источники доступны; данные не исчерпывающие.", "מקורות מוגבלים נגישים; המידע אינו ממצה.")
            : T("Partial or unavailable sources: ", "Неполные или недоступные источники: ", "מקורות חלקיים או לא זמינים: ") + string.Join(", ", sample.LimitedSources));
        if (sample.Omitted > 0)
            lines.Add(T("Older rows omitted by display limit: ", "Более ранние строки скрыты лимитом: ", "שורות מוקדמות הושמטו עקב מגבלת תצוגה: ") +
                sample.Omitted.ToString(CultureInfo.InvariantCulture));
        if (sample.Items.Length == 0)
            lines.Add(T("No matching records in this bounded window.", "Нет подходящих записей в этом ограниченном интервале.", "אין רשומות מתאימות בחלון מוגבל זה."));
        foreach (var row in sample.Items)
            lines.Add(row.Utc.ToString("yyyy-MM-dd HH:mm:ss.fff 'Z'", CultureInfo.InvariantCulture) +
                " | " + row.Source + " | " + row.Detail);
        lines.Add(T(
            "Current Windows profile only. Histories may be replaced or pruned; only the latest OneDrive record is available. Event app/session/account attribution, exact recovery time and causal order are not verified. A local outcome or user report is not independently verified cloud sign-in or sync.",
            "Только текущий профиль Windows. История может заменяться или сокращаться; доступна лишь последняя запись OneDrive. Приложение, сеанс и аккаунт для событий, точное время восстановления и причинная связь не подтверждены. Локальный результат или сообщение пользователя не доказывают вход в облако или синхронизацию.",
            "פרופיל Windows הנוכחי בלבד. היסטוריות עשויות להתחלף או להצטמצם; רק רשומת OneDrive האחרונה זמינה. שיוך אירועים ליישום, להפעלה או לחשבון, זמן ההתאוששות המדויק והקשר הסיבתי לא אומתו. תוצאה מקומית או דיווח משתמש אינם אימות עצמאי של כניסה לענן או סנכרון."));
        return string.Join(Environment.NewLine, lines);
    }

    internal static bool SelfTest()
    {
        var start = new DateTimeOffset(2026, 12, 7, 19, 0, 0, TimeSpan.Zero);
        var end = start.AddMinutes(2);
        var captured = end.AddSeconds(15);
        var id = Guid.Parse("10000000-0000-4000-8000-000000000001");
        var channel = new LiveAuthChannel(Sources[0].Channel, "OK",
            [new(start.AddSeconds(20), 1098, 2, "AADSTS70008", id, id)], 0, false);
        var channels = Sources.Select((s, i) => i == 0 ? channel :
            new LiveAuthChannel(s.Channel, "EMPTY", [], 0, false)).ToArray();
        var operation = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"),
            null, start.AddMinutes(-2)) with { TargetApplication = SignInApplication.NewOutlook };
        var wam = operation.Finish(true, start.AddSeconds(-5))
            .TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Fails, start.AddSeconds(20))!
            .TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, end.AddSeconds(5))!;
        var runtime = AppOperationEntry.Start(AppOperationKind.WebView2Initialize,
            AppOperationEvidence.FromWebView2(null, "CLEAR"), start.AddSeconds(5))
            .FinishRuntime("Initialized", start.AddSeconds(10));
        var one = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, start.AddSeconds(-20), WamTokenSample.Unknown)
            .Complete("RESET_CLIENT_RUNNING", start.AddSeconds(30))
            .WithReport(OneDriveReportedResult.DelayedRecovery, start.AddSeconds(40));
        var history = new RecentRepairSnapshot(new([wam], "OK", 0), new([runtime], "OK", 0), new("PRESENT", one));
        Sample Run(LiveAuthChannel[]? c = null, RecentRepairSnapshot? h = null) =>
            Build(start, end, captured, c ?? channels, h ?? history);
        var sample = Run();
        if (!sample.Valid || sample.Items.Length != 6 || sample.LimitedSources.Length != 0 ||
            !sample.Items.Select(x => x.Utc).SequenceEqual(sample.Items.Select(x => x.Utc).OrderBy(x => x)) ||
            sample.Items.Any(x => x.Utc < start || x.Utc > end || x.Detail.Contains(id.ToString("D"))) ||
            sample.Items.Count(x => x.Utc == start.AddSeconds(20)) != 2 ||
            sample.Items.Any(x => x.Source == "WAM history" && x.Detail.EndsWith("Works")) ||
            Run([channel, channel]).LimitedSources.Length != 4 ||
            Run(channels.Select(c => c.Name == channel.Name ? c with { Events = [channel.Events[0] with { Codes = "person@example.invalid" }] } : c).ToArray()).Items.Any(x => x.Source == "AAD") ||
            Run(h: history with { Wam = history.Wam with { Skipped = 1 } }).Items.Any(x => x.Source == "WAM history") ||
            Run(h: history with { Wam = history.Wam with { Entries = [wam with { ReportedUtc = captured.AddSeconds(1) }] } }).Items.Any(x => x.Source == "WAM history") ||
            Build(start, end.AddTicks(1), captured, channels, history).Valid)
            return false;
        var many = Enumerable.Range(0, 100).Select(i =>
            AppOperationEntry.Start(AppOperationKind.WebView2Initialize, AppOperationEvidence.FromWebView2(null, "CLEAR"), start.AddMilliseconds(i))
                .FinishRuntime("Initialized", start.AddSeconds(10).AddMilliseconds(i))).ToArray();
        var capped = Run(h: history with { Apps = new(many, "OK", 0) });
        if (capped.Items.Length != MaxRows || capped.Omitted != 84 || !capped.LimitedSources.Contains("App history"))
            return false;
        var old = UiStrings.Language;
        try
        {
            foreach (string lang in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = lang;
                string text = Format(start, end, captured, channels, history);
                if (!text.Contains("AADSTS70008") || !text.Contains("DelayedRecovery") || text.Contains(id.ToString("D")))
                    return false;
            }
        }
        finally { UiStrings.Language = old; }
        return true;
    }
}
