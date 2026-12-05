namespace Microsoft365AuthRepair;

// Repeated local observations are NOT an authentication-loop detector.
// There is no causal attribution to Outlook, account, activity or attempt.
internal enum RepetitionCoverage { Unverified, Partial, Bounded }
internal sealed record RepeatedSignInCode(string Code, int DistinctTimes, TimeSpan Span);
internal sealed record RepetitionResult(RepetitionCoverage Coverage, RepeatedSignInCode[] Codes);

internal static class SignInRepetitionAnalyzer
{
    private const string Aad = "Microsoft-Windows-AAD/Operational";
    private const int MinimumTimes = 3;
    private static readonly TimeSpan MinimumSpan = TimeSpan.FromSeconds(10);
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    private static RepetitionResult Unknown() => new(RepetitionCoverage.Unverified, []);

    // Accept only the canonical output of the existing fixed-channel parser.
    // The selected application's name, raw text and GUIDs are never needed.
    internal static RepetitionResult Analyze(DateTimeOffset start, DateTimeOffset end, LiveAuthChannel[] channels)
    {
        if (start == default || start.Offset != TimeSpan.Zero || end.Offset != TimeSpan.Zero ||
            end < start || end - start > LiveSignInProbe.Duration || channels.Length > 4)
            return Unknown();
        var aad = channels.Where(c => c.Name == Aad).Take(2).ToArray();
        if (aad.Length != 1) return Unknown();
        var channel = aad[0];
        if (channel.State is not ("OK" or "EMPTY") || channel.Events is null ||
            channel.Events.Length > LiveSignInProbe.MaxEvents || channel.Skipped is < 0 or > LiveSignInProbe.MaxEvents)
            return Unknown();
        int total = channel.Events.Length + channel.Skipped;
        if (total > LiveSignInProbe.MaxEvents ||
            (channel.State == "OK" && (total == 0 || channel.Capped != (total == LiveSignInProbe.MaxEvents))) ||
            (channel.State == "EMPTY" && (total != 0 || channel.Capped))) return Unknown();

        var observations = new Dictionary<string, HashSet<DateTimeOffset>>(StringComparer.Ordinal);
        foreach (var row in channel.Events)
        {
            if (row.Utc.Offset != TimeSpan.Zero || row.Utc < start || row.Utc > end ||
                row.EventId is < 0 or > 65535 || row.Level is < 1 or > 3 ||
                row.Codes is null || row.Codes.Length > 48 ||
                WindowsEventLogProbe.ExtractCodes(row.Codes) != row.Codes) return Unknown();

            // Unknown independent codes must not be silently dropped when
            // resolving a primary code. Only the two already documented
            // primary/wrapper combinations may be collapsed.
            string code = PrimaryCode(row.Codes);
            if (code.Length == 0) continue;
            if (!observations.TryGetValue(code, out var times))
                observations.Add(code, times = []);
            times.Add(row.Utc);
        }
        var repeated = observations.Where(pair => pair.Value.Count >= MinimumTimes &&
                pair.Value.Max() - pair.Value.Min() >= MinimumSpan)
            .Select(pair => new RepeatedSignInCode(pair.Key, pair.Value.Count, pair.Value.Max() - pair.Value.Min()))
            .OrderByDescending(x => x.DistinctTimes).ThenBy(x => x.Code, StringComparer.Ordinal).ToArray();
        return new(channel.Capped || channel.Skipped != 0 ? RepetitionCoverage.Partial : RepetitionCoverage.Bounded, repeated);
    }

    // Shared with the bounded WAM event summary. Callers must first validate
    // the canonical fixed-code protocol; this never attributes an app.
    internal static string PrimaryCode(string codes)
    {
        if (codes == "-") return "";
        var parts = codes.Split(',');
        var normalized = parts.Select(SignInIssueAdvisor.ExtractCode).ToArray();
        if (normalized.Any(x => x.Length == 0 || !SignInIssueAdvisor.IsKnownCode(x))) return "";
        string primary = SignInIssueAdvisor.ExtractCode(codes);
        // CAA5011E is a wrapper, not an independently interpreted cause.
        return primary != "CAA5011E" && SignInIssueAdvisor.IsKnownCode(primary) ? primary : "";
    }

    internal static string Format(DateTimeOffset start, DateTimeOffset end, LiveAuthChannel[] channels)
    {
        var result = Analyze(start, end, channels);
        var lines = new List<string>
        {
            T("Repeated sign-in error observations", "Повторяющиеся ошибки входа", "תצפיות שגיאות כניסה חוזרות")
        };
        if (result.Coverage == RepetitionCoverage.Unverified)
            lines.Add(T("AAD sample unavailable or invalid. Repetition not verified.",
                "Выборка AAD недоступна или некорректна. Повторение не подтверждено.",
                "דגימת AAD אינה זמינה או אינה תקינה. חזרתיות לא אומתה."));
        else
        {
            lines.Add(result.Coverage == RepetitionCoverage.Partial
                ? T("Partial AAD sample (record limit or skipped events).", "Неполная выборка AAD (лимит записей или пропуски).", "דגימת AAD חלקית (מגבלת רשומות או דילוגים).")
                : T("Bounded AAD warning/error sample.", "Ограниченная выборка предупреждений и ошибок AAD.", "דגימת אזהרות ושגיאות AAD מוגבלת."));
            if (result.Codes.Length == 0)
                lines.Add(T("No repeated recognized primary code met the sample threshold.",
                    "Нет повторяющегося известного основного кода, достигшего порога выборки.",
                    "לא נמצא קוד ראשי מוכר וחוזר שעבר את סף הדגימה."));
            foreach (var finding in result.Codes)
            {
                var issue = SignInIssueAdvisor.Explain(finding.Code);
                lines.Add(finding.Code + " — " + issue.Title + " | " +
                    T("Distinct event times: ", "Различных отметок событий: ", "זמני אירועים שונים: ") + finding.DistinctTimes +
                    " | " + T("Span: ", "Интервал: ", "טווח: ") +
                    finding.Span.ToString("c", System.Globalization.CultureInfo.InvariantCulture));
                lines.Add(issue.NextStep);
            }
        }
        lines.Add(T("Three or more distinct timestamps spanning at least ten seconds are a review hint only. Not a count of sign-in attempts, a proven loop, app attribution, or evidence of successful sign-in. Do not reset WAM from repetition alone.",
            "Три и более разных отметки времени с интервалом не менее десяти секунд — только повод для проверки. Это не число попыток входа, не доказанный цикл, не привязка к приложению и не подтверждение входа. Не сбрасывайте WAM только из-за повторения.",
            "שלושה זמני אירוע שונים או יותר בטווח של עשר שניות לפחות הם רמז לבדיקה בלבד. אין בכך ספירת ניסיונות כניסה, לולאה מוכחת, שיוך ליישום או אימות כניסה. אין לאפס WAM לפי חזרתיות בלבד."));
        return string.Join(Environment.NewLine, lines);
    }

    internal static bool SelfTest()
    {
        var start = new DateTimeOffset(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        var end = start.AddMinutes(2);
        var id = Guid.Parse("10000000-0000-4000-8000-000000000001");
        LiveAuthEvent E(int sec, string code = "AADSTS530035", int eventId = 1098) =>
            new(start.AddSeconds(sec), eventId, 2, code, id, id);
        LiveAuthChannel C(params LiveAuthEvent[] events) => new(Aad, "OK", events, 0, false);
        RepetitionResult A(params LiveAuthChannel[] channels) => Analyze(start, end, channels);
        var repeated = C(E(1), E(5), E(11));
        var pattern = A(repeated);
        var duplicateTimes = C(E(1), E(1, eventId: 100), E(11), E(11, eventId: 101));
        var primaryWrapper = C(E(1, "0XCAA100D8,0XCAA5011E"), E(10, "0XCAA100D8"), E(20, "0XCAA5011E,0XCAA100D8"));
        var outer = C(E(1, "AADSTS70008,0XCAA20003"), E(10, "AADSTS70008"), E(20, "0XCAA20003,AADSTS70008"));
        var invalid = C(E(1, "person@example.invalid"));
        var capped = C(Enumerable.Range(1, 20).Select(i => E(i)).ToArray()) with { Capped = true };
        if (pattern.Coverage != RepetitionCoverage.Bounded || pattern.Codes.Length != 1 ||
            pattern.Codes[0] != new RepeatedSignInCode("AADSTS530035", 3, TimeSpan.FromSeconds(10)) ||
            A(duplicateTimes).Codes.Length != 0 || A(C(E(1), E(5), E(10))).Codes.Length != 0 ||
            A(C(E(1), E(11))).Codes.Length != 0 ||
            A(primaryWrapper).Codes.SingleOrDefault()?.Code != "CAA100D8" ||
            A(outer).Codes.SingleOrDefault()?.Code != "AADSTS70008" ||
            A(C(E(1,"0XCAA5011E"), E(10,"0XCAA5011E"), E(20,"0XCAA5011E"))).Codes.Length != 0 ||
            A(C(E(1,"AADSTS530035,0X80090016"), E(10,"AADSTS530035,0X80090016"), E(20,"AADSTS530035,0X80090016"))).Codes.Length != 0 ||
            A(C(E(1,"AADSTS530035,0X80004005"), E(10,"AADSTS530035,0X80004005"), E(20,"AADSTS530035,0X80004005"))).Codes.Length != 0 ||
            A(repeated with { Name = "Microsoft-Windows-AppModel-Runtime/Admin" }).Coverage != RepetitionCoverage.Unverified ||
            A(repeated, repeated).Coverage != RepetitionCoverage.Unverified ||
            A(repeated with { Skipped = 1 }).Coverage != RepetitionCoverage.Partial ||
            A(capped).Coverage != RepetitionCoverage.Partial || A(capped).Codes.Single().DistinctTimes != 20 ||
            A(capped with { Capped = false }).Coverage != RepetitionCoverage.Unverified ||
            A(new LiveAuthChannel(Aad, "EMPTY", [], 0, false)).Coverage != RepetitionCoverage.Bounded ||
            A(new LiveAuthChannel(Aad, "ACCESS_DENIED", [], 0, false)).Coverage != RepetitionCoverage.Unverified ||
            A(invalid).Coverage != RepetitionCoverage.Unverified ||
            A(C(E(-1), E(10), E(20))).Coverage != RepetitionCoverage.Unverified ||
            A(C(E(1), E(10), E(121))).Coverage != RepetitionCoverage.Unverified ||
            Analyze(start, end.AddTicks(1), [repeated]).Coverage != RepetitionCoverage.Unverified) return false;
        string saved = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                string report = Format(start, end, [repeated]);
                if (!report.Contains("AADSTS530035", StringComparison.Ordinal) ||
                    !report.Contains("00:00:10", StringComparison.Ordinal) ||
                    report.Contains(id.ToString("D"), StringComparison.Ordinal) ||
                    Format(start, end, [invalid]).Contains("person@example.invalid", StringComparison.Ordinal))
                    return false;
            }
        }
        finally { UiStrings.Language = saved; }
        return true;
    }
}
