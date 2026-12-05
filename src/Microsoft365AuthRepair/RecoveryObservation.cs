namespace Microsoft365AuthRepair;

// Times record user reports, not actual recovery. No polling or repair.
internal static class RecoveryObservation
{
    internal static bool ValidWam(RepairComparison row)
    {
        if (row.ReportedUtc is null)
            return row.FirstFailureReportedUtc is null;
        if (row.AppSignIn is not (SignInTrial.Works or SignInTrial.Fails) ||
            !AppSignInAttribution.IsSpecific(row.ReportedApplication) ||
            row.Result == RepairComparisonResult.Running ||
            row.FinishedUtc is not { } finished || row.ReportedUtc is not { } reported ||
            reported.Offset != TimeSpan.Zero || reported < finished) return false;
        return row.FirstFailureReportedUtc is { } first
            ? first.Offset == TimeSpan.Zero && first >= finished && first <= reported
            : row.AppSignIn == SignInTrial.Works;
    }

    internal static string? Describe(SignInTrial trial, DateTimeOffset? finishedUtc,
        DateTimeOffset? failureUtc, DateTimeOffset? reportedUtc)
    {
        if (trial != SignInTrial.Works || finishedUtc is not { } finished ||
            failureUtc is not { } failure || reportedUtc is not { } report ||
            failure < finished || report <= failure) return null;
        string elapsed = (report - failure).ToString("c", System.Globalization.CultureInfo.InvariantCulture);
        return UpdateUiText.T(
            "First recorded failure to latest working report: ",
            "От первой зафиксированной ошибки до последнего сообщения об успешном входе: ",
            "מהדיווח הראשון על כשל ועד הדיווח האחרון על כניסה תקינה: ") + elapsed +
            ". " + UpdateUiText.T(
            "Interval between reports only; continuous failure, exact recovery time and causation are unknown.",
            "Только интервал между сообщениями. Непрерывность сбоя, точное время восстановления и его причина неизвестны.",
            "זהו מרווח בין דיווחים בלבד; רציפות הכשל, זמן ההתאוששות המדויק והסיבה אינם ידועים.");
    }

    internal static bool SelfTest()
    {
        var start = RepairComparison.Sample();
        var finish = start.FinishedUtc!.Value;
        var fail = start.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Fails, finish.AddMinutes(10));
        var recovered = fail?.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, finish.AddHours(3));
        if (fail is null || recovered is null || !LocalRepairHistory.Valid(recovered)) return false;
        var roundTrip = LocalRepairHistory.Decode(recovered.RunId, LocalRepairHistory.Encode(recovered));
        var legacy = start with { AppSignIn = SignInTrial.Fails, ReportedApplication = SignInApplication.NewOutlook };
        var legacyWorks = legacy.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, finish.AddHours(3));
        var failedCommand = start with { Result = RepairComparisonResult.Failed };
        var reportedWorking = failedCommand.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, finish.AddHours(3));
        if (roundTrip?.ReportedUtc != recovered.ReportedUtc || roundTrip?.FirstFailureReportedUtc != fail.ReportedUtc ||
            recovered.Result != start.Result || recovered.After != start.After ||
            fail.FirstFailureReportedUtc != fail.ReportedUtc ||
            recovered.FirstFailureReportedUtc != fail.FirstFailureReportedUtc ||
            recovered.ReportedUtc != finish.AddHours(3) ||
            recovered.TryReportApplication(SignInApplication.ClassicOutlook, SignInTrial.Fails, finish.AddHours(4)) is not null ||
            recovered.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Fails, finish.AddHours(2)) is not null ||
            recovered.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Fails, finish.AddHours(3)) is not null ||
            start.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, finish.AddTicks(-1)) is not null ||
            start.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, finish.ToOffset(TimeSpan.FromHours(1))) is not null ||
            !LocalRepairHistory.Valid(legacy) || legacyWorks is null ||
            legacyWorks.FirstFailureReportedUtc is not null || !LocalRepairHistory.Valid(legacyWorks) ||
            LocalRepairHistory.Valid(recovered with { FirstFailureReportedUtc = finish.AddTicks(-1) }) ||
            LocalRepairHistory.Valid(recovered with { ReportedUtc = null }) ||
            LocalRepairHistory.Valid(recovered with { ReportedApplication = SignInApplication.Unspecified }) ||
            LocalRepairHistory.Valid(fail with { FirstFailureReportedUtc = null }) ||
            LocalRepairHistory.Valid(start with { ReportedUtc = finish }) ||
            reportedWorking?.Result != RepairComparisonResult.Failed ||
            LocalRepairHistory.Encode(start).Contains("ReportedUtc", StringComparison.Ordinal) ||
            Describe(SignInTrial.Works, finish, null, finish.AddHours(3)) is not null ||
            Describe(SignInTrial.Works, finish, finish, finish) is not null ||
            Describe(SignInTrial.Fails, finish, finish, finish.AddHours(3)) is not null)
            return false;
        var previousLanguage = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var timing = Describe(recovered.AppSignIn, recovered.FinishedUtc,
                    recovered.FirstFailureReportedUtc, recovered.ReportedUtc);
                if (timing is null || !timing.Contains("02:50:00", StringComparison.Ordinal) ||
                    !recovered.Format().Contains(timing, StringComparison.Ordinal)) return false;
            }
        }
        finally { UiStrings.Language = previousLanguage; }
        return true;
    }
}
