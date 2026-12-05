namespace Microsoft365AuthRepair;

// Advisory only: histories belong to a Windows profile, not a Microsoft
// account. Do not import historical symptoms, infer recovery or authorize
// a repair. A fresh explicit confirmation and normal safety gates remain.
internal enum RecentRepairState { CompletionUnverified, CommandFailed, SignInUnverified, SignInStillFails, RuntimeNeedsReview }

internal sealed record RecentRepairHint(DateTimeOffset StartedUtc, string Action, RecentRepairState State)
{
    internal string Format()
    {
        string result = State switch
        {
            RecentRepairState.CompletionUnverified => UpdateUiText.T("completion not verified", "завершение не подтверждено", "הסיום לא אומת"),
            RecentRepairState.CommandFailed => UpdateUiText.T("command failed", "команда завершилась ошибкой", "הפקודה נכשלה"),
            RecentRepairState.SignInStillFails => UpdateUiText.T("sign-in still failed (user report)", "вход не удался (сообщение пользователя)", "הכניסה נכשלה (דיווח משתמש)"),
            RecentRepairState.RuntimeNeedsReview => UpdateUiText.T("Runtime outcome needs review", "результат Runtime требует проверки", "תוצאת סביבת הריצה דורשת בדיקה"),
            _ => UpdateUiText.T("sign-in not verified", "вход не подтверждён", "הכניסה לא אומתה")
        };
        return UpdateUiText.T("Recent operation in this Windows profile: ", "Недавняя операция в этом профиле Windows: ", "פעולה אחרונה בפרופיל Windows זה: ") +
            Action + " | " + StartedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm") + " | " + result +
            Environment.NewLine + UpdateUiText.T(
                "Review Repair History before repeating. The previous Microsoft account and current cause are not verified.",
                "Перед повтором проверьте Repair History. Прежний аккаунт Microsoft и текущая причина не подтверждены.",
                "בדוק את היסטוריית התיקונים לפני חזרה. החשבון הקודם והגורם הנוכחי לא אומתו.");
    }
}

internal sealed record RecentRepairSnapshot(LocalRepairHistoryResult Wam, AppOperationHistoryRead Apps, OneDriveRecoveryRead OneDrive);

internal static class RecentRepairAdvice
{
    internal const int WindowDays = 7;

    internal static RecentRepairSnapshot Capture(DesktopUser target)
    {
        WebView2RuntimeProbe.RequireContext(target);
        var result = new RecentRepairSnapshot(LocalRepairHistory.ReadCurrent(),
            AppOperationHistory.ReadCurrent(), OneDriveRecoveryHistory.Read());
        WebView2RuntimeProbe.RequireContext(target);
        return result;
    }

    private static bool Recent(DateTimeOffset started, DateTimeOffset? finished, DateTimeOffset now) =>
        started != default && started <= now && now - started <= TimeSpan.FromDays(WindowDays) &&
        (finished is null || finished >= started && finished <= now);

    internal static RecentRepairHint? ForWam(LocalRepairHistoryResult? history, GuidedRepairKind kind, DateTimeOffset now)
    {
        if (history is not { State: "OK" }) return null;
        // Consider the latest valid operation of this exact kind, not an
        // older failure superseded by a newer reported success.
        var row = history.Entries.Where(x => LocalRepairHistory.Valid(x) && x.Kind == kind &&
            Recent(x.StartedUtc, x.FinishedUtc, now))
            .OrderByDescending(x => x.StartedUtc).ThenByDescending(x => x.RunId, StringComparer.Ordinal).FirstOrDefault();
        if (row is null || row.ReportedUtc > now) return null;
        RecentRepairState? state = row.Result switch
        {
            RepairComparisonResult.Running => RecentRepairState.CompletionUnverified,
            RepairComparisonResult.Failed => RecentRepairState.CommandFailed,
            _ => row.AppSignIn switch
            {
                SignInTrial.Fails => RecentRepairState.SignInStillFails,
                SignInTrial.Works => null,
                _ => RecentRepairState.SignInUnverified
            }
        };
        return state is { } value ? new(row.StartedUtc, LocalRepairHistory.ActionLabel(row.Kind), value) : null;
    }

    internal static RecentRepairHint? ForApp(AppOperationHistoryRead? history, SignInApplication app, bool runtime, DateTimeOffset now)
    {
        if (history is not { State: "OK" }) return null;
        var row = history.Entries.Where(x => x.Valid() && Recent(x.StartedUtc, x.FinishedUtc, now) &&
            (x.ReportedUtc is null || x.ReportedUtc <= now) &&
            (runtime
                ? x.Kind is AppOperationKind.WebView2Initialize or AppOperationKind.WebView2Setup
                : AppSignInAttribution.IsSpecific(app) && x.SignInTarget == app))
            .OrderByDescending(x => x.StartedUtc).ThenByDescending(x => x.RunId, StringComparer.Ordinal).FirstOrDefault();
        if (row is null) return null;
        RecentRepairState? state;
        if (row.Outcome == AppOperationOutcome.Started) state = RecentRepairState.CompletionUnverified;
        else if (runtime)
            state = row.Kind == AppOperationKind.WebView2Initialize && row.RuntimeResult == "Initialized"
                ? null : RecentRepairState.RuntimeNeedsReview;
        else if (row.AppSignIn == SignInTrial.Works) state = null;
        else if (row.AppSignIn == SignInTrial.Fails) state = RecentRepairState.SignInStillFails;
        else state = row.Outcome == AppOperationOutcome.NotVerified
            ? RecentRepairState.CompletionUnverified : RecentRepairState.SignInUnverified;
        return state is { } value ? new(row.StartedUtc, row.Label, value) : null;
    }

    internal static RecentRepairHint? ForOneDrive(OneDriveRecoveryRead? history, DateTimeOffset now)
    {
        if (history is not { State: "PRESENT", Entry: { } row } ||
            !OneDriveRecoveryHistory.Valid(row) || !Recent(row.StartedUtc, row.FinishedUtc, now) ||
            row.ReportedUtc > now || row.Recovered) return null;
        return new(row.StartedUtc, "OneDrive / " + row.Action,
            row.FinishedUtc is null ? RecentRepairState.CompletionUnverified :
            row.Report == OneDriveReportedResult.StillFails ? RecentRepairState.SignInStillFails :
            RecentRepairState.SignInUnverified);
    }

    internal static RecentRepairHint? ForDecision(RecentRepairSnapshot? history, SmartRepairAction action, DateTimeOffset now,
        SignInApplication target = SignInApplication.Unspecified)
    {
        if (history is null) return null;
        return action switch
        {
            SmartRepairAction.ReRegisterWam => ForWam(history.Wam, GuidedRepairKind.Reregister, now),
            SmartRepairAction.ConsiderDeepWamRepair => ForWam(history.Wam, GuidedRepairKind.Deep, now),
            SmartRepairAction.ReviewTeams => ForApp(history.Apps, SignInApplication.Teams, false, now),
            SmartRepairAction.ReviewOutlook when target is SignInApplication.ClassicOutlook or SignInApplication.NewOutlook =>
                ForApp(history.Apps, target, false, now),
            SmartRepairAction.ReviewWebView2 => ForApp(history.Apps, SignInApplication.Unspecified, true, now),
            SmartRepairAction.ReviewOneDrive => ForOneDrive(history.OneDrive, now),
            _ => null
        };
    }

    internal static bool SelfTest()
    {
        var now = DateTimeOffset.Parse("2026-12-04T12:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        var start = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddHours(-2));
        var failed = start.Finish(true, now.AddHours(-1));
        var done = start.Finish(false, now.AddHours(-1));
        var recovered = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddMinutes(-30))
            .Finish(false, now.AddMinutes(-20)).TryReportApplication(SignInApplication.Teams, SignInTrial.Works, now.AddMinutes(-10))!;
        LocalRepairHistoryResult Wam(params RepairComparison[] rows) => new(rows, "OK", 0);
        var stale = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddDays(-8));
        var future = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddMinutes(1));
        var evidence = AppOperationEvidence.FromPackage(new("PRESENT", "1.2.3.4", "OK", 0), "PRESENT");
        var teams = AppOperationEntry.Start(AppOperationKind.TeamsSettings, evidence, now.AddHours(-2))
            .Finish(AppOperationOutcome.SettingsRequested, now.AddHours(-1));
        var teamFail = teams.ReportSignIn(SignInTrial.Fails, now.AddMinutes(-30))!;
        var teamWorks = teamFail.ReportSignIn(SignInTrial.Works, now.AddMinutes(-15))!;
        var runtime = AppOperationEntry.Start(AppOperationKind.WebView2Initialize,
            AppOperationEvidence.FromWebView2(null, "CLEAR"), now.AddHours(-1))
            .FinishRuntime("InitializedCleanupPending", now.AddMinutes(-40));
        AppOperationHistoryRead Apps(params AppOperationEntry[] rows) => new(rows, "OK", 0);
        var one = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, now.AddHours(-2), new WamTokenSample("EMPTY", false, now, []))
            with { BeforeTokenState = "NO_MATCH_OBSERVED" };
        one = one.Complete("RESET_CLIENT_RUNNING", now.AddHours(-1));
        var classic = AppOperationEntry.Start(AppOperationKind.OutlookClassic, evidence, now.AddHours(-2))
            .Finish(AppOperationOutcome.LocalCommandVerified, now.AddHours(-1))
            .ReportSignIn(SignInTrial.Fails, now.AddMinutes(-30))!;
        var futureReport = done.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, now.AddMinutes(1))!;
        var snapshot = new RecentRepairSnapshot(Wam(failed), Apps(teamFail, runtime, classic), new("PRESENT", one));
        return ForWam(Wam(start), GuidedRepairKind.Reregister, now)?.State == RecentRepairState.CompletionUnverified &&
            ForWam(Wam(failed), GuidedRepairKind.Reregister, now)?.State == RecentRepairState.CommandFailed &&
            ForWam(Wam(done), GuidedRepairKind.Reregister, now)?.State == RecentRepairState.SignInUnverified &&
            ForWam(Wam(failed, recovered), GuidedRepairKind.Reregister, now) is null &&
            ForWam(Wam(stale, future), GuidedRepairKind.Reregister, now) is null &&
            ForWam(Wam(failed), GuidedRepairKind.Reset, now) is null &&
            ForWam(new([failed], "UNAVAILABLE", 0), GuidedRepairKind.Reregister, now) is null &&
            ForApp(Apps(teamFail), SignInApplication.Teams, false, now)?.State == RecentRepairState.SignInStillFails &&
            ForApp(Apps(teamWorks), SignInApplication.Teams, false, now) is null &&
            ForApp(Apps(teamFail), SignInApplication.NewOutlook, false, now) is null &&
            ForApp(Apps(runtime), SignInApplication.Unspecified, true, now)?.State == RecentRepairState.RuntimeNeedsReview &&
            ForOneDrive(new("PRESENT", one), now)?.State == RecentRepairState.SignInUnverified &&
            ForOneDrive(new("PRESENT", one.WithReport(OneDriveReportedResult.DelayedRecovery, now)), now) is null &&
            ForDecision(snapshot, SmartRepairAction.ReviewTeams, now)?.State == RecentRepairState.SignInStillFails &&
            ForDecision(snapshot, SmartRepairAction.ReRegisterWam, now)?.State == RecentRepairState.CommandFailed &&
            ForDecision(snapshot, SmartRepairAction.ReviewOutlook, now, SignInApplication.ClassicOutlook)?.State == RecentRepairState.SignInStillFails &&
            ForDecision(snapshot, SmartRepairAction.ReviewOutlook, now, SignInApplication.NewOutlook) is null &&
            ForDecision(snapshot, SmartRepairAction.ReviewOutlook, now, SignInApplication.Multiple) is null &&
            ForWam(Wam(futureReport), GuidedRepairKind.Reregister, now) is null &&
            ForDecision(snapshot, SmartRepairAction.ReviewPolicy, now) is null &&
            ForDecision(null, SmartRepairAction.ReRegisterWam, now) is null;
    }
}
