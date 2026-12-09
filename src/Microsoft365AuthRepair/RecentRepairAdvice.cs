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

    // Shared chronology for WAM hints and both guided deferral rules.
    // Do not choose a favorable record by filtering kind/app before sorting.
    // The bounded history is profile-local evidence, not an audit log.
    private static RepairComparison[] OrderedWam(LocalRepairHistoryResult? history, DateTimeOffset now)
    {
        if (now == default || now.Offset != TimeSpan.Zero || history is not { State: "OK", Skipped: 0 } ||
            history.Entries.Length == 0 || history.Entries.Length >= LocalRepairHistory.MaxEntries)
            return [];
        bool ValidTimes(RepairComparison row) =>
            LocalRepairHistory.Valid(row) && row.StartedUtc.Offset == TimeSpan.Zero && row.StartedUtc <= now &&
            new DateTimeOffset?[] { row.FinishedUtc, row.ReportedUtc, row.FirstFailureReportedUtc, row.After?.CapturedUtc }
                .All(x => x is null || x.Value != default && x.Value.Offset == TimeSpan.Zero &&
                    x.Value >= row.StartedUtc && x.Value <= now);
        if (history.Entries.Any(x => !ValidTimes(x)) ||
            history.Entries.Select(x => x.RunId).Distinct(StringComparer.Ordinal).Count() != history.Entries.Length)
            return [];
        return history.Entries.OrderByDescending(x => x.StartedUtc).ToArray();
    }

    private static bool ClearBefore(RepairComparison[] rows, int index) =>
        rows.Length > index && !rows.Skip(index + 1).Any(x => x.StartedUtc == rows[index].StartedUtc ||
            x.FinishedUtc is null || x.FinishedUtc > rows[index].StartedUtc ||
            x.ReportedUtc > rows[index].StartedUtc || x.After?.CapturedUtc > rows[index].StartedUtc);

    internal static RecentRepairHint? ForWam(LocalRepairHistoryResult? history, GuidedRepairKind kind,
        DateTimeOffset now, SignInApplication target = SignInApplication.Unspecified)
    {
        var rows = OrderedWam(history, now);
        if (!ClearBefore(rows, 0) || target == SignInApplication.Multiple) return null;
        var row = rows[0];
        if (row.Kind != kind || !Recent(row.StartedUtc, row.FinishedUtc, now) ||
            (AppSignInAttribution.IsSpecific(target) && row.TargetApplication != target) ||
            row.AppSignIn == SignInTrial.Works) return null;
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

    // Only a fully readable history and two distinct recent failures of the
    // same action, explicitly targeted to the same app, justify deferring a
    // guided suggestion. History is local/user-writable evidence, not an
    // account match or a security boundary. Manual actions keep their guards.
    internal static bool HasRepeatedWamFailure(LocalRepairHistoryResult? history,
        GuidedRepairKind kind, SignInApplication app, DateTimeOffset now)
    {
        if (!AppSignInAttribution.IsSpecific(app)) return false;
        var rows = OrderedWam(history, now);
        if (!ClearBefore(rows, 0) || !ClearBefore(rows, 1)) return false;
        return rows.Take(2).All(x => x.Kind == kind && x.TargetApplication == app &&
            Recent(x.StartedUtc, x.FinishedUtc, now) &&
            x.AppSignIn != SignInTrial.Works &&
            (x.Result == RepairComparisonResult.Failed ||
             (x.Result == RepairComparisonResult.Completed && x.AppSignIn == SignInTrial.Fails &&
                x.ReportedApplication == app && x.ReportedUtc is not null)));
    }

    internal static SmartRepairDecision DeferRepeatedWam(SmartRepairDecision decision,
        LocalRepairHistoryResult? history, SignInApplication app, DateTimeOffset now)
    {
        if (!decision.SafeToOfferRepair || decision.NeedsAdminReview) return decision;
        GuidedRepairKind? kind = decision.Action switch
        {
            SmartRepairAction.ReRegisterWam => GuidedRepairKind.Reregister,
            SmartRepairAction.ConsiderDeepWamRepair => GuidedRepairKind.Deep,
            _ => null
        };
        if (kind is not { } action || !HasRepeatedWamFailure(history, action, app, now)) return decision;
        return new(SmartRepairAction.ReviewRepairHistory,
            UpdateUiText.T("Review repeated unsuccessful repairs", "Проверьте повторные неудачные ремонты", "בדוק תיקונים חוזרים שלא הצליחו"),
            AppSignInAttribution.Label(app) + " — " + LocalRepairHistory.ActionLabel(action) + Environment.NewLine +
                UpdateUiText.T(
                    "Two recent recorded operations of this kind failed or were followed by a reported sign-in failure in this Windows profile. The prior Microsoft account and current cause are not verified.",
                    "Две недавние операции этого типа завершились ошибкой или после них был указан сбой входа в этом профиле Windows. Прежний аккаунт Microsoft и текущая причина не подтверждены.",
                    "שתי פעולות אחרונות מסוג זה נכשלו או שלאחריהן דווח על כשל כניסה בפרופיל Windows זה. החשבון הקודם והגורם הנוכחי לא אומתו."),
            UpdateUiText.T(
                "Review Repair History, the current error and actual app sign-in. Do not repeat the same guided action automatically. An explicitly requested manual operation still requires its existing checks and confirmation.",
                "Проверьте Repair History, текущую ошибку и фактический вход. Не повторяйте автоматически ту же рекомендацию. Ручная операция по-прежнему требует существующих проверок и подтверждения.",
                "בדוק היסטוריית תיקונים, שגיאה נוכחית וכניסה בפועל. אין לחזור אוטומטית על אותה פעולה מונחית. פעולה ידנית עדיין מחייבת בדיקות ואישור."), false, false);
    }

    // Only a fresh, readable, uncapped WAM history can defer a new
    // guided offer on a single unresolved operation. This is an advisory
    // restriction, never an account match or a substitute for the lease.
    // An older operation can overlap the newest even outside the window.
    internal static SmartRepairDecision DeferUnresolvedWam(SmartRepairDecision decision,
        LocalRepairHistoryResult? history, SignInApplication app,
        DateTimeOffset scanStarted, DateTimeOffset now)
    {
        if (!decision.SafeToOfferRepair || decision.NeedsAdminReview ||
            !AppSignInAttribution.IsSpecific(app) || now.Offset != TimeSpan.Zero ||
            !OutlookDecisionEvidence.Fresh(scanStarted, now))
            return decision;
        GuidedRepairKind? kind = decision.Action switch
        {
            SmartRepairAction.ReRegisterWam => GuidedRepairKind.Reregister,
            SmartRepairAction.ConsiderDeepWamRepair => GuidedRepairKind.Deep,
            _ => null
        };
        if (kind is not { } action) return decision;
        var rows = OrderedWam(history, now);
        if (!ClearBefore(rows, 0)) return decision;
        var latest = rows[0];
        if (latest.Kind != action || latest.TargetApplication != app ||
            !Recent(latest.StartedUtc, latest.FinishedUtc, now))
            return decision;

        var state = latest.Result switch
        {
            RepairComparisonResult.Running => RecentRepairState.CompletionUnverified,
            RepairComparisonResult.Completed when latest.AppSignIn == SignInTrial.Unknown => RecentRepairState.SignInUnverified,
            _ => (RecentRepairState?)null
        };
        if (state is not { } value) return decision;
        var hint = new RecentRepairHint(latest.StartedUtc, LocalRepairHistory.ActionLabel(action), value);
        return new(SmartRepairAction.ReviewRepairHistory,
            UpdateUiText.T("Verify the previous repair first", "Сначала проверьте предыдущий ремонт", "אמת תחילה את התיקון הקודם"),
            AppSignInAttribution.Label(app) + " — " + hint.Format(),
            UpdateUiText.T(
                "Review Repair History and verify actual app sign-in. A recorded unfinished operation may be stale, not actively running. Do not repeat the guided action just because its result is unverified. Manual repair still requires its existing safety checks and confirmation.",
                "Проверьте Repair History и фактический вход. Запись незавершённой операции может быть устаревшей, а не активной. Не повторяйте рекомендуемую операцию только из-за неподтверждённого результата. Ручной ремонт по-прежнему требует проверок безопасности и подтверждения.",
                "בדוק היסטוריית תיקונים וכניסה בפועל. רשומה שלא הושלמה עשויה להיות ישנה ולא פעולה פעילה. אין לחזור על הפעולה המומלצת רק משום שתוצאתה לא אומתה. תיקון ידני עדיין מחייב בדיקות בטיחות ואישור."), false, false);
    }

    // The latest scoped operation can defer another guided offer, but
    // never promotes eligibility or establishes a Microsoft account match.
    private static SmartRepairDecision DeferAdaptiveWam(SmartRepairDecision decision,
        LocalRepairHistoryResult? history, SignInApplication app, DateTimeOffset now)
    {
        if (!decision.SafeToOfferRepair || decision.NeedsAdminReview ||
            !AppSignInAttribution.IsSpecific(app)) return decision;
        GuidedRepairKind? proposed = decision.Action switch
        {
            SmartRepairAction.ReRegisterWam => GuidedRepairKind.Reregister,
            SmartRepairAction.ConsiderDeepWamRepair => GuidedRepairKind.Deep,
            _ => null
        };
        if (proposed is null) return decision;
        var rows = OrderedWam(history, now);
        if (!ClearBefore(rows, 0)) return decision;
        var latest = rows[0];
        if (latest.TargetApplication != app ||
            !Recent(latest.StartedUtc, latest.FinishedUtc, now) ||
            latest.AppSignIn == SignInTrial.Works) return decision;

        bool sameKind = latest.Kind == proposed.Value;
        RecentRepairState? state = latest.Result switch
        {
            RepairComparisonResult.Running => RecentRepairState.CompletionUnverified,
            RepairComparisonResult.Completed when latest.AppSignIn == SignInTrial.Unknown =>
                RecentRepairState.SignInUnverified,
            RepairComparisonResult.Failed when sameKind => RecentRepairState.CommandFailed,
            RepairComparisonResult.Completed when sameKind && latest.AppSignIn == SignInTrial.Fails &&
                latest.ReportedApplication == app && latest.ReportedUtc is not null =>
                RecentRepairState.SignInStillFails,
            _ => null
        };
        if (state is not { } value) return decision;
        var hint = new RecentRepairHint(latest.StartedUtc, LocalRepairHistory.ActionLabel(latest.Kind), value);
        return new(SmartRepairAction.ReviewRepairHistory,
            sameKind
                ? UpdateUiText.T("Review the failed repair before repeating",
                    "Проверьте неудачный ремонт до повтора", "בדוק תיקון שנכשל לפני חזרה")
                : UpdateUiText.T("Verify the previous repair before switching actions",
                    "Проверьте предыдущий ремонт до смены действия", "אמת את התיקון הקודם לפני שינוי פעולה"),
            AppSignInAttribution.Label(app) + " — " + hint.Format(),
            UpdateUiText.T(
                "Review the previous outcome and current error. Do not repeat a failed guided action or escalate while the earlier outcome is unresolved. Manual repair retains its existing checks and consent.",
                "Проверьте предыдущий результат и текущую ошибку. Не повторяйте неудачную рекомендацию и не углубляйте ремонт, пока прежний результат не подтверждён. Ручной ремонт сохраняет проверки и подтверждение.",
                "בדוק את התוצאה הקודמת ואת השגיאה הנוכחית. אין לחזור על תיקון מונחה שנכשל או להסלים כשהתוצאה הקודמת לא הוכרעה. תיקון ידני עדיין מחייב בדיקות ואישור."),
            false, false);
    }

    // Same rule at display and before a guided dispatch. The caller uses
    // the start of the actual history capture (Check or fresh reread).
    // This never promotes a non-eligible decision.
    internal static SmartRepairDecision ReviewGuidedWamHistory(SmartRepairDecision decision,
        LocalRepairHistoryResult? history, SignInApplication app, DateTimeOffset observedFrom, DateTimeOffset now)
    {
        if (!OutlookDecisionEvidence.Fresh(observedFrom, now)) return decision;
        var reviewed = DeferUnresolvedWam(DeferRepeatedWam(decision, history, app, now),
            history, app, observedFrom, now);
        return DeferAdaptiveWam(reviewed, history, app, now);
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
            SmartRepairAction.ReRegisterWam => ForWam(history.Wam, GuidedRepairKind.Reregister, now, target),
            SmartRepairAction.ConsiderDeepWamRepair => ForWam(history.Wam, GuidedRepairKind.Deep, now, target),
            SmartRepairAction.ReviewTeams => ForApp(history.Apps, SignInApplication.Teams, false, now),
            SmartRepairAction.ReviewOutlook when target is SignInApplication.ClassicOutlook or SignInApplication.NewOutlook =>
                ForApp(history.Apps, target, false, now),
            SmartRepairAction.ReviewWebView2 => ForApp(history.Apps, SignInApplication.Unspecified, true, now),
            SmartRepairAction.ReviewOneDrive => ForOneDrive(history.OneDrive, now),
            _ => null
        };
    }

    private static bool UnresolvedSelfTest(DateTimeOffset now)
    {
        var target = SignInApplication.NewOutlook;
        RepairComparison Start(GuidedRepairKind kind, DateTimeOffset when) =>
            RepairComparison.Start(kind, Guid.NewGuid().ToString("N"), null, when) with { TargetApplication = target };
        var running = Start(GuidedRepairKind.Reregister, now.AddHours(-2));
        var done = running.Finish(false, now.AddHours(-1));
        var failed = running.Finish(true, now.AddHours(-1));
        var works = done.TryReportApplication(target, SignInTrial.Works, now.AddMinutes(-20))!;
        var fails = done.TryReportApplication(target, SignInTrial.Fails, now.AddMinutes(-20))!;
        var earlier = Start(GuidedRepairKind.Reset, now.AddDays(-9));
        var oldDone = earlier.Finish(false, now.AddDays(-8));
        var late = oldDone.TryReportApplication(target, SignInTrial.Works, now.AddMinutes(-30))!;
        var newer = Start(GuidedRepairKind.Reset, now.AddMinutes(-10));
        var deep = Start(GuidedRepairKind.Deep, now.AddHours(-2));
        var guided = new SmartRepairDecision(SmartRepairAction.ReRegisterWam, "heading", "reason", "next", true, false);
        LocalRepairHistoryResult Wam(params RepairComparison[] rows) => new(rows, "OK", 0);
        SmartRepairDecision Run(LocalRepairHistoryResult? h, SmartRepairDecision? d = null,
            SignInApplication? app = null, DateTimeOffset? started = null) =>
            DeferUnresolvedWam(d ?? guided, h, app ?? target, started ?? now, now);
        bool Deferred(SmartRepairDecision d) => d.Action == SmartRepairAction.ReviewRepairHistory &&
            !d.SafeToOfferRepair && !d.NeedsAdminReview;
        var many = Enumerable.Range(0, LocalRepairHistory.MaxEntries - 1).Select(i =>
            Start(GuidedRepairKind.Reset, now.AddDays(-10).AddMinutes(-i))
                .Finish(false, now.AddDays(-9))).Append(running).ToArray();
        if (!Deferred(Run(Wam(running))) || !Deferred(Run(Wam(oldDone, done))) ||
            !Deferred(Run(Wam(deep), guided with { Action = SmartRepairAction.ConsiderDeepWamRepair })) ||
            Run(Wam(failed)) != guided || Run(Wam(works)) != guided || Run(Wam(fails)) != guided ||
            Run(Wam(earlier, running)) != guided || Run(Wam(late, running)) != guided ||
            Run(Wam(running, newer)) != guided || Run(Wam(running, running)) != guided ||
            Run(Wam(running, Start(GuidedRepairKind.Reregister, running.StartedUtc))) != guided ||
            Run(Wam(running, Start(GuidedRepairKind.Reset, now.AddSeconds(1)))) != guided ||
            Run(Wam(running with { TargetApplication = SignInApplication.Unspecified })) != guided ||
            Run(Wam(running with { StartedUtc = now.AddDays(-8) })) != guided ||
            Run(Wam(running), app: SignInApplication.Teams) != guided ||
            Run(Wam(running), app: SignInApplication.Multiple) != guided ||
            Run(Wam(running), started: now.AddMinutes(-3)) != guided ||
            Run(Wam(running), started: now.AddTicks(1)) != guided ||
            Run(new([running], "OK", 1)) != guided || Run(new([running], "UNAVAILABLE", 0)) != guided ||
            Run(Wam(many)) != guided || Run(null) != guided ||
            Run(Wam(running), guided with { NeedsAdminReview = true }) != (guided with { NeedsAdminReview = true }) ||
            Run(Wam(running), guided with { SafeToOfferRepair = false }) != (guided with { SafeToOfferRepair = false }) ||
            Run(Wam(running), guided with { Action = SmartRepairAction.ReviewNetwork }) !=
                (guided with { Action = SmartRepairAction.ReviewNetwork })) return false;
        var old = UiStrings.Language;
        try
        {
            var texts = new HashSet<string>(StringComparer.Ordinal);
            foreach (var language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var unfinished = Run(Wam(running));
                var unverified = Run(Wam(done));
                if (!Deferred(unfinished) || !Deferred(unverified) ||
                    unfinished.Explanation == unverified.Explanation || !texts.Add(unfinished.NextAction) ||
                    unfinished.Explanation.Contains(running.RunId, StringComparison.Ordinal))
                    return false;
            }
        }
        finally { UiStrings.Language = old; }
        return true;
    }

    internal static bool SelfTest()
    {
        var now = DateTimeOffset.Parse("2026-12-04T12:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        if (!UnresolvedSelfTest(now)) return false;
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
        var target = SignInApplication.NewOutlook;
        var earlier = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddHours(-4))
            .Finish(true, now.AddHours(-3)) with { TargetApplication = target };
        var later = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddHours(-2))
            .Finish(false, now.AddHours(-1)) with { TargetApplication = target };
        var laterFailed = later.TryReportApplication(target, SignInTrial.Fails, now.AddMinutes(-30))!;
        var laterWorked = laterFailed.TryReportApplication(target, SignInTrial.Works, now.AddMinutes(-15))!;
        var guided = new SmartRepairDecision(SmartRepairAction.ReRegisterWam, "heading", "reason", "next", true, false);
        var review = DeferRepeatedWam(guided, Wam(earlier, laterFailed), target, now);
        var intervening = RepairComparison.Start(GuidedRepairKind.Reset, Guid.NewGuid().ToString("N"), null, now.AddMinutes(-25))
            .Finish(false, now.AddMinutes(-20)) with { TargetApplication = target };
        var between = RepairComparison.Start(GuidedRepairKind.Reset, Guid.NewGuid().ToString("N"), null, now.AddMinutes(-150))
            .Finish(false, now.AddMinutes(-140)) with { TargetApplication = target };
        var overlap = earlier.TryReportApplication(target, SignInTrial.Fails, now.AddMinutes(-10))!;
        var oldRunning = RepairComparison.Start(GuidedRepairKind.Reset, Guid.NewGuid().ToString("N"), null, now.AddDays(-9));
        var single = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"), null, now.AddMinutes(-5))
            with { TargetApplication = target };
        var historyPair = Wam(earlier, laterFailed);
        SmartRepairDecision FreshReview(LocalRepairHistoryResult? h, DateTimeOffset? captured = null) =>
            ReviewGuidedWamHistory(guided, h, target, captured ?? now, now);
        if (FreshReview(historyPair).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(Wam(single)).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(Wam(single.Finish(false, now.AddMinutes(-4)))).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(historyPair, now.AddMinutes(-3)) != guided ||
            FreshReview(historyPair, now.AddTicks(1)) != guided ||
            FreshReview(Wam(earlier, laterFailed, intervening)).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(Wam(earlier, laterFailed, between)).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(Wam(earlier)).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(Wam(laterFailed)).Action != SmartRepairAction.ReviewRepairHistory ||
            FreshReview(Wam(laterWorked)) != guided ||
            FreshReview(Wam(laterFailed), now.AddMinutes(-3)) != guided ||
            FreshReview(new([laterFailed], "OK", 1)) != guided ||
            ReviewGuidedWamHistory(guided, Wam(laterFailed), SignInApplication.Teams, now, now) != guided ||
            ReviewGuidedWamHistory(guided, Wam(laterFailed), SignInApplication.Multiple, now, now) != guided ||
            ReviewGuidedWamHistory(guided with { Action = SmartRepairAction.ConsiderDeepWamRepair },
                Wam(later), target, now, now).Action != SmartRepairAction.ReviewRepairHistory ||
            ReviewGuidedWamHistory(guided with { Action = SmartRepairAction.ConsiderDeepWamRepair },
                Wam(laterFailed), target, now, now).Action != SmartRepairAction.ConsiderDeepWamRepair ||
            FreshReview(Wam(overlap, laterFailed)) != guided ||
            FreshReview(Wam(oldRunning, earlier, laterFailed)) != guided ||
            FreshReview(Wam(earlier, laterFailed, future)) != guided ||
            FreshReview(Wam(earlier, laterFailed, earlier)) != guided ||
            FreshReview(Wam(earlier, laterFailed, intervening with { StartedUtc = laterFailed.StartedUtc })) != guided ||
            ForWam(historyPair, GuidedRepairKind.Reregister, now, target)?.State != RecentRepairState.SignInStillFails ||
            ForWam(historyPair, GuidedRepairKind.Reregister, now, SignInApplication.Teams) is not null ||
            ForWam(Wam(earlier, laterFailed, intervening), GuidedRepairKind.Reregister, now, target) is not null ||
            ForWam(Wam(overlap, laterFailed), GuidedRepairKind.Reregister, now, target) is not null ||
            ForWam(Wam(earlier with { AppSignIn = SignInTrial.Works }), GuidedRepairKind.Reregister, now, target) is not null ||
            ForWam(new([laterFailed], "OK", 1), GuidedRepairKind.Reregister, now, target) is not null)
            return false;
        if (!HasRepeatedWamFailure(Wam(earlier, laterFailed), GuidedRepairKind.Reregister, target, now) ||
            HasRepeatedWamFailure(Wam(earlier, later), GuidedRepairKind.Reregister, target, now) ||
            HasRepeatedWamFailure(Wam(earlier, laterWorked), GuidedRepairKind.Reregister, target, now) ||
            HasRepeatedWamFailure(Wam(earlier, earlier), GuidedRepairKind.Reregister, target, now) ||
            HasRepeatedWamFailure(Wam(earlier, laterFailed), GuidedRepairKind.Reregister, SignInApplication.Teams, now) ||
            HasRepeatedWamFailure(Wam(earlier, laterFailed), GuidedRepairKind.Reregister, SignInApplication.Multiple, now) ||
            HasRepeatedWamFailure(Wam(earlier, laterFailed), GuidedRepairKind.Deep, target, now) ||
            HasRepeatedWamFailure(new([earlier, laterFailed], "OK", 1), GuidedRepairKind.Reregister, target, now) ||
            HasRepeatedWamFailure(Wam(earlier, laterFailed), GuidedRepairKind.Reregister, target, now.AddDays(8)) ||
            HasRepeatedWamFailure(Wam(earlier, laterFailed), GuidedRepairKind.Reregister, target, now.AddHours(-1)) ||
            review.Action != SmartRepairAction.ReviewRepairHistory || review.SafeToOfferRepair || review.NeedsAdminReview ||
            DeferRepeatedWam(guided with { NeedsAdminReview = true }, Wam(earlier, laterFailed), target, now) !=
                (guided with { NeedsAdminReview = true }) ||
            DeferRepeatedWam(guided with { SafeToOfferRepair = false }, Wam(earlier, laterFailed), target, now) !=
                (guided with { SafeToOfferRepair = false }) ||
            DeferRepeatedWam(guided with { Action = SmartRepairAction.ReviewNetwork }, Wam(earlier, laterFailed), target, now) !=
                (guided with { Action = SmartRepairAction.ReviewNetwork })) return false;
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
