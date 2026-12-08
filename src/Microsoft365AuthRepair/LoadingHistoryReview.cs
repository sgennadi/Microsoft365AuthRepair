namespace Microsoft365AuthRepair;

// Advisory view of existing local history only. A date is a report time,
// not the beginning/end of a continuous outage. Neither the Microsoft
// account nor causation is known. No new storage, polling or repair gate.
internal static class LoadingHistoryReview
{
    private sealed record Operation(SignInApplication App, string Label, string Command,
        DateTimeOffset Started, DateTimeOffset? Finished, SignInTrial Trial,
        DateTimeOffset? FirstFailure, DateTimeOffset? Reported, DateTimeOffset? Observed);
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    private static bool Times(DateTimeOffset now, DateTimeOffset started,
        params DateTimeOffset?[] values) =>
        started != default && started.Offset == TimeSpan.Zero && started <= now &&
        values.All(x => x is null || (x.Value != default &&
            x.Value.Offset == TimeSpan.Zero && x.Value >= started && x.Value <= now));

    private static string Stamp(DateTimeOffset? value) => value is { } time
        ? time.ToString("yyyy-MM-dd HH:mm:ss 'UTC'", System.Globalization.CultureInfo.InvariantCulture)
        : T("not recorded", "не записано", "לא תועד");

    private static Operation? Latest(RecentRepairSnapshot snapshot, SignInApplication target, DateTimeOffset now)
    {
        if (snapshot.Wam is not { State: "OK", Skipped: 0 } ||
            snapshot.Apps is not { State: "OK", Skipped: 0 } ||
            snapshot.Wam.Entries.Length >= LocalRepairHistory.MaxEntries ||
            snapshot.Apps.Entries.Length >= AppOperationHistory.MaxEntries ||
            snapshot.Wam.Entries.Select(x => x.RunId).Distinct(StringComparer.Ordinal).Count() != snapshot.Wam.Entries.Length ||
            snapshot.Apps.Entries.Select(x => x.RunId).Distinct(StringComparer.Ordinal).Count() != snapshot.Apps.Entries.Length ||
            now == default || now.Offset != TimeSpan.Zero) return null;

        var operations = new List<Operation>();
        foreach (var row in snapshot.Wam.Entries)
        {
            if (!LocalRepairHistory.Valid(row) ||
                !Times(now, row.StartedUtc, row.FinishedUtc, row.ReportedUtc,
                    row.FirstFailureReportedUtc, row.After?.CapturedUtc)) return null;
            // A legacy/unscoped repair is not attributed retrospectively.
            operations.Add(new(row.TargetApplication, LocalRepairHistory.ActionLabel(row.Kind),
                row.Result.ToString(), row.StartedUtc, row.FinishedUtc, row.AppSignIn,
                row.FirstFailureReportedUtc, row.ReportedUtc, row.After?.CapturedUtc));
        }
        foreach (var row in snapshot.Apps.Entries)
        {
            if (!row.Valid() || !Times(now, row.StartedUtc, row.FinishedUtc, row.ReportedUtc,
                row.FirstFailureReportedUtc, row.ObservedUtc)) return null;
            operations.Add(new(row.SignInTarget, row.Label, row.Outcome.ToString(),
                row.StartedUtc, row.FinishedUtc, row.AppSignIn, row.FirstFailureReportedUtc, row.ReportedUtc, row.ObservedUtc));
        }
        // Only the latest start in the bounded observed histories. A newer
        // operation, even of uncertain app scope, may invalidate an older
        // inference. Do not break timestamp ties by a random operation ID.
        var ordered = operations.OrderByDescending(x => x.Started).ToArray();
        if (ordered.Length == 0 || ordered[0].App != target ||
            now - ordered[0].Started > TimeSpan.FromDays(RecentRepairAdvice.WindowDays)) return null;
        var latest = ordered[0];
        // The age window applies to the candidate, not to conflicting
        // operations. An old unfinished or late-observed record can overlap.
        if (ordered.Skip(1).Any(x => x.Started == latest.Started ||
            x.Finished is null || x.Finished > latest.Started ||
            x.Reported > latest.Started || x.Observed > latest.Started)) return null;
        return latest;
    }

    internal static RecoveryPlanStep? Build(RecentRepairSnapshot snapshot,
        SignInScenarioEvidence scenario, DateTimeOffset now)
    {
        var target = AppSignInAttribution.Target(scenario);
        if (!(scenario.Outlook == OutlookSymptom.ClassicLoading && target == SignInApplication.ClassicOutlook &&
                scenario.ClassicOutlook is (SignInTrial.Unknown or SignInTrial.Fails) ||
              scenario.Outlook == OutlookSymptom.NewLoading && target == SignInApplication.NewOutlook &&
                scenario.NewOutlook is (SignInTrial.Unknown or SignInTrial.Fails)) ||
            scenario.Browser is not (SignInTrial.Works or SignInTrial.Unknown)) return null;

        var row = Latest(snapshot, target, now);
        string prefix = AppSignInAttribution.Label(target) + " — ";
        string next = T(
            "Compare the same account in Outlook web and the selected desktop client. Reproduce the current symptom with Live Sign-in Monitor if possible. Do not repeat identity repair solely because time has elapsed.",
            "Сравните тот же аккаунт в Outlook Online и выбранном клиенте. По возможности повторите текущий симптом с Live Sign-in Monitor. Не повторяйте ремонт авторизации только потому, что прошло время.",
            "השווה את אותו חשבון ב-Outlook בדפדפן וביישום שנבחר. אם אפשר שחזר את התסמין הנוכחי עם ניטור כניסה. אין לחזור על תיקון זהות רק משום שחלף זמן.");
        if (row is null)
            return new(RecoveryStage.LoadingHistory, RecoveryStageState.NotVerified, prefix + T(
                "No unambiguous latest operation in the recent bounded WAM and app histories. Missing, partial, changing or other-app records do not establish a recovery time.",
                "Нет однозначной последней операции в ограниченной недавней истории WAM и приложений. Отсутствующие, неполные, конфликтующие записи или записи других приложений не устанавливают время восстановления.",
                "אין פעולה אחרונה חד-משמעית בהיסטוריית WAM והיישומים המוגבלת. רשומות חסרות, חלקיות, סותרות או של יישום אחר אינן קובעות זמן התאוששות.") +
                Environment.NewLine + next);

        var lines = new List<string>
        {
            prefix + row.Label,
            T("Recorded local command outcome: ", "Зафиксированный результат локальной команды: ", "תוצאת פקודה מקומית מתועדת: ") + row.Command,
            T("Operation finished: ", "Окончание операции: ", "סיום הפעולה: ") + Stamp(row.Finished)
        };
        bool dated = row.Reported is not null &&
            row.Trial is (SignInTrial.Works or SignInTrial.Fails);
        if (dated)
        {
            lines.Add((row.Trial == SignInTrial.Works
                ? T("Latest report: sign-in works — ", "Последнее сообщение: вход работает — ", "דיווח אחרון: הכניסה פועלת — ")
                : T("Latest report: sign-in failed — ", "Последнее сообщение: вход не удался — ", "דיווח אחרון: הכניסה נכשלה — ")) + Stamp(row.Reported));
            if (row.FirstFailure is { } failure)
            {
                lines.Add(T("First recorded failure: ", "Первое сообщение о сбое: ", "דיווח ראשון על כשל: ") + Stamp(failure));
                if (row.Reported is { } report && report > failure)
                    lines.Add(T("Interval between reports only: ", "Только интервал между сообщениями: ", "מרווח בין דיווחים בלבד: ") +
                        (report - failure).ToString("c", System.Globalization.CultureInfo.InvariantCulture));
            }
            if (row.Trial == SignInTrial.Works)
                lines.Add(T(
                    "A past working report does not resolve the current Loading symptom.",
                    "Прежнее сообщение об успешном входе не разрешает текущий симптом Loading.",
                    "דיווח קודם על כניסה מוצלחת אינו פותר את תסמין הטעינה הנוכחי."));
        }
        else
            lines.Add(T("No dated sign-in result; local command completion is not sign-in.",
                "Нет результата входа с датой; завершение локальной команды не означает вход.",
                "אין תוצאת כניסה מתוארכת; סיום פקודה מקומית אינו כניסה."));
        lines.Add(T(
            "Only bounded history in this Windows profile is shown. The Microsoft account, continuous failure, exact recovery time and cause are not verified.",
            "Показана только ограниченная история этого профиля Windows. Аккаунт Microsoft, непрерывность сбоя, точное время и причина восстановления не подтверждены.",
            "מוצגת רק היסטוריה מוגבלת בפרופיל Windows זה. חשבון Microsoft, רציפות הכשל, זמן ההתאוששות המדויק והסיבה לא אומתו."));
        lines.Add(next);
        return new(RecoveryStage.LoadingHistory, dated ? RecoveryStageState.UserReported : RecoveryStageState.NotVerified,
            string.Join(Environment.NewLine, lines));
    }

    internal static bool SelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 7, 18, 0, 0, TimeSpan.Zero);
        var modern = SignInScenarioEvidence.Empty with { Outlook = OutlookSymptom.NewLoading, Browser = SignInTrial.Works };
        var classic = modern with { Outlook = OutlookSymptom.ClassicLoading };
        var start = RepairComparison.Start(GuidedRepairKind.Reregister, Guid.NewGuid().ToString("N"),
            null, now.AddHours(-4)) with { TargetApplication = SignInApplication.NewOutlook };
        var done = start.Finish(true, now.AddHours(-3));
        var failed = done.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Fails, now.AddHours(-2))!;
        var later = failed.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, now.AddMinutes(-10))!;
        var evidence = new AppOperationEvidence("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN");
        var newer = AppOperationEntry.Start(AppOperationKind.OutlookSettings, evidence, now.AddMinutes(-5))
            .Finish(AppOperationOutcome.SettingsRequested, now.AddMinutes(-4));
        var newerFailure = newer.ReportSignIn(SignInTrial.Fails, now.AddMinutes(-3))!;
        RecentRepairSnapshot Snapshot(RepairComparison[] wam, AppOperationEntry[] apps, int skipped = 0) =>
            new(new(wam, "OK", skipped), new(apps, "OK", 0), OneDriveRecoveryRead.Missing);
        RecoveryPlanStep? Review(RecentRepairSnapshot s, SignInScenarioEvidence? scenario = null) =>
            Build(s, scenario ?? modern, now);
        bool Unknown(RecentRepairSnapshot s, SignInScenarioEvidence? scenario = null) =>
            Review(s, scenario)?.State == RecoveryStageState.NotVerified;
        var old = RepairComparison.Start(GuidedRepairKind.Reset, Guid.NewGuid().ToString("N"), null, now.AddDays(-9))
            with { TargetApplication = SignInApplication.NewOutlook };
        var oldFinished = old.Finish(false, now.AddDays(-8));
        var lateReport = oldFinished.TryReportApplication(SignInApplication.NewOutlook, SignInTrial.Works, now.AddMinutes(-1))!;
        var lateObservation = oldFinished with { After = new(now.AddMinutes(-1), true,
            RepairComparisonSnapshot.Fields.ToDictionary(x => x, _ => "UNKNOWN", StringComparer.Ordinal)) };
        var oldApp = AppOperationEntry.Start(AppOperationKind.OutlookSettings, evidence, now.AddDays(-9))
            .Finish(AppOperationOutcome.SettingsRequested, now.AddDays(-8));
        var lateApp = oldApp.Observe(evidence, now.AddMinutes(-1));
        var capped = Enumerable.Range(0, LocalRepairHistory.MaxEntries - 1).Select(i =>
            RepairComparison.Start(GuidedRepairKind.Reset, Guid.NewGuid().ToString("N"), null, now.AddDays(-10).AddMinutes(-i))
                .Finish(false, now.AddDays(-9))).Append(later).ToArray();
        if (later is null || newerFailure is null || !LocalRepairHistory.Valid(later) || !newerFailure.Valid() ||
            !LocalRepairHistory.Valid(lateReport) || !LocalRepairHistory.Valid(lateObservation) || !lateApp.Valid() ||
            !Unknown(Snapshot([old, later], [])) || !Unknown(Snapshot([lateReport, later], [])) ||
            !Unknown(Snapshot([lateObservation, later], [])) || !Unknown(Snapshot([later], [lateApp])) ||
            !Unknown(Snapshot([later, later], [])) || !Unknown(Snapshot(capped, [])) ||
            Review(Snapshot([oldFinished, later], [oldApp]))?.State != RecoveryStageState.UserReported ||
            Review(Snapshot([later], []))?.State != RecoveryStageState.UserReported ||
            Review(Snapshot([failed], []))?.State != RecoveryStageState.UserReported ||
            Review(Snapshot([later], [newerFailure]))?.State != RecoveryStageState.UserReported ||
            !Unknown(Snapshot([start], [])) || !Unknown(Snapshot([done], [])) ||
            !Unknown(Snapshot([later], [newer])) || !Unknown(Snapshot([later], [], 1)) ||
            !Unknown(Snapshot([later], []), classic) ||
            !Unknown(Snapshot([later with { ReportedUtc = now.AddTicks(1) }], [])) ||
            !Unknown(Snapshot([later], [newer with { StartedUtc = start.StartedUtc }])) ||
            !Unknown(Snapshot([later], [newer with { StartedUtc = now.AddHours(-5), FinishedUtc = now.AddHours(-2) }])) ||
            !Unknown(Snapshot([later], [newer with { Kind = AppOperationKind.TeamsSettings }])) ||
            !Unknown(Snapshot([later with { TargetApplication = SignInApplication.Unspecified }], [])) ||
            Review(Snapshot([later], []), modern with { NewOutlook = SignInTrial.Works }) is not null ||
            Review(Snapshot([later], []), modern with { Browser = SignInTrial.Fails }) is not null ||
            Review(Snapshot([later], []), modern with { ClassicOutlook = SignInTrial.Fails }) is not null ||
            Review(Snapshot([later], []), modern with { Outlook = OutlookSymptom.NewSignInLoop }) is not null)
            return false;

        var decision = new SmartRepairDecision(SmartRepairAction.ReviewOutlook, "review", "details", "next", false, false);
        RecoveryPlan Plan(RecentRepairSnapshot? s, bool own = true, bool complete = true,
            DateTimeOffset? scan = null, SmartRepairDecision? d = null) =>
            RecoveryPlan.Build(d ?? decision, modern, own, complete, false, SignInApplication.Unspecified,
                SignInTrial.Unknown, false, false, scan ?? now, null, now, s);
        var previousLanguage = UiStrings.Language;
        try
        {
            foreach (var language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var snapshot = Snapshot([later], []);
                var step = Review(snapshot);
                var basePlan = Plan(null);
                var enriched = Plan(snapshot);
                if (step is null || !step.Instruction.Contains("01:50:00", StringComparison.Ordinal) ||
                    !step.Instruction.Contains("Failed", StringComparison.Ordinal) ||
                    enriched.Steps.Count(x => x.Stage == RecoveryStage.LoadingHistory) != 1 ||
                    !enriched.Steps.Where(x => x.Stage != RecoveryStage.LoadingHistory).SequenceEqual(basePlan.Steps) ||
                    Plan(snapshot, own: false).Steps.Any(x => x.Stage == RecoveryStage.LoadingHistory) ||
                    Plan(snapshot, complete: false).Steps.Any(x => x.Stage == RecoveryStage.LoadingHistory) ||
                    Plan(snapshot, scan: now.AddMinutes(-3)).Steps.Any(x => x.Stage == RecoveryStage.LoadingHistory) ||
                    Plan(snapshot, d: decision with { NeedsAdminReview = true }).Steps.Any(x => x.Stage == RecoveryStage.LoadingHistory) ||
                    Review(Snapshot([later], [newerFailure]))!.Instruction.Contains("01:50:00", StringComparison.Ordinal))
                    return false;
            }
        }
        finally { UiStrings.Language = previousLanguage; }
        return true;
    }
}
