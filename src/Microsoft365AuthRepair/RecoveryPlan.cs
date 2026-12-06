using System.Drawing;
using System.Text;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Presentation only: never authorize or run a command or import a past
// Microsoft account. The existing Smart Repair decision remains authoritative.
internal enum RecoveryStage { Context, LocalCheck, History, RecommendedAction, PostCheck, AppSignIn, StillFails, TargetedReview }
internal enum RecoveryStageState { Observed, NeedsReview, Next, Conditional, UserReported, NotVerified }
internal sealed record RecoveryPlanStep(RecoveryStage Stage, RecoveryStageState State, string Instruction);

internal sealed record RecoveryPlan(DateTimeOffset ScanStartedUtc, RecoveryPlanStep[] Steps)
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static string Title => T("Recovery plan", "План восстановления", "תוכנית שחזור");
    private static string StageLabel(RecoveryStage stage) => stage switch
    {
        RecoveryStage.Context => T("Windows user context", "Контекст пользователя Windows", "הקשר משתמש Windows"),
        RecoveryStage.LocalCheck => T("Local diagnosis", "Локальная диагностика", "אבחון מקומי"),
        RecoveryStage.History => T("Previous operations", "Предыдущие операции", "פעולות קודמות"),
        RecoveryStage.RecommendedAction => T("Recommended action", "Рекомендованное действие", "פעולה מומלצת"),
        RecoveryStage.TargetedReview => T("Outlook recovery sequence", "Последовательность восстановления Outlook", "סדר התאוששות Outlook"),
        RecoveryStage.PostCheck => T("Check after changes", "Проверка после изменений", "בדיקה לאחר שינויים"),
        RecoveryStage.AppSignIn => T("Actual app sign-in", "Фактический вход в приложение", "כניסה בפועל ליישום"),
        _ => T("If the problem remains", "Если проблема сохранилась", "אם הבעיה נמשכת")
    };
    private static string StateLabel(RecoveryStageState state) => state switch
    {
        RecoveryStageState.Observed => T("Observed", "Проверено локально", "נבדק מקומית"),
        RecoveryStageState.NeedsReview => T("Needs review", "Требуется проверка", "נדרשת בדיקה"),
        RecoveryStageState.Next => T("Next", "Следующий шаг", "השלב הבא"),
        RecoveryStageState.Conditional => T("If applicable", "При необходимости", "אם נדרש"),
        RecoveryStageState.UserReported => T("User reported", "Со слов пользователя", "דיווח משתמש"),
        _ => T("Not verified", "Не подтверждено", "לא אומת")
    };

    internal string Format()
    {
        var text = new StringBuilder();
        text.AppendLine(Title);
        text.AppendLine(T("Check started: ", "Начало Check: ", "תחילת הבדיקה: ") +
            (ScanStartedUtc == default ? "—" : ScanStartedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")));
        text.AppendLine();
        for (int i = 0; i < Steps.Length; i++)
        {
            var step = Steps[i];
            text.AppendLine((i + 1) + ". " + StageLabel(step.Stage) + " — " + StateLabel(step.State));
            text.AppendLine(step.Instruction);
            text.AppendLine();
        }
        text.Append(T("Advisory plan, not an executed checklist. Use the existing tools and confirmations. Local results do not independently verify cloud authentication or recovery.",
            "Рекомендательный план, а не отчёт о выполненных действиях. Используйте существующие инструменты и подтверждения. Локальные результаты не доказывают вход в облако или восстановление.",
            "תוכנית ייעוץ, לא רשימת פעולות שבוצעו. השתמש בכלים ובאישורים הקיימים. תוצאות מקומיות אינן מוכיחות אימות בענן או התאוששות."));
        return text.ToString();
    }

    // This optional sequence is advisory. Do not derive eligibility from
    // symptoms, a functioning browser, or a local process observation.
    private static SignInApplication ScopedOutlook(SmartRepairDecision decision, SignInScenarioEvidence scenario)
    {
        if (decision.SafeToOfferRepair || decision.NeedsAdminReview || !scenario.HasOutlookScenario ||
            scenario.Browser is not (SignInTrial.Works or SignInTrial.Unknown))
            return SignInApplication.Unspecified;
        var target = AppSignInAttribution.Target(scenario);
        if (target == SignInApplication.ClassicOutlook && scenario.HasClassicOutlookScenario &&
            decision.Action == SmartRepairAction.ReviewOutlook &&
            scenario.ClassicOutlook is (SignInTrial.Unknown or SignInTrial.Fails))
            return target;
        if (target == SignInApplication.NewOutlook && scenario.HasNewOutlookScenario &&
            decision.Action is (SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewWebView2) &&
            scenario.NewOutlook is (SignInTrial.Unknown or SignInTrial.Fails))
            return target;
        return SignInApplication.Unspecified;
    }

    private static string OutlookSequence(SignInApplication target, SmartRepairAction action)
    {
        string first = target == SignInApplication.ClassicOutlook
            ? T("1) Review Classic profile selection and Autodiscover settings in Outlook Tools. Preserve all profiles and PST/OST files.",
                "1) Проверьте выбор профиля Classic и настройки Autodiscover в Outlook Tools. Сохраните все профили и файлы PST/OST.",
                "1) בדוק בחירת פרופיל Classic והגדרות Autodiscover בכלי Outlook. שמור את כל הפרופילים וקובצי PST/OST.")
            : action == SmartRepairAction.ReviewWebView2
                ? T("1) Review WebView2 Tools first. Run a fresh local check and only a separately approved isolated initialization test.",
                    "1) Сначала откройте WebView2 Tools. Выполните свежую локальную проверку и только отдельно подтверждённый тест запуска.",
                    "1) התחל בכלי WebView2. בצע בדיקה מקומית חדשה ובדיקת אתחול מבודדת באישור נפרד בלבד.")
                : T("1) Review the New Outlook package and WebView2 in the affected desktop. Unknown registration is not proof of corruption.",
                    "1) Проверьте пакет New Outlook и WebView2 в проблемном сеансе. Неизвестная регистрация не доказывает повреждение.",
                    "1) בדוק את חבילת New Outlook ואת WebView2 בהפעלה המושפעת. רישום לא ידוע אינו הוכחה לנזק.");
        return first + Environment.NewLine + T(
            "2) Stop if the browser trial fails, the account or session changes, policy blocks the action, or evidence is inconclusive. Review with IT; no automatic reset.",
            "2) Остановитесь при ошибке в браузере, смене аккаунта или сеанса, блокировке политикой либо неполных данных. Проверьте с IT; без автоматического сброса.",
            "2) עצור אם הבדיקה בדפדפן נכשלת, החשבון או ההפעלה משתנים, מדיניות חוסמת או המידע אינו מספיק. בדוק עם IT; ללא איפוס אוטומטי.") +
            Environment.NewLine + T(
            "3) After any separately approved change, run Check again, then verify the same account in the selected Outlook client. Stop when sign-in works; if it still fails, record the error instead of repeating a reset.",
            "3) После отдельно согласованного изменения повторите Check и проверьте тот же аккаунт в выбранном Outlook. Если вход работает, остановитесь; если нет — запишите ошибку вместо повторного сброса.",
            "3) לאחר שינוי שאושר בנפרד, חזור על Check ובדוק את אותו חשבון בלקוח Outlook שנבחר. עצור אם הכניסה מצליחה; אחרת תעד את השגיאה במקום לחזור על איפוס.");
    }

    internal static RecoveryPlan Build(SmartRepairDecision decision, SignInScenarioEvidence scenario,
        bool ownLimitedContext, bool completeScan, bool reportedWorking,
        SignInApplication reportedApp, SignInTrial reportedTrial,
        bool awaitingSignIn, bool postCheckComplete, DateTimeOffset scanStarted, RecentRepairHint? history,
        DateTimeOffset? evaluatedUtc = null)
    {
        var steps = new List<RecoveryPlanStep>();
        void Add(RecoveryStage stage, RecoveryStageState state, string instruction) => steps.Add(new(stage, state, instruction));
        RecoveryPlan Finish() => new(scanStarted, steps.ToArray());
        if (!ownLimitedContext)
        {
            Add(RecoveryStage.Context, RecoveryStageState.NeedsReview, T(
                "Open the program as the affected interactive Windows user without elevation. Other profiles are not covered.",
                "Откройте программу в интерактивном сеансе нужного пользователя без повышения прав. Другие профили не проверяются.",
                "פתח את התוכנית בהפעלה האינטראקטיבית של המשתמש המושפע ללא הרשאות מנהל. פרופילים אחרים אינם מכוסים."));
            return Finish();
        }
        Add(RecoveryStage.Context, RecoveryStageState.Observed, T(
            "Current Windows profile only. Microsoft account identity is not independently verified.",
            "Только текущий профиль Windows. Аккаунт Microsoft независимо не подтверждён.",
            "פרופיל Windows הנוכחי בלבד. חשבון Microsoft לא אומת עצמאית."));
        if (!completeScan || scanStarted == default)
        {
            Add(RecoveryStage.LocalCheck, RecoveryStageState.NeedsReview, T(
                "Check is incomplete. Review unfinished sections and repeat Check before considering repair.",
                "Check не завершён. Проверьте недостающие разделы и повторите Check до ремонта.",
                "הבדיקה לא הושלמה. בדוק את החלקים החסרים וחזור על הבדיקה לפני תיקון."));
            return Finish();
        }
        Add(RecoveryStage.LocalCheck, RecoveryStageState.Observed, T(
            "Main Check completed. This is scan coverage, not proof of healthy components. Optional evidence may remain unverified.",
            "Основной Check завершён. Это полнота проверки, а не доказательство исправности. Дополнительные данные могут остаться непроверенными.",
            "הבדיקה הראשית הושלמה. אין זו הוכחה לתקינות הרכיבים. מידע אופציונלי עשוי להישאר לא מאומת."));
        bool appReported = AppSignInAttribution.IsSpecific(reportedApp) &&
            reportedTrial is (SignInTrial.Works or SignInTrial.Fails);
        bool resolved = reportedWorking && appReported && reportedTrial == SignInTrial.Works;
        string report = appReported ? AppSignInAttribution.Label(reportedApp) + " — " +
            (reportedTrial == SignInTrial.Works
                ? T("sign-in works (user reported).", "вход работает (со слов пользователя).", "הכניסה פועלת לפי דיווח המשתמש.")
                : T("sign-in still fails (user reported).", "вход не работает (со слов пользователя).", "הכניסה עדיין נכשלת לפי דיווח המשתמש.")) : "";
        if (resolved && decision.Action == SmartRepairAction.None)
        {
            Add(RecoveryStage.AppSignIn, RecoveryStageState.UserReported, report + " " + T(
                "No additional identity repair is recommended for this case. Other apps and sync are not verified.",
                "Дополнительный ремонт авторизации не рекомендуется для этого случая. Другие приложения и синхронизация не проверены.",
                "לא מומלץ תיקון זהות נוסף למקרה זה. יישומים אחרים וסנכרון לא אומתו."));
            return Finish();
        }
        if (history is not null || decision.Action == SmartRepairAction.ReviewRepairHistory || scenario.HasPendingOrFailedCommand)
            Add(RecoveryStage.History, RecoveryStageState.NeedsReview, history?.Format() ?? T(
                "Review Repair History or Task status & user logs. Do not repeat unresolved operations.",
                "Проверьте Repair History или Task status & user logs. Не повторяйте операции с неподтверждённым результатом.",
                "בדוק את היסטוריית התיקונים או מצב המשימות. אין לחזור על פעולות שלא הוכרעו."));
        // Pending or prior operation review and recorded sign-in outcomes
        // take precedence over the optional targeted sequence.
        var target = !awaitingSignIn && !reportedWorking && history is null &&
            !scenario.HasPendingOrFailedCommand && !appReported
            ? ScopedOutlook(decision, scenario) : SignInApplication.Unspecified;
        if (target != SignInApplication.Unspecified)
        {
            if (!OutlookDecisionEvidence.Fresh(scanStarted, evaluatedUtc ?? DateTimeOffset.UtcNow))
            {
                Add(RecoveryStage.TargetedReview, RecoveryStageState.NeedsReview, T(
                    "Outlook evidence is not fresh. Repeat Check in the affected desktop before using this targeted sequence.",
                    "Данные Outlook устарели. Повторите Check в проблемном сеансе до использования этой последовательности.",
                    "נתוני Outlook אינם עדכניים. חזור על Check בהפעלה המושפעת לפני שימוש בסדר זה."));
                return Finish();
            }
            if (scenario.Browser != SignInTrial.Works)
            {
                Add(RecoveryStage.TargetedReview, RecoveryStageState.Next, T(
                    "First verify the same affected account in the browser, record the result in Sign-in symptoms & attempts, and repeat Check. Do not change the client yet.",
                    "Сначала проверьте тот же проблемный аккаунт в браузере, запишите результат в Sign-in symptoms & attempts и повторите Check. Пока не меняйте клиент.",
                    "תחילה בדוק את אותו חשבון בדפדפן, תעד את התוצאה בתסמיני כניסה וניסיונות וחזור על Check. אל תשנה עדיין את הלקוח."));
                return Finish();
            }
            Add(RecoveryStage.TargetedReview, RecoveryStageState.Conditional, OutlookSequence(target, decision.Action));
        }
        if (decision.Action is not (SmartRepairAction.VerifyAppSignIn or SmartRepairAction.ReviewRepairHistory))
            Add(RecoveryStage.RecommendedAction, RecoveryStageState.Next, decision.Heading + Environment.NewLine + decision.NextAction +
                (decision.SafeToOfferRepair ? Environment.NewLine + T(
                    "Use the existing confirmation and safety checks.", "Используйте существующее подтверждение и проверки безопасности.", "השתמש באישור ובבדיקות הבטיחות הקיימים.") : "") +
                (decision.NeedsAdminReview ? Environment.NewLine + T(
                    "Administrator review required; no settings are changed by this plan.",
                    "Требуется проверка администратора; план не меняет настройки.",
                    "נדרשת בדיקת מנהל; התוכנית אינה משנה הגדרות.") : ""));
        if (awaitingSignIn && postCheckComplete)
            Add(RecoveryStage.PostCheck, RecoveryStageState.Observed, T(
                "A complete local post-check was recorded after this session's direct repair. Compare Before / After.",
                "После локального ремонта в этом сеансе зафиксирован полный повторный Check. Сравните Before / After.",
                "תועדה בדיקה חוזרת מלאה לאחר התיקון הישיר בהפעלה זו. השווה לפני ואחרי."));
        else if (awaitingSignIn || decision.Action != SmartRepairAction.VerifyAppSignIn)
            Add(RecoveryStage.PostCheck, RecoveryStageState.Conditional, T(
                "After an approved change or failed operation, run Check again. A queued task is not a completed repair.",
                "После подтверждённого изменения или ошибки операции повторите Check. Назначенное задание не означает завершённый ремонт.",
                "לאחר שינוי מאושר או כשל פעולה בצע בדיקה מחדש. משימה בתור אינה תיקון שהושלם."));
        Add(RecoveryStage.AppSignIn,
            appReported ? RecoveryStageState.UserReported :
                awaitingSignIn || decision.Action == SmartRepairAction.VerifyAppSignIn ? RecoveryStageState.Next : RecoveryStageState.NotVerified,
            (appReported ? report + Environment.NewLine : "") +
            (resolved ? T("Review the separate current finding; other apps and sync remain unverified.",
                "Проверьте отдельный текущий признак; другие приложения и синхронизация не подтверждены.",
                "בדוק את הממצא הנפרד; יישומים אחרים וסנכרון לא אומתו.")
            : T("Open the affected desktop app with the same Microsoft account. Record its actual sign-in result. A working browser, installer exit or local Check does not replace this test.",
                "Откройте проблемное настольное приложение с тем же аккаунтом Microsoft. Подтвердите фактический результат входа. Браузер, завершение установщика и Check не заменяют этот тест.",
                "פתח את יישום שולחן העבודה המושפע עם אותו חשבון Microsoft ודווח על תוצאת הכניסה בפועל. דפדפן עובד, מתקין או בדיקה מקומית אינם תחליף.")));
        if (!resolved)
            Add(RecoveryStage.StillFails, RecoveryStageState.Conditional, T(
                "Record the current error and affected app in Sign-in symptoms & attempts. Review local history and Entra logs if authorized. Do not automatically escalate to deeper reset.",
                "Укажите текущую ошибку и приложение в Sign-in symptoms & attempts. Проверьте историю и, при наличии прав, журналы Entra. Не переходите автоматически к более глубокому сбросу.",
                "ציין את השגיאה הנוכחית ואת היישום המושפע. בדוק היסטוריה ויומני Entra אם מורשה. אין לעבור אוטומטית לאיפוס עמוק יותר."));
        return Finish();
    }

    private static bool OutlookSequenceSelfTest(DateTimeOffset now)
    {
        var classic = SignInScenarioEvidence.Empty with
        { Outlook = OutlookSymptom.ClassicLoading, Browser = SignInTrial.Works };
        var modern = classic with { Outlook = OutlookSymptom.NewLoading };
        var review = new SmartRepairDecision(SmartRepairAction.ReviewOutlook, "review", "", "next", false, false);
        RecoveryPlan Make(SignInScenarioEvidence scenario, SmartRepairDecision? d = null,
            DateTimeOffset? scan = null, bool own = true, bool complete = true,
            bool working = false, bool awaiting = false, RecentRepairHint? history = null,
            SignInTrial trial = SignInTrial.Unknown, SignInApplication app = SignInApplication.Unspecified) =>
            Build(d ?? review, scenario, own, complete, working, app, trial, awaiting, false,
                scan ?? now, history, now);
        RecoveryPlanStep? Targeted(RecoveryPlan p) => p.Steps.SingleOrDefault(x => x.Stage == RecoveryStage.TargetedReview);
        var runtime = review with { Action = SmartRepairAction.ReviewWebView2 };
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var cp = Make(classic);
                var np = Make(modern);
                var wp = Make(modern, runtime);
                var texts = new[] { Targeted(cp), Targeted(np), Targeted(wp) };
                if (texts.Any(x => x is not { State: RecoveryStageState.Conditional }) ||
                    texts.Select(x => x!.Instruction).Distinct(StringComparer.Ordinal).Count() != 3 ||
                    !cp.Steps.Select(x => x.Stage).SequenceEqual(new[] { RecoveryStage.Context, RecoveryStage.LocalCheck,
                        RecoveryStage.TargetedReview, RecoveryStage.RecommendedAction, RecoveryStage.PostCheck,
                        RecoveryStage.AppSignIn, RecoveryStage.StillFails })) return false;
                var stale = Make(classic, scan: now.AddMinutes(-2).AddTicks(-1));
                var unknown = Make(modern with { Browser = SignInTrial.Unknown });
                if (Targeted(stale)?.State != RecoveryStageState.NeedsReview ||
                    Targeted(unknown)?.State != RecoveryStageState.Next ||
                    stale.Steps.Length != 3 || unknown.Steps.Length != 3 ||
                    Targeted(Make(classic, scan: now.AddMinutes(-2)))?.State != RecoveryStageState.Conditional ||
                    Targeted(Make(modern, scan: now.AddTicks(1)))?.State != RecoveryStageState.NeedsReview ||
                    Targeted(Make(classic with { Browser = SignInTrial.Fails })) is not null ||
                    Targeted(Make(classic with { ClassicOutlook = SignInTrial.RedirectedToNew })) is not null ||
                    Targeted(Make(modern with { NewOutlook = SignInTrial.Works })) is not null ||
                    Targeted(Make(modern with { ClassicOutlook = SignInTrial.Fails })) is not null ||
                    Targeted(Make(classic, runtime)) is not null ||
                    Targeted(Make(classic, review with { SafeToOfferRepair = true })) is not null ||
                    Targeted(Make(classic, review with { NeedsAdminReview = true })) is not null ||
                    Targeted(Make(classic, review with { Action = SmartRepairAction.ReviewPolicy })) is not null ||
                    Targeted(Make(classic, own: false)) is not null ||
                    Targeted(Make(classic, complete: false)) is not null ||
                    Targeted(Make(classic, working: true)) is not null ||
                    Targeted(Make(classic, awaiting: true)) is not null ||
                    Targeted(Make(classic with { Reset = RepairAttempt.Queued })) is not null ||
                    Targeted(Make(classic, history: new(now.AddHours(-1), "Outlook", RecentRepairState.SignInStillFails))) is not null ||
                    Targeted(Make(classic, trial: SignInTrial.Fails, app: SignInApplication.NewOutlook)) is not null)
                    return false;
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }

    internal static bool SelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);
        var scenario = SignInScenarioEvidence.Empty with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works };
        var decision = new SmartRepairDecision(SmartRepairAction.ReviewTeams, "Teams", "", "Open Teams tools", false, false);
        RecoveryPlan Make(SmartRepairAction action, bool own = true, bool complete = true,
            bool works = false, SignInApplication app = SignInApplication.Unspecified, SignInTrial trial = SignInTrial.Unknown,
            bool awaiting = false, bool post = false, RecentRepairHint? hint = null) =>
            Build(decision with { Action = action }, scenario, own, complete, works, app, trial, awaiting, post, now, hint);
        var normal = Make(SmartRepairAction.ReviewTeams);
        var history = Make(SmartRepairAction.ReviewTeams, hint: new(now.AddHours(-1), "Teams", RecentRepairState.SignInStillFails));
        var pending = Make(SmartRepairAction.ReviewRepairHistory, awaiting: true, post: true);
        var resolved = Make(SmartRepairAction.None, works: true, app: SignInApplication.Teams, trial: SignInTrial.Works);
        var unrelated = Make(SmartRepairAction.ReviewPolicy, works: true, app: SignInApplication.Teams, trial: SignInTrial.Works);
        return OutlookSequenceSelfTest(now) && normal.Steps.Select(x => x.Stage).SequenceEqual(new[] { RecoveryStage.Context, RecoveryStage.LocalCheck,
                RecoveryStage.RecommendedAction, RecoveryStage.PostCheck, RecoveryStage.AppSignIn, RecoveryStage.StillFails }) &&
            normal.Format().Contains("Open Teams tools", StringComparison.Ordinal) &&
            Make(SmartRepairAction.ReviewTeams, own: false).Steps.Length == 1 &&
            Make(SmartRepairAction.ReviewTeams, complete: false).Steps.Length == 2 &&
            history.Steps[2].Stage == RecoveryStage.History &&
            pending.Steps.Single(x => x.Stage == RecoveryStage.PostCheck).State == RecoveryStageState.Observed &&
            pending.Steps.All(x => x.Stage != RecoveryStage.RecommendedAction) &&
            resolved.Steps.Length == 3 && resolved.Steps[^1].State == RecoveryStageState.UserReported &&
            unrelated.Steps.Any(x => x.Stage == RecoveryStage.RecommendedAction) &&
            Make(SmartRepairAction.VerifyAppSignIn).Steps.All(x => x.Stage != RecoveryStage.RecommendedAction) &&
            Make(SmartRepairAction.ReviewTeams, app: SignInApplication.Teams, trial: SignInTrial.Fails)
                .Steps.Single(x => x.Stage == RecoveryStage.AppSignIn).State == RecoveryStageState.UserReported;
    }
}

internal sealed class RecoveryPlanForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = true,
        ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
    };
    private readonly Label note = UiTheme.Caption(string.Empty);
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy plan", "Копировать план", "העתק תוכנית"), primary: true);
    private readonly Button close = AppToolsLayout.CloseButton();

    internal RecoveryPlanForm(RecoveryPlan plan)
    {
        Text = "Microsoft 365 Auth Repair v" + Repair.Version + " — " + RecoveryPlan.Title;
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(460, 330);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        ResponsiveLayout.FitInitialWindow(this, new Size(840, 640), new Size(1100, 830),
            widthFraction: 0.78, heightFraction: 0.78);
        note.Text = T("Current case only. This window does not execute repairs.",
            "Только текущий случай. Это окно не запускает ремонт.",
            "המקרה הנוכחי בלבד. חלון זה אינו מפעיל תיקונים.");
        output.Text = plan.Format();
        output.AccessibleName = RecoveryPlan.Title;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), ColumnCount = 1, RowCount = 3 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(note, 0, 0);
        root.Controls.Add(output, 0, 1);
        var actions = AppToolsLayout.Actions(copy, close);
        root.Controls.Add(actions, 0, 2);
        root.SizeChanged += (_, _) =>
        {
            note.MaximumSize = new Size(Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 14), 0);
            AppToolsLayout.FitButtons(actions, root.ClientSize.Width - root.Padding.Horizontal);
        };
        Controls.Add(ResponsiveLayout.Center(this, root, 1100));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(copy, UiGlyph.Save, primary: true);
        UiIcons.TrackDpi(this);
        copy.Click += (_, _) =>
        {
            try { if (output.TextLength > 0) Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { note.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        output.RightToLeft = RightToLeft.No;
    }

    internal static bool SelfTest()
    {
        var plan = RecoveryPlan.Build(new(SmartRepairAction.ReviewTeams, "Teams", "", "Open Teams tools", false, false),
            SignInScenarioEvidence.Empty, true, true, false, SignInApplication.Unspecified,
            SignInTrial.Unknown, false, false, DateTimeOffset.UtcNow, null);
        using var form = new RecoveryPlanForm(plan);
        form.CreateControl();
        return form.output.ReadOnly && form.output.WordWrap &&
            form.output.Text.Contains("Open Teams tools", StringComparison.Ordinal) &&
            form.CancelButton == form.close && form.output.Parent is not null &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 2);
    }
}
