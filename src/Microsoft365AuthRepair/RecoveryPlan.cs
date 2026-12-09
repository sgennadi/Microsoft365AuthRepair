using System.Drawing;
using System.Text;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Presentation only: never authorize or run a command or import a past
// Microsoft account. The existing Smart Repair decision remains authoritative.
internal enum RecoveryStage { Context, LocalCheck, History, RecommendedAction, PostCheck, AppSignIn, StillFails, TargetedReview, SyncVerification, ScopeReview, LoadingHistory, EnterpriseReview, EvidenceReview, GuidedReview }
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
        RecoveryStage.LoadingHistory => T("Loading: recorded recovery observations", "Loading: наблюдения восстановления", "טעינה: תצפיות התאוששות מתועדות"),
        RecoveryStage.EnterpriseReview => T("Separate FSLogix review", "Отдельная проверка FSLogix", "בדיקת FSLogix נפרדת"),
        RecoveryStage.EvidenceReview => T("Why this step", "Почему выбран этот шаг", "מדוע נבחר שלב זה"),
        RecoveryStage.GuidedReview => T("Before guided repair", "Перед рекомендованным ремонтом", "לפני תיקון מונחה"),
        RecoveryStage.RecommendedAction => T("Recommended action", "Рекомендованное действие", "פעולה מומלצת"),
        RecoveryStage.TargetedReview => T("Application recovery sequence", "Последовательность восстановления приложения", "סדר התאוששות היישום"),
        RecoveryStage.SyncVerification => T("OneDrive synchronization", "Синхронизация OneDrive", "סנכרון OneDrive"),
        RecoveryStage.ScopeReview => T("Application selection", "Выбор приложения", "בחירת יישום"),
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

    private static string OutlookSequence(SignInApplication target, SmartRepairAction action, string? windowFirst = null)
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
        string prefix = windowFirst is null ? "" : T(
            "Before reviewing components, review the current window/startup:", "Перед проверкой компонентов уточните состояние окна или запуска:", "לפני בדיקת רכיבים, בדוק את מצב החלון או ההפעלה:") +
            Environment.NewLine + windowFirst + Environment.NewLine + T(
            "Continue with the following only if the symptom persists after a fresh Check.", "Продолжайте только если после нового Check симптом сохраняется.", "המשך רק אם התסמין נמשך לאחר Check חדש.") + Environment.NewLine;
        return prefix + first + Environment.NewLine + T(
            "2) Stop if the browser trial fails, the account or session changes, policy blocks the action, or evidence is inconclusive. Review with IT; no automatic reset.",
            "2) Остановитесь при ошибке в браузере, смене аккаунта или сеанса, блокировке политикой либо неполных данных. Проверьте с IT; без автоматического сброса.",
            "2) עצור אם הבדיקה בדפדפן נכשלת, החשבון או ההפעלה משתנים, מדיניות חוסמת או המידע אינו מספיק. בדוק עם IT; ללא איפוס אוטומטי.") +
            Environment.NewLine + T(
            "3) After any separately approved change, run Check again, then verify the same account in the selected Outlook client. Stop when sign-in works; if it still fails, record the error instead of repeating a reset.",
            "3) После отдельно согласованного изменения повторите Check и проверьте тот же аккаунт в выбранном Outlook. Если вход работает, остановитесь; если нет — запишите ошибку вместо повторного сброса.",
            "3) לאחר שינוי שאושר בנפרד, חזור על Check ובדוק את אותו חשבון בלקוח Outlook שנבחר. עצור אם הכניסה מצליחה; אחרת תעד את השגיאה במקום לחזור על איפוס.");
    }

    private static SignInApplication ScopedTeamsOrOneDrive(SmartRepairDecision decision, SignInScenarioEvidence scenario)
    {
        if (decision.SafeToOfferRepair || decision.NeedsAdminReview)
            return SignInApplication.Unspecified;
        var target = AppSignInAttribution.Target(scenario);
        if (target == SignInApplication.Teams && scenario.HasTeamsScenario &&
            decision.Action is (SmartRepairAction.ReviewTeams or SmartRepairAction.ReviewWebView2))
            return target;
        if (target == SignInApplication.OneDrive && scenario.HasOneDriveScenario &&
            decision.Action == SmartRepairAction.ReviewOneDrive)
            return target;
        return SignInApplication.Unspecified;
    }

    // Presentation-only step. The existing app tools remain responsible for
    // rechecking user/session, history, packages, eligibility and consent.
    private static (RecoveryPlanStep Step, bool Stop) TeamsOrOneDriveSequence(
        SignInApplication target, SmartRepairAction action, SignInScenarioEvidence scenario,
        DateTimeOffset started, DateTimeOffset now)
    {
        (RecoveryPlanStep, bool) Pause(string instruction, RecoveryStageState state = RecoveryStageState.NeedsReview) =>
            (new(RecoveryStage.TargetedReview, state, AppSignInAttribution.Label(target) + " — " + instruction), true);
        if (!OutlookDecisionEvidence.Fresh(started, now))
            return Pause(T("Repeat Check as the affected user before using this sequence.",
                "Повторите Check от имени проблемного пользователя перед использованием этого плана.",
                "חזור על Check כמשתמש המושפע לפני שימוש בסדר זה."));
        var web = target == SignInApplication.Teams ? scenario.TeamsWeb : scenario.OneDriveWeb;
        if (web == SignInTrial.Fails)
            return Pause(T("The same application's web trial failed. Review the account, service and access policy with IT. Do not reset the desktop client for this result.",
                "Проверка этого приложения в браузере не прошла. Проверьте аккаунт, сервис и политику доступа с IT. Не сбрасывайте настольный клиент из-за этого результата.",
                "הבדיקה בדפדפן עבור יישום זה נכשלה. בדוק חשבון, שירות ומדיניות גישה עם IT. אין לאפס את היישום המקומי בשל תוצאה זו."));
        if (web != SignInTrial.Works)
            return Pause(T("Verify the same account in this application's web version, record its result in Sign-in symptoms & attempts, and repeat Check. Do not change the client yet.",
                "Проверьте тот же аккаунт в веб-версии именно этого приложения, запишите результат в Sign-in symptoms & attempts и повторите Check. Пока не меняйте клиент.",
                "בדוק את אותו חשבון בגרסת הדפדפן של יישום זה, תעד את התוצאה בתסמיני כניסה וניסיונות וחזור על Check. אין לשנות עדיין את היישום."),
                web == SignInTrial.Unknown ? RecoveryStageState.Next : RecoveryStageState.NeedsReview);
        string first = target == SignInApplication.Teams
            ? action == SmartRepairAction.ReviewWebView2
                ? T("1) Open WebView2 Tools first. Review a fresh local check and, only with separate approval, an isolated initialization test. Do not reinstall shared Runtime automatically.",
                    "1) Сначала откройте WebView2 Tools. Выполните свежий Check и только отдельно согласованный тест запуска. Не переустанавливайте общий Runtime автоматически.",
                    "1) התחל בכלי WebView2. בצע בדיקה מקומית חדשה ובדיקת אתחול מבודדת באישור נפרד בלבד. אין להתקין מחדש Runtime משותף אוטומטית.")
                : T("1) Open Teams Tools and review the current-user package and WebView2. If the tool verifies eligibility, consider Windows app Repair, not Reset.",
                    "1) Откройте Teams Tools, проверьте пакет текущего пользователя и WebView2. Если инструмент подтвердит допустимость, рассмотрите штатный Repair Windows, но не Reset.",
                    "1) פתח כלי Teams ובדוק את החבילה של המשתמש הנוכחי ואת WebView2. אם הכלי מאמת התאמה, שקול תיקון Windows, לא איפוס.")
            : scenario.OneDrive == OneDriveSymptom.SyncFails
                ? T("1) Protect unsynced work. In OneDrive Repair review account, installation, network and pending operations. In the client check paused sync, reported sync errors and available storage; do not unlink the account or delete local files.",
                    "1) Сохраните несинхронизированные данные. В OneDrive Repair проверьте аккаунт, установку, сеть и незавершённые операции. В клиенте проверьте паузу синхронизации, ошибки и свободное место; не отвязывайте аккаунт и не удаляйте локальные файлы.",
                    "1) הגן על עבודה שלא סונכרנה. ב-OneDrive Repair בדוק חשבון, התקנה, רשת ופעולות ממתינות. ביישום בדוק השהיית סנכרון, שגיאות ומקום פנוי; אין לנתק חשבון או למחוק קבצים מקומיים.")
                : T("1) Open OneDrive Repair and review fresh account, installation, network and pending-operation evidence. Protect unsynced work; consider a normal restart only if the existing tool allows it and you approve.",
                    "1) Откройте OneDrive Repair, проверьте актуальные данные аккаунта, установки, сети и незавершённых операций. Сохраните несинхронизированные данные; штатный Restart — только если инструмент разрешает и вы согласны.",
                    "1) פתח OneDrive Repair ובדוק מידע עדכני על חשבון, התקנה, רשת ופעולות ממתינות. הגן על עבודה שלא סונכרנה; שקול הפעלה מחדש רגילה רק אם הכלי מאפשר ובאישורך.");
        string last = target == SignInApplication.OneDrive && scenario.OneDrive == OneDriveSymptom.SyncFails
            ? T("3) After any approved change, repeat Check. Verify actual sign-in AND synchronization separately in OneDrive; report sync errors even when sign-in works.",
                "3) После любого согласованного изменения повторите Check. Отдельно проверьте фактический вход И синхронизацию OneDrive; запишите ошибки синхронизации даже при рабочем входе.",
                "3) לאחר שינוי מאושר חזור על Check. אמת כניסה וסנכרון בנפרד ב-OneDrive; דווח על שגיאות סנכרון גם אם הכניסה פועלת.")
            : T("3) After any approved change, repeat Check and verify actual desktop sign-in with the same account. Stop further identity repair when it works; if it fails, record the error instead of repeating a reset.",
                "3) После согласованного изменения повторите Check и проверьте фактический вход в клиент с тем же аккаунтом. Если вход работает, остановите ремонт авторизации; если нет — запишите ошибку вместо повторного сброса.",
                "3) לאחר שינוי מאושר חזור על Check ואמת כניסה בפועל ליישום עם אותו חשבון. עצור תיקון זהות נוסף כשהכניסה פועלת; אם לא, תעד את השגיאה במקום לחזור על איפוס.");
        string instruction = first + Environment.NewLine + T(
            "2) Stop if the account or session changes, policy blocks the operation, evidence is inconclusive or an earlier operation is unresolved. No automatic reset.",
            "2) Остановитесь при смене аккаунта или сеанса, блокировке политикой, неполных данных или незавершённой предыдущей операции. Без автоматического сброса.",
            "2) עצור אם החשבון או ההפעלה משתנים, מדיניות חוסמת, המידע אינו מספיק או פעולה קודמת לא הוכרעה. ללא איפוס אוטומטי.") +
            Environment.NewLine + last;
        return (new(RecoveryStage.TargetedReview, RecoveryStageState.Conditional, instruction), false);
    }

    // Reuse the same categorical findings as the technical details. This
    // is a bounded, independent advisory, not a new repair gate, diagnosis
    // of the current container, or replacement for the selected app checks.
    private static RecoveryPlanStep? EnterpriseStep(SmartRepairDecision decision,
        DesktopEnvironmentSnapshot? environment)
    {
        if (decision.NeedsAdminReview || environment is not { Context: "CURRENT_USER" } ||
            decision.Action is not (SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewTeams or
                SmartRepairAction.ReviewOneDrive or SmartRepairAction.ReviewWebView2 or
                SmartRepairAction.ReRegisterWam or SmartRepairAction.ConsiderDeepWamRepair))
            return null;
        var findings = environment.ReviewFindings();
        if (findings.Length == 0) return null;
        const int limit = 4;
        string text = T(
            "Review these separate FSLogix findings with IT before considering further identity changes. Stored records may be stale or shared across sessions. No current VHDX lock, storage failure, mounted container or sign-in cause is established.",
            "До дальнейших изменений авторизации проверьте с IT эти отдельные признаки FSLogix. Сохранённые записи могут быть устаревшими или общими для сеансов. Текущая блокировка VHDX, отказ хранилища, подключение контейнера и причина ошибки входа не установлены.",
            "בדוק עם IT ממצאי FSLogix נפרדים לפני שינויי זהות נוספים. הרשומות עשויות להיות ישנות או משותפות להפעלות. נעילת VHDX כעת, כשל אחסון, חיבור מכולה וסיבת כשל כניסה לא אומתו.") +
            Environment.NewLine + string.Join(Environment.NewLine, findings.Take(limit).Select(x => "• " + x));
        if (findings.Length > limit)
            text += Environment.NewLine + T("Additional findings: see Remote Desktop / FSLogix in technical details.",
                "Дополнительные признаки: см. Remote Desktop / FSLogix в технических подробностях.",
                "ממצאים נוספים: ראה שולחן עבודה מרוחק / FSLogix בפרטים הטכניים.");
        text += Environment.NewLine + T(
            "This advisory does not change the existing recommendation or authorize any repair. Do not detach disks, restart FSLogix, change permissions, or sign out another session.",
            "Эта рекомендация не меняет существующее решение и не разрешает ремонт. Не отключайте диски, не перезапускайте FSLogix, не меняйте права и не завершайте чужой сеанс.",
            "המלצה זו אינה משנה את ההחלטה הקיימת ואינה מתירה תיקון. אין לנתק דיסקים, להפעיל מחדש FSLogix, לשנות הרשאות או לסיים הפעלה אחרת.");
        return new(RecoveryStage.EnterpriseReview, RecoveryStageState.NeedsReview, text);
    }

    // Evidence may explain the chosen investigation but never replace
    // the decision or put a conflicting local action ahead of an IT review.
    private static bool Explains(RootCauseCorrelationKind kind, SmartRepairDecision decision) => kind switch
    {
        RootCauseCorrelationKind.RequiredBrokerMissing => decision.Action == SmartRepairAction.ReRegisterWam &&
            !decision.NeedsAdminReview,
        RootCauseCorrelationKind.CryptoAndTpm => decision.Action == SmartRepairAction.ReviewTpmState,
        RootCauseCorrelationKind.CryptoAndProfile => decision.Action == SmartRepairAction.ReviewUserProfile,
        RootCauseCorrelationKind.CryptoAndDomain => decision.Action == SmartRepairAction.ReviewWritableDc,
        RootCauseCorrelationKind.MatchingTokenCode => decision.Action == SmartRepairAction.ReviewSignInError &&
            !decision.NeedsAdminReview,
        RootCauseCorrelationKind.DesktopWebAndRuntime => decision.Action is
            (SmartRepairAction.ReviewWebView2 or SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewTeams) &&
            !decision.NeedsAdminReview,
        RootCauseCorrelationKind.AccessErrorAndLocalFinding => decision.Action == SmartRepairAction.ReviewSignInError &&
            decision.NeedsAdminReview,
        _ => false
    };

    internal static RecoveryPlan Build(SmartRepairDecision decision, SignInScenarioEvidence scenario,
        bool ownLimitedContext, bool completeScan, bool reportedWorking,
        SignInApplication reportedApp, SignInTrial reportedTrial,
        bool awaitingSignIn, bool postCheckComplete, DateTimeOffset scanStarted, RecentRepairHint? history,
        DateTimeOffset? evaluatedUtc = null, RecentRepairSnapshot? historySnapshot = null,
        OutlookProcessSnapshot? loadingProcesses = null, DesktopEnvironmentSnapshot? environment = null,
        RootCauseAssessment? causes = null)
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
        bool syncScenario = scenario.OneDrive == OneDriveSymptom.SyncFails &&
            AppSignInAttribution.Target(scenario) == SignInApplication.OneDrive;
        // A sign-in report cannot resolve a synchronization complaint.
        bool resolved = reportedWorking && appReported && reportedTrial == SignInTrial.Works && !syncScenario;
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
        // This independent advisory step does not change the existing decision,
        // repair eligibility, history stop gates, or the current sign-in result.
        var evaluated = evaluatedUtc ?? DateTimeOffset.UtcNow;
        if (!reportedWorking && !decision.NeedsAdminReview && historySnapshot is not null &&
            OutlookDecisionEvidence.Fresh(scanStarted, evaluated) &&
            LoadingHistoryReview.Build(historySnapshot, scenario, evaluated) is { } loading)
            steps.Add(loading);
        bool appReview = decision.Action is SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewTeams
            or SmartRepairAction.ReviewOneDrive or SmartRepairAction.ReviewWebView2;
        bool priorRepairFailed = scenario.Reregister == RepairAttempt.StillFails ||
            scenario.Reset == RepairAttempt.StillFails || scenario.Deep == RepairAttempt.StillFails;
        bool historyReview = history is not null || decision.Action == SmartRepairAction.ReviewRepairHistory ||
            scenario.HasPendingOrFailedCommand || (appReview && (priorRepairFailed || awaitingSignIn));
        if (historyReview)
            Add(RecoveryStage.History, RecoveryStageState.NeedsReview, (history is null ? "" :
                history.Format() + Environment.NewLine) +
                (decision.Action == SmartRepairAction.ReviewRepairHistory
                    ? decision.Heading + Environment.NewLine + decision.Explanation + Environment.NewLine +
                        decision.NextAction + Environment.NewLine : "") + T(
                "Review Repair History or Task status & user logs. Do not repeat unresolved or unsuccessful operations.",
                "Проверьте Repair History или Task status & user logs. Не повторяйте незавершённые или неудачные операции.",
                "בדוק את היסטוריית התיקונים או מצב המשימות. אין לחזור על פעולות שלא הוכרעו או נכשלו."));
        bool ambiguousApp = appReview && AppSignInAttribution.Target(scenario) == SignInApplication.Multiple;
        if (ambiguousApp)
            Add(RecoveryStage.ScopeReview, RecoveryStageState.NeedsReview, T(
                "Several affected clients are reported. Isolate one application's symptom and repeat Check. Do not use one app's result to justify another app's repair.",
                "Указано несколько проблемных клиентов. Выделите симптом одного приложения и повторите Check. Результат одного приложения не обосновывает ремонт другого.",
                "דווחו כמה יישומים מושפעים. בודד תסמין של יישום אחד וחזור על Check. תוצאה של יישום אחד אינה מצדיקה תיקון של אחר."));
        // Use the same stop gate for both targeted and generic app advice.
        // An administrator/policy decision outside app review remains visible.
        bool deferAppRecommendation = appReview && (historyReview || ambiguousApp || reportedWorking);
        bool canOfferSequence = !deferAppRecommendation && !awaitingSignIn && !reportedWorking && !appReported;

        bool guided = decision.Action is SmartRepairAction.ReRegisterWam or SmartRepairAction.ConsiderDeepWamRepair;
        // The plan cannot dispatch. Avoid presenting an unavailable guided
        // action as the next step. Use the existing execution freshness limit,
        // preserve history first, and leave post-check/sign-in steps visible.
        bool guidedHeld = guided && (!decision.SafeToOfferRepair || decision.NeedsAdminReview ||
            historyReview || reportedWorking || (awaitingSignIn && !appReported) ||
            !SmartRepairEngine.GuidedScanFresh(scanStarted, evaluated));
        if (guidedHeld)
        {
            var instruction = historyReview || (awaitingSignIn && !appReported)
                ? T("Resolve the previous operation and verify actual sign-in before another guided repair.",
                    "Уточните результат предыдущей операции и проверьте фактический вход до нового рекомендованного ремонта.",
                    "אמת את תוצאת הפעולה הקודמת ואת הכניסה בפועל לפני תיקון מונחה נוסף.")
                : !SmartRepairEngine.GuidedScanFresh(scanStarted, evaluated)
                    ? T("The Check result is too old or its time is invalid. Repeat Check as the affected user.",
                        "Результат Check устарел или его время некорректно. Повторите Check от проблемного пользователя.",
                        "תוצאת Check ישנה מדי או שזמנה אינו תקין. חזור על Check כמשתמש המושפע.")
                    : T("The existing decision does not offer guided repair for this case. Review its safety requirements and current sign-in result.",
                        "Текущая рекомендация не разрешает рекомендованный ремонт для этого случая. Проверьте условия безопасности и результат входа.",
                        "ההחלטה הקיימת אינה מציעה תיקון מונחה למקרה זה. בדוק דרישות בטיחות ותוצאת כניסה.");
            Add(RecoveryStage.GuidedReview, RecoveryStageState.NeedsReview, instruction);
        }
        if (!historyReview && !guidedHeld && !deferAppRecommendation && !awaitingSignIn && !reportedWorking &&
            !appReported && AppSignInAttribution.Target(scenario) != SignInApplication.Multiple &&
            OutlookDecisionEvidence.Fresh(scanStarted, evaluated) &&
            causes is { Coverage: RootCauseCoverage.Complete })
        {
            var relevant = causes.Correlations.Where(c => Explains(c, decision)).Distinct().ToArray();
            if (relevant.Length != 0)
                Add(RecoveryStage.EvidenceReview, RecoveryStageState.NeedsReview,
                    string.Join(Environment.NewLine, relevant.Select(RootCauseCorrelation.Describe)));
        }
        // History, explicit administrator/policy decisions, ambiguous apps
        // and actual sign-in verification remain ahead of new advice.
        if (!historyReview && !guidedHeld && !ambiguousApp && !awaitingSignIn && !reportedWorking &&
            !priorRepairFailed && AppSignInAttribution.Target(scenario) != SignInApplication.Multiple &&
            (!appReported || reportedTrial != SignInTrial.Works) &&
            OutlookDecisionEvidence.Fresh(scanStarted, evaluated) &&
            EnterpriseStep(decision, environment) is { } enterprise)
            steps.Add(enterprise);
        var target = canOfferSequence ? ScopedOutlook(decision, scenario) : SignInApplication.Unspecified;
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
            string? windowFirst = decision.Action == SmartRepairAction.ReviewOutlook
                ? OutlookDecisionEvidence.LoadingWindowGuidance(scenario, loadingProcesses) : null;
            Add(RecoveryStage.TargetedReview, RecoveryStageState.Conditional, OutlookSequence(target, decision.Action, windowFirst));
        }
        var appTarget = canOfferSequence ? ScopedTeamsOrOneDrive(decision, scenario) : SignInApplication.Unspecified;
        if (appTarget != SignInApplication.Unspecified)
        {
            var next = TeamsOrOneDriveSequence(appTarget, decision.Action, scenario, scanStarted,
                evaluatedUtc ?? DateTimeOffset.UtcNow);
            steps.Add(next.Step);
            if (next.Stop) return Finish();
        }
        if (!deferAppRecommendation && !guidedHeld && decision.Action is not (SmartRepairAction.None or
            SmartRepairAction.VerifyAppSignIn or SmartRepairAction.ReviewRepairHistory))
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
        else if (awaitingSignIn || decision.Action is not (SmartRepairAction.VerifyAppSignIn or SmartRepairAction.None))
            Add(RecoveryStage.PostCheck, RecoveryStageState.Conditional, T(
                "After an approved change or failed operation, run Check again. A queued task is not a completed repair.",
                "После подтверждённого изменения или ошибки операции повторите Check. Назначенное задание не означает завершённый ремонт.",
                "לאחר שינוי מאושר או כשל פעולה בצע בדיקה מחדש. משימה בתור אינה תיקון שהושלם."));
        Add(RecoveryStage.AppSignIn,
            appReported ? RecoveryStageState.UserReported :
                awaitingSignIn || decision.Action == SmartRepairAction.VerifyAppSignIn ? RecoveryStageState.Next : RecoveryStageState.NotVerified,
            (appReported ? report + Environment.NewLine : "") +
            (syncScenario && appReported && reportedApp == SignInApplication.OneDrive && reportedTrial == SignInTrial.Works
            ? T("Sign-in was reported working. Synchronization is a separate, unverified outcome.",
                "Вход работает по словам пользователя. Синхронизация — отдельный, неподтверждённый результат.",
                "הכניסה פועלת לפי דיווח המשתמש. סנכרון הוא תוצאה נפרדת שלא אומתה.")
            : resolved ? T("Review the separate current finding; other apps and sync remain unverified.",
                "Проверьте отдельный текущий признак; другие приложения и синхронизация не подтверждены.",
                "בדוק את הממצא הנפרד; יישומים אחרים וסנכרון לא אומתו.")
            : T("Open the affected desktop app with the same Microsoft account. Record its actual sign-in result. A working browser, installer exit or local Check does not replace this test.",
                "Откройте проблемное настольное приложение с тем же аккаунтом Microsoft. Подтвердите фактический результат входа. Браузер, завершение установщика и Check не заменяют этот тест.",
                "פתח את יישום שולחן העבודה המושפע עם אותו חשבון Microsoft ודווח על תוצאת הכניסה בפועל. דפדפן עובד, מתקין או בדיקה מקומית אינם תחליף.")));
        if (syncScenario)
            Add(RecoveryStage.SyncVerification, RecoveryStageState.NotVerified, T(
                "Check OneDrive's actual sync status and errors for the affected account; preserve unsynced data. Local Check, a running client and successful sign-in are not evidence of completed uploads or downloads.",
                "Проверьте фактическое состояние синхронизации и ошибки OneDrive для проблемного аккаунта; сохраните несинхронизированные данные. Локальный Check, запущенный клиент и успешный вход не подтверждают завершение загрузки или скачивания.",
                "בדוק את מצב הסנכרון והשגיאות בפועל עבור החשבון המושפע; הגן על נתונים שלא סונכרנו. בדיקה מקומית, יישום פועל וכניסה מוצלחת אינם הוכחה להשלמת העלאה או הורדה."));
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

    private static bool TeamsOneDriveSequenceSelfTest(DateTimeOffset now)
    {
        var teams = SignInScenarioEvidence.Empty with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works };
        var one = SignInScenarioEvidence.Empty with { OneDrive = OneDriveSymptom.Loading, OneDriveWeb = SignInTrial.Works };
        var sync = one with { OneDrive = OneDriveSymptom.SyncFails };
        var review = new SmartRepairDecision(SmartRepairAction.ReviewTeams, "review", "", "next", false, false);
        RecoveryPlan Make(SignInScenarioEvidence scenario, SmartRepairAction action,
            DateTimeOffset? scan = null, bool own = true, bool complete = true, bool working = false,
            bool awaiting = false, RecentRepairHint? history = null, SignInTrial trial = SignInTrial.Unknown,
            SignInApplication app = SignInApplication.Unspecified, bool admin = false, bool eligible = false) =>
            Build(review with { Action = action, NeedsAdminReview = admin, SafeToOfferRepair = eligible },
                scenario, own, complete, working, app, trial, awaiting, false, scan ?? now, history, now);
        RecoveryPlanStep? Targeted(RecoveryPlan p) => p.Steps.SingleOrDefault(x => x.Stage == RecoveryStage.TargetedReview);
        var t = SmartRepairAction.ReviewTeams;
        var o = SmartRepairAction.ReviewOneDrive;
        var w = SmartRepairAction.ReviewWebView2;
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var syncPlan = Make(sync, o);
                var texts = new[] { Targeted(Make(teams, t)), Targeted(Make(teams, w)),
                    Targeted(Make(one, o)), Targeted(syncPlan) };
                if (texts.Any(x => x is not { State: RecoveryStageState.Conditional }) ||
                    texts.Select(x => x!.Instruction).Distinct(StringComparer.Ordinal).Count() != 4 ||
                    syncPlan.Steps.Single(x => x.Stage == RecoveryStage.SyncVerification).State != RecoveryStageState.NotVerified ||
                    Make(one, o).Steps.Any(x => x.Stage == RecoveryStage.SyncVerification)) return false;
                foreach (var (scenario, action) in new[] { (teams, t), (one, o) })
                {
                    var stale = Make(scenario, action, scan: now.AddMinutes(-2).AddTicks(-1));
                    if (stale.Steps.Length != 3 || Targeted(stale)?.State != RecoveryStageState.NeedsReview ||
                        Targeted(Make(scenario, action, scan: now.AddMinutes(-2)))?.State != RecoveryStageState.Conditional ||
                        Targeted(Make(scenario, action, scan: now.AddTicks(1)))?.State != RecoveryStageState.NeedsReview ||
                        Targeted(Make(scenario, action, own: false)) is not null ||
                        Targeted(Make(scenario, action, complete: false)) is not null ||
                        Targeted(Make(scenario, action, admin: true)) is not null ||
                        Targeted(Make(scenario, action, eligible: true)) is not null ||
                        Targeted(Make(scenario, action, working: true)) is not null ||
                        Targeted(Make(scenario, action, awaiting: true)) is not null ||
                        Targeted(Make(scenario with { Reset = RepairAttempt.Queued }, action)) is not null ||
                        Make(scenario with { Deep = RepairAttempt.StillFails }, action).Steps.All(x => x.Stage != RecoveryStage.History) ||
                        Targeted(Make(scenario, action, history: new(now.AddHours(-1), "App", RecentRepairState.SignInStillFails))) is not null ||
                        Targeted(Make(scenario, SmartRepairAction.ReviewPolicy)) is not null ||
                        Targeted(Make(scenario with { ClassicOutlook = SignInTrial.Fails }, action)) is not null)
                        return false;
                }
                var unknownTeams = Make(teams with { TeamsWeb = SignInTrial.Unknown, Browser = SignInTrial.Works }, t);
                var unknownOne = Make(one with { OneDriveWeb = SignInTrial.Unknown, TeamsWeb = SignInTrial.Works }, o);
                var failedTeams = Make(teams with { TeamsWeb = SignInTrial.Fails }, t);
                var failedOne = Make(one with { OneDriveWeb = SignInTrial.Fails }, o);
                if (Targeted(unknownTeams)?.State != RecoveryStageState.Next || unknownTeams.Steps.Length != 3 ||
                    Targeted(unknownOne)?.State != RecoveryStageState.Next || unknownOne.Steps.Length != 3 ||
                    Targeted(failedTeams)?.State != RecoveryStageState.NeedsReview || failedTeams.Steps.Length != 3 ||
                    Targeted(failedOne)?.State != RecoveryStageState.NeedsReview || failedOne.Steps.Length != 3 ||
                    Targeted(Make(one with { OneDriveWeb = SignInTrial.NotAvailable }, o))?.State != RecoveryStageState.NeedsReview ||
                    Targeted(Make(one, w)) is not null ||
                    Targeted(Make(teams with { OneDrive = OneDriveSymptom.Loading }, t)) is not null)
                    return false;
                var signedIn = Make(sync, o, working: true, trial: SignInTrial.Works, app: SignInApplication.OneDrive);
                var contradictory = Make(sync, SmartRepairAction.None, working: true, trial: SignInTrial.Works, app: SignInApplication.OneDrive);
                if (Targeted(signedIn) is not null ||
                    signedIn.Steps.Single(x => x.Stage == RecoveryStage.AppSignIn).State != RecoveryStageState.UserReported ||
                    signedIn.Steps.Single(x => x.Stage == RecoveryStage.SyncVerification).State != RecoveryStageState.NotVerified ||
                    contradictory.Steps.All(x => x.Stage != RecoveryStage.SyncVerification) ||
                    contradictory.Steps.Any(x => x.Stage is RecoveryStage.RecommendedAction or RecoveryStage.PostCheck)) return false;
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }

    private static bool AppReviewStopSelfTest(DateTimeOffset now)
    {
        var empty = SignInScenarioEvidence.Empty;
        var cases = new[]
        {
            (empty with { Outlook = OutlookSymptom.ClassicLoading, Browser = SignInTrial.Works }, SmartRepairAction.ReviewOutlook),
            (empty with { Outlook = OutlookSymptom.NewLoading, Browser = SignInTrial.Works }, SmartRepairAction.ReviewWebView2),
            (empty with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works }, SmartRepairAction.ReviewTeams),
            (empty with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works }, SmartRepairAction.ReviewWebView2),
            (empty with { OneDrive = OneDriveSymptom.SyncFails, OneDriveWeb = SignInTrial.Works }, SmartRepairAction.ReviewOneDrive)
        };
        bool Has(RecoveryPlan plan, RecoveryStage stage) => plan.Steps.Any(x => x.Stage == stage);
        bool Deferred(RecoveryPlan plan) => !Has(plan, RecoveryStage.RecommendedAction) && !Has(plan, RecoveryStage.TargetedReview);
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                foreach (var (scenario, action) in cases)
                {
                    var decision = new SmartRepairDecision(action, "review", "", "next", false, false);
                    RecoveryPlan Plan(SignInScenarioEvidence s, RecentRepairHint? history = null, bool awaiting = false,
                        SmartRepairDecision? d = null) => Build(d ?? decision, s, true, true, false,
                            SignInApplication.Unspecified, SignInTrial.Unknown, awaiting, false, now, history, now);
                    if (!Has(Plan(scenario), RecoveryStage.RecommendedAction)) return false;
                    foreach (var state in Enum.GetValues<RecentRepairState>())
                    {
                        var p = Plan(scenario, new(now.AddHours(-1), "App", state));
                        if (!Deferred(p) || !Has(p, RecoveryStage.History)) return false;
                    }
                    foreach (var attempt in new[] { RepairAttempt.Queued, RepairAttempt.CommandFailed,
                        RepairAttempt.AwaitingSignIn, RepairAttempt.StillFails })
                    {
                        foreach (var changed in new[] { scenario with { Reregister = attempt },
                            scenario with { Reset = attempt }, scenario with { Deep = attempt } })
                        {
                            var p = Plan(changed);
                            if (!Deferred(p) || !Has(p, RecoveryStage.History)) return false;
                        }
                    }
                    var waiting = Plan(scenario, awaiting: true);
                    var multiple = Plan(scenario.HasClassicOutlookScenario
                        ? scenario with { NewOutlook = SignInTrial.Fails }
                        : scenario with { ClassicOutlook = SignInTrial.Fails });
                    var policy = Plan(scenario with { Reset = RepairAttempt.Queued },
                        d: decision with { Action = SmartRepairAction.ReviewPolicy, NeedsAdminReview = true });
                    if (!Deferred(waiting) || !Has(waiting, RecoveryStage.History) ||
                        !Deferred(multiple) || !Has(multiple, RecoveryStage.ScopeReview) ||
                        !Has(policy, RecoveryStage.RecommendedAction) || !Has(policy, RecoveryStage.History))
                        return false;
                }
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }

    private static bool EnterpriseReviewSelfTest(DateTimeOffset now)
    {
        var scenario = SignInScenarioEvidence.Empty with { Outlook = OutlookSymptom.NewLoading, Browser = SignInTrial.Works };
        var decision = new SmartRepairDecision(SmartRepairAction.ReviewOutlook, "review", "explanation", "next", false, false);
        var environment = new DesktopEnvironmentSnapshot("CURRENT_USER", "RDP", "PRESENT", "ENABLED",
            "DISABLED", "NOT_SET", "OPEN_ATTACH_ERROR_RECORDED", "NO_RECORD", "NO_RECORD")
            { ProfileError = "SHARING_OR_LOCK_RECORDED" };
        var neutral = environment with { ProfileRecord = "NO_RECORD", ProfileError = "NO_RECORD" };
        RecoveryPlan Make(DesktopEnvironmentSnapshot? env, SmartRepairDecision? d = null,
            SignInScenarioEvidence? s = null, bool own = true, bool complete = true, bool working = false,
            bool awaiting = false, DateTimeOffset? started = null, RecentRepairHint? hint = null,
            SignInApplication app = SignInApplication.Unspecified, SignInTrial trial = SignInTrial.Unknown) =>
            Build(d ?? decision, s ?? scenario, own, complete, working, app, trial, awaiting, false,
                started ?? now, hint, now, environment: env);
        bool Has(RecoveryPlan p) => p.Steps.Any(x => x.Stage == RecoveryStage.EnterpriseReview);
        bool SameBaseline(RecoveryPlan a, RecoveryPlan b) =>
            a.Steps.Where(x => x.Stage != RecoveryStage.EnterpriseReview).SequenceEqual(b.Steps);
        string old = UiStrings.Language;
        try
        {
            var texts = new HashSet<string>(StringComparer.Ordinal);
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var p = Make(environment);
                var baseline = Make(null);
                if (!SameBaseline(p, baseline) || p.Steps[2].Stage != RecoveryStage.EnterpriseReview ||
                    p.Steps[2].State != RecoveryStageState.NeedsReview ||
                    !p.Steps[2].Instruction.Contains(environment.ReviewFindings()[0], StringComparison.Ordinal) ||
                    !texts.Add(p.Steps[2].Instruction) || Has(Make(neutral)) ||
                    Has(Make(DesktopEnvironmentSnapshot.Unknown)) ||
                    Has(Make(environment with { Context = "UNVERIFIED" })) ||
                    Has(Make(environment, own: false)) || Has(Make(environment, complete: false)) ||
                    Has(Make(environment, working: true)) || Has(Make(environment, awaiting: true)) ||
                    Has(Make(environment, started: now.AddMinutes(-3))) ||
                    Has(Make(environment, started: now.AddSeconds(1))) ||
                    Has(Make(environment, hint: new(now.AddMinutes(-1), "WAM", RecentRepairState.CommandFailed))) ||
                    Has(Make(environment, s: scenario with { Reset = RepairAttempt.Queued })) ||
                    Has(Make(environment, s: scenario with { ClassicOutlook = SignInTrial.Fails })) ||
                    Has(Make(environment, app: SignInApplication.NewOutlook, trial: SignInTrial.Works)) ||
                    Has(Make(environment, d: decision with { NeedsAdminReview = true })))
                    return false;
                foreach (var action in Enum.GetValues<SmartRepairAction>())
                {
                    var candidate = decision with { Action = action,
                        SafeToOfferRepair = action is SmartRepairAction.ReRegisterWam or SmartRepairAction.ConsiderDeepWamRepair };
                    bool expected = action is SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewTeams or
                        SmartRepairAction.ReviewOneDrive or SmartRepairAction.ReviewWebView2 or
                        SmartRepairAction.ReRegisterWam or SmartRepairAction.ConsiderDeepWamRepair;
                    var actual = Make(environment, d: candidate);
                    if (Has(actual) != expected || !SameBaseline(actual, Make(null, d: candidate)))
                        return false;
                }
                var many = environment with { OdfcMachineRecord = "SESSION_LIMIT_RECORDED", OdfcUserRecord = "OTHER_DOCUMENTED_ERROR_RECORDED",
                    OdfcUserError = "CAPACITY_RECORDED", RoamIdentity = "ENABLED" };
                var findings = many.ReviewFindings();
                var instruction = Make(many).Steps.Single(x => x.Stage == RecoveryStage.EnterpriseReview).Instruction;
                if (findings.Length <= 4 || findings.Take(4).Any(x => !instruction.Contains("• " + x, StringComparison.Ordinal)) ||
                    findings.Skip(4).Any(x => instruction.Contains("• " + x, StringComparison.Ordinal)))
                    return false;
            }
        }
        finally { UiStrings.Language = old; }
        return true;
    }

    private static bool GuidedRecoverySelfTest(DateTimeOffset now)
    {
        var scenario = SignInScenarioEvidence.Empty with { ErrorCode = "AADSTS50127" };
        var guided = new SmartRepairDecision(SmartRepairAction.ReRegisterWam, "WAM", "local evidence", "confirm", true, false);
        var combined = new RootCauseAssessment(RootCauseCoverage.Complete, [], [])
        {
            Correlations = [RootCauseCorrelationKind.RequiredBrokerMissing, RootCauseCorrelationKind.CryptoAndTpm]
        };
        RecoveryPlan Make(SmartRepairDecision? d = null, SignInScenarioEvidence? e = null,
            DateTimeOffset? started = null, RecentRepairHint? hint = null, bool waiting = false,
            bool post = false, bool own = true, bool complete = true,
            RootCauseAssessment? evidence = null, bool works = false,
            SignInApplication app = SignInApplication.Unspecified, SignInTrial trial = SignInTrial.Unknown) =>
            Build(d ?? guided, e ?? scenario, own, complete, works, app, trial, waiting, post,
                started ?? now, hint, now, causes: evidence ?? combined);
        bool Has(RecoveryPlan p, RecoveryStage stage) => p.Steps.Any(x => x.Stage == stage);
        bool Held(RecoveryPlan p) => Has(p, RecoveryStage.GuidedReview) &&
            !Has(p, RecoveryStage.RecommendedAction) && !Has(p, RecoveryStage.EvidenceReview);
        var originalLanguage = UiStrings.Language;
        try
        {
            var evidenceTexts = new HashSet<string>(StringComparer.Ordinal);
            var holdTexts = new HashSet<string>(StringComparer.Ordinal);
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var normal = Make();
                var reason = normal.Steps.Single(x => x.Stage == RecoveryStage.EvidenceReview);
                var stale = Make(started: now.AddMinutes(-16));
                var pending = Make(waiting: true, post: true);
                var history = Make(hint: new(now.AddMinutes(-5), "WAM", RecentRepairState.SignInStillFails));
                if (reason.Instruction != RootCauseCorrelation.Describe(RootCauseCorrelationKind.RequiredBrokerMissing) ||
                    normal.Steps[2] != reason || !Has(normal, RecoveryStage.RecommendedAction) ||
                    !evidenceTexts.Add(reason.Instruction) ||
                    !Held(stale) || !holdTexts.Add(stale.Steps.Single(x => x.Stage == RecoveryStage.GuidedReview).Instruction) ||
                    !Held(Make(started: now.AddSeconds(1))) ||
                    !Held(Make(d: guided with { SafeToOfferRepair = false })) ||
                    !Held(Make(d: guided with { NeedsAdminReview = true })) ||
                    !Held(Make(e: scenario with { Reset = RepairAttempt.Queued })) ||
                    !Held(history) || history.Steps[2].Stage != RecoveryStage.History ||
                    !Held(pending) || pending.Steps.Single(x => x.Stage == RecoveryStage.PostCheck).State != RecoveryStageState.Observed ||
                    !Has(pending, RecoveryStage.AppSignIn) ||
                    Has(Make(started: now.AddMinutes(-3)), RecoveryStage.EvidenceReview) ||
                    !Has(Make(started: now.AddMinutes(-3)), RecoveryStage.RecommendedAction) ||
                    Has(Make(evidence: combined with { Coverage = RootCauseCoverage.Partial }), RecoveryStage.EvidenceReview) ||
                    Has(Make(own: false), RecoveryStage.EvidenceReview) ||
                    Has(Make(complete: false), RecoveryStage.EvidenceReview) ||
                    Has(Make(e: scenario with { NewOutlook = SignInTrial.Fails, ClassicOutlook = SignInTrial.Fails }), RecoveryStage.EvidenceReview))
                    return false;
                var admin = guided with { Action = SmartRepairAction.ReviewTpmState, NeedsAdminReview = true, SafeToOfferRepair = false };
                var adminPlan = Make(admin);
                if (adminPlan.Steps.Single(x => x.Stage == RecoveryStage.EvidenceReview).Instruction !=
                    RootCauseCorrelation.Describe(RootCauseCorrelationKind.CryptoAndTpm) ||
                    !Has(adminPlan, RecoveryStage.RecommendedAction) ||
                    !Has(Make(admin, hint: new(now.AddMinutes(-1), "WAM", RecentRepairState.CommandFailed)), RecoveryStage.RecommendedAction))
                    return false;
                var review = guided with { Action = SmartRepairAction.ReviewRepairHistory, SafeToOfferRepair = false };
                if (!Make(review).Steps.Single(x => x.Stage == RecoveryStage.History).Instruction.Contains(review.Explanation, StringComparison.Ordinal))
                    return false;
            }
        }
        finally { UiStrings.Language = originalLanguage; }
        return true;
    }

    internal static bool SelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);
        var scenario = SignInScenarioEvidence.Empty with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works };
        var decision = new SmartRepairDecision(SmartRepairAction.ReviewTeams, "Teams", "", "Open Teams tools", false, false);
        RecoveryPlan Make(SmartRepairAction action, bool own = true, bool complete = true,
            bool works = false, SignInApplication app = SignInApplication.Unspecified, SignInTrial trial = SignInTrial.Unknown,
            bool awaiting = false, bool post = false, RecentRepairHint? hint = null) =>
            Build(decision with { Action = action }, scenario, own, complete, works, app, trial, awaiting, post, now, hint, now);
        var normal = Make(SmartRepairAction.ReviewTeams);
        var history = Make(SmartRepairAction.ReviewTeams, hint: new(now.AddHours(-1), "Teams", RecentRepairState.SignInStillFails));
        var pending = Make(SmartRepairAction.ReviewRepairHistory, awaiting: true, post: true);
        var resolved = Make(SmartRepairAction.None, works: true, app: SignInApplication.Teams, trial: SignInTrial.Works);
        var unrelated = Make(SmartRepairAction.ReviewPolicy, works: true, app: SignInApplication.Teams, trial: SignInTrial.Works);
        return GuidedRecoverySelfTest(now) && EnterpriseReviewSelfTest(now) && OutlookSequenceSelfTest(now) && TeamsOneDriveSequenceSelfTest(now) && AppReviewStopSelfTest(now) && normal.Steps.Select(x => x.Stage).SequenceEqual(new[] { RecoveryStage.Context, RecoveryStage.LocalCheck,
                RecoveryStage.TargetedReview, RecoveryStage.RecommendedAction, RecoveryStage.PostCheck, RecoveryStage.AppSignIn, RecoveryStage.StillFails }) &&
            normal.Format().Contains("Open Teams tools", StringComparison.Ordinal) &&
            Make(SmartRepairAction.ReviewTeams, own: false).Steps.Length == 1 &&
            Make(SmartRepairAction.ReviewTeams, complete: false).Steps.Length == 2 &&
            history.Steps[2].Stage == RecoveryStage.History &&
            history.Steps.All(x => x.Stage != RecoveryStage.RecommendedAction) &&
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
