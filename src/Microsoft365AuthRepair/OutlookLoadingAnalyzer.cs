namespace Microsoft365AuthRepair;

// Explicit user-reported symptoms and local evidence only. This classifier
// cannot query processes, change configuration, authorize a repair or prove
// an authentication loop from an event count or a loading-screen duration.
internal static class OutlookLoadingAnalyzer
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static string Describe(OutlookSymptom symptom) => symptom switch
    {
        OutlookSymptom.ClassicLoading => T("Classic Outlook remains on Loading (reported).",
            "Classic Outlook зависает на Loading (со слов пользователя).", "Classic Outlook נשאר בטעינה (לפי דיווח)."),
        OutlookSymptom.ClassicSignInLoop => T("Classic Outlook repeatedly requests sign-in (reported).",
            "Classic Outlook повторно запрашивает вход (со слов пользователя).", "Classic Outlook מבקש כניסה שוב ושוב (לפי דיווח)."),
        OutlookSymptom.NewLoading => T("New Outlook remains on Loading (reported).",
            "New Outlook зависает на Loading (со слов пользователя).", "New Outlook נשאר בטעינה (לפי דיווח)."),
        OutlookSymptom.NewSignInLoop => T("New Outlook repeatedly requests sign-in (reported).",
            "New Outlook повторно запрашивает вход (со слов пользователя).", "New Outlook מבקש כניסה שוב ושוב (לפי דיווח)."),
        _ => T("No Outlook loading or loop symptom selected.", "Симптом Outlook не выбран.", "לא נבחר תסמין Outlook.")
    };

    // Called only after SmartRepairEngine's existing higher-priority gates.
    internal static SmartRepairDecision Review(WamHealthResult wam,
        SignInScenarioEvidence evidence, WebView2RuntimeSnapshot? runtime,
        OutlookProcessSnapshot? processes = null)
    {
        var description = Describe(evidence.Outlook);
        SmartRepairDecision Advice(SmartRepairAction action, string title, string next) =>
            new(action, title, description, next, false, false);

        if (!evidence.HasOutlookScenario || evidence.HasTeamsScenario || evidence.HasOneDriveScenario)
            return Advice(SmartRepairAction.ReviewSignInError,
                T("Confirm the affected application", "Уточните проблемное приложение", "אמת את היישום המושפע"),
                T("Select one application scenario before local repair.", "Выберите один сценарий до ремонта.", "בחר תרחיש יישום אחד לפני תיקון."));

        if (evidence.HasPendingOrFailedCommand ||
            new[] { evidence.Reregister, evidence.Reset, evidence.Deep }.Contains(RepairAttempt.StillFails))
            return Advice(SmartRepairAction.ReviewRepairHistory,
                T("Review previous repair outcome", "Проверьте результат предыдущего ремонта", "בדוק תוצאת תיקון קודם"),
                T("Review Repair History and the current symptom. Do not repeat failed or unresolved identity repair.",
                    "Проверьте историю ремонта и текущий симптом. Не повторяйте неудачный или незавершённый ремонт авторизации.",
                    "בדוק היסטוריית תיקונים ואת התסמין הנוכחי. אין לחזור על תיקון זהות שכשל או לא אומת."));

        if (evidence.Browser == SignInTrial.Fails)
            return Advice(SmartRepairAction.ReviewSignInError,
                T("Outlook web access also fails", "Outlook в браузере тоже не работает", "גם Outlook בדפדפן נכשל"),
                T("Review the same account, policy, transport and service access before local repair.",
                    "До локального ремонта проверьте тот же аккаунт, политики, сеть и доступ к сервису.",
                    "בדוק את אותו חשבון, מדיניות, רשת וגישה לשירות לפני תיקון מקומי."));

        // A selected loading/loop symptom and a successful or unavailable
        // desktop sign-in trial may describe different moments. Keep both
        // observations; do not infer that WebView2 caused an active failure.
        var trial = evidence.HasClassicOutlookScenario ? evidence.ClassicOutlook : evidence.NewOutlook;
        if (trial is SignInTrial.Works or SignInTrial.NotAvailable)
            return Advice(SmartRepairAction.ReviewOutlook,
                T("Confirm the current Outlook symptom", "Уточните текущий симптом Outlook", "אמת את תסמין Outlook הנוכחי"),
                trial == SignInTrial.Works
                    ? T("Desktop sign-in was reported working. Confirm whether Loading or repeated prompts still occur after that sign-in. Check the current client before considering repair.",
                        "Вход в клиент отмечен как успешный. Уточните, сохраняются ли Loading или повторные запросы после входа. Проверьте текущий клиент до ремонта.",
                        "דווח על כניסה מוצלחת ביישום. בדוק אם טעינה או בקשות חוזרות עדיין מתרחשות לאחר הכניסה. בדוק את היישום לפני תיקון.")
                    : T("The selected desktop client was reported unavailable. Confirm which client can be opened and reproduce the symptom before drawing an authentication or Runtime conclusion.",
                        "Выбранный клиент отмечен как недоступный. Уточните, какой клиент можно открыть, и повторите симптом до вывода о сбое входа или Runtime.",
                        "דווח שהיישום הנבחר אינו זמין. אמת איזה יישום ניתן לפתוח ושחזר את התסמין לפני מסקנה על אימות או סביבת הריצה."));

        if (evidence.Browser != SignInTrial.Works)
            return Advice(SmartRepairAction.ReviewOutlook,
                T("Compare Outlook web and desktop", "Сравните Outlook Online и клиент", "השווה Outlook בדפדפן ובמחשב"),
                T("Test Outlook on the web with the same account if possible. Open Outlook Tools for local evidence. The reported symptom alone does not identify a faulty component.",
                    "По возможности проверьте Outlook Online с тем же аккаунтом. Откройте Outlook Tools для локальной диагностики. Симптом не определяет неисправный компонент.",
                    "אם אפשר, בדוק Outlook בדפדפן עם אותו חשבון. פתח כלי Outlook לבדיקה מקומית. התסמין לבדו אינו מזהה רכיב פגום."));

        if (evidence.HasClassicOutlookScenario)
            return Advice(SmartRepairAction.ReviewOutlook,
                T("Investigate Classic Outlook", "Проверьте Classic Outlook", "בדוק Classic Outlook"),
                evidence.ClassicOutlook == SignInTrial.RedirectedToNew
                    ? T("Classic redirects to New Outlook; confirm which client is actually affected. Review local migration settings, not a shared identity reset.",
                        "Classic перенаправляет в New Outlook. Уточните проблемный клиент и проверьте настройки миграции, не сбрасывая общую авторизацию.",
                        "Classic מפנה ל-New Outlook; אמת איזה יישום מושפע ובדוק הגדרות מעבר, בלי איפוס זהות משותפת.")
                    : T("Open Outlook Tools and review the Classic profile and Autodiscover evidence. Do not delete a profile, PST/OST or shared identity caches based on this symptom.",
                        "Откройте Outlook Tools и проверьте профиль Classic и Autodiscover. Не удаляйте профиль, PST/OST или общие кеши только по этому симптому.",
                        "פתח כלי Outlook ובדוק פרופיל Classic ו-Autodiscover. אין למחוק פרופיל, PST/OST או מטמון משותף בגלל התסמין בלבד."));

        if (wam.NewOutlookState != "PRESENT" || wam.NewOutlookStatus != "OK")
            return Advice(SmartRepairAction.ReviewOutlook,
                T("Review New Outlook package", "Проверьте пакет New Outlook", "בדוק חבילת New Outlook"),
                T("Open Outlook Tools for a fresh package check. Missing, unhealthy and unknown registration are distinct. Consider supported Windows Repair only after reviewing evidence.",
                    "Откройте Outlook Tools для свежей проверки пакета. Отсутствие, неисправность и неизвестный статус различаются. Штатный Repair — только после проверки.",
                    "פתח כלי Outlook לבדיקה חדשה. חבילה חסרה, לא תקינה ומצב לא ידוע הם שונים. שקול תיקון Windows רק לאחר בדיקה."));

        if (wam.Signals.Any(x => x.Key == "BrokerPlugin" && x.State == WamSignalState.Good) &&
            WebView2RuntimeProbe.NeedsReview(runtime))
        {
            if (OutlookDecisionEvidence.LoadingWindowFirst(evidence, processes) is not null)
                return new(SmartRepairAction.ReviewOutlook,
                    T("Review Outlook startup or window first", "Сначала проверьте запуск или окно Outlook", "בדוק תחילה את הפעלת Outlook או החלון"),
                    description + Environment.NewLine + T(
                        "A separate local WebView2 finding remains relevant; it does not establish the cause of the observed window state.",
                        "Отдельный локальный признак WebView2 остаётся актуальным, но не объясняет причину наблюдаемого состояния окна.",
                        "ממצא WebView2 מקומי נפרד עדיין רלוונטי; הוא אינו מוכיח את הסיבה למצב החלון.") +
                        Environment.NewLine + WebView2RuntimeProbe.ReviewText(runtime),
                    T("First review the selected client's current window/startup and refresh Check. If Loading persists, review WebView2 Tools and any separately approved isolated initialization test. Do not force-close the client, reinstall Runtime or reset identity based on these observations.",
                        "Сначала проверьте текущее окно или запуск выбранного клиента и повторите Check. Если Loading сохраняется, проверьте WebView2 Tools и отдельно согласованный тест запуска. Не завершайте клиент принудительно, не переустанавливайте Runtime и не сбрасывайте авторизацию на основании этих наблюдений.",
                        "בדוק תחילה את מצב החלון או הפעלת היישום שנבחר וחזור על Check. אם הטעינה נמשכת, בדוק כלי WebView2 ובדיקת אתחול מבודדת שאושרה בנפרד. אין לסגור בכוח, להתקין מחדש Runtime או לאפס זהות על סמך תצפיות אלו."), false, false);
            return new(SmartRepairAction.ReviewWebView2,
                T("Review WebView2 for New Outlook", "Проверьте WebView2 для New Outlook", "בדוק WebView2 עבור New Outlook"),
                description + Environment.NewLine + WebView2RuntimeProbe.ReviewText(runtime),
                T("Use WebView2 Tools for a fresh check and explicitly confirmed isolated initialization test. Do not reinstall shared Runtime or reset identity automatically.",
                    "Используйте WebView2 Tools для свежей проверки и отдельно подтверждённого теста запуска. Не переустанавливайте общий Runtime и не сбрасывайте авторизацию автоматически.",
                    "פתח כלי WebView2 לבדיקה חדשה ולאתחול מבודד באישור מפורש. אין להתקין מחדש Runtime או לאפס זהות אוטומטית."), false, false);
        }

        return Advice(SmartRepairAction.ReviewOutlook,
            T("Investigate New Outlook separately", "Проверьте New Outlook отдельно", "בדוק New Outlook בנפרד"),
            T("Review New Outlook and WebView2 Tools; use Live Sign-in Monitor to correlate a fresh reproduction. A healthy package does not establish sign-in or prove a loading-loop cause.",
                "Проверьте New Outlook и WebView2 Tools; используйте Live Sign-in Monitor при повторении симптома. Исправный пакет не доказывает вход или причину зависания.",
                "בדוק כלי New Outlook ו-WebView2; השתמש בניטור כניסה בעת שחזור התסמין. חבילה תקינה אינה מוכיחה כניסה או סיבה לתקיעה."));
    }

    internal static bool SelfTest()
    {
        const string raw = "BrokerPlugin: PRESENT\nAzureAdJoined: YES\nDomainJoined: YES\n" +
            "DeviceAuthStatus: SUCCESS\nAzureAdPrt: YES\nWamDefaultSet: YES";
        var healthy = WamHealthAnalysis.Evaluate(raw, true) with
        { NewOutlookState = "PRESENT", NewOutlookStatus = "OK" };
        var ready = new RepairPreflight(true, true, true, false, "", null, "OK")
        { Services = WamServiceSnapshot.Sample() };
        var empty = SignInScenarioEvidence.Empty;
        var newLoading = empty with { Outlook = OutlookSymptom.NewLoading, Browser = SignInTrial.Works };
        var classic = newLoading with { Outlook = OutlookSymptom.ClassicSignInLoop };
        var missing = new WebView2Registration("NOT_REGISTERED", "UNKNOWN");
        var file = new WebView2FileEvidence("MISSING_STANDARD_FILE", "UNKNOWN");
        var policy = new WebView2PolicyEvidence("NOT_SET", "NOT_SET");
        var runtime = new WebView2RuntimeSnapshot(missing, missing, file, file, policy, policy, "X64");
        SmartRepairDecision Run(SignInScenarioEvidence s, WamHealthResult? w = null, RepairPreflight? pre = null,
            bool own = true, bool complete = true, bool works = false, WebView2RuntimeSnapshot? web = null) =>
            SmartRepairEngine.EvaluateScenario(w ?? healthy, null, pre ?? ready, own, null, s, complete, works, web);
        bool Route(SignInScenarioEvidence s, SmartRepairAction action, WamHealthResult? w = null,
            RepairPreflight? pre = null, WebView2RuntimeSnapshot? web = null) =>
            Run(s, w, pre, web: web) is { SafeToOfferRepair: false } d && d.Action == action;
        var broker = healthy with { Signals = [new("BrokerPlugin", "", "", WamSignalState.Attention)] };
        var prior = newLoading with { Reregister = RepairAttempt.StillFails, Reset = RepairAttempt.StillFails,
            ErrorCode = "AADSTS70008", ClassicOutlook = SignInTrial.Fails, NewOutlook = SignInTrial.Fails };
        // Exercise the integrated review and the same Recovery Plan. No
        // existing infrastructure, user, policy or history gate is bypassed.
        SmartRepairDecision WithWindow(SignInScenarioEvidence s, OutlookProcessSnapshot? snapshot,
            bool complete = true, bool own = true, bool working = false, RepairPreflight? pre = null) =>
            SmartRepairEngine.EvaluateScenario(healthy, null, pre ?? ready, own, null,
                s, complete, working, runtime, snapshot);
        var now = new DateTimeOffset(2026, 12, 7, 20, 0, 0, TimeSpan.Zero);
        var previousLanguage = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                foreach (var state in Enum.GetValues<OutlookWindowState>())
                {
                    var snapshot = new OutlookProcessSnapshot(OutlookWindowState.Responsive, state);
                    bool first = state is OutlookWindowState.RepeatedTimeout or OutlookWindowState.NoMainWindow
                        or OutlookWindowState.NotObserved or OutlookWindowState.MixedOrChanging;
                    var decision = WithWindow(newLoading, snapshot);
                    if (decision.SafeToOfferRepair || decision.NeedsAdminReview ||
                        decision.Action != (first ? SmartRepairAction.ReviewOutlook : SmartRepairAction.ReviewWebView2) ||
                        !decision.Explanation.Contains(WebView2RuntimeProbe.ReviewText(runtime), StringComparison.Ordinal) ||
                        (OutlookDecisionEvidence.LoadingWindowFirst(newLoading, snapshot) is not null) != first ||
                        WithWindow(newLoading with { Outlook = OutlookSymptom.NewSignInLoop }, snapshot).Action != SmartRepairAction.ReviewWebView2)
                        return false;

                    RecoveryPlan Plan(SignInScenarioEvidence scenario, DateTimeOffset started,
                        bool own = true, bool complete = true, bool awaiting = false,
                        RecentRepairHint? history = null, SmartRepairDecision? selected = null) =>
                        RecoveryPlan.Build(selected ?? decision, scenario, own, complete, false,
                            SignInApplication.Unspecified, SignInTrial.Unknown, awaiting, false,
                            started, history, now, null, snapshot);
                    var instruction = Plan(newLoading, now).Steps.SingleOrDefault(x => x.Stage == RecoveryStage.TargetedReview)?.Instruction;
                    var guidance = OutlookDecisionEvidence.LoadingWindowGuidance(newLoading, snapshot);
                    if (instruction is null || first && (guidance is null || !instruction.Contains(guidance, StringComparison.Ordinal)) ||
                        !first && guidance is not null)
                        return false;
                    if (first && guidance is { } text)
                    {
                        var prohibited = new[]
                        {
                            Plan(newLoading, now.AddMinutes(-3)),
                            Plan(newLoading, now, own: false),
                            Plan(newLoading, now, complete: false),
                            Plan(newLoading, now, awaiting: true),
                            Plan(newLoading, now, history: new(now.AddMinutes(-1), "WAM", RecentRepairState.CommandFailed)),
                            Plan(newLoading with { Browser = SignInTrial.Fails }, now),
                            Plan(newLoading with { ClassicOutlook = SignInTrial.Fails }, now),
                            Plan(newLoading, now, selected: decision with { NeedsAdminReview = true })
                        };
                        if (prohibited.Any(p => p.Steps.Where(x => x.Stage == RecoveryStage.TargetedReview)
                            .Any(x => x.Instruction.Contains(text, StringComparison.Ordinal)))) return false;
                    }
                }
            }
        }
        finally { UiStrings.Language = previousLanguage; }
        var hung = new OutlookProcessSnapshot(OutlookWindowState.Responsive, OutlookWindowState.RepeatedTimeout);
        if (WithWindow(newLoading, null).Action != SmartRepairAction.ReviewWebView2 ||
            WithWindow(newLoading with { Browser = SignInTrial.Fails }, hung).Action != SmartRepairAction.ReviewSignInError ||
            WithWindow(newLoading with { ErrorCode = "AADSTS53003" }, hung).Action != SmartRepairAction.ReviewSignInError ||
            WithWindow(newLoading with { Reset = RepairAttempt.Queued }, hung).Action != SmartRepairAction.ReviewRepairHistory ||
            WithWindow(newLoading, hung, own: false).Action != SmartRepairAction.ReviewSession ||
            WithWindow(newLoading, hung, complete: false).SafeToOfferRepair ||
            WithWindow(newLoading, hung, working: true).Action != SmartRepairAction.None ||
            WithWindow(newLoading, hung, pre: ready with { MicrosoftLoginReachable = false }).Action != SmartRepairAction.ReviewNetwork ||
            OutlookDecisionEvidence.LoadingWindowFirst(newLoading with { ClassicOutlook = SignInTrial.Fails }, hung) is not null ||
            OutlookDecisionEvidence.LoadingWindowFirst(newLoading with { NewOutlook = SignInTrial.Works }, hung) is not null ||
            OutlookDecisionEvidence.LoadingWindowFirst(newLoading with { Browser = SignInTrial.Unknown }, hung) is not null ||
            OutlookDecisionEvidence.LoadingWindowFirst(newLoading with { Outlook = OutlookSymptom.ClassicLoading }, hung) is not null ||
            OutlookDecisionEvidence.LoadingWindowFirst(newLoading with { Outlook = OutlookSymptom.ClassicLoading },
                hung with { Classic = OutlookWindowState.NoMainWindow }) != OutlookWindowState.NoMainWindow)
            return false;

        return Route(newLoading, SmartRepairAction.ReviewOutlook) &&
            Route(newLoading with { Outlook = OutlookSymptom.NewSignInLoop }, SmartRepairAction.ReviewOutlook) &&
            Route(classic, SmartRepairAction.ReviewOutlook, web: runtime) &&
            Route(classic with { Outlook = OutlookSymptom.ClassicLoading }, SmartRepairAction.ReviewOutlook) &&
            Route(newLoading, SmartRepairAction.ReviewWebView2, web: runtime) &&
            Route(newLoading with { NewOutlook = SignInTrial.Works }, SmartRepairAction.ReviewOutlook, web: runtime) &&
            Route(newLoading with { NewOutlook = SignInTrial.NotAvailable }, SmartRepairAction.ReviewOutlook, web: runtime) &&
            Route(classic with { ClassicOutlook = SignInTrial.Works }, SmartRepairAction.ReviewOutlook, web: runtime) &&
            Route(newLoading with { NewOutlook = SignInTrial.Works, Browser = SignInTrial.Fails },
                SmartRepairAction.ReviewSignInError, web: runtime) &&
            Route(newLoading with { NewOutlook = SignInTrial.Works, ErrorCode = "AADSTS53003" },
                SmartRepairAction.ReviewSignInError, web: runtime) &&
            Route(newLoading, SmartRepairAction.ReviewOutlook, healthy with { NewOutlookState = "NOT_REGISTERED" }, web: runtime) &&
            Route(newLoading, SmartRepairAction.ReviewOutlook, healthy with { NewOutlookStatus = "UNKNOWN" }, web: runtime) &&
            Route(newLoading, SmartRepairAction.ReviewOutlook, broker) &&
            Route(newLoading with { Browser = SignInTrial.Unknown }, SmartRepairAction.ReviewOutlook, web: runtime) &&
            Route(newLoading with { Browser = SignInTrial.Fails }, SmartRepairAction.ReviewSignInError, web: runtime) &&
            Route(newLoading with { ErrorCode = "AADSTS53003" }, SmartRepairAction.ReviewSignInError) &&
            Route(newLoading with { ErrorCode = "AADSTS50076" }, SmartRepairAction.ReviewSignInError) &&
            Route(newLoading, SmartRepairAction.ReviewNetwork, pre: ready with { MicrosoftLoginReachable = false }) &&
            Route(prior, SmartRepairAction.ReviewRepairHistory) &&
            Route(newLoading with { Reset = RepairAttempt.Queued }, SmartRepairAction.ReviewRepairHistory) &&
            Run(newLoading, own: false).Action == SmartRepairAction.ReviewSession &&
            !Run(newLoading, complete: false).SafeToOfferRepair &&
            Run(newLoading, works: true).Action == SmartRepairAction.None &&
            !empty.HasOutlookScenario && !newLoading.InvalidateTrialResults().HasOutlookScenario;
    }
}
