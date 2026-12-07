namespace Microsoft365AuthRepair;

// Review-only evidence. Never change a repair action or its eligibility.
internal static class OutlookDecisionEvidence
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static bool Fresh(DateTimeOffset started, DateTimeOffset now) =>
        started != default && started <= now && now - started <= TimeSpan.FromMinutes(2);

    private static (SignInApplication Target, OutlookWindowState State)? SelectedState(
        SignInScenarioEvidence evidence, OutlookProcessSnapshot? snapshot)
    {
        if (snapshot is null || !evidence.HasOutlookScenario ||
            evidence.HasTeamsScenario || evidence.HasOneDriveScenario) return null;
        var target = AppSignInAttribution.Target(evidence);
        if (target != (evidence.HasClassicOutlookScenario ? SignInApplication.ClassicOutlook : SignInApplication.NewOutlook))
            return null;
        if (target == SignInApplication.ClassicOutlook && evidence.ClassicOutlook == SignInTrial.RedirectedToNew)
            return null;
        var trial = target == SignInApplication.ClassicOutlook ? evidence.ClassicOutlook : evidence.NewOutlook;
        if (trial is SignInTrial.Works or SignInTrial.NotAvailable ||
            evidence.Browser == SignInTrial.Fails) return null;
        return (target, target == SignInApplication.ClassicOutlook ? snapshot.Classic : snapshot.New);
    }

    internal static string? Observation(SignInScenarioEvidence evidence, OutlookProcessSnapshot? snapshot)
    {
        if (SelectedState(evidence, snapshot) is not { } selected) return null;
        var text = selected.State switch
        {
            OutlookWindowState.RepeatedTimeout => T(
                "Two bounded window observations timed out. This does not establish an authentication loop.",
                "Две проверки окна завершились тайм-аутом. Это не доказывает цикл авторизации.",
                "שתי בדיקות חלון חרגו מהזמן. אין בכך הוכחה ללולאת אימות."),
            OutlookWindowState.NoMainWindow => T(
                "Process observed without a main window. Background startup alone is not a failure.",
                "Процесс обнаружен без главного окна. Запуск в фоне сам по себе не является ошибкой.",
                "נמצא תהליך ללא חלון ראשי. הפעלה ברקע אינה כשל כשלעצמה."),
            OutlookWindowState.MixedOrChanging => T(
                "Window observations were mixed or changed during the sample.",
                "Результаты проверки окна различались или изменялись.",
                "תצפיות החלון היו מעורבות או השתנו."),
            OutlookWindowState.NotObserved => T(
                "No matching process observed in this desktop. This does not establish missing installation.",
                "В этом сеансе не обнаружен подходящий процесс. Это не означает, что Outlook не установлен.",
                "לא נמצא תהליך מתאים בהפעלה זו. אין בכך הוכחה שהיישום אינו מותקן."),
            OutlookWindowState.Responsive => T(
                "The main window responded to both samples. Loading and sign-in can still be blocked.",
                "Главное окно ответило на обе проверки. Загрузка и вход всё ещё могут быть заблокированы.",
                "החלון הראשי הגיב לשתי הבדיקות. טעינה וכניסה עדיין עשויות להיות חסומות."),
            _ => T("Window state is unverified; do not treat it as healthy.",
                "Состояние окна не подтверждено; это не признак исправности.",
                "מצב החלון לא אומת; אין לראות בכך מצב תקין.")
        };
        return AppSignInAttribution.Label(selected.Target) + " — " + text;
    }

    private static string Next(OutlookWindowState state) => state switch
    {
        OutlookWindowState.RepeatedTimeout => T(
            "Save other work. Review whether the client can be closed normally; reproduce with Live Sign-in Monitor if possible. A timeout alone does not authorize a reset or forced close.",
            "Сохраните остальные документы. Проверьте, можно ли штатно закрыть клиент; по возможности повторите симптом с Live Sign-in Monitor. Тайм-аут сам по себе не разрешает сброс или принудительное завершение.",
            "שמור עבודה אחרת. בדוק אם ניתן לסגור את היישום כרגיל; אם אפשר שחזר את התסמין עם ניטור כניסה. חריגה מהזמן לבדה אינה מתירה איפוס או סגירה כפויה."),
        OutlookWindowState.NoMainWindow => T(
            "Check whether startup is still progressing or a window appears. Refresh Outlook Tools before considering any repair.",
            "Проверьте, продолжается ли запуск и появляется ли окно. Обновите Outlook Tools до рассмотрения ремонта.",
            "בדוק אם ההפעלה עדיין מתקדמת או אם מופיע חלון. רענן כלי Outlook לפני שקילת תיקון."),
        OutlookWindowState.NotObserved => T(
            "If the intended client is installed, open it manually in this desktop and repeat Check. Review installation evidence separately.",
            "Если нужный клиент установлен, откройте его вручную в этом сеансе и повторите Check. Проверьте наличие установки отдельно.",
            "אם היישום הרצוי מותקן, פתח אותו ידנית בהפעלה זו וחזור על Check. בדוק את ההתקנה בנפרד."),
        OutlookWindowState.Responsive => T(
            "Reproduce the reported symptom with Live Sign-in Monitor; compare web access and local app evidence. A responsive window is not a successful sign-in.",
            "Повторите симптом с Live Sign-in Monitor; сравните веб-доступ и локальную диагностику приложения. Ответ окна не означает успешный вход.",
            "שחזר את התסמין עם ניטור כניסה והשווה גישה בדפדפן ונתוני היישום המקומי. חלון מגיב אינו כניסה מוצלחת."),
        OutlookWindowState.MixedOrChanging => T(
            "Repeat a fresh sample while the intended client is in a stable state. Do not infer a cause from changing observations.",
            "Повторите свежую проверку при стабильном состоянии нужного клиента. Не определяйте причину по изменяющимся наблюдениям.",
            "חזור על דגימה חדשה כאשר מצב היישום יציב. אין להסיק סיבה מתצפיות משתנות."),
        _ => T(
            "Run Check in the affected ordinary user's desktop again. Incomplete window evidence cannot justify a repair.",
            "Повторите Check в сеансе проблемного пользователя без повышения прав. Неполная проверка окна не обосновывает ремонт.",
            "הפעל Check שוב בהפעלת המשתמש המושפע ללא הרשאות מנהל. נתוני חלון חלקיים אינם מצדיקים תיקון.")
    };

    // For an explicitly reported Loading symptom and successful same-account
    // browser trial, these fresh, selected-client observations warrant a
    // window/startup check before component review. No cause is inferred.
    // Unknown evidence and an ordinary responsive window do not suppress a
    // concrete independent Runtime finding. Repeated sign-in prompts have
    // their own route and must not be treated as Loading.
    internal static OutlookWindowState? LoadingWindowFirst(SignInScenarioEvidence evidence,
        OutlookProcessSnapshot? snapshot)
    {
        if (evidence.Outlook is not (OutlookSymptom.ClassicLoading or OutlookSymptom.NewLoading) ||
            evidence.Browser != SignInTrial.Works ||
            SelectedState(evidence, snapshot) is not { } selected ||
            selected.State is not (OutlookWindowState.RepeatedTimeout or OutlookWindowState.NoMainWindow
                or OutlookWindowState.NotObserved or OutlookWindowState.MixedOrChanging))
            return null;
        return selected.State;
    }

    internal static string? LoadingWindowGuidance(SignInScenarioEvidence evidence,
        OutlookProcessSnapshot? snapshot) =>
        LoadingWindowFirst(evidence, snapshot) is { } state
            ? Observation(evidence, snapshot) + Environment.NewLine + Next(state)
            : null;

    internal static SmartRepairDecision Enrich(SmartRepairDecision decision,
        SignInScenarioEvidence evidence, OutlookProcessSnapshot? snapshot)
    {
        if (decision.SafeToOfferRepair || decision.NeedsAdminReview ||
            decision.Action is not (SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewWebView2) ||
            SelectedState(evidence, snapshot) is not { } selected ||
            Observation(evidence, snapshot) is not { } observation) return decision;
        return decision with
        {
            Explanation = decision.Explanation + Environment.NewLine + observation,
            NextAction = decision.NextAction + Environment.NewLine + Next(selected.State)
        };
    }

    internal static bool SelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 5, 16, 0, 0, TimeSpan.Zero);
        var modern = SignInScenarioEvidence.Empty with { Outlook = OutlookSymptom.NewLoading };
        var classic = modern with { Outlook = OutlookSymptom.ClassicLoading };
        var snapshot = new OutlookProcessSnapshot(OutlookWindowState.Responsive, OutlookWindowState.RepeatedTimeout);
        var baseline = new SmartRepairDecision(SmartRepairAction.ReviewOutlook, "review", "explanation", "next", false, false);
        var enriched = Enrich(baseline, modern, snapshot);
        if (!Fresh(now.AddMinutes(-2), now) || Fresh(now.AddMinutes(-2).AddTicks(-1), now) ||
            Fresh(now.AddTicks(1), now) || Fresh(default, now) ||
            enriched.Action != baseline.Action || enriched.Heading != baseline.Heading ||
            enriched.SafeToOfferRepair || enriched.NeedsAdminReview ||
            enriched.Explanation == baseline.Explanation || enriched.NextAction == baseline.NextAction ||
            Observation(classic, snapshot) is null ||
            SelectedState(classic, snapshot)?.State != OutlookWindowState.Responsive ||
            Observation(modern with { NewOutlook = SignInTrial.Works }, snapshot) is not null ||
            Observation(modern with { NewOutlook = SignInTrial.NotAvailable }, snapshot) is not null ||
            Observation(modern with { Browser = SignInTrial.Fails }, snapshot) is not null ||
            Observation(classic with { ClassicOutlook = SignInTrial.RedirectedToNew }, snapshot) is not null ||
            Observation(modern, null) is not null ||
            Observation(modern with { ClassicOutlook = SignInTrial.Fails }, snapshot) is not null ||
            Observation(SignInScenarioEvidence.Empty, snapshot) is not null ||
            Observation(modern, OutlookProcessSnapshot.Unknown) is null ||
            Enrich(baseline with { SafeToOfferRepair = true }, modern, snapshot) != (baseline with { SafeToOfferRepair = true }) ||
            Enrich(baseline with { NeedsAdminReview = true }, modern, snapshot) != (baseline with { NeedsAdminReview = true }))
            return false;
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var guidance = new HashSet<string>(StringComparer.Ordinal);
                foreach (var state in Enum.GetValues<OutlookWindowState>())
                {
                    var local = snapshot with { New = state };
                    var review = Enrich(baseline, modern, local);
                    if (review.Action != baseline.Action || review.SafeToOfferRepair ||
                        review.NeedsAdminReview || review.Explanation == baseline.Explanation ||
                        !guidance.Add(review.NextAction) ||
                        SelectedState(modern, local)?.State != state)
                        return false;
                }
            }
        }
        finally { UiStrings.Language = previous; }
        foreach (var action in Enum.GetValues<SmartRepairAction>())
        {
            var decision = baseline with { Action = action };
            if (action is not (SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewWebView2) &&
                Enrich(decision, modern, snapshot) != decision) return false;
        }
        return true;
    }
}
