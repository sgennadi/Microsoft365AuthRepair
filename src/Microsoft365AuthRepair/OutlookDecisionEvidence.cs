namespace Microsoft365AuthRepair;

// Review-only evidence. Never change a repair action or its eligibility.
internal static class OutlookDecisionEvidence
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static bool Fresh(DateTimeOffset started, DateTimeOffset now) =>
        started != default && started <= now && now - started <= TimeSpan.FromMinutes(2);

    internal static string? Observation(SignInScenarioEvidence evidence, OutlookProcessSnapshot? snapshot)
    {
        if (snapshot is null || !evidence.HasOutlookScenario ||
            evidence.HasTeamsScenario || evidence.HasOneDriveScenario) return null;
        var target = AppSignInAttribution.Target(evidence);
        if (target != (evidence.HasClassicOutlookScenario ? SignInApplication.ClassicOutlook : SignInApplication.NewOutlook))
            return null;
        if (target == SignInApplication.ClassicOutlook && evidence.ClassicOutlook == SignInTrial.RedirectedToNew)
            return null;
        var state = target == SignInApplication.ClassicOutlook ? snapshot.Classic : snapshot.New;
        var text = state switch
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
            _ => null
        };
        return text is null ? null : AppSignInAttribution.Label(target) + " — " + text;
    }

    internal static SmartRepairDecision Enrich(SmartRepairDecision decision,
        SignInScenarioEvidence evidence, OutlookProcessSnapshot? snapshot)
    {
        if (decision.SafeToOfferRepair || decision.NeedsAdminReview ||
            decision.Action is not (SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewWebView2) ||
            Observation(evidence, snapshot) is not { } observation) return decision;
        return decision with
        {
            Explanation = decision.Explanation + Environment.NewLine + observation,
            NextAction = decision.NextAction + Environment.NewLine + T(
                "Refresh Outlook Tools / Check while reproducing the symptom. Do not stop processes or reset identity from this observation alone.",
                "Обновите Outlook Tools / Check при повторении симптома. Не завершайте процессы и не сбрасывайте авторизацию только по этому признаку.",
                "רענן כלי Outlook / Check בעת שחזור התסמין. אין לסיים תהליכים או לאפס זהות לפי תצפית זו בלבד.")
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
            Observation(classic, snapshot) is not null ||
            Observation(modern with { ClassicOutlook = SignInTrial.Fails }, snapshot) is not null ||
            Observation(SignInScenarioEvidence.Empty, snapshot) is not null ||
            Observation(modern, OutlookProcessSnapshot.Unknown) is not null ||
            Enrich(baseline with { SafeToOfferRepair = true }, modern, snapshot) != (baseline with { SafeToOfferRepair = true }) ||
            Enrich(baseline with { NeedsAdminReview = true }, modern, snapshot) != (baseline with { NeedsAdminReview = true }))
            return false;
        foreach (var action in Enum.GetValues<SmartRepairAction>())
        {
            var decision = baseline with { Action = action };
            if (action is not (SmartRepairAction.ReviewOutlook or SmartRepairAction.ReviewWebView2) &&
                Enrich(decision, modern, snapshot) != decision) return false;
        }
        return true;
    }
}
