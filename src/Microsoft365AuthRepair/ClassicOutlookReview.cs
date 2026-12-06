namespace Microsoft365AuthRepair;

internal enum ClassicProfileFinding
{ Unverified, NoProfiles, DefaultNotSet, DefaultNotFound, DefaultInvalid, DefaultMatches }

internal enum ClassicDiscoveryFinding
{ Unverified, NoListedOverrides, UserHints, PolicyHints, DifferingUserPolicyHints }

internal sealed record ClassicOutlookEvidence(ClassicProfileFinding Profile, ClassicDiscoveryFinding Discovery)
{
    internal static ClassicOutlookEvidence Unknown { get; } =
        new(ClassicProfileFinding.Unverified, ClassicDiscoveryFinding.Unverified);
}

// Read-only, scoped explanations. The existing decision and its repair
// eligibility remain authoritative; no profile, data file or policy changes.
internal static class ClassicOutlookReview
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    private static string Profile(ClassicProfileFinding finding) => finding switch
    {
        ClassicProfileFinding.NoProfiles => T(
            "No Office 16.0 Classic profile was detected. This may be normal before setup; confirm Classic is installed and configured.",
            "Профиль Classic Outlook (Office 16.0) не обнаружен. До настройки это может быть нормой; проверьте установку и настройку Classic.",
            "לא נמצא פרופיל Classic Outlook של Office 16.0. לפני הגדרה זה עשוי להיות תקין; בדוק התקנה והגדרה."),
        ClassicProfileFinding.DefaultNotSet => T(
            "Local profiles exist but the default reference is not set. Review profile selection in the supported Mail control panel; this can be intentional.",
            "Локальные профили есть, но профиль по умолчанию не задан. Проверьте выбор профиля в панели управления Mail; это может быть намеренно.",
            "יש פרופילים מקומיים אך לא הוגדרה ברירת מחדל. בדוק בחירת פרופיל בלוח הבקרה Mail; ייתכן שזה מכוון."),
        ClassicProfileFinding.DefaultNotFound => T(
            "The configured default reference does not match an observed local profile. Review profile selection and preserve all existing profiles and data files.",
            "Ссылка на профиль по умолчанию не совпадает с обнаруженными локальными профилями. Проверьте выбор профиля, сохранив все существующие профили и файлы данных.",
            "הפניית ברירת המחדל אינה תואמת לפרופיל מקומי שנצפה. בדוק את הבחירה ושמור את כל הפרופילים וקובצי הנתונים."),
        ClassicProfileFinding.DefaultInvalid => T(
            "The default-profile value has an unexpected format. Review it with IT; do not rewrite the registry automatically.",
            "Значение профиля по умолчанию имеет неожиданный формат. Проверьте его с IT; не переписывайте реестр автоматически.",
            "ערך ברירת המחדל של הפרופיל בתבנית לא צפויה. בדוק עם IT; אין לשנות רישום אוטומטית."),
        ClassicProfileFinding.DefaultMatches => T(
            "The default reference matches a local profile name. This does not verify profile health or mailbox access.",
            "Ссылка на профиль по умолчанию совпадает с локальным именем. Исправность профиля и доступ к почте не подтверждены.",
            "ברירת המחדל תואמת לשם פרופיל מקומי. תקינות הפרופיל וגישה לתיבה לא אומתו."),
        _ => T("Classic profile evidence is incomplete or unavailable. Do not assume a missing or healthy profile.",
            "Данные профиля Classic неполные или недоступны. Не считайте профиль отсутствующим или исправным.",
            "נתוני פרופיל Classic חלקיים או לא זמינים. אין להניח שהפרופיל חסר או תקין.")
    };

    private static string Discovery(ClassicDiscoveryFinding finding) => finding switch
    {
        ClassicDiscoveryFinding.DifferingUserPolicyHints => T(
            "Some listed user and Group Policy flags differ. Review intended Exchange discovery settings with IT; effective policy is not established.",
            "Некоторые перечисленные флаги пользователя и групповой политики различаются. Сверьте настройки обнаружения Exchange с IT; действующая политика не установлена.",
            "חלק מדגלי המשתמש והמדיניות שונים. בדוק את הגדרות הגילוי של Exchange עם IT; המדיניות בפועל לא נקבעה."),
        ClassicDiscoveryFinding.PolicyHints => T(
            "Listed Group Policy settings are present. They may be intentional. Review the intended discovery route without changing managed flags.",
            "Обнаружены перечисленные настройки групповой политики. Они могут быть намеренными. Проверьте маршрут обнаружения, не изменяя управляемые флаги.",
            "נמצאו הגדרות מדיניות ברשימה. ייתכן שהן מכוונות. בדוק את נתיב הגילוי בלי לשנות דגלים מנוהלים."),
        ClassicDiscoveryFinding.UserHints => T(
            "Listed user overrides are present. Compare them with the Exchange environment before considering any changes.",
            "Обнаружены пользовательские переопределения из списка. Сверьте их с конфигурацией Exchange до любых изменений.",
            "נמצאו עקיפות משתמש ברשימה. השווה לסביבת Exchange לפני כל שינוי."),
        ClassicDiscoveryFinding.NoListedOverrides => T(
            "No listed local overrides were detected. Other policies and actual discovery are not verified.",
            "Перечисленные локальные переопределения не обнаружены. Другие политики и фактический Autodiscover не проверены.",
            "לא נמצאו עקיפות מקומיות ברשימה. מדיניות אחרת וגילוי בפועל לא אומתו."),
        _ => T("Listed Autodiscover settings could not be fully interpreted. Ask IT to review the intended configuration.",
            "Не удалось полностью интерпретировать перечисленные настройки Autodiscover. Проверьте конфигурацию с IT.",
            "לא ניתן לפרש את כל הגדרות Autodiscover ברשימה. בדוק את התצורה עם IT.")
    };

    internal static string Describe(ClassicOutlookEvidence snapshot) =>
        Profile(snapshot.Profile) + Environment.NewLine + Discovery(snapshot.Discovery);

    internal static SmartRepairDecision Enrich(SmartRepairDecision decision,
        SignInScenarioEvidence scenario, ClassicOutlookEvidence? snapshot)
    {
        if (snapshot is null || decision.Action != SmartRepairAction.ReviewOutlook ||
            decision.SafeToOfferRepair || decision.NeedsAdminReview ||
            !scenario.HasClassicOutlookScenario ||
            AppSignInAttribution.Target(scenario) != SignInApplication.ClassicOutlook ||
            scenario.Browser != SignInTrial.Works ||
            scenario.ClassicOutlook is SignInTrial.Works or SignInTrial.NotAvailable or SignInTrial.RedirectedToNew)
            return decision;
        return decision with
        {
            Explanation = decision.Explanation + Environment.NewLine + Describe(snapshot),
            NextAction = decision.NextAction + Environment.NewLine + T(
                "Use Outlook Tools for the profile details and, only with approval, the Autodiscover network sample. Do not delete profiles, PST/OST or policy settings.",
                "Используйте Outlook Tools для деталей профиля и, только с согласия, сетевой проверки Autodiscover. Не удаляйте профили, PST/OST или настройки политики.",
                "פתח כלי Outlook לפרטי הפרופיל ובאישור בלבד לדגימת רשת Autodiscover. אין למחוק פרופילים, PST/OST או הגדרות מדיניות.")
        };
    }

    internal static bool SelfTest()
    {
        var decision = new SmartRepairDecision(SmartRepairAction.ReviewOutlook, "review", "evidence", "next", false, false);
        var scenario = SignInScenarioEvidence.Empty with
        { Outlook = OutlookSymptom.ClassicLoading, Browser = SignInTrial.Works };
        var snapshot = new ClassicOutlookEvidence(ClassicProfileFinding.DefaultNotFound, ClassicDiscoveryFinding.PolicyHints);
        if (Enrich(decision, scenario, null) != decision ||
            Enrich(decision, scenario with { Browser = SignInTrial.Fails }, snapshot) != decision ||
            Enrich(decision, scenario with { Browser = SignInTrial.Unknown }, snapshot) != decision ||
            Enrich(decision, scenario with { Outlook = OutlookSymptom.NewLoading }, snapshot) != decision ||
            Enrich(decision, scenario with { NewOutlook = SignInTrial.Fails }, snapshot) != decision ||
            Enrich(decision, scenario with { ClassicOutlook = SignInTrial.Works }, snapshot) != decision ||
            Enrich(decision, scenario with { ClassicOutlook = SignInTrial.RedirectedToNew }, snapshot) != decision ||
            Enrich(decision with { SafeToOfferRepair = true }, scenario, snapshot) != (decision with { SafeToOfferRepair = true }) ||
            Enrich(decision with { NeedsAdminReview = true }, scenario, snapshot) != (decision with { NeedsAdminReview = true }))
            return false;
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var unique = new HashSet<string>(StringComparer.Ordinal);
                foreach (var profile in Enum.GetValues<ClassicProfileFinding>())
                    foreach (var discovery in Enum.GetValues<ClassicDiscoveryFinding>())
                    {
                        var enriched = Enrich(decision, scenario, new(profile, discovery));
                        if (enriched.Action != decision.Action || enriched.SafeToOfferRepair ||
                            enriched.NeedsAdminReview || !unique.Add(enriched.Explanation) ||
                            enriched.NextAction == decision.NextAction) return false;
                    }
            }
        }
        finally { UiStrings.Language = previous; }
        return Enum.GetValues<SmartRepairAction>().Where(a => a != SmartRepairAction.ReviewOutlook)
            .All(a => Enrich(decision with { Action = a }, scenario, snapshot) == (decision with { Action = a }));
    }
}
