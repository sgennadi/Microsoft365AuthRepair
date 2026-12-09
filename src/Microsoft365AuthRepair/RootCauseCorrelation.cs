namespace Microsoft365AuthRepair;

// Explicit conjunctions of already observed, typed evidence. These are
// review hints, not confidence scores, event attribution or repair authority.
internal enum RootCauseCorrelationKind
{
    RequiredBrokerMissing, CryptoAndTpm, CryptoAndProfile, CryptoAndDomain,
    MatchingTokenCode, DesktopWebAndRuntime, AccessErrorAndLocalFinding
}

internal static class RootCauseCorrelation
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static RootCauseCorrelationKind[] Build(RootCauseCoverage coverage, bool fresh,
        RootCauseCandidate[] candidates, SignInScenarioEvidence scenario, string tokenState,
        bool detailedRuntimeNeedsReview)
    {
        if (coverage != RootCauseCoverage.Complete || !fresh) return [];
        bool Has(RootCauseArea area, RootCauseSource source) =>
            candidates.Any(c => c.Area == area && c.Evidence.Any(e => e.Source == source));
        bool Local(RootCauseArea area) => Has(area, RootCauseSource.LocalObservation);
        var code = SignInScenarioEvidence.NormalizeCode(scenario.ErrorCode);
        var result = new List<RootCauseCorrelationKind>();

        if (code == "AADSTS50127" && Has(RootCauseArea.WamRegistration, RootCauseSource.ErrorGuide) &&
            Local(RootCauseArea.WamRegistration))
            result.Add(RootCauseCorrelationKind.RequiredBrokerMissing);

        if (code is ("80090011" or "80090016" or "80090030" or "80090031" or "80090034") &&
            Has(RootCauseArea.Cryptography, RootCauseSource.ErrorGuide))
        {
            if (Local(RootCauseArea.TpmState)) result.Add(RootCauseCorrelationKind.CryptoAndTpm);
            if (Local(RootCauseArea.UserProfile)) result.Add(RootCauseCorrelationKind.CryptoAndProfile);
            if (Local(RootCauseArea.DomainConnectivity)) result.Add(RootCauseCorrelationKind.CryptoAndDomain);
        }

        // The AAD channel is user-scoped but not app/attempt-scoped. Do
        // not correlate an outer CAA5011E exception with any primary code.
        if (code == "CAA100D8" && tokenState == "ACCOUNT_MISMATCH_OBSERVED" &&
            Has(RootCauseArea.TokenEvents, RootCauseSource.ErrorGuide) &&
            Has(RootCauseArea.TokenEvents, RootCauseSource.RecentEvent))
            result.Add(RootCauseCorrelationKind.MatchingTokenCode);

        // A generic web result never authorizes another client's repair.
        // Classic redirection is not an independent failed app.
        var target = AppSignInAttribution.Target(scenario);
        bool relevantWebWorks = target switch
        {
            SignInApplication.NewOutlook => scenario.Browser == SignInTrial.Works &&
                scenario.NewOutlook is not (SignInTrial.Works or SignInTrial.NotAvailable),
            SignInApplication.Teams => scenario.TeamsWeb == SignInTrial.Works,
            _ => false
        };
        if (relevantWebWorks && detailedRuntimeNeedsReview && Local(RootCauseArea.WebView2))
            result.Add(RootCauseCorrelationKind.DesktopWebAndRuntime);

        if (SignInIssueAdvisor.IsKnownCode(code) &&
            SignInIssueAdvisor.Explain(code).Scope == SignInIssueScope.Administrator &&
            candidates.Any(c => c.Evidence.Any(e => e.Source == RootCauseSource.ErrorGuide)) &&
            (Local(RootCauseArea.WamRegistration) || Local(RootCauseArea.WebView2)))
            result.Add(RootCauseCorrelationKind.AccessErrorAndLocalFinding);
        return result.ToArray();
    }

    internal static string Describe(RootCauseCorrelationKind kind) => kind switch
    {
        RootCauseCorrelationKind.RequiredBrokerMissing => T(
            "The reported broker-required code and missing local BrokerPlugin registration agree. Review current-user registration; keep the existing repair prerequisites and confirmation.",
            "Код, требующий брокер, совпадает с отсутствием локальной регистрации BrokerPlugin. Проверьте регистрацию пользователя; условия ремонта и подтверждение сохраняются.",
            "קוד הדורש Broker מתאים לרישום BrokerPlugin חסר. בדוק רישום משתמש נוכחי; תנאי התיקון והאישור נשמרים."),
        RootCauseCorrelationKind.CryptoAndTpm => T(
            "Cryptographic error plus an observed TPM readiness/lockout problem: review TPM with IT first. This is not proof that TPM caused the sign-in error. Do not clear TPM.",
            "Криптографическая ошибка и наблюдаемая проблема TPM: сначала проверьте TPM с IT. Это не доказательство причины входа. Не очищайте TPM.",
            "שגיאת הצפנה ובעיית TPM שנצפתה: בדוק TPM עם IT תחילה. אין זו הוכחת סיבת הכשל. אין לנקות TPM."),
        RootCauseCorrelationKind.CryptoAndProfile => T(
            "Cryptographic error plus an observed profile problem: review profile loading and access before identity cleanup. DPAPI/key damage is not established.",
            "Криптографическая ошибка и наблюдаемая проблема профиля: проверьте загрузку и доступ до очистки авторизации. Повреждение DPAPI или ключей не доказано.",
            "שגיאת הצפנה ובעיית פרופיל שנצפתה: בדוק טעינה וגישה לפני ניקוי זהות. נזק ל-DPAPI או למפתחות לא הוכח."),
        RootCauseCorrelationKind.CryptoAndDomain => T(
            "Cryptographic error plus a writable DC lookup failure: review approved domain/VPN connectivity. DPAPI impact is not established.",
            "Криптографическая ошибка и отсутствие записываемого DC: проверьте разрешённое подключение к домену/VPN. Влияние на DPAPI не установлено.",
            "שגיאת הצפנה וכשל איתור DC לכתיבה: בדוק קישוריות דומיין/VPN מאושרת. השפעה על DPAPI לא אומתה."),
        RootCauseCorrelationKind.MatchingTokenCode => T(
            "Reported account-mismatch code agrees with a recent current-user WAM event. The event is not attributed to this app or attempt; review the account and matching sign-in event.",
            "Сообщённый код несоответствия аккаунта совпадает с недавним событием WAM пользователя. Связь с приложением или попыткой не доказана; проверьте аккаунт и событие входа.",
            "קוד אי התאמת חשבון מתאים לאירוע WAM אחרון של המשתמש. לא הוכח שיוך ליישום או לניסיון; בדוק חשבון ואירוע כניסה."),
        RootCauseCorrelationKind.DesktopWebAndRuntime => T(
            "A single affected desktop client has a reported working web trial and a detailed local WebView2 finding. Review WebView2 for that client before shared identity changes; this is not a controller or cloud test.",
            "У одного проблемного клиента работает веб-версия и есть подробный локальный признак WebView2. Проверьте WebView2 этого клиента до общего сброса авторизации; запуск контроллера и вход не проверены.",
            "ליישום שולחני מושפע יחיד דווח על כניסה תקינה בדפדפן וממצא WebView2 מקומי. בדוק WebView2 לפני שינוי זהות משותפת; הבקר והכניסה לא אומתו."),
        RootCauseCorrelationKind.AccessErrorAndLocalFinding => T(
            "An administrator-scoped code and a local finding coexist. Do not use a local broker or runtime repair to bypass the reported access/device/account requirement. Review the matching Entra event with IT.",
            "Код, требующий администратора, и локальный признак присутствуют одновременно. Не обходите требования доступа, устройства или аккаунта локальным ремонтом. Проверьте событие Entra с IT.",
            "קוד הדורש מנהל וממצא מקומי קיימים יחד. אין לעקוף דרישת גישה, מכשיר או חשבון בתיקון מקומי. בדוק אירוע Entra עם IT."),
        _ => ""
    };

    internal static bool SelfTest()
    {
        RootCauseCandidate Row(RootCauseArea area, params RootCauseSource[] sources) =>
            new(area, RootCausePriority.ReviewNext, sources.Select(s => new RootCauseEvidence(s, "fixture")).ToArray());
        var empty = SignInScenarioEvidence.Empty;
        RootCauseCorrelationKind[] Run(RootCauseCandidate[] rows, SignInScenarioEvidence e,
            string token = "UNVERIFIED", bool runtime = false, bool fresh = true,
            RootCauseCoverage coverage = RootCauseCoverage.Complete) =>
            Build(coverage, fresh, rows, e, token, runtime);
        var broker = new[] { Row(RootCauseArea.WamRegistration, RootCauseSource.ErrorGuide, RootCauseSource.LocalObservation) };
        var brokerCode = empty with { ErrorCode = "AADSTS50127" };
        var crypto = new[] { Row(RootCauseArea.Cryptography, RootCauseSource.ErrorGuide),
            Row(RootCauseArea.TpmState, RootCauseSource.LocalObservation),
            Row(RootCauseArea.UserProfile, RootCauseSource.LocalObservation),
            Row(RootCauseArea.DomainConnectivity, RootCauseSource.LocalObservation) };
        var events = new[] { Row(RootCauseArea.TokenEvents, RootCauseSource.ErrorGuide, RootCauseSource.RecentEvent) };
        var web = new[] { Row(RootCauseArea.WebView2, RootCauseSource.LocalObservation) };
        var teams = empty with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works };
        var outlook = empty with { NewOutlook = SignInTrial.Fails, Browser = SignInTrial.Works,
            ClassicOutlook = SignInTrial.RedirectedToNew };
        var admin = new[] { Row(RootCauseArea.AccessPolicy, RootCauseSource.ErrorGuide),
            Row(RootCauseArea.WamRegistration, RootCauseSource.LocalObservation) };
        return Run(broker, brokerCode).SequenceEqual(new[] { RootCauseCorrelationKind.RequiredBrokerMissing }) &&
            Run(broker, brokerCode, fresh: false).Length == 0 &&
            Run(broker, brokerCode, coverage: RootCauseCoverage.Partial).Length == 0 &&
            Run(broker, brokerCode, coverage: RootCauseCoverage.WrongScope).Length == 0 &&
            Run(broker, brokerCode, coverage: RootCauseCoverage.ReportedWorking).Length == 0 &&
            Run([Row(RootCauseArea.WamRegistration, RootCauseSource.ErrorGuide)], brokerCode).Length == 0 &&
            Run(crypto, empty with { ErrorCode = "80090016" }).SequenceEqual(new[] {
                RootCauseCorrelationKind.CryptoAndTpm, RootCauseCorrelationKind.CryptoAndProfile, RootCauseCorrelationKind.CryptoAndDomain }) &&
            Run(crypto, empty with { ErrorCode = "private@example.test" }).Length == 0 &&
            Run(events, empty with { ErrorCode = "CAA100D8" }, "ACCOUNT_MISMATCH_OBSERVED")
                .SequenceEqual(new[] { RootCauseCorrelationKind.MatchingTokenCode }) &&
            Run(events, empty with { ErrorCode = "CAA5011E" }, "TOKEN_TASK_EXCEPTION_OBSERVED").Length == 0 &&
            Run(events, empty with { ErrorCode = "CAA100D8" }, "TOKEN_TASK_EXCEPTION_OBSERVED").Length == 0 &&
            Run(web, teams, runtime: true).SequenceEqual(new[] { RootCauseCorrelationKind.DesktopWebAndRuntime }) &&
            Run(web, outlook, runtime: true).SequenceEqual(new[] { RootCauseCorrelationKind.DesktopWebAndRuntime }) &&
            Run(web, teams, runtime: false).Length == 0 &&
            Run(web, teams with { TeamsWeb = SignInTrial.Fails }, runtime: true).Length == 0 &&
            Run(web, teams with { NewOutlook = SignInTrial.Fails }, runtime: true).Length == 0 &&
            Run(web, outlook with { ClassicOutlook = SignInTrial.Fails }, runtime: true).Length == 0 &&
            Run(web, outlook with { NewOutlook = SignInTrial.Works }, runtime: true).Length == 0 &&
            Run(admin, empty with { ErrorCode = "AADSTS53003" }).SequenceEqual(new[] { RootCauseCorrelationKind.AccessErrorAndLocalFinding }) &&
            Enum.GetValues<RootCauseCorrelationKind>().All(k => Describe(k).Length > 0);
    }
}
