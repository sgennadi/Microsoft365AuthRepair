using System.Text;

namespace Microsoft365AuthRepair;

// A deterministic explanation of observations, not a probability model.
// Priority orders investigation; it is NOT confidence, causality or authority
// to repair. This module cannot execute actions, query services or export data.
internal enum RootCauseArea
{
    AccessPolicy, DeviceTrust, AccountSession, Network, Clock, UserProfile,
    WamRegistration, WamServices, EnterprisePolicy, TokenEvents, Cryptography,
    TeamsClient, OutlookClient, OneDriveClient, WebView2, AccountOrServiceAccess,
    ReportedError, DomainConnectivity, ApplicationAccess, TpmState, ApplicationFlow
}

internal enum RootCausePriority { Possible, ReviewNext, ReviewFirst }
internal enum RootCauseSource { LocalObservation, RecentEvent, UserReported, ErrorGuide }
internal enum RootCauseCoverage { WrongScope, Partial, Complete, ReportedWorking }

internal sealed record RootCauseEvidence(RootCauseSource Source, string Text);
internal sealed record RootCauseCandidate(RootCauseArea Area, RootCausePriority Priority,
    RootCauseEvidence[] Evidence);
internal sealed record RootCauseAssessment(RootCauseCoverage Coverage,
    RootCauseCandidate[] Candidates, string[] SeparateChecks)
{
    internal RootCauseCorrelationKind[] Correlations { get; init; } = [];

    internal string Format()
    {
        var sb = new StringBuilder();
        sb.AppendLine(RootCauseAnalyzer.T("ROOT CAUSE ANALYZER — investigation order",
            "АНАЛИЗ ПРИЧИН — порядок проверки", "ניתוח גורמי תקלה — סדר בדיקה"));
        sb.AppendLine(Coverage switch
        {
            RootCauseCoverage.WrongScope => RootCauseAnalyzer.T(
                "Current affected user not established. No user-specific ranking.",
                "Проблемный пользователь не подтверждён. Ранжирование не выполнено.",
                "המשתמש המושפע לא אומת. לא בוצע דירוג."),
            RootCauseCoverage.Partial => RootCauseAnalyzer.T(
                "Partial local evidence. Missing checks are not faults; complete Check before considering repair.",
                "Данные неполные. Отсутствие результата не означает неисправность; повторите Check до ремонта.",
                "מידע חלקי. היעדר תוצאה אינו תקלה; השלם בדיקה לפני תיקון."),
            RootCauseCoverage.ReportedWorking => RootCauseAnalyzer.T(
                "Sign-in reported working for this case. No further cause ranking.",
                "Пользователь сообщил об успешном входе. Дополнительное ранжирование не требуется.",
                "המשתמש דיווח על כניסה מוצלחת. לא נדרש דירוג נוסף."),
            _ => RootCauseAnalyzer.T(
                "Completed local scan; optional signals may still be unverified.",
                "Локальная проверка завершена; часть дополнительных признаков может быть не подтверждена.",
                "הבדיקה המקומית הסתיימה; ייתכן שסימנים נוספים לא אומתו.")
        });
        if (Candidates.Length == 0 && Coverage is (RootCauseCoverage.Partial or RootCauseCoverage.Complete))
            sb.AppendLine(RootCauseAnalyzer.T(
                "No specific cause established. Check the actual app and its error.",
                "Конкретная причина не установлена. Проверьте приложение и код ошибки.",
                "לא זוהתה סיבה מסוימת. בדוק את היישום ואת קוד השגיאה."));
        for (int i = 0; i < Candidates.Length; i++)
        {
            var candidate = Candidates[i];
            sb.AppendLine((i + 1) + ". " + RootCauseAnalyzer.Label(candidate.Area) +
                " — " + RootCauseAnalyzer.PriorityLabel(candidate.Priority));
            foreach (var evidence in candidate.Evidence)
                sb.AppendLine("   • " + RootCauseAnalyzer.SourceLabel(evidence.Source) + ": " + evidence.Text);
        }
        if (Correlations.Length > 0)
        {
            sb.AppendLine(RootCauseAnalyzer.T("Combined evidence (review only):",
                "Сопоставление признаков (только проверка):", "שילוב ממצאים (לבדיקה בלבד):"));
            foreach (var correlation in Correlations)
                sb.AppendLine("   • " + RootCauseCorrelation.Describe(correlation));
        }
        if (SeparateChecks.Length > 0)
        {
            sb.AppendLine(RootCauseAnalyzer.T("Separate checks (not established sign-in causes):",
                "Отдельные проверки (не установленные причины входа):",
                "בדיקות נפרדות (לא סיבות כניסה מוכחות):"));
            foreach (var note in SeparateChecks) sb.AppendLine("   • " + note);
        }
        sb.Append(RootCauseAnalyzer.T(
            "Order is not probability or proof of root cause. Cloud service health and actual authentication are not independently tested. Follow the existing Smart Repair recommendation and its safety checks; no repair is authorized by this ranking.",
            "Порядок не является вероятностью или доказательством причины. Состояние облака и фактический вход независимо не проверены. Следуйте существующей рекомендации Smart Repair и её ограничениям; ранжирование не разрешает ремонт.",
            "הסדר אינו הסתברות או הוכחה לסיבה. מצב הענן וכניסה בפועל לא אומתו עצמאית. פעל לפי המלצת Smart Repair והגנותיה; הדירוג אינו מאשר תיקון."));
        return sb.ToString();
    }
}

internal static class RootCauseAnalyzer
{
    internal static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static string Label(RootCauseArea area) => area switch
    {
        RootCauseArea.AccessPolicy => T("Access policy / Conditional Access", "Политики доступа / Conditional Access", "מדיניות גישה / גישה מותנית"),
        RootCauseArea.DeviceTrust => T("Entra device trust", "Доверие устройства Entra", "אמון מכשיר Entra"),
        RootCauseArea.AccountSession => T("Account / authentication session", "Аккаунт / сеанс входа", "חשבון / הפעלת כניסה"),
        RootCauseArea.Network => T("Login network route", "Сетевой маршрут входа", "נתיב רשת לכניסה"),
        RootCauseArea.Clock => T("Windows time", "Время Windows", "שעת Windows"),
        RootCauseArea.UserProfile => T("Windows user profile", "Профиль Windows", "פרופיל Windows"),
        RootCauseArea.WamRegistration => "WAM / BrokerPlugin",
        RootCauseArea.WamServices => T("WAM / AppX services", "Службы WAM / AppX", "שירותי WAM / AppX"),
        RootCauseArea.EnterprisePolicy => T("Enterprise configuration", "Корпоративная конфигурация", "תצורה ארגונית"),
        RootCauseArea.TokenEvents => T("WAM token events", "События токенов WAM", "אירועי אסימון WAM"),
        RootCauseArea.Cryptography => T("Cryptographic prerequisites", "Криптографические компоненты", "רכיבי הצפנה"),
        RootCauseArea.TpmState => T("TPM readiness / lockout", "Готовность / блокировка TPM", "מוכנות / נעילת TPM"),
        RootCauseArea.TeamsClient => "Teams",
        RootCauseArea.OutlookClient => "Outlook",
        RootCauseArea.OneDriveClient => "OneDrive",
        RootCauseArea.WebView2 => "WebView2",
        RootCauseArea.AccountOrServiceAccess => T("Account / service access", "Доступ к аккаунту / сервису", "גישה לחשבון / שירות"),
        RootCauseArea.DomainConnectivity => T("Domain / DPAPI connectivity", "Доступ к домену / DPAPI", "קישוריות דומיין / DPAPI"),
        RootCauseArea.ApplicationAccess => T("Application assignment / registration / consent", "Доступ к приложению / регистрация / согласие", "שיוך יישום / רישום / הסכמה"),
        RootCauseArea.ApplicationFlow => T("Application authentication flow", "Процесс авторизации приложения", "תהליך אימות היישום"),
        _ => T("Reported sign-in error", "Сообщённая ошибка входа", "שגיאת כניסה שדווחה")
    };

    internal static string PriorityLabel(RootCausePriority priority) => priority switch
    {
        RootCausePriority.ReviewFirst => T("Review first", "Проверить в первую очередь", "בדוק תחילה"),
        RootCausePriority.ReviewNext => T("Review next", "Дополнительная проверка", "בדיקה נוספת"),
        _ => T("Possible lead", "Возможная причина", "כיוון אפשרי")
    };

    internal static string SourceLabel(RootCauseSource source) => source switch
    {
        RootCauseSource.LocalObservation => T("Local observation", "Локальный признак", "ממצא מקומי"),
        RootCauseSource.RecentEvent => T("Recent event, app not attributed", "Недавнее событие без привязки к приложению", "אירוע אחרון ללא שיוך ליישום"),
        RootCauseSource.UserReported => T("User reported", "Со слов пользователя", "דיווח משתמש"),
        _ => T("Offline code guidance", "Локальный справочник кодов", "מדריך קודים מקומי")
    };

    // These are separate reviews, never ranked sign-in causes. Even a fresh
    // registry read can contain an old FSLogix session record, and SCA is
    // licensing evidence rather than proof of an identity fault.
    private static void AppendEnterpriseChecks(List<string> separate, OfficeLicenseSnapshot? office,
        RepairPreflight? preflight, bool completeScan, bool enterpriseEvidenceFresh)
    {
        if (!completeScan || !enterpriseEvidenceFresh) return;
        if (preflight?.DesktopEnvironment is { Context: "CURRENT_USER" } environment)
        {
            var findings = environment.ReviewFindings();
            if (findings.Length != 0)
            {
                separate.Add(T("FSLogix: stored records may be stale or shared across this user's sessions. Review the affected session's logs before attributing an authentication problem.",
                    "FSLogix: сохранённые записи могут быть устаревшими или общими для сеансов пользователя. Проверьте журналы проблемного сеанса до определения причины ошибки входа.",
                    "FSLogix: רשומות שמורות עשויות להיות ישנות או משותפות להפעלות של המשתמש. בדוק יומני ההפעלה המושפעת לפני ייחוס כשל כניסה."));
                separate.AddRange(findings.Select(x => "FSLogix — " + x));
            }
        }
        if (office is { Installed: true, ProductFamily: "Microsoft 365 Apps subscription" })
            separate.AddRange(office.SharedActivation.ReviewFindings().Select(x => "SCA — " + x));
    }

    internal static RootCauseAssessment Evaluate(WamHealthResult wam, OfficeLicenseSnapshot? office,
        OfficeActivationHealth? activation, RepairPreflight? preflight, TpmBitLockerSnapshot? device,
        SignInScenarioEvidence scenario, bool ownContext, bool completeScan, bool reportedWorking,
        WebView2RuntimeSnapshot? webView2 = null,
        OutlookProcessSnapshot? outlookProcesses = null,
        bool enterpriseEvidenceFresh = false, bool correlationEvidenceFresh = false)
    {
        if (!ownContext || preflight?.CurrentUserContext == false)
            return new(RootCauseCoverage.WrongScope, [], []);
        var separate = new List<string>();
        // Coverage is not health; keep these independent from possible causes.
        if (device?.NeedsBitLockerReview == true)
            separate.Add(T("BitLocker protection is off on an encrypted system volume.",
                "На зашифрованном системном разделе выключена защита BitLocker.",
                "הגנת BitLocker כבויה בכונן מערכת מוצפן."));
        if (device?.NeedsAttestationReview == true)
            separate.Add(T("TPM attestation / AIK requires separate review.",
                "Аттестацию TPM / AIK необходимо проверить отдельно.",
                "יש לבדוק אימות TPM / AIK בנפרד."));
        if (office?.Installed == true && activation?.VerifiedActivation != true)
            separate.Add(T("Office activation is not verified. Licensing is separate from identity.",
                "Активация Office не подтверждена. Лицензирование не равно авторизации.",
                "הפעלת Office לא אומתה. רישוי נפרד מכניסה."));
        if (scenario.HasPendingOrFailedCommand)
            separate.Add(T("Previous repair or its sign-in result is unresolved; review history before repeating.",
                "Предыдущий ремонт или вход не подтверждены; проверьте историю перед повтором.",
                "תיקון קודם או תוצאת הכניסה לא אומתו; בדוק היסטוריה לפני חזרה."));
        AppendEnterpriseChecks(separate, office, preflight, completeScan, enterpriseEvidenceFresh);
        if (reportedWorking)
            return new(RootCauseCoverage.ReportedWorking, [], separate.ToArray());

        var groups = new Dictionary<RootCauseArea, (RootCausePriority Priority, List<RootCauseEvidence> Items)>();
        void Add(RootCauseArea area, RootCausePriority priority, RootCauseSource source, string message)
        {
            if (!groups.TryGetValue(area, out var group))
                group = (priority, new());
            if (priority > group.Priority) group.Priority = priority;
            var item = new RootCauseEvidence(source, message);
            if (!group.Items.Contains(item)) group.Items.Add(item);
            groups[area] = group;
        }
        void Local(RootCauseArea area, RootCausePriority priority, string en, string ru, string he) =>
            Add(area, priority, RootCauseSource.LocalObservation, T(en, ru, he));
        void User(RootCauseArea area, RootCausePriority priority, string en, string ru, string he) =>
            Add(area, priority, RootCauseSource.UserReported, T(en, ru, he));
        bool Attention(string key) => wam.Signals.Any(x => x.Key == key && x.State == WamSignalState.Attention);

        // Match only the offline allowlist. An outer/wrapper HRESULT is a
        // lead, not proof of the underlying TPM, WAM or account cause.
        var code = SignInScenarioEvidence.NormalizeCode(scenario.ErrorCode);
        if (SignInIssueAdvisor.IsKnownCode(code))
        {
            var issue = SignInIssueAdvisor.Explain(code);
            var (area, priority) = code switch
            {
                "AADSTS50132" or "AADSTS50133" or "AADSTS50173" or "AADSTS81012" =>
                    (RootCauseArea.AccountSession, RootCausePriority.ReviewFirst),
                "AADSTS70043" =>
                    (RootCauseArea.AccessPolicy, RootCausePriority.ReviewFirst),
                "AADSTS50196" or "AADSTS50011" =>
                    (RootCauseArea.ApplicationFlow, RootCausePriority.ReviewFirst),
                "AADSTS500011" or "AADSTS500014" =>
                    (RootCauseArea.ApplicationAccess, RootCausePriority.ReviewFirst),
                "AADSTS90002" =>
                    (RootCauseArea.AccountOrServiceAccess, RootCausePriority.ReviewFirst),
                "AADSTS53000" or "AADSTS53001" or "AADSTS53003" or "AADSTS50131" or
                "AADSTS50005" or "AADSTS500212" or "AADSTS500213" or "AADSTS53002" or "AADSTS530035" =>
                    (RootCauseArea.AccessPolicy, RootCausePriority.ReviewFirst),
                "AADSTS50155" or "AADSTS50097" or "AADSTS50129" =>
                    (RootCauseArea.DeviceTrust, RootCausePriority.ReviewFirst),
                "AADSTS50020" =>
                    (RootCauseArea.AccountOrServiceAccess, RootCausePriority.ReviewFirst),
                "AADSTS50105" or "AADSTS65001" or "AADSTS700016" =>
                    (RootCauseArea.ApplicationAccess, RootCausePriority.ReviewFirst),
                "AADSTS50034" or "AADSTS50055" or "AADSTS50057" or "AADSTS50058" or
                "AADSTS50072" or "AADSTS50076" or "AADSTS50079" or "AADSTS500121" or
                "AADSTS50126" or "AADSTS70008" or "AADSTS700082" or "AADSTS700084" or "AADSTS70046" or
                "AADSTS50053" or "AADSTS50074" or "AADSTS50078" =>
                    (RootCauseArea.AccountSession, RootCausePriority.ReviewFirst),
                "80090011" or "80090016" or "80090030" or "80090031" or "80090034" =>
                    (RootCauseArea.Cryptography, RootCausePriority.ReviewNext),
                "CAA100D8" or "CAA5011E" => (RootCauseArea.TokenEvents, RootCausePriority.ReviewNext),
                "AADSTS50127" => (RootCauseArea.WamRegistration, RootCausePriority.ReviewNext),
                "8004DEC5" or "8004DE80" or "8004DE86" or "8004DE85" or "8004DE8A" =>
                    (RootCauseArea.OneDriveClient, RootCausePriority.ReviewNext),
                _ => (RootCauseArea.ReportedError, RootCausePriority.Possible)
            };
            Add(area, priority, RootCauseSource.ErrorGuide, code + " — " + issue.Title + ". " + issue.Cause);
        }

        if (Attention("DeviceAuthStatus") || Attention("EntraDeviceKey"))
            Local(RootCauseArea.DeviceTrust, RootCausePriority.ReviewFirst,
                "Device authentication or key evidence requires review.",
                "Обнаружена проблема аутентификации или ключей устройства.",
                "יש לבדוק אימות או מפתחות מכשיר.");
        if (preflight?.ClockAcceptable == false)
            Local(RootCauseArea.Clock, RootCausePriority.ReviewFirst,
                "HTTPS clock comparison exceeded its allowed skew; verify Windows Time.",
                "Расхождение с HTTPS-временем выше допустимого; проверьте Windows Time.",
                "פער השעון חורג מהטווח; בדוק Windows Time.");
        if (preflight?.MicrosoftLoginReachable == false)
        {
            var review = NetworkAssessment.ForLoginReview(preflight.LoginTransport);
            Add(RootCauseArea.Network, RootCausePriority.ReviewFirst, RootCauseSource.LocalObservation,
                review.Heading + ". " + review.Explanation);
        }
        if (preflight?.ProfileHealth is { } profile)
        {
            foreach (string problem in profile.ObservedProblems())
                Add(RootCauseArea.UserProfile, RootCausePriority.ReviewFirst,
                    RootCauseSource.LocalObservation, problem);
            if (profile.HasUnverifiedPrerequisites)
                separate.Add(T("Profile evidence is incomplete; unknown checks do not establish a profile fault or DPAPI failure.",
                    "Данные профиля неполные; неизвестный результат не доказывает повреждение профиля или сбой DPAPI.",
                    "נתוני הפרופיל חלקיים; בדיקה לא ידועה אינה מוכיחה כשל פרופיל או DPAPI."));
        }
        if (preflight?.Services?.NeedsCoreReview == true)
            Local(RootCauseArea.WamServices, RootCausePriority.ReviewFirst,
                "One or more relevant services require configuration review.",
                "Требуется проверить конфигурацию связанных служб.",
                "יש לבדוק תצורת שירותים רלוונטיים.");
        if (preflight?.NeedsPolicyReview == true)
            Local(RootCauseArea.EnterprisePolicy, RootCausePriority.ReviewFirst,
                "Local enterprise settings may restrict the operation; effective tenant policy is not established.",
                "Локальные корпоративные настройки могут ограничивать операцию; итоговая политика не установлена.",
                "הגדרות ארגוניות מקומיות עשויות להגביל פעולה; מדיניות הדייר לא אומתה.");
        if (device?.TpmLockedOut == "YES")
            Local(RootCauseArea.TpmState, RootCausePriority.ReviewFirst,
                "TPM lockout observed. Review the recovery interval; permanent hardware failure is not established.",
                "Обнаружена блокировка TPM. Проверьте срок снятия блокировки; постоянная поломка оборудования не установлена.",
                "נצפתה נעילת TPM. בדוק את זמן השחרור; לא הוכח כשל חומרה קבוע.");
        if (device is { TpmPresent: "YES" } &&
            (device.TpmReady == false || device.TpmEnabled == false ||
             device.TpmActivated == false || device.TpmOwned == false))
            Local(RootCauseArea.TpmState, RootCausePriority.ReviewFirst,
                "A TPM readiness, enablement, activation or ownership check reported a negative result.",
                "Проверка готовности, включения, активации или инициализации TPM вернула отрицательный результат.",
                "בדיקת מוכנות, הפעלה, אקטיבציה או בעלות TPM החזירה תוצאה שלילית.");
        if (device is { DomainJoinStatus: "YES", WritableDcStatus: "NOT_FOUND" })
            Local(RootCauseArea.DomainConnectivity, RootCausePriority.ReviewNext,
                "Writable domain controller not found; DPAPI impact is unverified.",
                "Записываемый DC не найден; влияние на DPAPI не подтверждено.",
                "בקר תחום לכתיבה לא נמצא; השפעת DPAPI לא אומתה.");
        if (Attention("BrokerPlugin"))
            Local(RootCauseArea.WamRegistration, RootCausePriority.ReviewNext,
                "BrokerPlugin registration is missing in the observed user context.",
                "В проверенном сеансе отсутствует регистрация BrokerPlugin.",
                "רישום BrokerPlugin חסר בהפעלת המשתמש.");
        if (Attention("AzureAdPrt") || Attention("WamDefaultSet"))
            Local(RootCauseArea.AccountSession, RootCausePriority.ReviewNext,
                "An applicable PRT or default WAM account is not present.",
                "Отсутствует применимый PRT или учётная запись WAM по умолчанию.",
                "חסר PRT רלוונטי או חשבון ברירת מחדל של WAM.");
        if (wam.TokenEventState == "ACCOUNT_MISMATCH_OBSERVED")
            Add(RootCauseArea.TokenEvents, RootCausePriority.ReviewNext, RootCauseSource.RecentEvent,
                T("Recent AAD token account mismatch; correlate with the actual app before repair.",
                    "Недавнее несоответствие аккаунта AAD; сопоставьте с приложением до ремонта.",
                    "אי התאמת חשבון AAD לאחרונה; יש לשייך ליישום לפני תיקון."));
        else if (wam.TokenEventState == "TOKEN_TASK_EXCEPTION_OBSERVED")
            Add(RootCauseArea.TokenEvents, RootCausePriority.Possible, RootCauseSource.RecentEvent,
                T("Recent token task exception; the primary error is not established.",
                    "Недавнее исключение получения токена; первичная ошибка не установлена.",
                    "חריגה במשימת אסימון; השגיאה הראשית לא אומתה."));

        // App observations are relevant only to an explicitly affected app.
        // A missing optional package on a healthy PC is not a sign-in cause.
        bool outlook = scenario.HasOutlookScenario || scenario.ClassicOutlook == SignInTrial.Fails ||
            scenario.NewOutlook == SignInTrial.Fails;
        bool newOutlook = scenario.HasNewOutlookScenario || scenario.NewOutlook == SignInTrial.Fails;
        if (scenario.HasTeamsScenario)
        {
            User(RootCauseArea.TeamsClient, RootCausePriority.Possible,
                "Teams loading/sign-in problem reported.",
                "Сообщена проблема загрузки или входа Teams.",
                "דווח על בעיית טעינה או כניסה ל-Teams.");
            if (scenario.TeamsWeb == SignInTrial.Works)
                User(RootCauseArea.TeamsClient, RootCausePriority.ReviewNext,
                    "Same-account web trial works; review desktop-specific evidence.",
                    "Веб-версия работает с тем же аккаунтом; проверьте настольный клиент.",
                    "הכניסה בדפדפן פועלת באותו חשבון; בדוק את היישום המקומי.");
            if (wam.NewTeamsState == "NOT_REGISTERED" ||
                wam.NewTeamsState == "PRESENT" && wam.NewTeamsStatus == "ATTENTION")
                Local(RootCauseArea.TeamsClient, RootCausePriority.ReviewNext,
                    "Teams package registration or status needs review.",
                    "Пакет Teams не зарегистрирован или его состояние требует проверки.",
                    "רישום חבילת Teams או מצבה דורשים בדיקה.");
        }
        if (outlook)
        {
            if (scenario.HasOutlookScenario)
                Add(RootCauseArea.OutlookClient, RootCausePriority.Possible, RootCauseSource.UserReported,
                    OutlookLoadingAnalyzer.Describe(scenario.Outlook));
            if (completeScan && !reportedWorking &&
                OutlookDecisionEvidence.Observation(scenario, outlookProcesses) is { } observation)
                Add(RootCauseArea.OutlookClient, RootCausePriority.ReviewNext, RootCauseSource.LocalObservation,
                    observation);
            if (scenario.ClassicOutlook == SignInTrial.Fails || scenario.NewOutlook == SignInTrial.Fails)
                User(RootCauseArea.OutlookClient, RootCausePriority.Possible,
                    "Desktop Outlook sign-in failure reported.",
                    "Сообщена ошибка входа Outlook.",
                    "דווח על כשל כניסה ל-Outlook.");
            if (scenario.Browser == SignInTrial.Works)
                User(RootCauseArea.OutlookClient, RootCausePriority.ReviewNext,
                    "Web trial works; review the affected desktop client.",
                    "Вход в браузере работает; проверьте проблемный клиент.",
                    "הכניסה בדפדפן פועלת; בדוק את היישום המושפע.");
            if (newOutlook && (wam.NewOutlookState == "NOT_REGISTERED" ||
                wam.NewOutlookState == "PRESENT" && wam.NewOutlookStatus == "ATTENTION"))
                Local(RootCauseArea.OutlookClient, RootCausePriority.ReviewNext,
                    "New Outlook package registration or status needs review.",
                    "Пакет New Outlook или его состояние требуют проверки.",
                    "רישום New Outlook או מצב החבילה דורשים בדיקה.");
        }
        if (newOutlook || scenario.HasTeamsScenario)
        {
            if (WebView2RuntimeProbe.NeedsReview(webView2))
                Add(RootCauseArea.WebView2, RootCausePriority.ReviewNext, RootCauseSource.LocalObservation,
                    WebView2RuntimeProbe.ReviewText(webView2));
            else if (webView2 is null && wam.WebView2State == "NOT_DETECTED")
                Local(RootCauseArea.WebView2, RootCausePriority.ReviewNext,
                    "Runtime version not detected by the basic scan; absence or launch failure is not yet proven.",
                    "Базовая проверка не обнаружила версию Runtime; отсутствие или сбой запуска не доказаны.",
                    "גרסת Runtime לא זוהתה בבדיקה הבסיסית; היעדרות או כשל הפעלה לא הוכחו.");
        }
        if (scenario.HasOneDriveScenario)
        {
            User(RootCauseArea.OneDriveClient, RootCausePriority.Possible,
                "OneDrive-specific problem reported; sign-in and sync require separate verification.",
                "Сообщена проблема OneDrive; вход и синхронизацию проверяют отдельно.",
                "דווח על בעיית OneDrive; יש לבדוק כניסה וסנכרון בנפרד.");
            if (scenario.OneDriveWeb == SignInTrial.Works)
                User(RootCauseArea.OneDriveClient, RootCausePriority.ReviewNext,
                    "Same-account web trial works; review local client and configuration.",
                    "Веб-версия работает с тем же аккаунтом; проверьте локальный клиент и настройки.",
                    "הדפדפן פועל באותו חשבון; בדוק יישום מקומי ותצורה.");
        }
        if (scenario.Browser == SignInTrial.Fails ||
            scenario.HasTeamsScenario && scenario.TeamsWeb == SignInTrial.Fails ||
            scenario.HasOneDriveScenario && scenario.OneDriveWeb == SignInTrial.Fails)
            User(RootCauseArea.AccountOrServiceAccess, RootCausePriority.ReviewFirst,
                "A web trial also failed; review account, access policy, network and service state. Not proof of a cloud incident.",
                "Вход в браузере также не работает; проверьте аккаунт, политику, сеть и сервис. Это не доказательство сбоя облака.",
                "גם בדפדפן הכניסה נכשלה; בדוק חשבון, מדיניות, רשת ושירות. אין זו הוכחה לתקלה בענן.");

        // Stable tie break is an investigation order, not a numeric likelihood.
        var ordered = groups.Select(x => new RootCauseCandidate(x.Key, x.Value.Priority, x.Value.Items.ToArray()))
            .OrderByDescending(x => x.Priority).ThenBy(x => x.Area).ToArray();
        var coverage = completeScan ? RootCauseCoverage.Complete : RootCauseCoverage.Partial;
        return new(coverage, ordered, separate.ToArray())
        {
            Correlations = RootCauseCorrelation.Build(coverage, correlationEvidenceFresh, ordered,
                scenario, wam.TokenEventState, WebView2RuntimeProbe.NeedsReview(webView2))
        };
    }

    private static bool EnterpriseChecksSelfTest(WamHealthResult wam, RepairPreflight preflight)
    {
        var empty = SignInScenarioEvidence.Empty;
        var absent = new SharedActivationSource("NOT_SET", "NOT_SET", "NOT_SET");
        var normalSca = new SharedComputerActivationEvidence(absent, absent, absent, absent);
        var conflict = normalSca with
        {
            Configuration64 = new("ENABLED", "ENABLED", "UNC_TEXT"),
            Policy64 = new("DISABLED", "DISABLED", "NOT_SET")
        };
        var normalDesktop = new DesktopEnvironmentSnapshot("CURRENT_USER", "RDP", "PRESENT", "ENABLED",
            "DISABLED", "NOT_SET", "SUCCESS_RECORDED", "NO_RECORD", "NO_RECORD")
            { ProfileReason = "ATTACHED_RECORDED" };
        var failure = normalDesktop with { ProfileRecord = "OPEN_ATTACH_ERROR_RECORDED", ProfileReason = "NOT_EVALUATED" };
        var subscription = new OfficeLicenseSnapshot(true, "Microsoft 365 Apps subscription", "16.0.1.1",
            true, false, true, null, null, null, false) { SharedActivation = conflict };
        var activated = new OfficeActivationHealth("Microsoft 365 subscription", "", "", true, false);
        RootCauseAssessment Run(DesktopEnvironmentSnapshot? environment, OfficeLicenseSnapshot? office,
            bool fresh = true, bool complete = true, bool own = true, bool works = false, SignInScenarioEvidence? scenario = null) =>
            Evaluate(wam, office, activated, preflight with { DesktopEnvironment = environment }, null,
                scenario ?? empty, own, complete, works, enterpriseEvidenceFresh: fresh);
        bool HasPrefix(RootCauseAssessment a, string prefix) =>
            a.SeparateChecks.Any(s => s.StartsWith(prefix, StringComparison.Ordinal));
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var combined = Run(failure, subscription);
                var policy = Run(failure, subscription, scenario: empty with { ErrorCode = "AADSTS53003" });
                var resolved = Run(failure, subscription, works: true);
                var denied = Run(failure with { Context = "UNVERIFIED" }, subscription);
                var unknown = Run(DesktopEnvironmentSnapshot.Unknown,
                    subscription with { SharedActivation = SharedComputerActivationEvidence.Unknown });
                var fallback = Run(normalDesktop with { ProfileReason = "TEMP_PROFILE_RECORDED" }, null);
                var stopped = normalDesktop with
                    { FsLogixService = new("frxsvc", "PRESENT", "AUTOMATIC", "STOPPED", "OK", "OK") };
                var service = Run(stopped, null);
                if (service.Candidates.Length != 0 || !HasPrefix(service, "FSLogix — ") ||
                    service.SeparateChecks.Length != 1 + stopped.ReviewFindings().Length ||
                    Run(stopped, null, fresh: false).SeparateChecks.Length != 0 ||
                    Run(stopped, null, own: false).SeparateChecks.Length != 0 ||
                    combined.Candidates.Length != 0 ||
                    combined.SeparateChecks.Length != 1 + failure.ReviewFindings().Length + conflict.ReviewFindings().Length ||
                    !HasPrefix(combined, "FSLogix — ") || !HasPrefix(combined, "SCA — ") ||
                    policy.Candidates.Length != 1 || policy.Candidates[0].Area != RootCauseArea.AccessPolicy ||
                    policy.Candidates[0].Priority != RootCausePriority.ReviewFirst ||
                    resolved.Coverage != RootCauseCoverage.ReportedWorking || resolved.Candidates.Length != 0 ||
                    !resolved.SeparateChecks.SequenceEqual(combined.SeparateChecks) ||
                    HasPrefix(denied, "FSLogix") || !HasPrefix(denied, "SCA — ") ||
                    unknown.Candidates.Length != 0 || HasPrefix(unknown, "FSLogix") || !HasPrefix(unknown, "SCA — ") ||
                    fallback.Candidates.Length != 0 || !HasPrefix(fallback, "FSLogix — ") ||
                    Run(normalDesktop, subscription with { SharedActivation = normalSca }).SeparateChecks.Length != 0 ||
                    Run(failure, subscription, fresh: false).SeparateChecks.Length != 0 ||
                    Run(failure, subscription, complete: false).SeparateChecks.Length != 0 ||
                    Run(failure, subscription, own: false).SeparateChecks.Length != 0 ||
                    HasPrefix(Run(null, subscription with { ProductFamily = "Office volume / LTSC" }), "SCA — ") ||
                    HasPrefix(Run(null, subscription with { Installed = false }), "SCA — "))
                    return false;
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }

    internal static bool SelfTest()
    {
        // Synthetic fixtures, no registry/network/repair calls. Do not use
        // arbitrary localized text to classify state.
        var healthy = new WamHealthResult(WamHealthLevel.Healthy, "", "")
        {
            Signals = [new("AzureAdPrt", "", "NO", WamSignalState.Neutral),
                new("BrokerPlugin", "", "", WamSignalState.Good),
                new("WamDefaultSet", "", "", WamSignalState.Good)],
            NewTeamsState = "NOT_REGISTERED", NewOutlookState = "NOT_REGISTERED", WebView2State = "NOT_DETECTED"
        };
        var ready = new RepairPreflight(true, true, true, false, "", false, "Reachable");
        if (!EnterpriseChecksSelfTest(healthy, ready)) return false;
        var none = SignInScenarioEvidence.Empty;
        var broker = healthy with { Signals = [new("BrokerPlugin", "", "", WamSignalState.Attention)] };
        var mismatch = broker with { TokenEventState = "ACCOUNT_MISMATCH_OBSERVED" };
        var policy = none with { ErrorCode = "AADSTS53003" };
        var teams = none with { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works };
        var classic = none with { ClassicOutlook = SignInTrial.Fails, Browser = SignInTrial.Works };
        RootCauseAssessment Run(WamHealthResult w, SignInScenarioEvidence e, RepairPreflight? p = null,
            bool own = true, bool complete = true, bool works = false, TpmBitLockerSnapshot? d = null,
            WebView2RuntimeSnapshot? runtime = null) =>
            Evaluate(w, null, null, p ?? ready, d ?? TpmBitLockerSnapshot.Unknown, e, own, complete, works, runtime);
        bool Has(RootCauseAssessment a, RootCauseArea area) => a.Candidates.Any(c => c.Area == area);
        var absent = new WebView2Registration("NOT_REGISTERED", "UNKNOWN");
        var pe = new WebView2FileEvidence("PE_PRESENT", "X64");
        var file = new WebView2FileEvidence("MISSING_STANDARD_FILE", "UNKNOWN");
        var noPolicy = new WebView2PolicyEvidence("NOT_SET", "NOT_SET");
        var runtime = new WebView2RuntimeSnapshot(absent, absent, file, file, noPolicy, noPolicy, "X64");
        var combined = Run(mismatch, policy, ready with { MicrosoftLoginReachable = false });
        var app = Run(healthy, teams);
        var webFails = Run(healthy, teams with { TeamsWeb = SignInTrial.Fails });
        var denied = new UserProfileHealthSnapshot("CURRENT_USER", "LOCAL", "LOADED", "ACCESSIBLE",
            "ACCESSIBLE", "DENIED", "MISSING", "MISSING", "MISSING", "MISSING");
        var optionalMissing = denied with { Broker = "MISSING" };
        var crypto = Run(healthy, none with { ErrorCode = "80090016" });
        var lockout = TpmBitLockerSnapshot.Unknown with { TpmPresent = "YES", TpmReady = true, TpmLockedOut = "YES" };
        var cryptoAndTpm = Run(healthy, none with { ErrorCode = "80090016" }, d: lockout);
        var bothTpm = Run(healthy, none, d: lockout with { TpmReady = false });
        if (cryptoAndTpm.Candidates.Length != 2 || cryptoAndTpm.Candidates[0].Area != RootCauseArea.TpmState ||
            cryptoAndTpm.Candidates[0].Evidence.Single().Source != RootCauseSource.LocalObservation ||
            cryptoAndTpm.Candidates[1].Area != RootCauseArea.Cryptography ||
            cryptoAndTpm.Candidates[1].Evidence.Single().Source != RootCauseSource.ErrorGuide ||
            bothTpm.Candidates.Single().Evidence.Length != 2 ||
            Has(Run(healthy, none, d: lockout with { TpmLockedOut = "UNKNOWN" }), RootCauseArea.TpmState))
            return false;
        var separate = Run(healthy, none, d: TpmBitLockerSnapshot.Unknown with
            { OsVolumeConversion = "FULLY_ENCRYPTED", OsVolumeProtection = "OFF" });
        var wrong = Run(mismatch, policy, own: false);
        var correlated = Evaluate(broker, null, null, ready, null,
            none with { ErrorCode = "AADSTS50127" }, true, true, false, correlationEvidenceFresh: true);
        var stale = Evaluate(broker, null, null, ready, null,
            none with { ErrorCode = "AADSTS50127" }, true, true, false);
        if (!correlated.Correlations.SequenceEqual(new[] { RootCauseCorrelationKind.RequiredBrokerMissing }) ||
            stale.Correlations.Length != 0 || wrong.Correlations.Length != 0)
            return false;
        // Every additional catalog code must be explicitly mapped and retain
        // its offline-code source; no local fault or repair authorization.
        var catalogCases = new Dictionary<string, RootCauseArea>(StringComparer.Ordinal)
        {
            ["AADSTS50020"] = RootCauseArea.AccountOrServiceAccess,
            ["AADSTS50053"] = RootCauseArea.AccountSession,
            ["AADSTS50005"] = RootCauseArea.AccessPolicy,
            ["AADSTS50097"] = RootCauseArea.DeviceTrust,
            ["AADSTS50105"] = RootCauseArea.ApplicationAccess,
            ["AADSTS50129"] = RootCauseArea.DeviceTrust,
            ["AADSTS500212"] = RootCauseArea.AccessPolicy,
            ["AADSTS500213"] = RootCauseArea.AccessPolicy,
            ["AADSTS53002"] = RootCauseArea.AccessPolicy,
            ["AADSTS530035"] = RootCauseArea.AccessPolicy,
            ["AADSTS65001"] = RootCauseArea.ApplicationAccess,
            ["AADSTS700016"] = RootCauseArea.ApplicationAccess,
            ["AADSTS50074"] = RootCauseArea.AccountSession,
            ["AADSTS50078"] = RootCauseArea.AccountSession,
            ["AADSTS50132"] = RootCauseArea.AccountSession,
            ["AADSTS50133"] = RootCauseArea.AccountSession,
            ["AADSTS50173"] = RootCauseArea.AccountSession,
            ["AADSTS70043"] = RootCauseArea.AccessPolicy,
            ["AADSTS50196"] = RootCauseArea.ApplicationFlow,
            ["AADSTS500011"] = RootCauseArea.ApplicationAccess,
            ["AADSTS500014"] = RootCauseArea.ApplicationAccess,
            ["AADSTS50011"] = RootCauseArea.ApplicationFlow,
            ["AADSTS90002"] = RootCauseArea.AccountOrServiceAccess,
            ["AADSTS81012"] = RootCauseArea.AccountSession
        };
        if (!catalogCases.Keys.ToHashSet(StringComparer.Ordinal).SetEquals(EntraErrorCatalog.Codes)) return false;
        foreach (var pair in catalogCases)
        {
            var result = Run(healthy, none with { ErrorCode = pair.Key });
            if (result.Candidates.Length != 1 ||
                result.Candidates[0] is not { Priority: RootCausePriority.ReviewFirst } candidate ||
                candidate.Area != pair.Value || candidate.Evidence.Length != 1 ||
                candidate.Evidence[0].Source != RootCauseSource.ErrorGuide ||
                !candidate.Evidence[0].Text.StartsWith(pair.Key + " — ", StringComparison.Ordinal))
                return false;
        }
        return Has(Run(healthy with { WebView2State = "PRESENT" }, teams, runtime: runtime), RootCauseArea.WebView2) &&
            !Has(Run(healthy, teams, runtime: runtime with { Machine = new("PRESENT", "142.0.1.2"), MachineFile = pe }), RootCauseArea.WebView2) &&
            !Has(Run(healthy, teams, runtime: runtime with { User = new("UNKNOWN", "UNKNOWN") }), RootCauseArea.WebView2) &&
            !Has(Run(healthy, classic, runtime: runtime), RootCauseArea.WebView2) &&
            !Has(Run(healthy, none, runtime: runtime), RootCauseArea.WebView2) &&
            !Has(Run(healthy, teams, own: false, runtime: runtime), RootCauseArea.WebView2) &&
            Has(Run(healthy, none with { Outlook = OutlookSymptom.NewLoading }, runtime: runtime), RootCauseArea.OutlookClient) &&
            Has(Run(healthy, none with { Outlook = OutlookSymptom.NewLoading }, runtime: runtime), RootCauseArea.WebView2) &&
            !Has(Run(healthy, none with { Outlook = OutlookSymptom.ClassicSignInLoop }, runtime: runtime), RootCauseArea.WebView2) &&
            Run(healthy, none with { Outlook = OutlookSymptom.NewLoading }, own: false).Candidates.Length == 0 &&
            Run(healthy, none).Candidates.Length == 0 &&
            Run(healthy, none, ready with { ClockAcceptable = null, MicrosoftLoginReachable = null,
                ProfileHealth = UserProfileHealthSnapshot.Unknown }).Candidates.Length == 0 &&
            combined.Candidates.Length == 4 &&
            combined.Candidates[0].Area == RootCauseArea.AccessPolicy &&
            combined.Candidates[1].Area == RootCauseArea.Network &&
            Has(combined, RootCauseArea.WamRegistration) && Has(combined, RootCauseArea.TokenEvents) &&
            app.Candidates.Length == 2 && Has(app, RootCauseArea.TeamsClient) && Has(app, RootCauseArea.WebView2) &&
            app.Candidates.Single(x => x.Area == RootCauseArea.TeamsClient).Evidence.Length == 3 &&
            webFails.Candidates[0].Area == RootCauseArea.AccountOrServiceAccess &&
            !Has(Run(healthy, classic), RootCauseArea.WebView2) &&
            !Has(Run(healthy, teams with { Teams = TeamsSymptom.None }), RootCauseArea.TeamsClient) &&
            Has(Run(healthy, none, ready with { ProfileHealth = denied }), RootCauseArea.UserProfile) &&
            !Has(Run(healthy, none, ready with { ProfileHealth = optionalMissing }), RootCauseArea.UserProfile) &&
            Run(healthy, none, ready with { ProfileHealth = optionalMissing with { Hive = "MISSING" } })
                .Candidates.Single().Area == RootCauseArea.UserProfile &&
            Run(healthy, none, ready with { ProfileHealth = optionalMissing with { Hive = "DENIED", ProfileType = "TEMPORARY" } })
                .Candidates.Single().Evidence.Length == 2 &&
            Run(healthy, none, ready with { ProfileHealth = optionalMissing with { OneAuth = "UNKNOWN" } })
                .SeparateChecks.Length == 1 &&
            !Has(Run(healthy, none, ready with { ProfileHealth = optionalMissing with { OneAuth = "UNKNOWN" } }), RootCauseArea.UserProfile) &&
            !Has(Run(healthy, none, ready with { ProfileHealth = denied with { Context = "WRONG_USER" } }), RootCauseArea.UserProfile) &&
            Run(healthy, none, d: TpmBitLockerSnapshot.Unknown with { DomainJoinStatus = "YES", WritableDcStatus = "NOT_FOUND" })
                .Candidates.Single().Area == RootCauseArea.DomainConnectivity &&
            crypto.Candidates.Single().Area == RootCauseArea.Cryptography &&
            crypto.Candidates[0].Priority == RootCausePriority.ReviewNext &&
            separate.Candidates.Length == 0 && separate.SeparateChecks.Length == 1 &&
            wrong.Coverage == RootCauseCoverage.WrongScope && wrong.Candidates.Length == 0 &&
            Run(broker, policy, ready with { CurrentUserContext = false }).Candidates.Length == 0 &&
            Run(broker, none, complete: false).Coverage == RootCauseCoverage.Partial &&
            Run(mismatch, policy, works: true).Coverage == RootCauseCoverage.ReportedWorking &&
            Run(mismatch, policy, works: true).Candidates.Length == 0 &&
            Run(healthy, none with { ErrorCode = "private@example.invalid" }).Candidates.Length == 0 &&
            Run(healthy, none with { ErrorCode = "private@example.invalid" }).Format().Contains("private@example.invalid") == false &&
            WamHealthAnalysis.Evaluate("NewTeams: PRESENT\nNewTeamsVersion: 26001.1.2.3\nNewTeamsPackageStatus: ATTENTION\nWebView2Runtime: NOT_DETECTED", true)
                .NewTeamsStatus == "ATTENTION" &&
            WamHealthAnalysis.Evaluate("NewTeams: PRESENT\nNewTeamsVersion: 26001.1.2.3\nNewTeamsPackageStatus: ATTENTION\nWebView2Runtime: NOT_DETECTED", false)
                .NewTeamsState == "UNKNOWN";
    }
}
