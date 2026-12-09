namespace Microsoft365AuthRepair;

// Curated local reference, not a cloud lookup or evidence of the cause on
// a particular machine. Microsoft may revise error meanings; use sign-in logs.
internal static class EntraErrorCatalog
{
    private const string Source = "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes";
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static readonly string[] Codes = ["AADSTS50020", "AADSTS50053", "AADSTS50005", "AADSTS50097", "AADSTS50105", "AADSTS50129", "AADSTS500212", "AADSTS500213", "AADSTS53002", "AADSTS530035", "AADSTS65001", "AADSTS700016", "AADSTS50074", "AADSTS50078", "AADSTS50132", "AADSTS50133", "AADSTS50173", "AADSTS70043", "AADSTS50196", "AADSTS500011", "AADSTS500014", "AADSTS50011", "AADSTS90002", "AADSTS81012"];

    // Human-facing review hints only. Never drive an authentication protocol
    // or change tenant configuration using a documentation error number.
    internal static bool RequiresFreshSignInReview(string code) => code is "AADSTS50132" or "AADSTS50133" or "AADSTS50173" or "AADSTS70043" or "AADSTS81012";

    internal static SignInIssue? Explain(string code) => code switch
    {
        "AADSTS50020" => new(code,
            T("Account not authorized in this tenant", "Аккаунт не авторизован в этом tenant", "החשבון אינו מורשה בדייר"),
            T("The account is not available for access to the requested tenant or application.", "Аккаунт недоступен для входа в запрошенный tenant или приложение.", "החשבון אינו זמין לגישה לדייר או ליישום המבוקש."),
            T("Confirm the correct account and tenant. Ask IT to review guest access or invitation if appropriate.", "Проверьте нужный аккаунт и tenant; при необходимости попросите IT проверить гостевой доступ.", "בדוק חשבון ודייר נכונים; במידת הצורך פנה ל-IT לבדיקת גישת אורח."), SignInIssueScope.Administrator),
        "AADSTS50053" => new(code,
            T("Account or risky sign-in blocked", "Блокировка аккаунта или рискованного входа", "חשבון או כניסה מסוכנת נחסמו"),
            T("Repeated invalid sign-ins or a risky source address may cause this code; the exact reason requires the matching sign-in event.", "Возможны повторные неверные попытки или рискованный IP-адрес. Причину уточняют по соответствующему событию входа.", "ייתכנו ניסיונות שגויים חוזרים או כתובת מקור מסוכנת; יש לבדוק את אירוע הכניסה."),
            T("Stop repeated attempts and ask IT to review the failure reason and approved risk remediation.", "Прекратите повторные попытки и попросите IT проверить причину блокировки и разрешённые действия.", "הפסק ניסיונות חוזרים ופנה ל-IT לבדיקת הסיבה וטיפול מאושר בסיכון."), SignInIssueScope.Administrator),
        "AADSTS50005" => new(code,
            T("Device platform not permitted", "Платформа устройства не разрешена", "פלטפורמת המכשיר אינה מורשית"),
            T("The access policy does not permit the presented device platform.", "Политика доступа не разрешает используемую платформу устройства.", "מדיניות הגישה אינה מאפשרת את פלטפורמת המכשיר."),
            T("Use a supported organization-approved device or ask IT to review the policy.", "Используйте поддерживаемое организацией устройство или попросите IT проверить политику.", "השתמש במכשיר מאושר או פנה ל-IT לבדיקת המדיניות."), SignInIssueScope.Administrator),
        "AADSTS50097" => new(code,
            T("Device authentication required", "Требуется аутентификация устройства", "נדרש אימות מכשיר"),
            T("The sign-in requires a device authentication step. This alone does not prove a broken device key.", "Для входа требуется проверка устройства. Это не доказывает повреждение ключа устройства.", "נדרש שלב אימות מכשיר; אין בכך הוכחה למפתח פגום."),
            T("Review device registration and the matching Entra event with IT; do not clear TPM or disconnect the device automatically.", "Проверьте регистрацию и событие Entra с IT; не очищайте TPM и не отключайте устройство автоматически.", "בדוק רישום מכשיר ואירוע Entra עם IT; אין לנקות TPM או לנתק מכשיר אוטומטית."), SignInIssueScope.Administrator),
        "AADSTS50105" => new(code,
            T("Application assignment missing", "Не назначен доступ к приложению", "חסר שיוך ליישום"),
            T("The signed-in user lacks the required application role assignment.", "Пользователю не назначена необходимая роль приложения.", "למשתמש חסר שיוך לתפקיד הנדרש ביישום."),
            T("Ask the application administrator to verify the intended user or group assignment.", "Попросите администратора приложения проверить назначение пользователя или группы.", "פנה למנהל היישום לבדיקת שיוך המשתמש או הקבוצה."), SignInIssueScope.Administrator),
        "AADSTS50129" => new(code,
            T("Workplace registration required", "Требуется Workplace Join", "נדרש Workplace Join"),
            T("The requested access requires workplace device registration.", "Для запрошенного доступа необходима регистрация Workplace Join.", "הגישה המבוקשת דורשת רישום מכשיר במקום העבודה."),
            T("Review the approved device onboarding procedure with IT; do not automatically join or leave the organization.", "Проверьте с IT штатную процедуру регистрации устройства; не выполняйте автоматическое присоединение или выход.", "בדוק עם IT תהליך רישום מאושר; אין לצרף או לנתק ארגון אוטומטית."), SignInIssueScope.Administrator),
        "AADSTS500212" => new(code,
            T("Outbound cross-tenant access blocked", "Исходящий межтенантный доступ заблокирован", "גישה יוצאת בין דיירים נחסמה"),
            T("The home organization's outbound access policy denies access to the resource tenant.", "Исходящая политика домашней организации запрещает доступ к tenant ресурса.", "מדיניות הגישה היוצאת בארגון המקור חוסמת גישה לדייר המשאב."),
            T("Ask the home tenant administrator to review the authorized cross-tenant policy.", "Попросите администратора домашнего tenant проверить межтенантную политику.", "פנה למנהל דייר המקור לבדיקת מדיניות גישה בין דיירים."), SignInIssueScope.Administrator),
        "AADSTS500213" => new(code,
            T("Inbound cross-tenant access blocked", "Входящий межтенантный доступ заблокирован", "גישה נכנסת בין דיירים נחסמה"),
            T("The resource organization's inbound access policy denies this external access.", "Входящая политика организации ресурса запрещает внешний доступ.", "מדיניות הגישה הנכנסת בארגון המשאב חוסמת גישה חיצונית זו."),
            T("Ask the resource tenant administrator to review the authorized cross-tenant policy.", "Попросите администратора tenant ресурса проверить межтенантную политику.", "פנה למנהל דייר המשאב לבדיקת מדיניות גישה בין דיירים."), SignInIssueScope.Administrator),
        "AADSTS53002" => new(code,
            T("Application not approved by access policy", "Приложение не разрешено политикой доступа", "היישום אינו מאושר במדיניות גישה"),
            T("The access policy requires an approved application.", "Политика доступа требует разрешённое приложение.", "מדיניות הגישה דורשת יישום מאושר."),
            T("Use an organization-approved application and ask IT to verify the matching policy.", "Используйте разрешённое организацией приложение; попросите IT проверить соответствующую политику.", "השתמש ביישום מאושר ובקש מ-IT לבדוק את המדיניות."), SignInIssueScope.Administrator),
        "AADSTS530035" => new(code,
            T("Security Defaults blocked access", "Доступ заблокирован Security Defaults", "ברירות מחדל של אבטחה חסמו גישה"),
            T("Security Defaults rejected the request, for example because the authentication flow is unsupported or considered unsafe.", "Security Defaults отклонили запрос, например из-за неподдерживаемого или небезопасного способа входа.", "ברירות מחדל של אבטחה דחו בקשה, למשל עקב תהליך אימות לא נתמך או לא בטוח."),
            T("Use an approved modern sign-in flow and review the event with IT. Do not disable Security Defaults.", "Используйте разрешённую современную авторизацию и проверьте событие с IT. Не отключайте Security Defaults.", "השתמש בכניסה מודרנית מאושרת ובדוק את האירוע עם IT. אין להשבית ברירות מחדל של אבטחה."), SignInIssueScope.Administrator),
        "AADSTS65001" => new(code,
            T("Application consent missing", "Отсутствует согласие на доступ приложения", "חסרה הסכמה ליישום"),
            T("The requested application permissions have not been consented to by the appropriate party.", "Не предоставлено необходимое согласие на разрешения приложения.", "לא ניתנה הסכמה מתאימה להרשאות היישום."),
            T("Review the requested app and permissions. Follow the organization's approved consent process; do not grant broad permissions automatically.", "Проверьте приложение и разрешения. Используйте утверждённую процедуру согласия; не выдавайте широкие права автоматически.", "בדוק יישום והרשאות ופעל לפי תהליך ההסכמה המאושר; אין להעניק הרשאות רחבות אוטומטית."), SignInIssueScope.Administrator),
        "AADSTS700016" => new(code,
            T("Application not found in tenant", "Приложение не найдено в tenant", "היישום לא נמצא בדייר"),
            T("The requested application identifier is unavailable in the target tenant, or the request used the wrong tenant or app configuration.", "Идентификатор приложения недоступен в целевом tenant либо выбран неправильный tenant или параметры приложения.", "מזהה היישום אינו זמין בדייר היעד, או שהבקשה השתמשה בדייר או בתצורה שגויים."),
            T("Ask the app administrator to verify app registration, tenant selection and required consent.", "Попросите администратора проверить регистрацию приложения, выбор tenant и согласие.", "פנה למנהל היישום לבדיקת רישום, בחירת דייר והסכמה."), SignInIssueScope.Administrator),
        "AADSTS50074" => new(code,
            T("MFA challenge not satisfied", "Не пройдена проверка MFA", "אתגר MFA לא הושלם"),
            T("The sign-in requires stronger authentication and the challenge was not satisfied.", "Для входа требуется усиленная проверка личности, которая не была пройдена.", "נדרש אימות חזק יותר והאתגר לא הושלם."),
            T("Complete the approved MFA prompt; contact IT if the approved method is unavailable.", "Завершите разрешённое подтверждение MFA; при недоступности метода обратитесь в IT.", "השלם אתגר MFA מאושר; אם השיטה אינה זמינה פנה ל-IT."), SignInIssueScope.UserAction),
        "AADSTS50078" => new(code,
            T("MFA verification expired", "Истёк срок подтверждения MFA", "תוקף אימות MFA פג"),
            T("Previous multifactor verification is no longer valid under the organization's session policy.", "Предыдущее подтверждение MFA больше не действует согласно политике сеанса.", "אימות רב-שלבי קודם אינו תקף עוד לפי מדיניות ההפעלה."),
            T("Complete a new approved MFA verification. Do not bypass authentication policy.", "Выполните новое разрешённое подтверждение MFA. Не обходите политику авторизации.", "בצע אימות MFA מאושר מחדש; אין לעקוף מדיניות אימות."), SignInIssueScope.UserAction),
        "AADSTS50132" => new(code,
            T("SSO session expired or invalid", "Сеанс SSO истёк или недействителен", "הפעלת SSO פגה או אינה תקפה"),
            T("A password expiry or recent password change can invalidate the SSO session.", "Истечение срока пароля или недавняя смена пароля могут сделать сеанс SSO недействительным.", "תפוגת סיסמה או שינוי סיסמה לאחרונה עשויים לבטל את הפעלת SSO."),
            T("Complete a fresh approved interactive sign-in. If it persists, ask IT to check password and session state; do not reset WAM solely for this code.", "Выполните новый разрешённый интерактивный вход. При повторении проверьте с IT пароль и сеанс; не сбрасывайте WAM только по этому коду.", "בצע כניסה אינטראקטיבית מאושרת מחדש. אם הבעיה נמשכת, בדוק עם IT את הסיסמה וההפעלה; אין לאפס WAM לפי קוד זה בלבד."), SignInIssueScope.UserAction),
        "AADSTS50133" => new(code,
            T("SSO session revoked", "Сеанс SSO отозван", "הפעלת SSO בוטלה"),
            T("An earlier session is no longer accepted, for example after a password change or expiry.", "Прежний сеанс больше не принимается, например после смены или истечения срока пароля.", "הפעלה קודמת אינה מתקבלת עוד, למשל לאחר שינוי סיסמה או תפוגתה."),
            T("Sign in again through the approved flow with the intended account. If repeated, review the matching event with IT.", "Войдите заново разрешённым способом в нужный аккаунт. При повторении проверьте соответствующее событие с IT.", "היכנס שוב בדרך המאושרת עם החשבון המתאים. אם חוזר, בדוק את האירוע עם IT."), SignInIssueScope.UserAction),
        "AADSTS50173" => new(code,
            T("Fresh authentication required", "Требуется новый вход", "נדרש אימות מחדש"),
            T("The previous grant was revoked. A password reset or change is one possible reason; it does not prove local token damage.", "Прежнее разрешение отозвано. Возможна смена или сброс пароля; это не доказывает повреждение локального токена.", "הרשאה קודמת בוטלה. שינוי או איפוס סיסמה הם סיבה אפשרית; אין בכך הוכחה לנזק לאסימון מקומי."),
            T("Complete a fresh approved interactive sign-in and MFA if requested. Review token revocation with IT if it recurs.", "Выполните новый разрешённый интерактивный вход и MFA при запросе. При повторении проверьте отзыв токенов с IT.", "בצע כניסה אינטראקטיבית מאושרת חדשה ו-MFA אם נדרש. אם חוזר, בדוק ביטול אסימונים עם IT."), SignInIssueScope.UserAction),
        "AADSTS70043" => new(code,
            T("Sign-in frequency requires reauthentication", "Политика требует повторного входа", "מדיניות תדירות כניסה דורשת אימות מחדש"),
            T("Conditional Access session lifetime checks no longer accept the refresh token.", "Политика срока сеанса Conditional Access больше не принимает refresh token.", "בדיקות משך ההפעלה של גישה מותנית אינן מקבלות עוד את אסימון הרענון."),
            T("Complete the organization's approved sign-in challenge. Ask IT to review the applicable session policy if prompts repeat; do not disable it.", "Завершите разрешённый вход. При повторных запросах проверьте применимую политику сеанса с IT; не отключайте её.", "השלם אתגר כניסה מאושר. אם הבקשות חוזרות, בדוק עם IT את מדיניות ההפעלה החלה; אין להשביתה."), SignInIssueScope.UserAction),
        "AADSTS50196" => new(code,
            T("Repeated client authentication requests", "Циклические запросы авторизации клиента", "בקשות אימות חוזרות מהיישום"),
            T("Entra detected excessive repeated requests from the client. This does not identify a damaged Windows token cache.", "Entra обнаружила слишком частые повторные запросы клиента. Это не доказывает повреждение кеша Windows.", "Entra זיהתה בקשות חוזרות רבות מדי מהלקוח. אין בכך הוכחה לנזק למטמון Windows."),
            T("Stop repeated attempts. Ask the app owner to review the matching events, client version and authentication retry behavior.", "Прекратите повторные попытки. Попросите владельца приложения проверить события, версию клиента и механизм повтора авторизации.", "הפסק ניסיונות חוזרים. בקש מבעל היישום לבדוק אירועים תואמים, גרסת לקוח והתנהגות ניסיונות חוזרים."), SignInIssueScope.Administrator),
        "AADSTS500011" => new(code,
            T("Resource principal not found", "Ресурс приложения не найден", "ישות שירות של המשאב לא נמצאה"),
            T("The requested resource has no matching service principal in the selected tenant; the tenant or app configuration may be wrong.", "В выбранном tenant нет соответствующего service principal ресурса; возможна ошибка выбора tenant или конфигурации приложения.", "אין ישות שירות תואמת למשאב בדייר שנבחר; ייתכן שנבחר דייר שגוי או תצורת יישום שגויה."),
            T("Ask the app administrator to verify the intended tenant and resource registration or approved consent. Do not grant permissions automatically.", "Попросите администратора проверить нужный tenant, регистрацию ресурса и разрешённое согласие. Не выдавайте права автоматически.", "בקש ממנהל היישום לבדוק את הדייר, רישום המשאב והסכמה מאושרת. אין להעניק הרשאות אוטומטית."), SignInIssueScope.Administrator),
        "AADSTS500014" => new(code,
            T("Resource principal disabled", "Ресурс приложения отключён", "ישות שירות של המשאב מושבתת"),
            T("The requested resource's service principal is disabled.", "Service principal запрошенного ресурса отключён.", "ישות השירות של המשאב המבוקש מושבתת."),
            T("Ask the resource administrator to confirm whether access is intentionally disabled. Use the approved remediation process; local repair cannot enable the resource.", "Уточните у администратора ресурса, отключён ли доступ намеренно. Используйте согласованный процесс; локальный ремонт не включит ресурс.", "בדוק עם מנהל המשאב האם הגישה הושבתה במכוון. פעל לפי תהליך מאושר; תיקון מקומי לא יפעיל את המשאב."), SignInIssueScope.Administrator),
        "AADSTS50011" => new(code,
            T("Application redirect mismatch", "Несоответствие адреса перенаправления", "אי התאמה בכתובת ההפניה"),
            T("The application's reply/redirect address is missing or does not match its registration.", "Адрес возврата или перенаправления отсутствует либо не соответствует регистрации приложения.", "כתובת החזרה או ההפניה חסרה או אינה תואמת לרישום היישום."),
            T("Ask the application owner to verify the registered redirect URI and intended client. Do not weaken redirect validation or reset Windows identity.", "Попросите владельца приложения проверить зарегистрированный redirect URI и клиент. Не ослабляйте проверку адресов и не сбрасывайте авторизацию Windows.", "בקש מבעל היישום לבדוק כתובת הפניה רשומה ואת הלקוח המיועד. אין להחליש אימות כתובות או לאפס זהות Windows."), SignInIssueScope.Administrator),
        "AADSTS90002" => new(code,
            T("Tenant not found", "Tenant не найден", "הדייר לא נמצא"),
            T("The requested tenant cannot be located. A wrong tenant identifier, domain or cloud environment is possible.", "Запрошенный tenant не найден. Возможен неверный идентификатор, домен или облачная среда.", "הדייר המבוקש לא נמצא. ייתכן שמזהה הדייר, הדומיין או סביבת הענן שגויים."),
            T("Confirm the intended organization and cloud with IT or the app owner. Do not disconnect the Windows device or change its registration automatically.", "Уточните организацию и облачную среду с IT или владельцем приложения. Не отключайте устройство Windows и не меняйте регистрацию автоматически.", "אמת את הארגון וסביבת הענן עם IT או בעל היישום. אין לנתק את Windows או לשנות רישום אוטומטית."), SignInIssueScope.Administrator),
        "AADSTS81012" => new(code,
            T("Seamless SSO identity mismatch", "Несоответствие аккаунта Seamless SSO", "אי התאמת זהות ב-Seamless SSO"),
            T("The requested Entra sign-in identity differs from the identity represented by the device's Seamless SSO context.", "Запрошенная учётная запись Entra отличается от учётной записи в контексте Seamless SSO устройства.", "זהות הכניסה המבוקשת ב-Entra שונה מהזהות בהקשר Seamless SSO של המכשיר."),
            T("Confirm the intended work account and use approved interactive sign-in. Ask IT to review hybrid SSO if the mismatch persists; do not remove Windows accounts.", "Проверьте нужный рабочий аккаунт и выполните разрешённый интерактивный вход. При повторении проверьте гибридный SSO с IT; не удаляйте учётные записи Windows.", "אמת חשבון עבודה מתאים ובצע כניסה אינטראקטיבית מאושרת. אם נמשך, בדוק SSO היברידי עם IT; אין להסיר חשבונות Windows."), SignInIssueScope.UserAction),
        _ => null
    };

    internal static SignInHelpArticle? Article(string code)
    {
        var issue = Explain(code);
        if (issue is null) return null;
        return new("entra-" + code.ToLowerInvariant(), issue.Title,
            code + " — " + issue.Title,
            T("Confirm the displayed code and matching Entra sign-in event with authorized IT.",
              "Сверьте отображённый код и соответствующее событие Entra с уполномоченным IT.",
              "אמת את הקוד ואת אירוע הכניסה המתאים עם IT מורשה."),
            issue.Cause,
            issue.NextStep + " " + T("Do not reset shared identity caches based on this code alone.",
              "Не сбрасывайте общие кеши авторизации только по этому коду.",
              "אין לאפס מטמוני זהות משותפים לפי קוד זה בלבד."),
            "Microsoft Learn — Entra authentication and authorization error codes", Source);
    }

    internal static IEnumerable<SignInHelpArticle> Articles() =>
        Codes.Select(code => Article(code)!);

    internal static bool SelfTest()
    {
        const string raw = "BrokerPlugin: MISSING\nAzureAdJoined: YES\nDomainJoined: YES\n" +
            "DeviceAuthStatus: SUCCESS\nAzureAdPrt: YES\nWamDefaultSet: YES";
        var wam = WamHealthAnalysis.Evaluate(raw, true);
        var ready = new RepairPreflight(true, true, true, false, "", null, "OK")
        { Services = WamServiceSnapshot.Sample() };
        var scenario = SignInScenarioEvidence.Empty with
        {
            Outlook = OutlookSymptom.NewLoading, Browser = SignInTrial.Works,
            ClassicOutlook = SignInTrial.Fails, NewOutlook = SignInTrial.Fails,
            Reregister = RepairAttempt.StillFails, Reset = RepairAttempt.StillFails
        };
        if (Codes.Length != 24 || Codes.Distinct(StringComparer.Ordinal).Count() != Codes.Length ||
            Explain("AADSTS99999") is not null || Article("AADSTS99999") is not null) return false;
        string saved = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                foreach (string code in Codes)
                {
                    var issue = SignInIssueAdvisor.Explain(code.ToLowerInvariant());
                    var article = SignInKnowledgeBase.ByCode(code);
                    var expected = (code is "AADSTS50074" or "AADSTS50078") || RequiresFreshSignInReview(code)
                        ? SignInIssueScope.UserAction : SignInIssueScope.Administrator;
                    if (issue.Code != code || issue.Scope != expected ||
                        issue.Title.Length == 0 || issue.Cause.Length == 0 || issue.NextStep.Length == 0 ||
                        article is null || article.Title != issue.Title || article.SourceUrl != Source ||
                        article != SignInKnowledgeBase.Get(article.Key) ||
                        !SignInIssueAdvisor.IsKnownCode(code) ||
                        SignInIssueAdvisor.IsKnownReportCode(code) ||
                        DiagnosticCaseMetadata.SafeCode(code) != "OTHER_SIGNIN_CODE" ||
                        !SignInIssueAdvisor.MatchingCodes(code).Contains(code) ||
                        SignInIssueAdvisor.ExtractCode(code[6..]) != code ||
                        SignInIssueAdvisor.ExtractCode("CAA20003 " + code) != code ||
                        SignInIssueAdvisor.ExtractCode("AADSTS70008 " + code) != "")
                        return false;
                    var decision = SmartRepairEngine.EvaluateScenario(wam, null, ready, true, null,
                        scenario with { ErrorCode = code }, true);
                    if (decision.Action != SmartRepairAction.ReviewSignInError ||
                        decision.SafeToOfferRepair || decision.NeedsAdminReview != (expected == SignInIssueScope.Administrator))
                        return false;
                    // New session-renewal hints must not be hidden by an
                    // unrelated WAM event or app-specific recommendation.
                    if (RequiresFreshSignInReview(code))
                    {
                        var mismatch = wam with { TokenEventState = "TOKEN_TASK_EXCEPTION_OBSERVED" };
                        foreach (var input in new[]
                        {
                            SignInScenarioEvidence.Empty with { Teams = TeamsSymptom.Loading, ErrorCode = code },
                            SignInScenarioEvidence.Empty with { OneDrive = OneDriveSymptom.Loading, ErrorCode = code },
                            SignInScenarioEvidence.Empty with { Outlook = OutlookSymptom.NewLoading, ErrorCode = code }
                        })
                        {
                            var appDecision = SmartRepairEngine.EvaluateScenario(mismatch, null, ready, true, null, input, true);
                            if (appDecision.Action != SmartRepairAction.ReviewSignInError ||
                                appDecision.Heading != issue.Title || appDecision.SafeToOfferRepair || appDecision.NeedsAdminReview)
                                return false;
                        }
                    }
                }
            }
        }
        finally { UiStrings.Language = saved; }
        return true;
    }
}
