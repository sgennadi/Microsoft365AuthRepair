namespace Microsoft365AuthRepair;

// Deterministic, local-only recommendations. No local signal proves that the
// Microsoft 365 service accepted an actual application sign-in.
internal enum SmartRepairAction
{
    None, ReviewDeviceTrust, ReviewSession, ReviewNetwork,
    ReRegisterWam, ReviewOfficeLicensing, VerifyAppSignIn, ReviewPolicy,
    ReviewTpmState, ReviewTpmAttestation, ReviewWritableDc, ReviewBitLocker,
    ReviewOutlook, ReviewSignInError, ReviewRepairHistory, ConsiderDeepWamRepair,
    ReviewWamServices, ReviewUserProfile, ReviewOneDrive, ReviewTeams, ReviewWebView2
}

internal sealed record SmartRepairDecision(
    SmartRepairAction Action, string Heading, string Explanation,
    string NextAction, bool SafeToOfferRepair, bool NeedsAdminReview);

internal static class SmartRepairEngine
{
    private static string T(string en, string ru, string he) =>
        UpdateUiText.T(en, ru, he);

    private static string Signal(WamHealthResult report, string key) =>
        report.Signals.FirstOrDefault(x => x.Key.Equals(key,
            StringComparison.Ordinal))?.Value ?? "";

    private static bool SignalIs(WamHealthResult report, string key, WamSignalState state) =>
        report.Signals.Any(x => x.Key == key && x.State == state);

    internal static SmartRepairDecision Evaluate(
        WamHealthResult wam, OfficeLicenseSnapshot? office,
        RepairPreflight? preflight, bool ownDesktopAccount,
        TpmBitLockerSnapshot? deviceProtection = null)
    {
        // Never repair another administrator's broker or identity by mistake.
        if (!ownDesktopAccount || preflight?.CurrentUserContext == false)
            return new(SmartRepairAction.ReviewSession,
                T("Wrong Windows session", "Другая учётная запись Windows", "הפעלה של משתמש אחר"),
                T("WAM/Office account checks belong to the process user, which may not be the desktop owner after UAC.",
                  "После UAC проверка может относиться к администратору, а не к пользователю с проблемой.",
                  "לאחר הרשאת מנהל הבדיקה עשויה להתייחס לחשבון אחר."),
                T("Launch without elevation as the affected user; do not reset another profile.",
                  "Запустите программу без повышения прав от нужного пользователя; не сбрасывайте чужой профиль.",
                  "הפעל כמשתמש הרלוונטי ללא הרשאות מנהל."), false, false);

        if (preflight?.HasObservedSessionConflict == true)
            return new(SmartRepairAction.ReviewSession,
                T("Windows session conflict", "Конфликт сеансов Windows", "התנגשות הפעלות Windows"),
                RepairSessionScope.Summary(preflight.SessionObservation),
                T("Review the affected user's sessions with IT before identity changes.",
                    "Проверьте сеансы пользователя с IT до изменения авторизации.",
                    "בדוק הפעלות של המשתמש עם IT לפני שינוי זהות."), false, true);

        if (preflight?.ProfileHealth is { ReadyForCleanup: false } profile)
            return new(SmartRepairAction.ReviewUserProfile,
                T("Windows user profile needs review", "Требуется проверка профиля Windows", "יש לבדוק את פרופיל Windows"),
                profile.Summary(),
                T("Review User Profile Health in the technical details. Check profile loading, local paths and access under the affected account. Do not take ownership or reset ACLs automatically.",
                    "Проверьте User Profile Health в технических подробностях: загрузку профиля, локальные пути и доступ под нужным пользователем. Не меняйте владельца и ACL автоматически.",
                    "בדוק את בריאות הפרופיל בפרטים הטכניים. אין לשנות בעלות או הרשאות באופן אוטומטי."),
                false, true);

        // TPM-not-ready is a local warning, not proof of TPM hardware failure.
        // In this case prioritize diagnosis over blind identity cache resets.
        if (deviceProtection?.TpmLockedOut == "YES")
            return new(SmartRepairAction.ReviewTpmState,
                T("TPM lockout reported", "Обнаружена блокировка TPM", "דווח על נעילת TPM"),
                T("Windows reports TPM lockout. This is separate from TPM readiness and does not prove permanent hardware failure.",
                    "Windows сообщает о блокировке TPM. Это отдельное состояние, не доказательство постоянной аппаратной неисправности.",
                    "Windows דיווח על נעילת TPM. מצב זה נפרד ממוכנות TPM ואינו מוכיח כשל חומרה קבוע."),
                T("Stop repeated authentication attempts. Ask IT to review TPM lockout and its recovery interval. Do not clear TPM or reset Windows Hello.",
                    "Прекратите повторные попытки входа. Проверьте с IT блокировку TPM и срок её снятия. Не очищайте TPM и не сбрасывайте Windows Hello.",
                    "הפסק ניסיונות כניסה חוזרים. בדוק עם IT את נעילת TPM וזמן השחרור. אין לנקות TPM או לאפס Windows Hello."), false, true);

        if (deviceProtection?.NeedsTpmReview == true)
            return new(SmartRepairAction.ReviewTpmState,
                T("TPM readiness needs review", "Требуется проверка готовности TPM",
                    "יש לבדוק את מוכנות TPM"),
                T("Windows reported a TPM that is not ready or not enabled/owned. A missing Office cryptographic keyset can also be a profile or WAM problem; clearing TPM is not an automatic fix.",
                  "Windows сообщает, что TPM не готов либо не включён/инициализирован. Ошибка криптографических ключей Office может относиться к профилю или WAM. Очистка TPM не является автоматическим решением.",
                  "TPM אינו מוכן. ייתכן שהבעיה ב-WAM או בפרופיל; אין לנקות TPM."),
                T("Open TPM & BitLocker details and ask IT to review device protection, BitLocker and Entra trust before making changes.",
                  "Откройте сведения TPM и BitLocker и проверьте с IT состояние устройства и Entra перед изменениями.",
                  "בדוק TPM, BitLocker ו-Entra עם מנהל המערכת."), false, true);

        // Device-key signing failures or recovery flags are distinct from
        // AppX registration and must not trigger a blind WAM or Office reset.
        if (SignalIs(wam, "EntraDeviceKey", WamSignalState.Attention))
            return new(SmartRepairAction.ReviewDeviceTrust,
                T("Entra device keys need review", "Проверьте ключи устройства Entra", "יש לבדוק מפתחות Entra"),
                T("The signing test failed or device-key recovery is indicated. A WAM re-registration cannot repair the device key.",
                  "KeySignTest не прошёл либо требуется восстановление ключа устройства. Перерегистрация WAM не восстанавливает ключ Entra.",
                  "בדיקת המפתח נכשלה או שנדרש שחזור. רישום WAM לא יתקן מפתח מכשיר."),
                T("Ask IT to inspect dsregcmd and device trust. KeySignTest requires elevation; never clear TPM, delete key containers or disconnect Entra automatically.",
                  "Проверьте с IT dsregcmd и доверие устройства. Для KeySignTest нужны права администратора. Не очищайте TPM и не удаляйте ключи.",
                  "בדוק dsregcmd ואמון המכשיר; אין למחוק TPM או מפתחות."),
                false, true);

        // Local WAM registration does not restore device trust.
        if (SignalIs(wam, "DeviceAuthStatus", WamSignalState.Attention))
            return new(SmartRepairAction.ReviewDeviceTrust,
                T("Entra device trust needs attention", "Проблема доверия устройства Entra", "בעיית אמון מכשיר Entra"),
                T("Device authentication is failing; WAM re-registration and cache deletion do not repair device identity.",
                  "Аутентификация устройства неуспешна. Очистка Office/WAM не восстановит регистрацию устройства.",
                  "איפוס WAM או Office אינו מתקן אימות מכשיר."),
                T("Ask IT to review hybrid join, device state and Entra sign-in logs.",
                  "Проверьте с IT Hybrid Join, состояние устройства и журналы Entra.",
                  "בדוק צירוף היברידי ויומני Entra."), false, true);

        // A previously failed AIK enrollment does not prove that local WAM or
        // the TPM hardware is broken. Keep Autopilot attestation separate.
        if (deviceProtection?.NeedsAttestationReview == true)
            return new(SmartRepairAction.ReviewTpmAttestation,
                T("TPM attestation needs investigation",
                  "Нужна проверка аттестации TPM", "נדרשת בדיקת אימות TPM"),
                T("A local AIK enrollment error was recorded. TPM readiness and Office sign-in are separate from EK/AIK attestation.",
                  "Обнаружена ошибка регистрации AIK. Готовность TPM, аттестация и вход Office — разные проверки.",
                  "נמצאה שגיאת AIK. אימות TPM וכניסה ל-Office הם תהליכים נפרדים."),
                T("Review Windows build, TPM firmware, EK readiness and manufacturer guidance. Do not clear TPM.",
                  "Проверьте версию Windows, прошивку TPM и признаки EK, затем рекомендации производителя. Не очищайте TPM.",
                  "בדוק גרסת Windows וקושחת TPM. אין לנקות TPM."), false, true);

        if (deviceProtection is { DomainJoinStatus: "YES", WritableDcStatus: "NOT_FOUND" })
            return new(SmartRepairAction.ReviewWritableDc,
                T("Writable domain controller not found",
                  "Не найден записываемый контроллер домена", "לא נמצא בקר תחום לכתיבה"),
                T("DPAPI can depend on a writable DC during key backup for domain users. This discovery result does not prove TPM failure or that this user's profile is affected.",
                  "Резервирование DPAPI-ключей доменных пользователей может требовать RWDC. Результат обнаружения не доказывает поломку TPM.",
                  "גיבוי DPAPI עשוי לדרוש בקר תחום זמין."),
                T("Check domain DNS, VPN, secure channel and RWDC access. Do not change ProtectionPolicy automatically.",
                  "Проверьте DNS, VPN, защищённый канал и доступ к RWDC. Не меняйте ProtectionPolicy автоматически.",
                  "בדוק DNS ו-VPN. אין לשנות ProtectionPolicy באופן אוטומטי."), false, true);

        if (deviceProtection?.NeedsBitLockerReview == true)
            return new(SmartRepairAction.ReviewBitLocker,
                T("BitLocker OS-volume protection needs review",
                  "Проверьте защиту системного диска BitLocker", "יש לבדוק את הגנת BitLocker"),
                T("Windows reports that an encrypted operating-system volume currently has protection OFF. This is a device security warning, not an Office sign-in diagnosis.",
                  "Windows сообщает, что системный раздел зашифрован, но защита OFF. Это предупреждение о защите устройства, а не диагноз Office.",
                  "כונן המערכת מוצפן אך ההגנה כבויה. זו אינה אבחנת Office."),
                T("Ask IT to review BitLocker policy and protectors without exposing recovery keys.",
                  "Обратитесь к IT для проверки политики BitLocker без отображения ключей восстановления.",
                  "בדוק מדיניות BitLocker בלי להציג מפתחות שחזור."), false, true);

        if (preflight?.ClockAcceptable == false)
            return new(SmartRepairAction.ReviewNetwork,
                T("Windows clock differs from HTTPS server", "Расхождение времени Windows", "שעת Windows אינה תואמת"),
                T("The HTTPS Date header differs from the Windows clock by over five minutes. The server header is an advisory signal, not an NTP authority.",
                  "Время в заголовке HTTPS отличается от Windows более чем на пять минут. Это индикатор, а не точная проверка NTP.",
                  "זוהה פער של מעל חמש דקות בשעון."),
                T("Review Windows Time synchronization before changing sign-in caches.",
                  "Сначала проверьте синхронизацию времени Windows.",
                  "בדוק סנכרון שעון Windows."), false, false);

        if (preflight?.MicrosoftLoginReachable == false)
        {
            var review = NetworkAssessment.ForLoginReview(preflight.LoginTransport);
            return new(SmartRepairAction.ReviewNetwork, review.Heading, review.Explanation,
                review.NextStep, false, false);
        }

        if (preflight?.Services?.NeedsCoreReview == true)
            return new(SmartRepairAction.ReviewWamServices,
                T("WAM or AppX services need review", "Проверьте службы WAM и AppX", "יש לבדוק שירותי WAM ו-AppX"),
                T("A relevant machine service is disabled, missing or stopped despite automatic startup. This is a local service finding, not proof of the sign-in cause.",
                    "Связанная системная служба отключена, отсутствует либо остановлена при автоматическом типе запуска. Это локальный признак, а не доказательство причины ошибки.",
                    "שירות מערכת רלוונטי מושבת, חסר או עצור למרות הפעלה אוטומטית. זהו ממצא מקומי ולא הוכחה לסיבת הכשל."),
                T("Review WAM services in Diagnostics & reports and ask IT to check the intended configuration. Do not reset identity caches before reviewing the service issue.",
                    "Откройте WAM services в Diagnostics & reports и проверьте с IT требуемую конфигурацию. Не очищайте кеши до проверки службы.",
                    "פתח שירותי WAM באבחון ודוחות ובדוק את התצורה עם IT לפני ניקוי מטמונים."), false, true);

        if (preflight?.NeedsPolicyReview == true)
            return new(SmartRepairAction.ReviewPolicy,
                T("Review enterprise sign-in settings", "Проверьте корпоративные настройки входа", "בדוק הגדרות כניסה ארגוניות"),
                T("An AppX restriction, Office sign-in block or legacy WAM override was found. This is configuration evidence, not proof of the root cause.",
                    "Найдено ограничение AppX, запрет входа Office или устаревшая настройка WAM. Это признак конфигурации, а не доказательство причины.",
                    "נמצאה מגבלת AppX, חסימת כניסה ל-Office או הגדרת WAM ישנה. אין זו הוכחה לסיבת הכשל."),
                T("Review Enterprise settings in the technical details and ask IT to verify the intended policy and relevant events. Do not change policy or disable security automatically.",
                    "Проверьте корпоративные настройки в технических подробностях и уточните в IT действующие политики и события. Не меняйте политики и защиту автоматически.",
                    "בדוק את הגדרות הארגון בפרטים הטכניים ופנה ל-IT. אין לשנות מדיניות או הגנה באופן אוטומטי."), false, true);

        if (wam.TokenEventState is ("ACCOUNT_MISMATCH_OBSERVED" or "TOKEN_TASK_EXCEPTION_OBSERVED"))
        {
            var issue = SignInIssueAdvisor.Explain(wam.TokenEventState == "ACCOUNT_MISMATCH_OBSERVED" ? "CAA100D8" : "CAA5011E");
            return new(SmartRepairAction.ReviewSignInError, issue.Title, issue.Cause, issue.NextStep, false, false);
        }

        if (SignalIs(wam, "BrokerPlugin", WamSignalState.Attention))
        {
            var blocked = preflight?.OfficeAppsRunning == true;
            return new(SmartRepairAction.ReRegisterWam,
                T("WAM broker registration needs repair", "Требуется восстановление WAM", "נדרש תיקון רישום WAM"),
                blocked
                    ? T("BrokerPlugin is missing. Office apps are running and may close during registration.",
                        "BrokerPlugin отсутствует. Приложения Office работают и могут закрыться.",
                        "BrokerPlugin חסר. יישומי Office פתוחים.")
                    : T("BrokerPlugin is missing for this account; a targeted re-registration is the least disruptive local repair.",
                        "У пользователя отсутствует BrokerPlugin. Точечная перерегистрация — наименее разрушительное исправление.",
                        "BrokerPlugin חסר. יש לבצע רישום מחדש."),
                blocked
                    ? T("Save work and close Office apps, then explicitly confirm Re-register WAM.",
                        "Сохраните документы и закройте Office, затем подтвердите Re-register WAM.",
                        "שמור עבודה וסגור יישומי Office לפני תיקון WAM.")
                    : T("Review and confirm Re-register WAM. Saved Office sign-in caches are not deleted.",
                        "Подтвердите Re-register WAM; кеши входа Office сохранятся.",
                        "אשר רישום WAM מחדש ללא מחיקת מטמון."),
                true, false);
        }

        if (office is { Installed: true } &&
            office.ProductFamily.Contains("volume", StringComparison.OrdinalIgnoreCase))
            return new(SmartRepairAction.ReviewOfficeLicensing,
                T("Check Office Volume activation separately", "Проверьте активацию Office Volume", "בדוק הפעלת Office Volume"),
                T("Volume KMS/MAK activation is separate from WAM/Entra sign-in. Do not replace keys to fix a missing PRT.",
                  "Активация KMS/MAK не связана напрямую с WAM/PRT; замена ключа не исправит PRT.",
                  "KMS/MAK אינו תיקון לבעיית PRT."),
                T("Open Office / Visio / Project licensing for an exact read-only inventory before any key change.",
                  "Откройте лицензирование Office / Visio / Project и проверьте точный статус до замены ключей.",
                  "בדוק מלאי רישוי Office לפני החלפת מפתח."), false, false);

        if (SignalIs(wam, "AzureAdPrt", WamSignalState.Attention) ||
            SignalIs(wam, "WamDefaultSet", WamSignalState.Attention))
            return new(SmartRepairAction.ReviewSession,
                T("Account session needs review", "Проверьте сеанс пользователя", "יש לבדוק את הפעלת המשתמש"),
                T("PRT or default WAM account is missing; this alone does not prove the broker is broken.",
                  "PRT или учётная запись WAM отсутствует, но это не доказывает неисправность BrokerPlugin.",
                  "חסר PRT או חשבון WAM, אך אין הוכחה לתקלה ברכיב."),
                T("Review work account, network/VPN and Windows sign-in. Try signing in to an affected Office app.",
                  "Проверьте рабочую учётную запись, сеть/VPN и вход Windows, затем откройте Office.",
                  "בדוק חשבון עבודה ורשת ונסה כניסה ל-Office."), false, false);

        if (wam.Level == WamHealthLevel.Healthy)
            return new(SmartRepairAction.VerifyAppSignIn,
                T("Local sign-in prerequisites look healthy", "Локальные компоненты выглядят исправными", "רכיבי ההתחברות נראים תקינים"),
                T("Local WAM/Entra indicators are present. This does not prove Microsoft 365 app authentication.",
                  "Локальные WAM/Entra выглядят исправными, но реальная авторизация приложения не проверена.",
                  "הסימנים המקומיים תקינים אך כניסה לא אומתה."),
                T("Open Word, Outlook or Teams and confirm actual sign-in. Use Entra sign-in logs for cloud-side errors.",
                  "Проверьте вход в Word, Outlook или Teams. При ошибке изучите журналы Entra.",
                  "נסה כניסה ליישומי Office ובדוק יומני Entra במקרה של תקלה."), false, false);

        return new(SmartRepairAction.None,
            T("Further diagnosis needed", "Нужна дополнительная диагностика", "נדרש אבחון נוסף"),
            T("One or more prerequisites could not be confirmed. Avoid speculative key changes or token deletion.",
              "Не удалось подтвердить часть параметров. Не удаляйте токены и не меняйте ключи наугад.",
              "אין למחוק טוקנים או לשנות מפתחות ללא אבחון."),
            T("Review the technical details and relevant sign-in error, then ask IT if needed.",
              "Изучите технические подробности и код ошибки, при необходимости обратитесь к IT.",
              "בדוק את פרטי השגיאה ופנה לתמיכה."), false, false);
    }

    // The symptom report is user evidence, not a cloud authentication probe.
    // Keep device, account and network safety gates. No repair is started here.
    internal static SmartRepairDecision EvaluateScenario(
        WamHealthResult wam, OfficeLicenseSnapshot? office,
        RepairPreflight? preflight, bool ownDesktopAccount,
        TpmBitLockerSnapshot? deviceProtection, SignInScenarioEvidence evidence,
        bool completeScan, bool reportedWorking = false,
        WebView2RuntimeSnapshot? webView2 = null,
        OutlookProcessSnapshot? outlookProcesses = null,
        ClassicOutlookEvidence? classicOutlook = null)
    {
        var basic = Evaluate(wam, office, preflight, ownDesktopAccount, deviceProtection);
        if (!ownDesktopAccount || preflight?.CurrentUserContext == false)
            return basic with { SafeToOfferRepair = false };
        if (!completeScan)
        {
            // Do not show an imperative repair or a healthy-looking summary
            // when the required scan was incomplete. Keep observed safety
            // blockers visible rather than replacing them with generic advice.
            if (basic.SafeToOfferRepair || basic.Action == SmartRepairAction.VerifyAppSignIn)
                return new(SmartRepairAction.None,
                    T("Complete Check before repair", "Завершите Check до ремонта", "השלם Check לפני תיקון"),
                    T("Required observations are incomplete. Available findings are not proof of health or repair eligibility.",
                        "Обязательные проверки не завершены. Полученные признаки не подтверждают исправность или готовность к ремонту.",
                        "בדיקות נדרשות לא הושלמו. הממצאים אינם הוכחה לתקינות או לכשירות תיקון."),
                    T("Repeat Check as the affected user and review unverified sections. Do not reset identity on this partial result.",
                        "Повторите Check от проблемного пользователя и изучите непроверенные разделы. Не сбрасывайте авторизацию по частичному результату.",
                        "חזור על Check כמשתמש המושפע ובדוק מקטעים שלא אומתו. אין לאפס זהות לפי תוצאה חלקית."), false, false);
            return basic with { SafeToOfferRepair = false };
        }
        if (preflight?.HasObservedSessionConflict == true) return basic;
        if (basic.Action is SmartRepairAction.ReviewDeviceTrust or SmartRepairAction.ReviewTpmState
            or SmartRepairAction.ReviewTpmAttestation or SmartRepairAction.ReviewWritableDc
            or SmartRepairAction.ReviewBitLocker or SmartRepairAction.ReviewNetwork
            or SmartRepairAction.ReviewPolicy or SmartRepairAction.ReviewWamServices
            or SmartRepairAction.ReviewUserProfile)
            return basic;
        if (reportedWorking)
            return new(SmartRepairAction.None,
                T("App sign-in reported working", "Пользователь подтвердил вход", "המשתמש אישר כניסה"),
                T("Actual application sign-in was reported successful; this is not an independent cloud test.",
                    "Пользователь подтвердил вход в приложение. Это не независимая проверка облака.",
                    "המשתמש דיווח על כניסה מוצלחת; אין זה אימות ענן עצמאי."),
                T("No further identity repair is recommended for this case.",
                    "Дальнейший сброс авторизации для этого случая не рекомендуется.",
                    "לא מומלץ תיקון זהות נוסף במקרה זה."), false, false);

        var code = SignInScenarioEvidence.NormalizeCode(evidence.ErrorCode);
        var issue = code.Length == 0 ? null : SignInIssueAdvisor.Explain(code);
        // An explicit administrator-scoped error from the affected app
        // takes precedence over unrelated recent WAM events. Preserve the
        // device/policy/session/network gates above and avoid local repair.
        if (issue?.Scope == SignInIssueScope.Administrator)
            return new(SmartRepairAction.ReviewSignInError, issue.Title, issue.Cause, issue.NextStep,
                false, true);

        // A fresh sign-in or account-selection hint is review-only. Keep
        // higher-priority safety gates and reported-working handling above;
        // do not treat an expired/revoked session as local cache corruption.
        if (issue?.Scope == SignInIssueScope.UserAction && EntraErrorCatalog.RequiresFreshSignInReview(code))
            return new(SmartRepairAction.ReviewSignInError, issue.Title, issue.Cause, issue.NextStep,
                false, false);

        if (evidence.HasTeamsScenario)
        {
            // An app-specific symptom is not sufficient evidence for a shared
            // identity reset. Explicit administrator errors already took priority.
            if (basic.Action == SmartRepairAction.ReviewSignInError) return basic;
            if (issue?.Scope == SignInIssueScope.UserAction)
                return new(SmartRepairAction.ReviewSignInError, issue.Title, issue.Cause, issue.NextStep,
                    false, false);
            if (evidence.HasPendingOrFailedCommand)
                return new(SmartRepairAction.ReviewRepairHistory,
                    T("Review the previous repair first", "Сначала проверьте предыдущий ремонт", "בדוק תחילה את התיקון הקודם"),
                    T("The previous command or sign-in result is not resolved.", "Результат предыдущей команды или входа не подтверждён.", "תוצאת הפקודה או הכניסה הקודמת אינה מאומתת."),
                    T("Review local repair history before any additional action.", "Проверьте историю ремонта до новых действий.", "בדוק היסטוריית תיקונים לפני פעולה נוספת."), false, false);
            if (evidence.TeamsWeb == SignInTrial.Works && WebView2RuntimeProbe.NeedsReview(webView2))
                return ReviewWebView2(webView2);
            return new(SmartRepairAction.ReviewTeams,
                T("Investigate Teams separately", "Проверьте Teams отдельно", "בדוק את Teams בנפרד"),
                evidence.TeamsWeb == SignInTrial.Fails
                    ? T("Teams also fails in the browser. This does not establish a damaged local app.",
                        "Teams также не работает в браузере. Это не доказывает повреждение локального клиента.",
                        "גם Teams בדפדפן נכשל; אין זו הוכחה ליישום מקומי פגום.")
                    : T("Review the current-user Teams MSIX package and WebView2 separately from WAM.",
                        "Проверьте пакет Teams MSIX текущего пользователя и WebView2 отдельно от WAM.",
                        "בדוק את חבילת Teams MSIX של המשתמש ואת WebView2 בנפרד מ-WAM."),
                evidence.TeamsWeb == SignInTrial.Fails
                    ? T("Review the account, error and service access. Do not reset the local app for this symptom.",
                        "Проверьте аккаунт, ошибку и доступ к сервису. Не сбрасывайте локальное приложение из-за этого симптома.",
                        "בדוק חשבון, שגיאה וגישה לשירות. אין לאפס את היישום המקומי בשל תסמין זה.")
                    : evidence.TeamsWeb == SignInTrial.Works
                        ? T("Open Teams tools for a fresh local check and, if eligible, review Windows app Repair. Verify actual sign-in separately.",
                            "Откройте Teams Tools для свежей проверки и, если доступно, штатного Repair Windows. Вход проверьте отдельно.",
                            "פתח כלי Teams לבדיקה מקומית חדשה ואם ניתן, בדוק תיקון יישום ב-Windows. אמת כניסה בנפרד.")
                        : T("Test Teams on the web with the same account before any local repair.",
                            "До локального ремонта проверьте Teams в браузере с тем же аккаунтом.",
                            "בדוק Teams בדפדפן עם אותו חשבון לפני תיקון מקומי."), false, false);
        }

        // OneDrive symptoms route to app-specific read-only diagnostics,
        // never a shared identity repair.
        if (evidence.HasOneDriveScenario)
        {
            return new(SmartRepairAction.ReviewOneDrive,
                T("Investigate OneDrive separately", "Проверьте OneDrive отдельно", "בדוק את OneDrive בנפרד"),
                evidence.OneDriveWeb == SignInTrial.Fails
                    ? T("The same account also failed in OneDrive web. This is not proof of a damaged local client.",
                        "Этот же аккаунт не работает в OneDrive Web. Это не доказывает повреждение клиента.",
                        "גם OneDrive בדפדפן נכשל; אין זו הוכחה ללקוח פגום.")
                    : T("The selected OneDrive symptom needs app-specific evidence. Outlook and Office results do not prove OneDrive sign-in or sync.",
                        "Выбранный симптом OneDrive требует отдельной диагностики. Результаты Outlook и Office не подтверждают вход или синхронизацию OneDrive.",
                        "תסמין OneDrive דורש בדיקה נפרדת; Office ו-Outlook אינם מוכיחים כניסה או סנכרון."),
                T("Open OneDrive Repair and run its local checks. Review the account, network and installation before any confirmed action.",
                    "Откройте OneDrive Repair и выполните проверку аккаунта, сети и установки перед подтверждёнными действиями.",
                    "פתח OneDrive Repair ובדוק חשבון, רשת והתקנה לפני פעולה מאושרת."),
                false, false);
        }
        if (basic.Action == SmartRepairAction.ReviewSignInError) return basic;
        if (issue?.Scope == SignInIssueScope.UserAction && code != "AADSTS70008")
            return new(SmartRepairAction.ReviewSignInError, issue.Title, issue.Cause, issue.NextStep,
                false, false);

        if (evidence.Browser == SignInTrial.Fails)
            return new(SmartRepairAction.ReviewSignInError,
                T("Browser sign-in also fails", "Вход в браузере тоже не работает", "גם הכניסה בדפדפן נכשלת"),
                T("Browser failure does not establish local WAM corruption.",
                    "Сбой входа в браузере не доказывает повреждение WAM.",
                    "כשל בדפדפן אינו מוכיח תקלה ב-WAM."),
                T("Review the error, account and service; check Entra logs if authorized.",
                    "Проверьте ошибку, аккаунт и сервис; при наличии прав — журналы Entra.",
                    "בדוק שגיאה, חשבון ושירות; עיין ביומני Entra אם מורשה."), false, false);

        if (evidence.HasPendingOrFailedCommand || evidence.Deep == RepairAttempt.StillFails ||
            (basic.Action == SmartRepairAction.ReRegisterWam && evidence.Reregister == RepairAttempt.StillFails))
            return new(SmartRepairAction.ReviewRepairHistory,
                T("Review the previous repair first", "Сначала проверьте предыдущее восстановление", "בדוק תחילה את התיקון הקודם"),
                T("A queued task, failed command and completed repair with failed app sign-in are different outcomes. Do not repeat unsuccessful cleanup automatically.",
                    "Назначенное задание, ошибка команды и сохранение ошибки входа после завершённой операции — разные результаты. Не повторяйте неудачную очистку автоматически.",
                    "משימה בתור, כשל פקודה ותיקון שהושלם אך הכניסה נכשלת הם תוצאות שונות. אין לחזור על ניקוי כושל אוטומטית."),
                T("Review the local log or Task status & user logs; verify sign-in and update the symptoms before further changes.",
                    "Проверьте локальный журнал или Task status & user logs, вход и симптомы перед дальнейшими изменениями.",
                    "בדוק יומן מקומי או מצב משימות, אמת כניסה ועדכן תסמינים לפני שינויים נוספים."), false, false);

        // Explicit Outlook Loading/loop is a symptom, not a failed sign-in
        // trial or permission for a shared WAM reset. Existing higher-priority
        // context, incomplete-scan, policy, account, network and history gates
        // remain authoritative.
        if (evidence.HasOutlookScenario)
            return ClassicOutlookReview.Enrich(OutlookDecisionEvidence.Enrich(
                OutlookLoadingAnalyzer.Review(wam, evidence, webView2, outlookProcesses), evidence, outlookProcesses),
                evidence, classicOutlook);

        // Keep earlier explicit error, history and infrastructure gates.
        // A concrete local WebView2 finding warrants review, not a repair.
        if (evidence.NewOutlook == SignInTrial.Fails && evidence.Browser == SignInTrial.Works &&
            SignalIs(wam, "BrokerPlugin", WamSignalState.Good) && WebView2RuntimeProbe.NeedsReview(webView2))
            return ReviewWebView2(webView2);

        // Classic redirection is not evidence that two separate Outlook
        // clients failed. Offer app-specific review first unless the exact
        // documented cleanup-first case and completed failed repairs match.
        bool matchesReportedCase = evidence.Browser == SignInTrial.Works &&
            evidence.NewOutlook == SignInTrial.Fails &&
            evidence.ClassicOutlook is (SignInTrial.Fails or SignInTrial.RedirectedToNew) &&
            code is ("AADSTS70008" or "CAA20003") &&
            evidence.Reregister == RepairAttempt.StillFails &&
            evidence.Reset == RepairAttempt.StillFails &&
            evidence.Deep is (RepairAttempt.Unknown or RepairAttempt.NotTried);

        if (!matchesReportedCase && evidence.Browser == SignInTrial.Works &&
            evidence.NewOutlook == SignInTrial.Fails &&
            evidence.ClassicOutlook is (SignInTrial.Works or SignInTrial.NotAvailable or SignInTrial.RedirectedToNew) &&
            SignalIs(wam, "BrokerPlugin", WamSignalState.Good))
            return new(SmartRepairAction.ReviewOutlook,
                T("Investigate New Outlook separately", "Проверьте отдельно New Outlook", "בדוק את New Outlook בנפרד"),
                T("The reported symptoms point toward app-specific investigation, not a blanket Office reset.",
                    "Симптомы указывают на необходимость проверки самого приложения, а не общего сброса Office.",
                    "התסמינים מצביעים על בדיקת היישום ולא איפוס Office כולל."),
                T("Open Outlook tools. Check the package and WebView2; consider Windows Repair before app Reset.",
                    "Откройте Outlook Tools, проверьте пакет и WebView2; сначала рассмотрите штатный Repair.",
                    "פתח כלי Outlook, בדוק את החבילה ו-WebView2 ושקול Repair לפני איפוס."), false, false);


        if (matchesReportedCase)
        {
            bool safe = preflight is { CurrentUserContext: true, MicrosoftLoginReachable: true,
                ClockAcceptable: true, OfficeAppsRunning: false } &&
                !preflight.NeedsPolicyReview &&
                preflight.Services?.CoreReadyForReview == true &&
                SignalIs(wam, "BrokerPlugin", WamSignalState.Good) &&
                (SignalIs(wam, "AzureAdPrt", WamSignalState.Good) ||
                 SignalIs(wam, "AzureAdPrt", WamSignalState.Neutral)) &&
                SignalIs(wam, "WamDefaultSet", WamSignalState.Good);
            return new(SmartRepairAction.ConsiderDeepWamRepair,
                T("Consider Deep WAM Repair", "Рассмотрите Deep WAM Repair", "שקול תיקון WAM מעמיק"),
                evidence.ClassicOutlook == SignInTrial.RedirectedToNew
                    ? T("Classic redirects to New Outlook; this is not an independent Classic sign-in failure. The reported error and unsuccessful ordinary repairs match a documented cleanup-first recovery case, not proof of its root cause.",
                        "Classic перенаправляет в New Outlook: это не отдельный сбой входа Classic. Код и неудачные обычные ремонты совпадают с известным случаем очистки, но не доказывают причину.",
                        "Classic מעביר ל-New Outlook; אין זה כשל עצמאי ב-Classic. השגיאה והתיקונים הקודמים תואמים מקרה מתועד, אך אינם מוכיחים סיבה.")
                    : T("The reported symptoms and unsuccessful ordinary repairs match a documented cleanup-first recovery case. The code alone does not establish the cause.",
                        "Симптомы и неудачные обычные методы совпадают с зафиксированным случаем восстановления с предварительной очисткой. Код сам по себе не определяет причину.",
                        "התסמינים והתיקונים הרגילים שלא עזרו תואמים למקרה מתועד של תיקון עם ניקוי מקדים. הקוד לבדו אינו קובע את הסיבה."),
                safe
                    ? T("Review and explicitly confirm Deep WAM Repair for this user only. Identity caches and matching Microsoft generic credentials will be removed; sign in again afterwards.",
                        "Проверьте и отдельно подтвердите Deep WAM Repair только для этого пользователя. Кеши и подходящие Microsoft generic credentials будут удалены; потребуется повторный вход.",
                        "בדוק ואשר תיקון WAM מעמיק למשתמש זה בלבד. מטמוני זהות ואישורי Microsoft כלליים תואמים יימחקו; נדרשת כניסה מחדש.")
                    : T("Close Office, Outlook and Teams; verify the broker, clock, connectivity, account context and AppX policy using Check & Diagnose before cleanup.",
                        "Закройте Office, Outlook и Teams. Проверьте BrokerPlugin, часы, сеть, контекст пользователя и политики AppX перед очисткой.",
                        "סגור Office, Outlook ו-Teams ובדוק Broker, שעון, רשת, משתמש ומדיניות AppX לפני ניקוי."),
                safe, preflight?.NeedsPolicyReview == true);
        }

        if (issue is not null && basic.Action != SmartRepairAction.ReRegisterWam)
            return new(SmartRepairAction.ReviewSignInError, issue.Title, issue.Cause, issue.NextStep,
                false, issue.Scope == SignInIssueScope.Administrator);
        return basic;
    }

    private static SmartRepairDecision ReviewWebView2(WebView2RuntimeSnapshot? snapshot) =>
        new(SmartRepairAction.ReviewWebView2,
            T("Review WebView2 for the affected app", "Проверьте WebView2 для проблемного приложения", "בדוק WebView2 עבור היישום המושפע"),
            WebView2RuntimeProbe.ReviewText(snapshot),
            T("Open WebView2 tools for a fresh local check and an explicitly confirmed isolated initialization test. Do not reinstall Runtime or reset WAM based on registration alone.",
                "Откройте инструменты WebView2 для свежей проверки и отдельного подтверждённого теста запуска. Не переустанавливайте Runtime и не сбрасывайте WAM только по регистрации.",
                "פתח כלי WebView2 לבדיקה מקומית חדשה ולבדיקת אתחול מבודדת באישור מפורש. אין להתקין מחדש או לאפס WAM על סמך רישום בלבד."),
            false, false);

    // A recommendation is not authorization. Direct/manual repair keeps
    // its existing independently confirmed path; only guided actions use
    // this common strict gate and a fresh preflight.
    internal static bool GuidedScanFresh(DateTimeOffset started, DateTimeOffset now) =>
        started != default && started <= now && now - started <= TimeSpan.FromMinutes(15);

    internal static bool CanExecuteGuided(SmartRepairAction expected, SmartRepairDecision? decision,
        RepairPreflight? preflight, bool limitedContext, bool completeScan,
        DateTimeOffset scanStarted, DateTimeOffset now) =>
        (expected is SmartRepairAction.ReRegisterWam or SmartRepairAction.ConsiderDeepWamRepair) &&
        limitedContext && completeScan && GuidedScanFresh(scanStarted, now) &&
        decision is { SafeToOfferRepair: true, NeedsAdminReview: false } && decision.Action == expected &&
        preflight is { CurrentUserContext: true, MicrosoftLoginReachable: true,
            ClockAcceptable: true, OfficeAppsRunning: false } &&
        !preflight.NeedsPolicyReview && !preflight.HasObservedSessionConflict &&
        preflight.Services?.CoreReadyForReview == true &&
        preflight.ProfileHealth?.ReadyForCleanup == true;

    internal static bool GuidedGateSelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero);
        var ready = new RepairPreflight(true, true, true, false, "", false, "OK")
        {
            Services = WamServiceSnapshot.Sample(),
            ProfileHealth = new("CURRENT_USER", "LOCAL", "LOADED", "ACCESSIBLE",
                "ACCESSIBLE", "MISSING", "MISSING", "MISSING", "MISSING", "MISSING")
        };
        var decision = new SmartRepairDecision(SmartRepairAction.ReRegisterWam, "", "", "", true, false);
        bool Check(RepairPreflight? p, SmartRepairDecision? d, bool own = true, bool complete = true,
            DateTimeOffset? started = null, SmartRepairAction expected = SmartRepairAction.ReRegisterWam) =>
            CanExecuteGuided(expected, d, p, own, complete, started ?? now.AddMinutes(-1), now);
        return Check(ready, decision) &&
            Check(ready, decision with { Action = SmartRepairAction.ConsiderDeepWamRepair }, expected: SmartRepairAction.ConsiderDeepWamRepair) &&
            !Check(ready, decision, expected: SmartRepairAction.ConsiderDeepWamRepair) &&
            !Check(ready, decision with { Action = SmartRepairAction.ReviewTeams }, expected: SmartRepairAction.ReviewTeams) &&
            !Check(ready, decision with { SafeToOfferRepair = false }) &&
            !Check(ready, decision with { NeedsAdminReview = true }) &&
            !Check(ready, null) && !Check(null, decision) &&
            !Check(ready, decision, own: false) && !Check(ready, decision, complete: false) &&
            Check(ready, decision, started: now.AddMinutes(-15)) &&
            !Check(ready, decision, started: now.AddMinutes(-15).AddTicks(-1)) &&
            !Check(ready, decision, started: now.AddTicks(1)) &&
            !Check(ready, decision, started: default(DateTimeOffset)) &&
            !Check(ready with { CurrentUserContext = false }, decision) &&
            !Check(ready with { MicrosoftLoginReachable = false }, decision) &&
            !Check(ready with { MicrosoftLoginReachable = null }, decision) &&
            !Check(ready with { ClockAcceptable = false }, decision) &&
            !Check(ready with { OfficeAppsRunning = true }, decision) &&
            !Check(ready with { SessionObservation = RepairSessionObservation.SameUserOtherSession }, decision) &&
            !Check(ready with { SessionObservation = RepairSessionObservation.CurrentShellConflict }, decision) &&
            !Check(ready with { AppxDeploymentRestricted = true }, decision) &&
            !Check(ready with { Services = null }, decision) &&
            !Check(ready with { ProfileHealth = UserProfileHealthSnapshot.Unknown }, decision);
    }

    internal static bool ScenarioSelfTest()
    {
        const string raw = "BrokerPlugin: PRESENT\nAzureAdJoined: YES\nDomainJoined: YES\n" +
            "DeviceAuthStatus: SUCCESS\nAzureAdPrt: YES\nWamDefaultSet: YES";
        var wam = WamHealthAnalysis.Evaluate(raw, true);
        var pre = new RepairPreflight(true, true, true, false, "", null, "OK")
        { Services = WamServiceSnapshot.Sample() };
        var e = SignInScenarioEvidence.Empty with {
            Browser = SignInTrial.Works, NewOutlook = SignInTrial.Fails,
            ClassicOutlook = SignInTrial.Fails, ErrorCode = "AADSTS70008",
            Reregister = RepairAttempt.StillFails, Reset = RepairAttempt.StillFails };
        SmartRepairDecision Check(SignInScenarioEvidence input, RepairPreflight? p = null,
            bool complete = true, bool own = true, bool working = false, WebView2RuntimeSnapshot? runtime = null) =>
            EvaluateScenario(wam, null, p ?? pre, own, null, input, complete, working, runtime);
        var one = e with { OneDrive = OneDriveSymptom.Loading, OneDriveWeb = SignInTrial.Works };
        var teams = SignInScenarioEvidence.Empty with
        { Teams = TeamsSymptom.Loading, TeamsWeb = SignInTrial.Works };
        var absent = new WebView2Registration("NOT_REGISTERED", "UNKNOWN");
        var present = new WebView2Registration("PRESENT", "142.0.1.2");
        var file = new WebView2FileEvidence("MISSING_STANDARD_FILE", "UNKNOWN");
        var policy = new WebView2PolicyEvidence("NOT_SET", "NOT_SET");
        var runtimeMissing = new WebView2RuntimeSnapshot(absent, absent, file, file, policy, policy, "X64");
        var runtimeUnknown = runtimeMissing with { User = new("UNKNOWN", "UNKNOWN") };
        var runtimePresent = runtimeMissing with { Machine = present, MachineFile = new("PE_PRESENT", "X64") };
        var outlook = SignInScenarioEvidence.Empty with
        { NewOutlook = SignInTrial.Fails, ClassicOutlook = SignInTrial.Works, Browser = SignInTrial.Works };
        var adminIssue = SignInIssueAdvisor.Explain("AADSTS53003");
        bool AdminCodePrecedesRecentEvents(string state, SignInScenarioEvidence scenario)
        {
            var result = EvaluateScenario(wam with { TokenEventState = state },
                null, pre, true, null, scenario with { ErrorCode = "AADSTS53003" }, true);
            return result.Action == SmartRepairAction.ReviewSignInError &&
                result.Heading == adminIssue.Title && result.NeedsAdminReview && !result.SafeToOfferRepair;
        }
        return Check(teams, runtime: runtimeMissing).Action == SmartRepairAction.ReviewWebView2 &&
            !Check(teams, runtime: runtimeMissing).SafeToOfferRepair &&
            Check(teams, runtime: runtimeMissing with { Machine = present }).Action == SmartRepairAction.ReviewWebView2 &&
            Check(teams, runtime: runtimeUnknown).Action == SmartRepairAction.ReviewTeams &&
            Check(teams, runtime: runtimePresent).Action == SmartRepairAction.ReviewTeams &&
            Check(teams with { TeamsWeb = SignInTrial.Fails }, runtime: runtimeMissing).Action == SmartRepairAction.ReviewTeams &&
            Check(teams with { TeamsWeb = SignInTrial.Unknown }, runtime: runtimeMissing).Action == SmartRepairAction.ReviewTeams &&
            Check(teams with { ErrorCode = "AADSTS53003" }, runtime: runtimeMissing).Action == SmartRepairAction.ReviewSignInError &&
            Check(teams with { Reset = RepairAttempt.Queued }, runtime: runtimeMissing).Action == SmartRepairAction.ReviewRepairHistory &&
            Check(teams, pre with { MicrosoftLoginReachable = false }, runtime: runtimeMissing).Action == SmartRepairAction.ReviewNetwork &&
            Check(teams, own: false, runtime: runtimeMissing).Action == SmartRepairAction.ReviewSession &&
            Check(teams, working: true, runtime: runtimeMissing).Action == SmartRepairAction.None &&
            Check(teams, complete: false, runtime: runtimeMissing).Action != SmartRepairAction.ReviewWebView2 &&
            Check(outlook, runtime: runtimeMissing).Action == SmartRepairAction.ReviewWebView2 &&
            Check(outlook with { Browser = SignInTrial.Fails }, runtime: runtimeMissing).Action == SmartRepairAction.ReviewSignInError &&
            Check(outlook with { NewOutlook = SignInTrial.Unknown, ClassicOutlook = SignInTrial.Fails }, runtime: runtimeMissing).Action != SmartRepairAction.ReviewWebView2 &&
            Check(one, runtime: runtimeMissing).Action == SmartRepairAction.ReviewOneDrive &&
            Check(SignInScenarioEvidence.Empty, runtime: runtimeMissing).Action != SmartRepairAction.ReviewWebView2 &&
            Check(teams).Action == SmartRepairAction.ReviewTeams && !Check(teams).SafeToOfferRepair &&
            Check(teams with { TeamsWeb = SignInTrial.Fails }).Action == SmartRepairAction.ReviewTeams &&
            Check(teams with { TeamsWeb = SignInTrial.Unknown }).Action == SmartRepairAction.ReviewTeams &&
            Check(teams with { ErrorCode = "AADSTS53003" }).Action == SmartRepairAction.ReviewSignInError &&
            AdminCodePrecedesRecentEvents("ACCOUNT_MISMATCH_OBSERVED", teams) &&
            Check(teams with { Reset = RepairAttempt.Queued }).Action == SmartRepairAction.ReviewRepairHistory &&
            Check(teams, pre with { MicrosoftLoginReachable = false }).Action == SmartRepairAction.ReviewNetwork &&
            Check(teams, own: false).Action == SmartRepairAction.ReviewSession &&
            !Check(teams, complete: false).SafeToOfferRepair &&
            Check(teams, working: true).Action == SmartRepairAction.None &&
            AdminCodePrecedesRecentEvents("ACCOUNT_MISMATCH_OBSERVED", one) &&
            AdminCodePrecedesRecentEvents("TOKEN_TASK_EXCEPTION_OBSERVED", e) &&
            AdminCodePrecedesRecentEvents("ACCOUNT_MISMATCH_OBSERVED", e) && Check(one).Action == SmartRepairAction.ReviewOneDrive && !Check(one).SafeToOfferRepair &&
            Check(one with { ErrorCode = "CAA100D8" }).Action == SmartRepairAction.ReviewOneDrive &&
            Check(one with { ErrorCode = "AADSTS53003" }).Action == SmartRepairAction.ReviewSignInError &&
            Check(one with { OneDriveWeb = SignInTrial.Fails }).Action == SmartRepairAction.ReviewOneDrive &&
            Check(one with { OneDrive = OneDriveSymptom.SyncFails }).Action == SmartRepairAction.ReviewOneDrive &&
            Check(one, own: false).Action == SmartRepairAction.ReviewSession &&
            !Check(one, complete: false).SafeToOfferRepair &&
            Check(one, pre with { MicrosoftLoginReachable = false }).Action == SmartRepairAction.ReviewNetwork &&
            Check(one, working: true).Action == SmartRepairAction.None &&
            Check(e).Action == SmartRepairAction.ConsiderDeepWamRepair && Check(e).SafeToOfferRepair &&
            Check(e with { ErrorCode = "-895352829" }).SafeToOfferRepair &&
            !Check(e, complete: false).SafeToOfferRepair &&
            !Check(e, own: false).SafeToOfferRepair &&
            !Check(e, working: true).SafeToOfferRepair &&
            !Check(e with { Browser = SignInTrial.Unknown }).SafeToOfferRepair &&
            !Check(e with { Browser = SignInTrial.Fails }).SafeToOfferRepair &&
            !Check(e with { Reset = RepairAttempt.Unknown }).SafeToOfferRepair &&
            Check(e with { Reset = RepairAttempt.CommandFailed }).Action == SmartRepairAction.ReviewRepairHistory &&
            Check(e with { Reset = RepairAttempt.Queued }).Action == SmartRepairAction.ReviewRepairHistory &&
            Check(e with { Reset = RepairAttempt.AwaitingSignIn }).Action == SmartRepairAction.ReviewRepairHistory &&
            Check(e with { Deep = RepairAttempt.StillFails }).Action == SmartRepairAction.ReviewRepairHistory &&
            Check(e with { ClassicOutlook = SignInTrial.Works }).Action == SmartRepairAction.ReviewOutlook &&
            Check(e with { ClassicOutlook = SignInTrial.RedirectedToNew }).Action == SmartRepairAction.ConsiderDeepWamRepair &&
            Check(e with { ClassicOutlook = SignInTrial.RedirectedToNew, Reset = RepairAttempt.NotTried }).Action == SmartRepairAction.ReviewOutlook &&
            !Check(e with { ClassicOutlook = SignInTrial.RedirectedToNew, Reset = RepairAttempt.NotTried }).SafeToOfferRepair &&
            !EvaluateScenario(WamHealthAnalysis.Evaluate(raw.Replace("AzureAdPrt: YES", "AzureAdPrt: UNKNOWN"), true),
                null, pre, true, null, e, true).SafeToOfferRepair &&
            Check(e with { ErrorCode = "AADSTS53003" }).Action == SmartRepairAction.ReviewSignInError &&
            Check(e with { ErrorCode = "80041008" }).Action == SmartRepairAction.ReviewSignInError &&
            Check(e with { ErrorCode = "CAA100D8" }).Action == SmartRepairAction.ReviewSignInError &&
            !Check(e with { ErrorCode = "CAA100D8" }).SafeToOfferRepair &&
            !Check(e with { ErrorCode = "CAA5011E" }).SafeToOfferRepair &&
            !Check(e with { ErrorCode = "8004DEC5" }).SafeToOfferRepair &&
            !Check(e with { ErrorCode = "8004DE85" }).SafeToOfferRepair &&
            !Check(e, pre with { OfficeAppsRunning = true }).SafeToOfferRepair &&
            !Check(e, pre with { AppxDeploymentRestricted = true }).SafeToOfferRepair &&
            Check(e, pre with { EnterprisePolicy = EnterprisePolicySnapshot.Unknown with
                { OfficeSignInPolicy = PolicyValue.Three } }).Action == SmartRepairAction.ReviewPolicy &&
            !Check(e, pre with { EnterprisePolicy = EnterprisePolicySnapshot.Unknown with
                { DisableAadWamLocal = PolicyValue.One } }).SafeToOfferRepair &&
            Check(e, pre with { EnterprisePolicy = EnterprisePolicySnapshot.Unknown with
                { OfficeSignInPolicy = PolicyValue.Two, WorkplaceJoinBlock = PolicyValue.One } }).SafeToOfferRepair &&
            !Check(e, pre with { MicrosoftLoginReachable = false }).SafeToOfferRepair &&
            !Check(e, pre with { ClockAcceptable = null }).SafeToOfferRepair &&
            !Check(e, pre with { Services = null }).SafeToOfferRepair &&
            Check(e, pre with { ProfileHealth = UserProfileHealthSnapshot.Unknown }).Action == SmartRepairAction.ReviewUserProfile &&
            !Check(e, pre with { ProfileHealth = UserProfileHealthSnapshot.Unknown }).SafeToOfferRepair &&
            Check(e, pre with { Services = WamServiceSnapshot.Sample(disabledCore: true) }).Action ==
                SmartRepairAction.ReviewWamServices &&
            !Check(e, pre with { Services = WamServiceSnapshot.Sample(disabledCore: true) }).SafeToOfferRepair &&
            SignInScenarioEvidence.SelfTest();
    }

    internal static bool SelfTest()
    {
        const string healthy = "BrokerPlugin: PRESENT\nAzureAdJoined: YES\nDomainJoined: YES\n" +
            "DeviceAuthStatus: SUCCESS\nAzureAdPrt: YES\nWamDefaultSet: YES";
        var baseResult = WamHealthAnalysis.Evaluate(healthy, true);
        var basePreflight = new RepairPreflight(true, true, true, false, "", null, "OK");
        var missingBroker = WamHealthAnalysis.Evaluate(healthy.Replace(
            "BrokerPlugin: PRESENT", "BrokerPlugin: MISSING"), true);
        var deviceFailed = WamHealthAnalysis.Evaluate(
            healthy.Replace("DeviceAuthStatus: SUCCESS", "DeviceAuthStatus: FAILED")
                   .Replace("BrokerPlugin: PRESENT", "BrokerPlugin: MISSING"), true);
        var brokenKeyAndBroker = WamHealthAnalysis.Evaluate(healthy.Replace(
            "BrokerPlugin: PRESENT", "BrokerPlugin: MISSING") +
            "\nKeySignTest: FAILED", true);
        var fakeVolume = new OfficeLicenseSnapshot(true, "Office volume / LTSC", "16.0.1",
            null, null, true, null, null, null, false);
        var mismatch = baseResult with { TokenEventState = "ACCOUNT_MISMATCH_OBSERVED" };
        var partialBroker = EvaluateScenario(missingBroker, null, basePreflight, true, null,
            SignInScenarioEvidence.Empty, false);
        var partialHealthy = EvaluateScenario(baseResult, null, basePreflight, true, null,
            SignInScenarioEvidence.Empty, false);
        var partialPolicy = EvaluateScenario(missingBroker, null, basePreflight with { AppxDeploymentRestricted = true },
            true, null, SignInScenarioEvidence.Empty, false);
        return partialBroker is { Action: SmartRepairAction.None, SafeToOfferRepair: false } &&
            partialHealthy is { Action: SmartRepairAction.None, SafeToOfferRepair: false } &&
            partialPolicy is { Action: SmartRepairAction.ReviewPolicy, SafeToOfferRepair: false } &&
            Evaluate(mismatch, null, basePreflight, true).Action == SmartRepairAction.ReviewSignInError &&
            !Evaluate(mismatch, null, basePreflight, true).SafeToOfferRepair &&
            Evaluate(baseResult, null, basePreflight, true).Action == SmartRepairAction.VerifyAppSignIn &&
            Evaluate(missingBroker, null, basePreflight, true).Action == SmartRepairAction.ReRegisterWam &&
            Evaluate(missingBroker, null, basePreflight with { AppxDeploymentRestricted = true }, true)
                .Action == SmartRepairAction.ReviewPolicy &&
            Evaluate(deviceFailed, null, basePreflight, true).Action == SmartRepairAction.ReviewDeviceTrust &&
            !Evaluate(deviceFailed, null, basePreflight, true).SafeToOfferRepair &&
            Evaluate(brokenKeyAndBroker, null, basePreflight, true).Action ==
                SmartRepairAction.ReviewDeviceTrust &&
            !Evaluate(brokenKeyAndBroker, null, basePreflight, true).SafeToOfferRepair &&
            Evaluate(baseResult, null, basePreflight with { ClockAcceptable = false }, true)
                .Action == SmartRepairAction.ReviewNetwork &&
            Evaluate(baseResult, fakeVolume, basePreflight, true)
                .Action == SmartRepairAction.ReviewOfficeLicensing &&
            Evaluate(missingBroker, null, basePreflight, false).Action == SmartRepairAction.ReviewSession &&
            Evaluate(baseResult, null, basePreflight, true,
                TpmBitLockerSnapshot.Unknown with { AikEnrollmentError = "NOT_FOUND" })
                .Action == SmartRepairAction.ReviewTpmAttestation &&
            Evaluate(missingBroker, null, basePreflight, true,
                TpmBitLockerSnapshot.Unknown with { DomainJoinStatus = "YES",
                    WritableDcStatus = "NOT_FOUND" }).Action == SmartRepairAction.ReviewWritableDc &&
            Evaluate(baseResult, null, basePreflight, true,
                TpmBitLockerSnapshot.Unknown with { OsVolumeProtection = "OFF",
                    OsVolumeConversion = "FULLY_ENCRYPTED" }).Action == SmartRepairAction.ReviewBitLocker &&
            Evaluate(missingBroker, null, basePreflight, true,
                TpmBitLockerSnapshot.Unknown with { TpmPresent = "YES", TpmReady = false })
                .Action == SmartRepairAction.ReviewTpmState &&
            !Evaluate(missingBroker, null, basePreflight, true,
                TpmBitLockerSnapshot.Unknown with { TpmPresent = "YES", TpmReady = false })
                .SafeToOfferRepair &&
            Evaluate(missingBroker, null, basePreflight, true,
                TpmBitLockerSnapshot.Unknown with { TpmPresent = "YES", TpmReady = true, TpmLockedOut = "YES" })
                is { Action: SmartRepairAction.ReviewTpmState, SafeToOfferRepair: false, NeedsAdminReview: true } &&
            Evaluate(baseResult, null, basePreflight with { MicrosoftLoginReachable = false }, true)
                .Action == SmartRepairAction.ReviewNetwork;
    }
}
