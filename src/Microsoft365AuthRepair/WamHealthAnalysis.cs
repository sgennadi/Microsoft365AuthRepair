using System.Text;
using System.Text.RegularExpressions;

namespace Microsoft365AuthRepair;

internal enum WamHealthLevel { Healthy, AttentionRequired, RepairRecommended }
internal enum WamSignalState { Good, Attention, Neutral, Unknown }
internal sealed record WamHealthSignal(string Key, string Label, string Value, WamSignalState State);

// Short on-screen findings are separate from the complete technical report.
internal sealed record WamHealthResult(WamHealthLevel Level, string Summary, string Details)
{
    internal IReadOnlyList<string> Findings { get; init; } = Array.Empty<string>();
    internal IReadOnlyList<string> NextSteps { get; init; } = Array.Empty<string>();
    internal IReadOnlyList<WamHealthSignal> Signals { get; init; } = Array.Empty<WamHealthSignal>();
    internal string TokenEventState { get; init; } = "UNVERIFIED";
    // Language-independent, allowlisted app evidence for Root Cause Analyzer.
    // Never infer app presence from a translated report or an arbitrary path.
    internal string NewTeamsState { get; init; } = "UNKNOWN";
    internal string NewTeamsStatus { get; init; } = "UNKNOWN";
    internal string NewOutlookState { get; init; } = "UNKNOWN";
    internal string NewOutlookStatus { get; init; } = "UNKNOWN";
    internal string WebView2State { get; init; } = "UNKNOWN";
}

internal static class WamHealthAnalysis
{
    private static string T(string en, string ru, string he) =>
        UpdateUiText.T(en, ru, he);

    private static string ReadValue(string report, string key) =>
        WindowsJoinEvidence.ReadField(report, key);

    private static bool Begins(string value, string prefix) =>
        value.Equals(prefix, StringComparison.Ordinal) ||
        value.StartsWith(prefix + " ", StringComparison.Ordinal) ||
        value.StartsWith(prefix + " (", StringComparison.Ordinal);

    // No directory or Microsoft Graph queries and no login attempts are made.
    // This is a conservative interpretation of the read-only local probe.
    internal static WamHealthResult Evaluate(string raw, bool currentDesktopContext)
    {
        var broker = ReadValue(raw, "BrokerPlugin");
        var joined = ReadValue(raw, "AzureAdJoined");
        var domain = ReadValue(raw, "DomainJoined");
        var auth = ReadValue(raw, "DeviceAuthStatus");
        var prt = ReadValue(raw, "AzureAdPrt");
        var wam = ReadValue(raw, "WamDefaultSet");
        var join = WindowsJoinEvidence.FromReport(raw, currentDesktopContext);
        // Microsoft documents that the dsregcmd SSO section may be
        // ignored for Entra-registered devices. It is not an independent
        // proof of their WAM token or actual app sign-in state.
        var prtOptional = join.NoEntraDeviceJoin;
        var deviceAuthOptional = join.NoEntraDeviceJoin;
        var outlook = currentDesktopContext ? ReadValue(raw, "NewOutlook") : "UNKNOWN";
        var outlookStatus = currentDesktopContext ? ReadValue(raw, "NewOutlookPackageStatus") : "UNKNOWN";
        var webView = currentDesktopContext ? ReadValue(raw, "WebView2Runtime") : "UNKNOWN";
        outlook = outlook is "PRESENT" or "NOT_REGISTERED" ? outlook : "UNKNOWN";
        outlookStatus = outlook == "PRESENT" && outlookStatus is "OK" or "ATTENTION"
            ? outlookStatus : "UNKNOWN";
        webView = webView is "PRESENT" or "NOT_DETECTED" ? webView : "UNKNOWN";
        static string VersionOrUnknown(string value) =>
            Version.TryParse(value, out var parsed) && parsed > new Version(0, 0, 0, 0)
                ? parsed.ToString() : "UNKNOWN";
        var outlookVersion = outlook == "PRESENT" ? VersionOrUnknown(ReadValue(raw, "NewOutlookVersion")) : "UNKNOWN";
        var webViewVersion = webView == "PRESENT" ? VersionOrUnknown(ReadValue(raw, "WebView2Version")) : "UNKNOWN";
        var teams = currentDesktopContext ? ReadValue(raw, "NewTeams") : "UNKNOWN";
        teams = teams is "PRESENT" or "NOT_REGISTERED" ? teams : "UNKNOWN";
        var teamsVersion = teams == "PRESENT" ? VersionOrUnknown(ReadValue(raw, "NewTeamsVersion")) : "UNKNOWN";
        if (teams == "PRESENT" && teamsVersion == "UNKNOWN") teams = "UNKNOWN";
        var teamsStatus = currentDesktopContext && teams == "PRESENT" ? ReadValue(raw, "NewTeamsPackageStatus") : "UNKNOWN";
        teamsStatus = teamsStatus is "OK" or "ATTENTION" ? teamsStatus : "UNKNOWN";
        var deviceKeys = EntraKeySignals.FromReport(raw, currentDesktopContext);
        var hasCloudRejection = raw.Contains("AADSTS50155", StringComparison.OrdinalIgnoreCase);
        var brokerMissing = Begins(broker, "MISSING");
        var brokerPresent = Begins(broker, "PRESENT");
        var brokerStatus = ReadValue(raw, "BrokerPluginPackageStatus");
        // Reports from earlier versions only contained registration presence.
        // A new native report explicitly distinguishes package status.
        var brokerStatusReported = raw.Split('\n').Any(line =>
            line.TrimStart().StartsWith("BrokerPluginPackageStatus:", StringComparison.Ordinal));
        var brokerReady = brokerPresent && (!brokerStatusReported || brokerStatus == "OK");
        var cloudFailure = hasCloudRejection || Begins(auth, "FAILED");
        var missingData = !brokerPresent && !brokerMissing ||
            (brokerPresent && brokerStatusReported && brokerStatus != "OK") ||
            joined is not ("YES" or "NO") ||
            (!prtOptional && prt is not ("YES" or "NO")) ||
            wam is not ("YES" or "NO") ||
            (joined == "YES" && auth != "SUCCESS" && !cloudFailure);

        var findings = new List<string>();
        var advice = new List<string>();
        var tokenEvents = currentDesktopContext ? ReadValue(raw, "WamTokenEventState") : "UNVERIFIED";
        tokenEvents = tokenEvents is ("ACCOUNT_MISMATCH_OBSERVED" or "TOKEN_TASK_EXCEPTION_OBSERVED" or "NO_MATCH_OBSERVED") ? tokenEvents : "UNVERIFIED";
        bool tokenReview = tokenEvents is "ACCOUNT_MISMATCH_OBSERVED" or "TOKEN_TASK_EXCEPTION_OBSERVED";
        if (tokenEvents == "UNVERIFIED" && currentDesktopContext &&
            raw.Split('\n').Any(line => line.TrimStart().StartsWith("WamTokenEventState:", StringComparison.OrdinalIgnoreCase)))
            findings.Add(T("Recent WAM token events were not fully verified. Package health is not evidence of successful sign-in.",
                "Недавние события получения токена WAM проверены не полностью. Состояние пакета не подтверждает успешный вход.",
                "אירועי אסימון WAM לא אומתו במלואם. מצב החבילה אינו מוכיח כניסה."));
        if (tokenReview)
        {
            var issue = SignInIssueAdvisor.Explain(tokenEvents == "ACCOUNT_MISMATCH_OBSERVED" ? "CAA100D8" : "CAA5011E");
            findings.Add(issue.Title + ": " + issue.Cause);
            findings.Add(T(
                "This is a historical current-user AAD event sample. The affected application, Microsoft account and current failure are not independently correlated.",
                "Это историческая выборка событий AAD текущего пользователя. Связь с проблемным приложением, аккаунтом Microsoft и текущим сбоем независимо не установлена.",
                "זו דגימת אירועי AAD קודמת של המשתמש הנוכחי. לא אומת קשר ליישום המושפע, לחשבון Microsoft או לכשל הנוכחי."));
            advice.Add(issue.NextStep);
        }

        if (!currentDesktopContext)
        {
            findings.Add(T(
                "This check may be running under a different administrator rather than the affected desktop user; WAM and PRT results may be misleading.",
                "Проверка может выполняться от другой учётной записи администратора, а не проблемного пользователя. Результаты WAM и PRT могут быть неверными.",
                "הבדיקה עשויה להתבצע מחשבון מנהל אחר. תוצאות WAM ו-PRT עלולות להיות מטעות."));
            advice.Add(T(
                "Run the app as the affected Windows user (without elevation) and check again.",
                "Запустите программу от имени проблемного пользователя Windows без повышения прав и повторите проверку.",
                "הפעל את התוכנה בחשבון המשתמש הרלוונטי ללא הרשאות מנהל ובדוק שוב."));
        }

        // KeySignTest requires elevation. An absent/blocked value remains
        // UNKNOWN. Explicit FAILED or automatic recovery should take priority
        // over attempts to remove Office/WAM sign-in data.
        if (deviceKeys.NeedsReview)
        {
            if (deviceKeys.KeySignTest == "FAILED")
                findings.Add(T("Entra device-key signing test reported FAILED.",
                    "Проверка подписи ключом устройства Entra вернула FAILED.",
                    "בדיקת חתימת מפתח מכשיר Entra דיווחה על כשל."));
            if (deviceKeys.AadRecoveryEnabled == "YES")
                findings.Add(T("Windows reports device-key recovery enabled (AadRecoveryEnabled).",
                    "Windows сообщает о включённом восстановлении ключа устройства (AadRecoveryEnabled).",
                    "Windows דיווח על שחזור מפתח מכשיר מופעל (AadRecoveryEnabled)."));
            advice.Add(T(
                "Ask IT to review Entra device registration and dsregcmd key diagnostics. KeySignTest requires elevation; no output is not a failure. Do not clear TPM or remove key containers.",
                "Проверьте с IT регистрацию устройства и KeySignTest через dsregcmd. Для проверки нужны права администратора; отсутствие результата не означает ошибку. Не очищайте TPM и ключи.",
                "בדוק רישום מכשיר ו-KeySignTest עם התמיכה; אין לנקות TPM או מפתחות."));
        }

        if (cloudFailure)
        {
            findings.Add(T(
                "Entra device authentication is failing. Re-registering WAM or resetting Office caches cannot repair device trust.",
                "Ошибка аутентификации устройства Entra. Перерегистрация WAM или сброс кеша Office не восстановят доверие к устройству.",
                "אימות המכשיר מול Entra נכשל. רישום WAM או ניקוי מטמון Office לא יתקנו את אמון המכשיר."));
            advice.Add(T(
                "Contact IT to verify the Entra device record, hybrid join and device authentication. Do not reset Office as the first step.",
                "Обратитесь в IT: проверьте регистрацию устройства в Entra, Hybrid Join и аутентификацию устройства. Не начинайте со сброса Office.",
                "פנה לתמיכה לבדיקת רישום המכשיר ב-Entra ואימות המכשיר. אל תאפס Office כצעד ראשון."));
        }

        if (ReadValue(raw, "PrtHistory") == "DEVICE_AUTH_REJECTION_UNSCOPED")
            findings.Add(T(
                "A prior PRT attempt recorded AADSTS50155. On a shared device it may belong to another user; review the affected user's actual sign-in and current device-auth status.",
                "В предыдущей попытке получения PRT зафиксирован AADSTS50155. На общем ПК это может быть другой пользователь; проверьте фактический вход нужного пользователя и текущий статус устройства.",
                "בניסיון PRT קודם נרשם AADSTS50155. במכשיר משותף ייתכן שמדובר במשתמש אחר; בדוק את הכניסה הרלוונטית ואת מצב אימות המכשיר הנוכחי."));

        if (brokerMissing)
        {
            findings.Add(T(
                "The AAD BrokerPlugin is not registered for the checked Windows account.",
                "AAD BrokerPlugin не зарегистрирован для проверяемого пользователя Windows.",
                "התוסף AAD BrokerPlugin אינו רשום עבור חשבון Windows שנבדק."));
            advice.Add(T(
                "Use Re-register WAM for the affected user; this does not delete Office sign-in caches.",
                "Нажмите «Re-register WAM» для проблемного пользователя. Это не удаляет кеши входа Office.",
                "הפעל רישום WAM מחדש עבור המשתמש הרלוונטי. פעולה זו אינה מוחקת מטמון כניסה."));
        }
        else if (!brokerPresent)
        {
            findings.Add(T(
                "BrokerPlugin could not be verified; the AppX check may have been blocked.",
                "Невозможно проверить BrokerPlugin; проверка AppX могла быть заблокирована.",
                "לא ניתן לבדוק את BrokerPlugin. ייתכן שבדיקת AppX נחסמה."));
            advice.Add(T(
                "Run the check as the affected user. If it stays unavailable, ask IT to inspect Windows AppX and account permissions.",
                "Повторите проверку под нужным пользователем. Если не удаётся — проверьте AppX и разрешения учётной записи с IT.",
                "הפעל את הבדיקה בחשבון הרלוונטי. אם הבדיקה עדיין חסומה פנה לתמיכה."));
        }

        if (brokerPresent && brokerStatusReported && brokerStatus != "OK")
        {
            findings.Add(T(
                "BrokerPlugin is registered, but its package health requires review or could not be verified. Registration is not the same as a healthy package.",
                "BrokerPlugin зарегистрирован, но состояние пакета требует проверки или не подтверждено. Наличие регистрации не означает исправность пакета.",
                "התוסף BrokerPlugin רשום, אך מצב החבילה דורש בדיקה או לא אומת."));
            advice.Add(T(
                "Review the package status and AppX event log before resetting identity caches.",
                "Проверьте состояние пакета и журнал AppX до сброса кешей авторизации.",
                "בדוק את מצב החבילה ואת יומן AppX לפני איפוס מטמון הזהות."));
        }

        if (prt == "NO" && prtOptional)
        {
            findings.Add(T(
                "No Entra PRT is present on a session without Entra device join. This dsregcmd value alone is not a fault; registered work accounts can use WAM.",
                "В сеансе без Entra Join отсутствует Entra PRT. Само по себе значение dsregcmd не является неисправностью; зарегистрированные рабочие аккаунты могут использовать WAM.",
                "אין Entra PRT בהפעלה ללא צירוף מכשיר ל-Entra. ערך זה אינו מעיד כשלעצמו על תקלה; חשבונות עבודה רשומים יכולים להשתמש ב-WAM."));
        }
        else if (prt == "NO")
        {
            findings.Add(T(
                "The checked session has no Azure AD Primary Refresh Token (PRT). This does not prove WAM is broken.",
                "В сеансе нет Azure AD PRT. Само по себе это не означает неисправность WAM.",
                "לא נמצא PRT בהפעלה זו. אין בכך הוכחה לתקלה ב-WAM."));
            advice.Add(T(
                "Check work network/VPN and Windows sign-in, then sign out and back in. If PRT is still absent, involve IT.",
                "Проверьте корпоративную сеть/VPN и вход в Windows, затем выйдите и войдите снова. Если PRT не появился — обратитесь в IT.",
                "בדוק רשת עבודה או VPN, התחבר מחדש ל-Windows ופנה לתמיכה אם ה-PRT עדיין חסר."));
        }

        if (wam == "NO")
        {
            findings.Add(T(
                "No default WAM account is set for this session. Microsoft 365 sign-in may need user action.",
                "В сеансе отсутствует учётная запись WAM по умолчанию. Возможно, потребуется повторный вход в Microsoft 365.",
                "לא הוגדר חשבון WAM כברירת מחדל. ייתכן שיידרש חיבור מחדש ל-Microsoft 365."));
            advice.Add(T(
                "Try signing in to an affected Microsoft 365 app. If it still fails, consider Re-register WAM before any cache reset.",
                "Попробуйте войти в проблемное приложение Microsoft 365. Если ошибка остаётся — выполните Re-register WAM до сброса кешей.",
                "נסה להתחבר ליישום Microsoft 365. אם יש תקלה, בצע רישום WAM מחדש לפני איפוס מטמון."));
        }

        if (joined == "NO")
        {
            findings.Add(T(
                "This Windows installation is not Entra joined. That can be expected for some personal/on-premises configurations.",
                "Windows не присоединена к Entra ID. Для некоторых личных и локальных конфигураций это нормально.",
                "המחשב אינו מצורף ל-Entra ID. זה עשוי להיות תקין בהגדרות מסוימות."));
            advice.Add(T(
                "If your organization requires Entra or hybrid join, ask IT to check the device enrollment; do not use a WAM cache reset to join it.",
                "Если организация требует Entra или Hybrid Join, попросите IT проверить регистрацию устройства. Сброс WAM не подключает компьютер к Entra.",
                "אם הארגון דורש צירוף ל-Entra, פנה לתמיכה. איפוס WAM לא מחבר את המחשב."));
        }

        if (missingData)
        {
            findings.Add(T(
                "At least one prerequisite could not be verified. Do not treat missing values as healthy.",
                "Не удалось проверить часть параметров. Отсутствующие значения нельзя считать исправными.",
                "לא ניתן לאמת חלק מהנתונים. ערכים חסרים אינם מעידים על מצב תקין."));
            if (advice.Count == 0)
                advice.Add(T(
                    "Check Windows network/device registration and run the diagnostic again.",
                    "Проверьте сеть и регистрацию устройства Windows, затем повторите диагностику.",
                    "בדוק את הרשת ואת רישום המכשיר והפעל את האבחון שוב."));
        }

        WamHealthLevel level;
        if (tokenReview) level = WamHealthLevel.AttentionRequired;
        else if (currentDesktopContext && brokerMissing && !cloudFailure && !deviceKeys.NeedsReview)
            level = WamHealthLevel.RepairRecommended;
        else if (currentDesktopContext && brokerReady && wam == "YES" &&
            !cloudFailure && !deviceKeys.NeedsReview &&
            ((joined == "YES" && join.EnterpriseJoined != "YES" &&
              auth == "SUCCESS" && prt == "YES") ||
             (prtOptional && prt is "YES" or "NO")))
            level = WamHealthLevel.Healthy;
        else
            level = WamHealthLevel.AttentionRequired;

        var summary = level switch
        {
            WamHealthLevel.Healthy => T(
                "Healthy prerequisites — verify sign-in inside an actual Microsoft 365 app",
                "Основные компоненты исправны — проверьте вход в приложении Microsoft 365",
                "רכיבי ההתחברות נראים תקינים. בדוק התחברות באפליקציית Microsoft 365"),
            WamHealthLevel.RepairRecommended => T(
                "Repair recommended — AAD BrokerPlugin registration is missing",
                "Рекомендуется восстановление — отсутствует регистрация AAD BrokerPlugin",
                "מומלץ תיקון — רישום AAD BrokerPlugin חסר"),
            _ => T(
                "Attention required — see findings and next steps",
                "Требуется внимание — смотрите причины и действия",
                "נדרשת בדיקה — פירוט וסדר פעולות בהמשך")
        };

        if (level == WamHealthLevel.Healthy)
        {
            findings.Add(T(
                "Basic device/WAM signals are present; this check does not test Office, Teams or OneDrive sign-in.",
                "Основные признаки исправности есть, но вход в Office, Teams и OneDrive здесь НЕ проверяется.",
                "נמצאו סימנים תקינים. הבדיקה אינה בודקת בפועל כניסה ל-Office, Teams או OneDrive."));
            advice.Add(T(
                "Try signing in to the affected Microsoft 365 application. If it fails, Re-register WAM is a low-impact first repair; Reset Office sign-in is a last resort.",
                "Попробуйте войти в проблемное приложение Microsoft 365. При ошибке сначала используйте Re-register WAM; Reset Office sign-in — крайняя мера.",
                "נסה להתחבר ליישום Microsoft 365. אם יש תקלה, עדיף לנסות רישום WAM מחדש לפני איפוס Office."));
        }

        if (outlook == "PRESENT")
        {
            findings.Add(T(
                "New Outlook is registered for this Windows user. Its MSIX package and WebView2 are separate from classic Office activation; these checks do not establish successful sign-in.",
                "New Outlook зарегистрирован у этого пользователя Windows. Его пакет MSIX и WebView2 проверяются отдельно от активации классического Office; это не подтверждает успешный вход.",
                "New Outlook רשום למשתמש Windows זה. בדיקת MSIX ו-WebView2 נפרדת מהפעלת Office הקלאסי ואינה מוכיחה התחברות."));
            if (outlookStatus == "ATTENTION" || webView == "NOT_DETECTED")
                findings.Add(T(
                    "New Outlook package status or WebView2 detection requires review. A missing registry version is not proof that the runtime is unavailable.",
                    "Статус пакета New Outlook или обнаружение WebView2 требует проверки. Отсутствие версии в реестре не доказывает отсутствие среды выполнения.",
                    "יש לבדוק את מצב החבילה או זיהוי WebView2. גרסה חסרה ברישום אינה מוכיחה שהרכיב חסר."));
            advice.Add(T(
                "If Outlook on the web works but only New Outlook fails, use the New Outlook scenario in the sign-in guide: check package/runtime updates, app-specific Repair, and the mailbox access policy. Do not repeat Office or TPM resets solely for this symptom.",
                "Если Outlook Online работает, а ошибка только в New Outlook, выберите сценарий New Outlook в справочнике: проверьте обновления пакета и WebView2, Repair самого приложения и политику доступа к ящику. Не повторяйте сброс Office или TPM только из-за этого симптома.",
                "אם Outlook באינטרנט עובד ורק New Outlook נכשל, בחר בתרחיש New Outlook במדריך: בדוק עדכונים, Repair ליישום ומדיניות גישה לתיבה. אין לאפס שוב Office או TPM רק בשל תסמין זה."));
        }

        // Teams package state is independent of WAM/PRT and actual sign-in.
        // It must not change the WAM severity or authorize a shared reset.
        if (teams == "PRESENT")
        {
            findings.Add(T(
                "New Teams is registered for this Windows user. Package status does not verify actual sign-in.",
                "New Teams зарегистрирован для этого пользователя Windows. Статус пакета не подтверждает вход.",
                "New Teams רשום למשתמש Windows זה. מצב החבילה אינו מאמת כניסה."));
            if (teamsStatus != "OK" || webView != "PRESENT")
                advice.Add(T(
                    "For Teams-only problems, review its package, WebView2 and the same account in a browser before considering app-specific repair.",
                    "При проблеме только с Teams сначала проверьте пакет, WebView2 и этот же аккаунт в браузере.",
                    "בבעיה ב-Teams בלבד, בדוק את החבילה, WebView2 ואת אותו חשבון בדפדפן לפני תיקון היישום."));
        }

        var sb = new StringBuilder();
        sb.AppendLine(summary);
        sb.AppendLine();
        sb.AppendLine(T("WHAT WE FOUND", "РЕЗУЛЬТАТЫ", "תוצאות"));
        sb.AppendLine("  AAD BrokerPlugin: " + broker);
        sb.AppendLine("  BrokerPluginPackageStatus: " + brokerStatus);
        sb.AppendLine("  Windows join: " + join.DisplayName);
        sb.AppendLine("  WorkplaceJoined (current user): " + join.WorkplaceJoined);
        sb.AppendLine("  WAM default authority: " + join.WamAuthority);
        sb.AppendLine("  WAM token events (recent, current user): " + tokenEvents);
        sb.AppendLine("  AzureAdJoined: " + joined);
        sb.AppendLine("  DomainJoined: " + domain);
        sb.AppendLine("  DeviceAuthStatus: " + auth);
        sb.AppendLine("  Prior PRT rejection (unscoped): " +
            (ReadValue(raw, "PrtHistory") == "DEVICE_AUTH_REJECTION_UNSCOPED" ? "RECORDED" : "NOT_CONFIRMED"));
        sb.AppendLine("  AzureAdPrt: " + prt);
        sb.AppendLine("  WamDefaultSet: " + wam);
        sb.AppendLine("  TpmProtected: " + deviceKeys.TpmProtected);
        sb.AppendLine("  KeySignTest: " + deviceKeys.KeySignTest);
        sb.AppendLine("  AadRecoveryEnabled: " + deviceKeys.AadRecoveryEnabled);
        sb.AppendLine("  NgcSet: " + deviceKeys.NgcSet);
        sb.AppendLine("  NewOutlook: " + outlook);
        sb.AppendLine("  NewOutlookVersion: " + outlookVersion);
        sb.AppendLine("  NewOutlookPackageStatus: " + outlookStatus);
        sb.AppendLine("  WebView2Runtime: " + webView);
        sb.AppendLine("  WebView2Version: " + webViewVersion);
        sb.AppendLine("  NewTeams: " + teams);
        sb.AppendLine("  NewTeamsVersion: " + teamsVersion);
        sb.AppendLine("  NewTeamsPackageStatus: " + teamsStatus);
        sb.AppendLine();
        foreach (var item in findings) sb.AppendLine("• " + item);
        sb.AppendLine();
        sb.AppendLine(T("WHAT TO DO NEXT", "ЧТО ДЕЛАТЬ ДАЛЬШЕ", "מה לעשות עכשיו"));
        for (var i = 0; i < advice.Count; i++) sb.AppendLine((i + 1) + ". " + advice[i]);
        sb.AppendLine();
        sb.Append(T(
            "Read-only check. No sign-in data was changed or uploaded.",
            "Проверка без изменений. Данные авторизации не изменены и никуда не отправлены.",
            "בדיקה לקריאה בלבד. לא בוצעו שינויים ולא נשלח מידע."));

        // Eight categorized signals. TPM/BitLocker remain in the detailed
        // inspector. These two additional local device-key fields do not
        // contain any tenant, user, device or certificate IDs.
        var unknown = T("Unknown", "Неизвестно", "לא ידוע");
        var yes = T("Yes", "Да", "כן");
        var no = T("No", "Нет", "לא");
        var signals = new WamHealthSignal[]
        {
            new("BrokerPlugin", "AAD BrokerPlugin",
                brokerReady ? T("Present", "Есть", "קיים") :
                brokerPresent ? T("Present; status unverified", "Есть; статус требует проверки", "קיים; המצב דורש בדיקה") :
                brokerMissing ? T("Missing", "Отсутствует", "חסר") : unknown,
                brokerReady ? WamSignalState.Good : brokerMissing ? WamSignalState.Attention : WamSignalState.Unknown),
            new("AzureAdJoined", T("Entra join", "Entra ID", "צירוף Entra"),
                joined == "YES" ? yes : joined == "NO" ? no : unknown,
                joined == "YES" ? WamSignalState.Good : joined == "NO" ? WamSignalState.Neutral : WamSignalState.Unknown),
            new("DomainJoined", T("AD domain", "Домен AD", "דומיין AD"),
                domain == "YES" ? yes : domain == "NO" ? no : unknown,
                domain == "YES" ? WamSignalState.Good : domain == "NO" ? WamSignalState.Neutral : WamSignalState.Unknown),
            new("DeviceAuthStatus", T("Device auth", "Доверие устройства", "אימות מכשיר"),
                auth == "SUCCESS" ? T("Success", "Успешно", "תקין") :
                Begins(auth, "FAILED") ? T("Failed", "Ошибка", "נכשל") :
                deviceAuthOptional && !cloudFailure ? T("Not applicable", "Не применимо", "לא רלוונטי") : unknown,
                auth == "SUCCESS" ? WamSignalState.Good : Begins(auth, "FAILED") || hasCloudRejection ? WamSignalState.Attention :
                deviceAuthOptional ? WamSignalState.Neutral : WamSignalState.Unknown),
            new("AzureAdPrt", "Azure AD PRT",
                prt == "YES" ? yes : prt == "NO" && prtOptional
                    ? T("No; context-dependent", "Нет; зависит от контекста", "לא; תלוי בהקשר") : prt == "NO" ? no : unknown,
                prt == "YES" ? WamSignalState.Good : prt == "NO" ?
                    (prtOptional ? WamSignalState.Neutral : WamSignalState.Attention) : WamSignalState.Unknown),
            new("WamDefaultSet", T("WAM account", "Учётная запись WAM", "חשבון WAM"),
                wam == "YES" ? T("Set", "Настроена", "מוגדר") :
                wam == "NO" ? T("Not set", "Не настроена", "לא מוגדר") : unknown,
                wam == "YES" ? WamSignalState.Good : wam == "NO" ? WamSignalState.Attention : WamSignalState.Unknown),
            new("EntraDeviceKey", T("Entra device key", "Ключ устройства Entra", "מפתח מכשיר Entra"),
                deviceKeys.NeedsReview ? T("Needs review", "Требует проверки", "דורש בדיקה") :
                deviceKeys.KeySignTest == "PASSED" && deviceKeys.AadRecoveryEnabled == "NO" ?
                    T("Signing verified", "Подпись проверена", "חתימה אומתה") : unknown,
                deviceKeys.NeedsReview ? WamSignalState.Attention :
                deviceKeys.KeySignTest == "PASSED" && deviceKeys.AadRecoveryEnabled == "NO" ?
                    WamSignalState.Good : WamSignalState.Unknown),
            new("NgcSet", "Windows Hello",
                deviceKeys.NgcSet == "YES" ? T("Configured (not tested)", "Настроен (не проверен)", "מוגדר (לא נבדק)") :
                deviceKeys.NgcSet == "NO" ? T("Not configured", "Не настроен", "לא מוגדר") : unknown,
                deviceKeys.NgcSet == "YES" ? WamSignalState.Good :
                deviceKeys.NgcSet == "NO" ? WamSignalState.Neutral : WamSignalState.Unknown)
        };
        return new WamHealthResult(level, summary, sb.ToString())
        {
            Findings = findings.ToArray(),
            NextSteps = advice.ToArray(),
            Signals = signals,
            TokenEventState = tokenEvents,
            NewTeamsState = teams,
            NewTeamsStatus = teamsStatus,
            NewOutlookState = outlook,
            NewOutlookStatus = outlookStatus,
            WebView2State = webView
        };
    }

    // Completeness is coverage, not health. A missing broker or a known
    // device-auth failure is valid evidence; unknown/partial results are not.
    // Do not use this check to infer successful Microsoft 365 sign-in.
    internal static bool HasCompleteCoreEvidence(string report)
    {
        var join = WindowsJoinEvidence.FromReport(report, true);
        var broker = ReadValue(report, "BrokerPlugin");
        var status = ReadValue(report, "BrokerPluginPackageStatus");
        var prt = ReadValue(report, "AzureAdPrt");
        var wam = ReadValue(report, "WamDefaultSet");
        var auth = ReadValue(report, "DeviceAuthStatus");
        return join.Kind != WindowsJoinKind.Unknown &&
            (Begins(broker, "MISSING") || Begins(broker, "PRESENT") && status is "OK" or "ATTENTION") &&
            wam is "YES" or "NO" &&
            (prt is "YES" or "NO" || join.NoEntraDeviceJoin) &&
            (join.NoEntraDeviceJoin || auth == "SUCCESS" || Begins(auth, "FAILED"));
    }

    internal static bool SelfTest()
    {
        const string healthy = "BrokerPlugin: PRESENT (1.0)\nAzureAdJoined : YES\n" +
            "DomainJoined : YES\nDeviceAuthStatus : SUCCESS\nAzureAdPrt : YES\nWamDefaultSet : YES";
        const string missing = "BrokerPlugin: MISSING\nAzureAdJoined : YES\n" +
            "DeviceAuthStatus : SUCCESS\nAzureAdPrt : YES\nWamDefaultSet : YES";
        const string rejected = "BrokerPlugin: PRESENT\nAzureAdJoined : YES\n" +
            "DeviceAuthStatus : FAILED\nAzureAdPrt : NO\nWamDefaultSet : YES\nAADSTS50155";
        var known = Evaluate(healthy, true);
        var noJoin = Evaluate(healthy.Replace("AzureAdJoined : YES", "AzureAdJoined : NO"), true);
        var unknown = Evaluate("", true);
        var keyFailure = Evaluate(healthy + "\nKeySignTest: FAILED", true);
        var recovery = Evaluate(healthy + "\nAadRecoveryEnabled: YES", true);
        var noHello = Evaluate(healthy + "\nNgcSet: NO\nTpmProtected: NO", true);
        const string outlookEvidence = "\nNewOutlook: PRESENT\nNewOutlookVersion: 1.2026.101.100\n" +
            "NewOutlookPackageStatus: OK\nWebView2Runtime: PRESENT\nWebView2Version: 142.0.3595.1";
        var outlookLocal = Evaluate(healthy + outlookEvidence, true);
        var outlookOtherUser = Evaluate(healthy + outlookEvidence, false);
        const string teamsEvidence = "\nNewTeams: PRESENT\nNewTeamsVersion: 26001.1.2.3\nNewTeamsPackageStatus: ATTENTION";
        var teamsLocal = Evaluate(healthy + teamsEvidence, true);
        var teamsOtherUser = Evaluate(healthy + teamsEvidence, false);
        var teamsInvalid = Evaluate(healthy + "\nNewTeams: PRESENT\nNewTeamsVersion: invalid\nNewTeamsPackageStatus: OK", true);
        var teamsAbsent = Evaluate(healthy + "\nNewTeams: NOT_REGISTERED\nNewTeamsVersion: 1.2.3.4\nNewTeamsPackageStatus: OK", true);
        return WindowsJoinEvidence.SelfTest() && NewOutlookProbe.SelfTest() &&
            teamsLocal.Details.Contains("NewTeamsVersion: 26001.1.2.3", StringComparison.Ordinal) &&
            teamsLocal.Details.Contains("NewTeamsPackageStatus: ATTENTION", StringComparison.Ordinal) &&
            teamsLocal.Level == known.Level &&
            teamsOtherUser.Details.Contains("NewTeams: UNKNOWN", StringComparison.Ordinal) &&
            teamsOtherUser.Details.Contains("NewTeamsVersion: UNKNOWN", StringComparison.Ordinal) &&
            teamsInvalid.Details.Contains("NewTeams: UNKNOWN", StringComparison.Ordinal) &&
            teamsInvalid.Details.Contains("NewTeamsPackageStatus: UNKNOWN", StringComparison.Ordinal) &&
            teamsAbsent.Details.Contains("NewTeams: NOT_REGISTERED", StringComparison.Ordinal) &&
            teamsAbsent.Details.Contains("NewTeamsVersion: UNKNOWN", StringComparison.Ordinal) &&
            teamsAbsent.Details.Contains("NewTeamsPackageStatus: UNKNOWN", StringComparison.Ordinal) &&
            outlookLocal.Details.Contains("NewOutlookVersion: 1.2026.101.100", StringComparison.Ordinal) &&
            outlookLocal.Details.Contains("WebView2Version: 142.0.3595.1", StringComparison.Ordinal) &&
            outlookOtherUser.Details.Contains("NewOutlook: UNKNOWN", StringComparison.Ordinal) &&
            outlookOtherUser.Details.Contains("WebView2Runtime: UNKNOWN", StringComparison.Ordinal) &&
            Evaluate(healthy + "\nNewOutlook: arbitrary-data", true).Details.Contains("NewOutlook: UNKNOWN", StringComparison.Ordinal) &&
            known.Signals.Count == 8 &&
            known.Signals[0].State == WamSignalState.Good &&
            known.Signals[3].State == WamSignalState.Good &&
            noJoin.Signals[1].State == WamSignalState.Neutral &&
            unknown.Signals.All(x => x.State == WamSignalState.Unknown) &&
            keyFailure.Level == WamHealthLevel.AttentionRequired &&
            keyFailure.Signals[6].State == WamSignalState.Attention &&
            recovery.Signals[6].State == WamSignalState.Attention &&
            noHello.Signals[7].State == WamSignalState.Neutral &&
            noHello.Level == WamHealthLevel.Healthy &&
            Evaluate(healthy + "\nNgcSet: YES", false).Signals[7].State == WamSignalState.Unknown &&
            Evaluate(healthy + "\nNgcSet: YES\nNgcSet: NO", true).Signals[7].State == WamSignalState.Unknown &&
            Evaluate(healthy + "\nKeySignTest: FAILED\nKeySignTest: PASSED", true).Signals[6].State == WamSignalState.Unknown &&
            known.Level == WamHealthLevel.Healthy &&
            Evaluate(healthy + "\nWamTokenEventState: ACCOUNT_MISMATCH_OBSERVED", true).Level == WamHealthLevel.AttentionRequired &&
            Evaluate(healthy + "\nWamTokenEventState: TOKEN_TASK_EXCEPTION_OBSERVED", true).TokenEventState == "TOKEN_TASK_EXCEPTION_OBSERVED" &&
            Evaluate(healthy + "\nWamTokenEventState: ACCOUNT_MISMATCH_OBSERVED", false).TokenEventState == "UNVERIFIED" &&
            Evaluate(healthy, true).NextSteps.Count > 0 &&
            Evaluate(healthy, true).Findings.Count > 0 &&
            Evaluate(missing, true).Level == WamHealthLevel.RepairRecommended &&
            Evaluate(missing, true).NextSteps.Count > 0 &&
            Evaluate(rejected, true).Level == WamHealthLevel.AttentionRequired &&
            Evaluate(healthy, false).Level == WamHealthLevel.AttentionRequired &&
            Evaluate("", true).Level == WamHealthLevel.AttentionRequired &&
            !Evaluate(healthy, true).Details.Contains("Reset now", StringComparison.Ordinal);
    }
}
