namespace Microsoft365AuthRepair;

// Curated, offline Microsoft Learn-based troubleshooting paths.
// Source links document the described checks; they are not evidence that an
// individual machine has a particular problem. No account changes occur here.
internal sealed record SignInHelpArticle(
    string Key, string Title, string Symptom, string Check, string Cause,
    string SafeAction, string SourceName, string SourceUrl);

internal static class SignInKnowledgeBase
{
    private const string Wam = "https://learn.microsoft.com/en-us/troubleshoot/microsoft-365/admin/authentication/automatic-authentication-fails";
    private const string ErrorCodes = "https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes";
    private const string EntraDevices = "https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-device-dsregcmd";
    private const string EntraPrt = "https://learn.microsoft.com/en-us/entra/identity/devices/troubleshoot-primary-refresh-token";
    private const string ConditionalAccess = "https://learn.microsoft.com/en-us/entra/identity/conditional-access/troubleshoot-conditional-access";
    private const string EntraSignInLogs = "https://learn.microsoft.com/en-us/entra/identity/monitoring-health/howto-troubleshoot-sign-in-errors";
    private const string OfficeLicense = "https://learn.microsoft.com/en-us/deployoffice/licensing-activation/vnextdiag";
    private const string SharedComputer = "https://learn.microsoft.com/en-us/microsoft-365-apps/licensing-activation/troubleshoot-shared-computer-activation";
    private const string Connectivity = "https://learn.microsoft.com/en-us/microsoft-365/enterprise/assessing-network-connectivity";
    private const string TpmTroubleshooting = "https://learn.microsoft.com/en-us/troubleshoot/windows-client/windows-security/bitlocker-and-tpm-other-known-issues";

    private const string NewOutlook = "https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/get-started/deployment-new-outlook";
    private const string NewOutlookAccess = "https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/outlook-on-the-web/enable-disable-employee-access-new-outlook";

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static IReadOnlyList<SignInHelpArticle> All() =>
    [
        new("wam-1001",
            T("Microsoft known issue — error 1001", "Известная проблема Microsoft — ошибка 1001", "בעיה ידועה של Microsoft — שגיאה 1001"),
            T("Desktop Office sign-in reports [1001]. Microsoft article updated 2023-11-17.",
              "Вход в Office выдаёт [1001]. Статья Microsoft обновлена 17.11.2023.", "כניסה ל-Office נכשלת עם [1001]."),
            T("Review both AAD BrokerPlugin and CloudExperienceHost for the affected user; check Office updates and profile roaming.",
              "Проверьте BrokerPlugin и CloudExperienceHost у проблемного пользователя, обновления Office и перенос профилей.",
              "בדוק את שני רכיבי WAM אצל המשתמש, עדכוני Office ונדידת פרופיל."),
            T("Security software or profile management may interfere; the code does not prove the cause.",
              "Могут мешать защитное ПО или управление профилями; код не доказывает причину.",
              "תוכנת אבטחה או ניהול פרופיל עשויים להשפיע."),
            T("Restart and consider both registrations as temporary mitigation. Use IT-supported security/profile review; no automatic security disable or TPM clear.",
              "Перезагрузите ПК и рассмотрите регистрацию обоих компонентов как временную меру. Согласуйте проверку защиты и профиля с IT.",
              "אתחל ושקול רישום שני רכיבים כפתרון זמני; פנה ל-IT."),
            "Microsoft Support — error 1001", "https://support.microsoft.com/en-us/support/known-issues/error-something-went-wrong-1001-signing-in-to-microsoft-365-desktop-applications"),
        new("office-blank-dialog",
            T("Office blank startup dialog — November 2026", "Office — пустое окно при запуске (ноябрь 2026)", "Office — חלון ריק בהפעלה (נובמבר 2026)"),
            T("An empty blocking dialog appears when starting Office, with no text or buttons. Microsoft marked fixed 2026-11-23.",
              "При запуске Office появляется блокирующее пустое окно без текста и кнопок. Исправление от 23.11.2026.",
              "חלון ריק חוסם את Office בהפעלה. תוקן ב-2026-11-23."),
            T("Documented fixed Microsoft 365 Apps build: 16.0.20625.20142 (2611). Check installed build and approved channel.",
              "Исправленная сборка Microsoft 365 Apps: 16.0.20625.20142 (2611). Проверьте версию и разрешённый канал.",
              "גרסה מתוקנת 16.0.20625.20142 (2611); בדוק גרסה וערוץ מאושר."),
            T("Known Office startup issue, not evidence of corrupted identity caches.", "Известный сбой Office, не доказательство повреждения кешей входа.", "תקלה ידועה בהפעלה, לא הוכחה למטמון פגום."),
            T("Use the approved Office update route to an applicable fixed or later build. Do not downgrade, switch channels or reset WAM automatically.",
              "Обновите Office согласованным способом до подходящей исправленной или более новой сборки. Не меняйте канал, не понижайте версию и не сбрасывайте WAM автоматически.",
              "עדכן במסלול מאושר לגרסה מתאימה; אין לשנמך או לאפס WAM."),
            "Microsoft Support — 2026-11-23", "https://support.microsoft.com/en-us/support/known-issues/blank-dialog-appears-open-office-app"),
        new("windows-slmgr-nov2026",
            T("Windows SLMGR 0x80041008 — November 2026", "Windows SLMGR 0x80041008 — ноябрь 2026", "Windows SLMGR 0x80041008 — נובמבר 2026"),
            T("Some enterprise Windows licensing operations return invalid parameter after the November 2026 security update.",
              "Некоторые команды лицензирования Windows после ноябрьского обновления выдают неверный параметр.",
              "פעולות רישוי Windows מסוימות נכשלות אחרי עדכון נובמבר."),
            T("Confirm SLMGR/KMS operation and Windows version, not Office activation.", "Уточните операцию SLMGR/KMS и версию Windows, а не активацию Office.", "ודא פעולה של SLMGR/KMS וגרסת Windows."),
            T("Microsoft documented a limited Windows licensing issue; previously activated systems remain activated.", "Microsoft описала ограниченный сбой Windows; ранее активированные ПК сохраняют активацию.", "תקלה מוגבלת ברישוי Windows."),
            T("Review the applicable 2026-11-13 OOB or superseding fix with IT; no automatic key replacement or WAM reset.", "Проверьте с IT подходящее внеочередное обновление 13.11.2026 или заменяющее; без автозамены ключей и сброса WAM.", "בדוק עדכון 2026-11-13 עם IT; אין להחליף מפתחות אוטומטית."),
            "Microsoft Learn — Windows message center", "https://learn.microsoft.com/en-us/windows/release-health/windows-message-center"),
        new("onedrive-identities",
            T("OneDrive 0x8004DEC5 — cached identities", "OneDrive 0x8004DEC5 — кеш аккаунтов", "OneDrive 0x8004DEC5 — זהויות במטמון"),
            T("OneDrive for Business cannot sign in with 0x8004DEC5.", "OneDrive for Business не входит с кодом 0x8004DEC5.", "כניסה ל-OneDrive נכשלת עם 0x8004DEC5."),
            T("Check OneDrive Web and Advanced > OneDrive Repair; review current user and policy.", "Проверьте OneDrive Web и Advanced > OneDrive Repair, пользователя и политики.", "בדוק OneDrive Web וכלי OneDrive Repair."),
            T("Multiple cached Office identities may be involved.", "Возможны несколько кешированных учётных записей Office.", "ייתכן ריבוי זהויות Office במטמון."),
            T("Microsoft documents shared Office Identity registry cleanup and further cache cleanup. Back up and review with IT; these steps affect other apps. The separate OneDrive module does not perform them.", "Microsoft описывает очистку Identity в реестре Office и общих кешей. Сделайте резервную копию и согласуйте с IT: затрагиваются другие приложения. OneDrive Repair этого не выполняет.", "ניקוי זהות Office משותפת עלול להשפיע על יישומים אחרים; גבה ופנה ל-IT."),
            "Microsoft Learn — OneDrive sign-in", "https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/sign-into-onedrive-error-0x8004dec5"),
        new("onedrive-config",
            T("OneDrive 0x8004DE80 / 0x8004DE86", "OneDrive 0x8004DE80 / 0x8004DE86", "OneDrive 0x8004DE80 / 0x8004DE86"),
            T("OneDrive for Business sign-in fails.", "Не удаётся войти в OneDrive for Business.", "כניסה ל-OneDrive נכשלת."),
            T("Verify the intended account on the web and inspect the client configuration.", "Проверьте нужный аккаунт в браузере и конфигурацию клиента.", "בדוק חשבון ותצורת לקוח."),
            T("Account configuration or multiple-account identity problems.", "Конфигурация аккаунта или несколько учётных записей.", "בעיה בתצורה או ריבוי חשבונות."),
            T("Review OneDrive Repair and official unlink/relink or reinstall instructions. Confirm pending uploads are safe; shared Office cleanup requires separate review.", "Используйте OneDrive Repair и инструкцию по переподключению или переустановке. Проверьте незавершённые загрузки; общий сброс Office отдельно.", "בדוק OneDrive Repair והנחיות חיבור מחדש; ודא העלאות בטוחות."),
            "Microsoft Learn — OneDrive configuration", "https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/sign-into-onedrive-error-0x8004de80-or-0x8004de86"),
        new("onedrive-account",
            T("OneDrive 0x8004DE85 / 0x8004DE8A", "OneDrive 0x8004DE85 / 0x8004DE8A", "OneDrive 0x8004DE85 / 0x8004DE8A"),
            T("OneDrive sign-in fails with an account mismatch.", "Сбой входа OneDrive при несоответствии аккаунта.", "כניסה נכשלת עקב אי התאמת חשבון."),
            T("Verify the intended personal or work account in browser and OneDrive settings.", "Проверьте правильный личный или рабочий аккаунт в браузере и настройках OneDrive.", "בדוק חשבון אישי או ארגוני נכון."),
            T("Account may be missing or the account types may be mixed.", "Аккаунт может отсутствовать или типы аккаунтов перепутаны.", "ייתכן חשבון חסר או סוג חשבון שגוי."),
            T("Use the correct account and contact IT if corporate access fails. No automatic identity reset.", "Используйте правильный аккаунт и обратитесь в IT при отказе корпоративного доступа. Без автоматического сброса.", "השתמש בחשבון הנכון ופנה ל-IT; אין איפוס אוטומטי."),
            "Microsoft Learn — OneDrive account", "https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/sign-into-onedrive-error-0x8004de85-or-0x8004de8a"),
        new("wam-account-mismatch",
            T("WAM account mismatch — 0xCAA100D8", "WAM — несоответствие аккаунта 0xCAA100D8", "WAM — אי התאמת חשבון 0xCAA100D8"),
            T("Recent AAD event 1098 reports a login hint with no matching WebAccount. Desktop apps may hang at sign-in even with BrokerPlugin status OK.",
              "В событии 1098 AAD указан login hint без соответствующего WebAccount. Вход может зависать даже при BrokerPlugin OK.",
              "אירוע AAD 1098 מדווח על רמז כניסה ללא חשבון תואם; הכניסה עשויה להיתקע גם כשהחבילה תקינה."),
            T("Run dsregcmd /status as the affected non-elevated user; compare recent events. Workgroup, consumer default authority and no Entra PRT alone are normal in some configurations.",
              "Выполните dsregcmd /status под проблемным пользователем без повышения прав; сравните свежие события. Workgroup, consumers и отсутствие PRT сами по себе могут быть нормой.",
              "בדוק dsregcmd בהקשר המשתמש והשווה אירועים. קבוצת עבודה, consumers והיעדר PRT עשויים להיות תקינים."),
            T("The broker could not find the requested WebAccount at that moment; this does not establish which app requested it, whether the account is missing from Windows, or a universal cause.",
              "В момент запроса брокер не нашёл WebAccount. Это не доказывает, какое приложение его запросило, отсутствует ли аккаунт в Windows или какова точная причина.",
              "המתווך לא מצא חשבון ברגע הבקשה; אין בכך הוכחה ליישום או לסיבה המדויקת."),
            T("Open Manage Windows Accounts. Verify the intended account and try interactive app sign-in. Review work/school registration with IT; do not automatically disconnect or enroll the device, delete identities or clear TPM.",
              "Откройте Manage Windows Accounts. Проверьте нужный аккаунт и выполните интерактивный вход. Регистрацию устройства обсуждайте с IT; без автоматического отключения, присоединения, удаления аккаунтов и очистки TPM.",
              "פתח ניהול חשבונות Windows, בדוק חשבון והתחבר ביישום. אין לנתק או לרשום מכשיר או למחוק זהות אוטומטית."),
            "Microsoft Learn — dsregcmd user state", EntraDevices),
        new("wam-token-task",
            T("WAM token task exception — 0xCAA5011E", "WAM — исключение задачи токена 0xCAA5011E", "WAM — חריגת משימת אסימון 0xCAA5011E"),
            T("Token task failed with an exception.", "Задача токена завершилась исключением.", "משימת האסימון נכשלה."),
            T("Look for a primary error in the same user-scoped AAD event 1098.", "Найдите основной код в том же событии 1098 текущего пользователя.", "בדוק קוד ראשי באותו אירוע 1098."),
            T("Wrapper code; the cause is not established.", "Сопутствующий код, причина не установлена.", "קוד נלווה; הסיבה לא נקבעה."),
            T("If 0xCAA100D8 is also present, follow the account mismatch guidance. Otherwise review the primary error and actual sign-in.", "При наличии 0xCAA100D8 используйте диагностику несоответствия аккаунта. Иначе проверьте основной код и фактический вход.", "אם קיים 0xCAA100D8, בדוק אי התאמת חשבון; אחרת בדוק את השגיאה הראשית."),
            "Microsoft Learn — WAM troubleshooting", Wam),
        new("work-wam",
            T("Work account — WAM / BrokerPlugin", "Рабочая учётная запись — WAM / BrokerPlugin", "חשבון עבודה — WAM / BrokerPlugin"),
            T("Word, Outlook or Teams repeatedly asks to sign in or reports [1001].",
              "Word, Outlook или Teams постоянно запрашивает вход либо показывает [1001].",
              "יישומי Office מבקשים כניסה שוב ושוב או מציגים [1001]."),
            T("Check Microsoft.AAD.BrokerPlugin for the affected Windows user, not an elevated different administrator.",
              "Проверьте Microsoft.AAD.BrokerPlugin у проблемного пользователя Windows, а не другого администратора.",
              "בדוק Microsoft.AAD.BrokerPlugin בחשבון המשתמש הרלוונטי."),
            T("Package registration may be missing; security software or unsupported roaming of identity data can also interfere.",
              "Возможна потеря регистрации пакета, вмешательство защитного ПО или перенос данных авторизации между профилями.",
              "ייתכן שרישום החבילה חסר, או שתוכנת אבטחה/נדידת פרופיל מפריעה."),
            T("If registration is missing, choose Re-register WAM for that user. If present, review the application and security software first. Do not clear TPM or device registration.",
              "Если регистрация отсутствует, выполните Re-register WAM для этого пользователя. Иначе сначала проверьте приложение и защитное ПО. Не очищайте TPM.",
              "אם הרישום חסר, נסה לרשום מחדש WAM. אין לנקות TPM או לנתק את המכשיר."),
            "Microsoft Learn — Microsoft 365 authentication",
            Wam),
        new("personal-wam",
            T("Personal Microsoft account — CloudExperienceHost", "Личная Microsoft Account — CloudExperienceHost", "חשבון Microsoft אישי — CloudExperienceHost"),
            T("Personal Outlook.com/Hotmail account fails to sign in inside Windows applications.",
              "Личная учётная запись Outlook.com/Hotmail не входит в приложения Windows.",
              "חשבון Outlook.com אישי לא מצליח להתחבר ביישומי Windows."),
            T("Check Microsoft.Windows.CloudExperienceHost registration in the affected user's session.",
              "Проверьте регистрацию Microsoft.Windows.CloudExperienceHost в сеансе проблемного пользователя.",
              "בדוק רישום Microsoft.Windows.CloudExperienceHost אצל המשתמש."),
            T("The Live ID package can be missing or corrupt. This is not the same package as an Entra work account.",
              "Может отсутствовать компонент Live ID. Он отличается от BrokerPlugin рабочей учётной записи.",
              "ייתכן שרכיב Live ID חסר. הוא נפרד מ-BrokerPlugin לחשבונות ארגוניים."),
            T("Follow Microsoft's CloudExperienceHost registration instructions if the component is missing. Do not reset work-account WAM as a substitute.",
              "Если компонент отсутствует, используйте инструкцию Microsoft по его регистрации. Не подменяйте это сбросом WAM рабочей учётной записи.",
              "פעל לפי הנחיות Microsoft לרישום CloudExperienceHost; אל תאפס WAM ארגוני במקום."),
            "Microsoft Learn — Live ID / WAM components",
            Wam),
        new("device-trust",
            T("Entra device trust / AADSTS50155", "Доверие к устройству Entra / AADSTS50155", "אמון מכשיר Entra / AADSTS50155"),
            T("DeviceAuthStatus shows a failure or Entra refuses device authentication.",
              "DeviceAuthStatus показывает ошибку или Entra отклоняет аутентификацию устройства.",
              "DeviceAuthStatus מציג שגיאה או ש-Entra דוחה את המכשיר."),
            T("Check dsregcmd /status, whether the test was able to reach Entra, and the corresponding device record in the tenant.",
              "Проверьте dsregcmd /status, доступность проверки Entra и запись устройства в tenant.",
              "בדוק dsregcmd /status, תקשורת ל-Entra ורישום המכשיר בדייר."),
            T("The device may be disabled/deleted, incorrectly registered, or temporarily unable to verify its status.",
              "Устройство может быть отключено, удалено, некорректно зарегистрировано или временно не проходить сетевую проверку.",
              "ייתכן שהמכשיר חסום, נמחק, לא רשום נכון או שאין תקשורת."),
            T("Ask IT to verify device join type and registration before attempting supported device recovery. Neither WAM reset nor Office cache deletion repairs device trust.",
              "Попросите IT проверить тип подключения и регистрацию устройства перед восстановлением. Сброс WAM/Office не исправляет доверие устройства.",
              "פנה לתמיכה לבדיקת סוג צירוף ורישום לפני שחזור מכשיר."),
            "Microsoft Learn — device authentication",
            EntraDevices),
        new("prt",
            T("Primary Refresh Token (PRT)", "Основной токен обновления (PRT)", "אסימון רענון ראשי (PRT)"),
            T("AzureAdPrt shows NO for a user who expects Entra single sign-on.",
              "AzureAdPrt показывает NO, хотя пользователю необходим SSO через Entra.",
              "AzureAdPrt מציג NO למרות שנדרש SSO ארגוני."),
            T("Run dsregcmd /status as the affected, non-elevated user; verify expected join type and PRT acquisition diagnostics.",
              "Запустите dsregcmd /status от проблемного пользователя без повышения прав; проверьте тип подключения и диагностику PRT.",
              "הפעל dsregcmd /status כמשתמש הרלוונטי, ובדוק צירוף ונתוני PRT."),
            T("Windows sign-in, cloud/device trust, network or policy may prevent PRT acquisition. PRT can be absent by design on some configurations.",
              "Получению PRT могут мешать вход в Windows, сеть, доверие устройства или политики; иногда PRT не требуется по конфигурации.",
              "כניסה ל-Windows, רשת, אמון מכשיר או מדיניות עשויים להשפיע על PRT."),
            T("Verify connectivity and sign in again; ask IT to review PRT diagnostics if still missing. Do not automatically unregister the device.",
              "Проверьте сеть, повторите вход в Windows и при необходимости передайте диагностику PRT в IT. Не отключайте регистрацию автоматически.",
              "בדוק חיבור, התחבר מחדש ופנה לתמיכה אם PRT עדיין חסר."),
            "Microsoft Learn — PRT troubleshooting",
            EntraPrt),
        new("conditional-access",
            T("Conditional Access / compliance", "Conditional Access / соответствие", "גישה מותנית / תאימות"),
            T("AADSTS53000, 53001 or 53003 prevents issuance of an access token.",
              "AADSTS53000, 53001 или 53003 блокирует выдачу токена.",
              "AADSTS53000, 53001 או 53003 חוסמים כניסה."),
            T("Ask IT to inspect the matching Entra sign-in event's Conditional Access result and device compliance/join requirements.",
              "Попросите IT проверить соответствующую запись Sign-in Logs, применённые политики и требования к устройству.",
              "בדוק ביומני Entra מדיניות גישה ותאימות מכשיר."),
            T("The tenant's access policy, device compliance or join requirement is not satisfied.",
              "Не выполнены требования Conditional Access, соответствия или регистрации устройства.",
              "תנאי גישה, תאימות או רישום מכשיר אינם מתקיימים."),
            T("Follow approved enrollment/compliance steps or ask the administrator to review policy. Never disable Conditional Access or MFA from this tool.",
              "Исправьте соответствие/регистрацию разрешённым способом либо обратитесь к администратору. Программа не отключает Conditional Access и MFA.",
              "פעל לפי מדיניות הארגון. אין לעקוף גישה מותנית או MFA."),
            "Microsoft Learn — Conditional Access sign-in",
            ConditionalAccess),
        new("mfa",
            T("MFA registration or verification", "Проверка MFA / регистрация", "רישום או אימות MFA"),
            T("AADSTS50076, 50079 or 500121 during sign-in.",
              "AADSTS50076, 50079 или 500121 при входе.",
              "AADSTS50076, 50079 או 500121 בזמן כניסה."),
            T("Verify the interactive MFA prompt and registration state; if needed use the specific Entra sign-in error detail.",
              "Проверьте запрос MFA и состояние регистрации, при необходимости — запись ошибки в Entra.",
              "בדוק בקשת MFA ורישום, ובהמשך יומני Entra."),
            T("Additional verification or registration is required; a failed/pending MFA prompt is not evidence of a broken WAM package.",
              "Требуется дополнительная проверка или регистрация; ошибка MFA не доказывает неисправность WAM.",
              "נדרש MFA; אין בכך הוכחה לכשל ב-WAM."),
            T("Complete the approved MFA flow. If enrollment is blocked, contact IT. Clearing Office caches does not remove MFA requirements.",
              "Завершите MFA разрешённым способом. При невозможности регистрации обратитесь в IT. Очистка кеша Office не отменит MFA.",
              "השלם MFA לפי הארגון; ניקוי Office אינו מבטל MFA."),
            "Microsoft Learn — sign-in error troubleshooting",
            EntraSignInLogs),
        new("account",
            T("Account, password or tenant", "Учётная запись, пароль или tenant", "חשבון, סיסמה או דייר"),
            T("AADSTS50126, 50055, 50057 or 50034 occurs during login.",
              "AADSTS50126, 50055, 50057 или 50034 при входе.",
              "AADSTS50126, 50055, 50057 או 50034 בזמן כניסה."),
            T("Check exact error code in Entra Sign-in Logs and validate user UPN, account status and password expiry with authorized IT staff.",
              "Проверьте точный код в Sign-in Logs, UPN, состояние учётной записи и срок действия пароля.",
              "בדוק קוד מדויק, UPN, סטטוס חשבון ותוקף סיסמה."),
            T("Incorrect credentials, expired password, disabled account or missing user in the target tenant have different remedies.",
              "Неверный пароль, истёкший срок, отключённая запись или отсутствие пользователя в tenant — разные причины.",
              "סיסמה שגויה, פג תוקף, חסימת חשבון או חשבון חסר דורשים טיפול שונה."),
            T("Correct the UPN and sign-in flow or ask IT to recover the account. Resetting WAM cannot create a missing tenant account.",
              "Исправьте UPN/ввод либо попросите IT восстановить учётную запись. Сброс WAM не создаст пользователя в tenant.",
              "תקן פרטי כניסה או פנה לתמיכה. איפוס WAM לא ייצור חשבון."),
            "Microsoft Learn — Entra error-code reference",
            ErrorCodes),
        new("expired-grant",
            T("Expired Microsoft 365 sign-in grant", "Истёкший токен входа Microsoft 365",
              "פג תוקף הרשאת הכניסה של Microsoft 365"),
            T("AADSTS70008, AADSTS700082 or AADSTS700084 appears while the application attempts to renew authentication.",
              "При обновлении авторизации появляется AADSTS70008, AADSTS700082 или AADSTS700084.",
              "בעת רענון הכניסה מופיע AADSTS70008, AADSTS700082 או AADSTS700084."),
            T("Start an interactive sign-in from the affected application. If it repeats, review the corresponding Entra event and token/session policies without sharing personal identifiers publicly.",
              "Запустите интерактивный вход из проблемного приложения. При повторении проверьте событие Entra и политики токенов/сессий, не публикуя идентификаторы.",
              "התחבר מחדש ביישום. אם התקלה חוזרת, בדוק אירוע Entra ומדיניות אסימונים ללא פרסום מזהים."),
            T("Refresh tokens or authorization grants expire or are revoked during normal operation; this does not mean TPM, BitLocker, WAM or the Microsoft 365 license is broken.",
              "Токены и коды авторизации истекают или отзываются в обычном режиме; это не означает поломку TPM, BitLocker, WAM или лицензии Microsoft 365.",
              "אסימונים וקודי הרשאה פוקעים או מתבטלים; זו אינה הוכחה לתקלה ב-TPM, ב-BitLocker או ברישוי."),
            T("Sign in interactively and complete any approved MFA prompt. Avoid a full Office reset and TPM clear for an expired grant alone. If reauthentication fails, review Entra logs. If Outlook on the web works but regular Re-register and Reset failed, this app offers an optional, separately confirmed Deep WAM Repair followed by a fresh sign-in. This is a project-specific fallback, not a universal Microsoft fix.",
              "Повторно войдите вручную и завершите MFA. Не очищайте TPM и не делайте полный сброс Office из-за одного истёкшего токена. При повторении проверьте журналы Entra. Если Outlook Online работает, а обычные Re-register и Reset не помогли, в программе предусмотрен отдельный Deep WAM Repair с подтверждением и последующим входом. Это дополнительный вариант, не универсальное исправление ошибки.",
              "התחבר מחדש והשלים MFA. אל תנקה TPM או תאפס Office בשל אסימון שפג תוקפו. בדוק יומני Entra אם התקלה נמשכת. אם Outlook בדפדפן עובד ורישום ואיפוס רגילים נכשלו, ניתן לשקול תיקון WAM מעמיק באישור נפרד וכניסה מחדש."),
            "Microsoft Learn — Entra authentication error codes",
            ErrorCodes),
        new("outlook-caa20003",
            T("New and Classic Outlook: documented TokenBroker recovery",
              "New и Classic Outlook: зафиксированное восстановление TokenBroker",
              "New ו-Classic Outlook: מקרה מתועד של תיקון TokenBroker"),
            T("Reported on 2026-12-01: Outlook Online worked; New Outlook and Classic Outlook failed. Error -895352829 (0xCAA20003, unsigned 3399614467), with AADSTS70008 / invalid_grant.",
              "Зафиксировано 01.12.2026: Outlook Online работал, New Outlook и Classic Outlook не выполняли вход. Ошибка -895352829 (0xCAA20003, беззнаковый код 3399614467), AADSTS70008 / invalid_grant.",
              "תועד ב-01.12.2026: Outlook בדפדפן עבד, אך New Outlook ו-Classic Outlook נכשלו. שגיאה -895352829 (0xCAA20003, 3399614467), עם AADSTS70008 / invalid_grant."),
            T("Check the accompanying Entra error and try interactive sign-in. Review local repair logs; for an elevated launch use Task status & user logs. In the reported case Re-register WAM and Reset Office sign-in did not help.",
              "Проверьте сопутствующий код Entra и повторный интерактивный вход. Проверьте локальные журналы; при запуске от администратора — Task status & user logs. В этом случае Re-register WAM и Reset Office sign-in не помогли.",
              "בדוק את קוד Entra הנלווה ונסה להתחבר מחדש. בדוק יומנים מקומיים; בהפעלת מנהל השתמש ב-Task status & user logs. במקרה זה רישום WAM ואיפוס Office לא עזרו."),
            T("AADSTS70008 indicates an expired grant; the outer HRESULT alone is not a unique diagnosis. Cleanup-first WAM recovery resolved the reported failure; Deep WAM Repair implements that sequence.",
              "AADSTS70008 означает истечение токена; внешний HRESULT сам по себе не определяет причину. В зафиксированном случае восстановление WAM с предварительной очисткой устранило ошибку; этот порядок реализован в Deep WAM Repair.",
              "AADSTS70008 מציין הרשאה שפג תוקפה; HRESULT לבדו אינו אבחון חד-משמעי. תיקון WAM עם ניקוי מקדים פתר את התקלה במקרה המתועד; Deep WAM Repair מיישם סדר פעולות זה."),
            T("For matching symptoms consider Deep WAM Repair, an adaptation of the reported successful method. Close Office, New and Classic Outlook, and Teams; explicitly approve repair of the affected profile. Sign in again and verify actual mail access. Do not clear TPM, disable BitLocker or disconnect Entra. The new EXE must still be validated on an affected workstation.",
              "При совпадении симптомов рассмотрите Deep WAM Repair — адаптацию рабочего метода. Закройте Office, New и Classic Outlook, Teams; подтвердите восстановление проблемного профиля. Повторите вход и проверьте почту. Не очищайте TPM, не отключайте BitLocker и Entra. Новый EXE ещё нужно проверить на проблемном компьютере.",
              "אם התסמינים תואמים, שקול Deep WAM Repair, המבוסס על השיטה שדווח כי הצליחה. סגור Office, New ו-Classic Outlook ו-Teams; אשר תיקון לפרופיל המתאים. התחבר מחדש ובדוק דואר. אין לנקות TPM, לכבות BitLocker או לנתק Entra. עדיין נדרשת בדיקה של ה-EXE במחשב מושפע."),
            "Microsoft Learn — Entra authentication error codes",
            ErrorCodes),
        new("session",
            T("Incomplete or expired session", "Незавершённый вход или истёкшая сессия", "הפעלה לא הושלמה או שפג תוקפה"),
            T("AADSTS50058 or 70046 while silently signing in.",
              "AADSTS50058 или 70046 при фоновом входе.",
              "AADSTS50058 או 70046 במהלך כניסה שקטה."),
            T("Check whether the app can start interactive sign-in and whether tenant policies require reauthentication.",
              "Проверьте интерактивный вход и политики повторной аутентификации.",
              "בדוק כניסה אינטראקטיבית ודרישות אימות מחדש."),
            T("A silent session is missing or expired; this can be normal and does not by itself require repair.",
              "Фоновая сессия отсутствует или истекла; это не всегда неисправность.",
              "הפעלה שקטה חסרה או פג תוקפה, ולא בהכרח תקלה."),
            T("Sign in interactively and complete any prompt. Check tenant logs if it repeats; avoid blind cache deletion.",
              "Выполните обычный вход и подтвердите запрос. При повторении проверьте логи Entra; не удаляйте кеш наугад.",
              "בצע כניסה ואימות רגילים ובדוק יומנים אם התקלה נמשכת."),
            "Microsoft Learn — Entra sign-in errors",
            EntraSignInLogs),
        new("office-license",
            T("Microsoft 365 Apps activation", "Активация Microsoft 365 Apps", "הפעלת Microsoft 365 Apps"),
            T("Office opens but shows Unlicensed Product, cannot activate or repeatedly requests a license.",
              "Office запускается, но показывает Unlicensed Product, не активируется или постоянно просит лицензию.",
              "Office נפתח אך מבקש רישוי או מציג Unlicensed Product."),
            T("Check installed Office edition and presence of vnextdiag.ps1. For current Microsoft 365 Apps, run vnextdiag.ps1 -action list in the affected user's context to view the license state.",
              "Проверьте редакцию Office и наличие vnextdiag.ps1. Для современных Microsoft 365 Apps используйте vnextdiag.ps1 -action list от проблемного пользователя.",
              "בדוק מהדורת Office ואת vnextdiag.ps1. עבור Microsoft 365 Apps בדוק -action list בחשבון המשתמש."),
            T("Subscription, assignment, account or cached activation state may be the cause. A local registry hint cannot prove that a valid license is assigned.",
              "Причина может быть в подписке, назначении лицензии, учётной записи или состоянии активации. Реестр не доказывает наличие действующей лицензии.",
              "ייתכן שיש בעיית מנוי, שיוך רישוי או מצב הפעלה."),
            T("Review the license read-only with vnextdiag.ps1. Ask IT to verify subscription assignment before considering a documented, separately confirmed activation reset. Do not run ospp.vbs for modern subscription licensing.",
              "Проверьте лицензию через vnextdiag.ps1. Пусть IT проверит назначение лицензии перед отдельно подтверждённым сбросом активации. Не используйте ospp.vbs для современной подписки.",
              "בדוק רישוי עם vnextdiag.ps1 ואשר שיוך רישיון לפני כל איפוס."),
            "Microsoft Learn — vnextdiag license diagnostics",
            OfficeLicense),
        new("shared-activation",
            T("RDS / shared computer activation", "RDS / Shared Computer Activation", "RDS / הפעלה במחשב משותף"),
            T("Office licensing fails on RDS, shared Windows workstations or VDI.",
              "Не удаётся активировать Office на RDS, общих рабочих станциях или VDI.",
              "רישוי Office נכשל ב-RDS, עמדות משותפות או VDI."),
            T("Check HKLM Office ClickToRun Configuration SharedComputerLicensing and the user licensing-token location; verify the subscription supports SCA.",
              "Проверьте HKLM Office ClickToRun SharedComputerLicensing, размещение токенов лицензии и поддержку SCA подпиской.",
              "בדוק SharedComputerLicensing, מקום אסימוני רישוי ותמיכה ב-SCA."),
            T("SCA may be disabled or the subscription/token roaming and network environment may not meet its requirements.",
              "SCA может быть не включён, тариф не поддерживать режим, либо есть проблема с токеном/перемещением профиля.",
              "ייתכן שהגדרת SCA, סוג המנוי או אסימוני רישוי אינם מתאימים."),
            T("Use supported Office deployment/GPO configuration and license assignment with IT. Enabling SCA may require a restart and licensing state remediation; never silently change it.",
              "Настройте SCA через поддерживаемые Office Deployment/GPO средства и проверьте лицензии. Изменения могут потребовать перезагрузку; программа не меняет SCA автоматически.",
              "הגדר SCA לפי הנחיות Microsoft עם התמיכה; אין לבצע שינוי אוטומטי."),
            "Microsoft Learn — troubleshoot Shared Computer Activation",
            SharedComputer),
        new("network",
            T("Microsoft 365 connectivity / proxy", "Подключение Microsoft 365 / прокси", "תקשורת Microsoft 365 / שרת Proxy"),
            T("Sign-in succeeds on one network but fails on another, or TLS/DNS/proxy errors appear.",
              "На одной сети вход работает, а на другой — нет; возникают ошибки TLS/DNS/прокси.",
              "התחברות מצליחה ברשת אחת ונכשלת באחרת, או שיש שגיאות TLS/DNS/Proxy."),
            T("Use Microsoft's network connectivity assessment. Verify required Microsoft 365 endpoints and TLS/proxy policy with your network administrator.",
              "Используйте проверку сетевого подключения Microsoft и проверьте доступ к необходимым конечным точкам Microsoft 365.",
              "בדוק קישוריות של Microsoft ודרישות TLS/Proxy עם מנהל הרשת."),
            T("Proxy authentication, firewall blocks, TLS inspection or DNS issues can prevent service access.",
              "Прокси-аутентификация, блокировка межсетевым экраном, перехват TLS или DNS могут мешать подключению.",
              "Proxy, חומת אש, בדיקת TLS או DNS עלולים לחסום חיבור."),
            T("Follow the Microsoft connectivity test results and network policy. Do not disable the firewall, certificate validation or antivirus automatically.",
              "Используйте результаты Microsoft Connectivity Test. Не отключайте автоматически брандмауэр, проверку сертификатов или антивирус.",
              "פעל לפי בדיקת הקישוריות. אין לבטל הגנת רשת או בדיקת תעודות אוטומטית."),
            "Microsoft Learn — network assessment",
            Connectivity),
        new("tpm-lockout",
            T("TPM unavailable / temporary lockout", "TPM не готов / временная блокировка", "TPM לא מוכן / חסימה זמנית"),
            T("0x80090030 or 0x80090031 appears; TPM reports not ready or locked out.",
              "Ошибка 0x80090030 или 0x80090031; TPM не готов или заблокирован.",
              "שגיאת 0x80090030 או 0x80090031, או TPM נעול."),
            T("Read Get-Tpm TpmPresent/TpmReady/LockedOut and check tpm.msc. KeySignTest requires elevation and may be unavailable.",
              "Проверьте Get-Tpm: TpmPresent/TpmReady/LockedOut и tpm.msc. Для KeySignTest нужны права администратора.",
              "בדוק Get-Tpm ו-tpm.msc. בדיקת KeySignTest דורשת הרשאת מנהל."),
            T("TPM lockout can be a temporary anti-hammering state. A not-ready device can have hardware, firmware or provisioning causes; neither proves corruption of Office caches.",
              "Блокировка TPM может быть временной защитой от перебора. Неготовность может быть связана с прошивкой или инициализацией, но не доказывает проблему кеша Office.",
              "חסימת TPM עשויה להיות זמנית; אין הוכחה לבעיה במטמון Office."),
            T("Stop repeated key attempts; allow the cooldown and consult IT/vendor for supported recovery. Verify BitLocker recovery availability. Do not auto-clear TPM or reset PIN.",
              "Прекратите повторные попытки, дождитесь снятия блокировки и обратитесь к IT или производителю. Проверьте доступность BitLocker recovery. Не сбрасывайте TPM и PIN автоматически.",
              "יש להמתין לסיום החסימה ולפנות לתמיכה. אין לאפס TPM או PIN אוטומטית."),
            "Microsoft Learn — BitLocker and TPM known issues",
            TpmTroubleshooting),
        new("device-key",
            T("Windows Hello / device key issue", "Windows Hello / ключи устройства", "Windows Hello / מפתחות מכשיר"),
            T("Sign-in reports 0x80090011, 0x80090016 or 0x80090034; KeySignTest fails or AadRecoveryEnabled is YES.",
              "При входе появляется 0x80090011/16/34 либо KeySignTest=FAILED или AadRecoveryEnabled=YES.",
              "שגיאת מפתח או כשל בבדיקת מפתח המכשיר."),
            T("Inspect Windows Hello / device key health, recovery flags and KeySignTest with appropriate rights; preserve BitLocker recovery information.",
              "Проверьте Windows Hello, состояние ключей устройства, KeySignTest и ключи восстановления BitLocker.",
              "בדוק Windows Hello, מצב מפתחות ושמור מידע שחזור BitLocker."),
            T("A missing keyset is possible; this code does not prove that the physical TPM is broken.",
              "Может отсутствовать криптографический набор ключей; это не доказывает неисправность TPM.",
              "ייתכן שחסרים מפתחות, אך אין הוכחה לתקלה ב-TPM."),
            T("Escalate to IT for device-specific recovery. Do NOT clear the TPM, remove containers, or disconnect Entra registration automatically.",
              "Обратитесь в IT для восстановления устройства. Не очищайте TPM, контейнеры ключей и регистрацию Entra автоматически.",
              "פנה לתמיכה. אין לנקות TPM או לנתק רישום Entra אוטומטית."),
            "Microsoft Learn — dsregcmd device key diagnostics",
            EntraDevices),
        new("access-denied",
            T("Microsoft sign-in access denied (4o6fs / 0x80070005)",
              "Отказ в доступе при входе Microsoft (4o6fs / 0x80070005)",
              "הגישה נדחתה בכניסה (4o6fs / 0x80070005)"),
            T("Microsoft sign-in shows tag 4o6fs, decimal code 2147942405 or 0x80070005.",
              "В окне входа Microsoft появляется метка 4o6fs, код 2147942405 или 0x80070005.",
              "חלון הכניסה מציג תג 4o6fs או קוד 2147942405."),
            T("If the same account works in the browser but not the desktop Office application, examine the affected Windows profile, WAM/BrokerPlugin and device state first. Run Check & Diagnose as that Windows user and inspect WAM, PRT and device join. For New Outlook, select the dedicated New Outlook scenario instead of repeating an Office reset. For a work account, correlate the error timestamp and correlation ID in Entra sign-in logs.",
              "Если вход через браузер работает, а в настольном Office нет, сначала исследуйте профиль Windows, WAM/BrokerPlugin, PRT и регистрацию устройства в сеансе этого пользователя. Для New Outlook выберите отдельный сценарий вместо повторного сброса Office. Для рабочей учётной записи сопоставьте время и Correlation ID с Entra Sign-in Logs.",
              "אם הכניסה בדפדפן עובדת אך Office במחשב נכשל, בדוק תחילה את פרופיל Windows, WAM, PRT ו-Entra. עבור New Outlook בחר את התרחיש הייעודי במקום איפוס נוסף של Office. בחשבון עבודה בדוק זמן ומזהה אירוע ביומני Entra."),
            T("E_ACCESSDENIED identifies an access refusal, but not the denied object, profile permission, WAM broker, device registration, or tenant policy. None is proven by this code alone.",
              "E_ACCESSDENIED указывает на отказ в доступе, но не определяет конкретный ресурс, профиль, WAM, регистрацию устройства или политику. Это нужно проверить отдельно.",
              "E_ACCESSDENIED אינו מזהה את המשאב שנחסם או את הסיבה לכך."),
            T("Inspect read-only WAM/PRT evidence and the sign-in log first. Do not clear TPM, change access policies, remove device registration or delete Office identity caches based only on this code.",
              "Сначала проверьте WAM/PRT и журналы входа. Не очищайте TPM, не меняйте политики, не отключайте регистрацию и не удаляйте кеши Office только из-за этой ошибки.",
              "בדוק תחילה WAM/PRT ויומני כניסה. אין לנקות TPM או למחוק מטמוני Office רק בשל הקוד."),
            "Microsoft Learn — Microsoft 365 desktop sign-in troubleshooting",
            Wam),
        new("new-outlook",
            T("New Outlook — sign-in still fails after WAM repair",
              "New Outlook — вход не работает после восстановления WAM",
              "New Outlook — הכניסה נכשלת אחרי תיקון WAM"),
            T("Outlook (new) fails to add an account or sign in, even after WAM re-registration or an Office identity reset.",
              "Outlook (new) не добавляет учётную запись или не выполняет вход даже после Re-register WAM или сброса Office.",
              "Outlook (new) אינו מתחבר לחשבון גם לאחר רישום WAM מחדש או איפוס Office."),
            T("Test the same mailbox in Outlook on the web (work: outlook.office.com; personal: outlook.live.com). In the affected Windows session, run Get-AppxPackage -Name Microsoft.OutlookForWindows and check the installed Edge WebView2 Runtime version. If only New Outlook fails, investigate its own app state.",
              "Проверьте тот же ящик через веб-версию (рабочий: outlook.office.com; личный: outlook.live.com). В сеансе пользователя выполните Get-AppxPackage -Name Microsoft.OutlookForWindows и проверьте версию Edge WebView2 Runtime. Если ошибка только в New Outlook, исследуйте состояние самого приложения.",
              "בדוק את אותה תיבת הדואר בדפדפן (עבודה: outlook.office.com; אישי: outlook.live.com). הפעל Get-AppxPackage -Name Microsoft.OutlookForWindows אצל המשתמש ובדוק את גרסת Edge WebView2 Runtime."),
            T("New Outlook is a separate MSIX app with a WebView2 dependency. Healthy WAM does not prove that the app, mailbox access, network or authentication policy is working.",
              "New Outlook — отдельное приложение MSIX с зависимостью от WebView2. Исправный WAM не доказывает, что приложение, доступ к ящику, сеть и политики входа исправны.",
              "New Outlook הוא יישום MSIX נפרד התלוי ב-WebView2. WAM תקין אינו מוכיח שהיישום או הגישה לתיבה תקינים."),
            T("Update New Outlook and WebView2. Close Outlook. Open Outlook tools > Repair settings, or use Windows Settings > Apps > Installed apps > Outlook (new) > Advanced options > Repair. If still failing, consider the app-specific Reset only after confirming that local app data can be lost and the user can sign in again. Do not repeat the global Office reset or clear TPM.",
              "Обновите New Outlook и WebView2. Закройте Outlook. Откройте Outlook tools > Repair settings или Settings > Apps > Installed apps > Outlook (new) > Advanced options > Repair. Если не помогло, используйте отдельный Reset приложения только с согласия на потерю локальных данных и повторный вход. Не повторяйте глобальный сброс Office и не очищайте TPM.",
              "עדכן New Outlook ו-WebView2. סגור את Outlook ופתח Outlook tools > Repair settings, או בחר Repair בהגדרות היישום ב-Windows. אם לא עזר, שקול Reset ליישום בלבד לאחר אישור אובדן נתונים מקומיים ויכולת להתחבר מחדש. אין לנקות TPM."),
            "Microsoft Learn — New Outlook deployment and requirements",
            NewOutlook),
        new("new-outlook-access",
            T("New Outlook — work mailbox access and policies",
              "New Outlook — доступ к рабочему ящику и политики",
              "New Outlook — גישה לתיבת עבודה ומדיניות"),
            T("A work or school mailbox works in the browser but not in New Outlook, or access is refused in both.",
              "Рабочий или учебный ящик доступен в браузере, но не в New Outlook, либо доступ запрещён в обоих.",
              "תיבת עבודה או לימודים נגישה בדפדפן אך לא ב-New Outlook, או שהגישה נדחית בשניהם."),
            T("An authorized Exchange Online administrator should read OWAEnabled, OneWinNativeOutlookEnabled and the assigned OWA mailbox policy; review that policy's OneWinNativeOutlookEnabled, account licensing, service health and Entra sign-in logs for the exact failure time.",
              "Уполномоченный администратор Exchange Online должен проверить OWAEnabled, OneWinNativeOutlookEnabled и назначенную OWA mailbox policy, включая её OneWinNativeOutlookEnabled, лицензию, Service health и Entra Sign-in Logs за время ошибки.",
              "מנהל Exchange Online מורשה יבדוק OWAEnabled, OneWinNativeOutlookEnabled, מדיניות OWA של התיבה, רישוי, מצב השירות ויומני Entra בזמן התקלה."),
            T("Mailbox or policy restrictions, Conditional Access, licensing and service problems are distinct from local WAM corruption. A generic access-denied code cannot distinguish them.",
              "Ограничения ящика, политики, Conditional Access, лицензирование и сбои сервиса отличаются от повреждения WAM. Общий код отказа не различает эти причины.",
              "הגבלות תיבה, Conditional Access, רישוי ותקלות שירות שונות מתקלה מקומית ב-WAM."),
            T("Use read-only checks first; do not change mailbox access or Conditional Access policies automatically. If the mailbox also fails in the browser, investigate the server/account before resetting the local app.",
              "Начните с проверок без изменений; не изменяйте автоматически доступ к ящику или Conditional Access. Если браузер тоже не работает, сначала исследуйте сервер и учётную запись.",
              "התחל בבדיקות לקריאה בלבד. אין לשנות אוטומטית גישה לתיבה או Conditional Access. אם הדפדפן נכשל, בדוק תחילה את החשבון והשירות."),
            "Microsoft Learn — control New Outlook mailbox access",
            NewOutlookAccess),
        new("general",
            T("Sign-in still fails with healthy local signals", "Вход не работает при нормальных локальных проверках", "התחברות נכשלת למרות בדיקות מקומיות תקינות"),
            T("WAM and local Entra signals appear normal, but an Office/Teams/OneDrive login is still failing.",
              "WAM/Entra выглядят исправными, но Word, Teams или OneDrive всё ещё не входит.",
              "WAM ו-Entra תקינים אך הכניסה ליישום נכשלת."),
            T("Capture only the displayed error code and consult the corresponding Entra sign-in event. Also consider licensing, device compliance and network access.",
              "Проверьте код ошибки и соответствующую запись Sign-in Logs, а также лицензирование, политики устройства и сеть.",
              "בדוק קוד שגיאה ויומן Entra, רישוי, תאימות ורשת."),
            T("A healthy broker/PRT does not prove a successful app sign-in, valid license or tenant access permission.",
              "Исправные Broker/PRT не доказывают успешный вход в приложение, лицензию и доступ в tenant.",
              "Broker/PRT תקינים אינם מוכיחים רישוי או הרשאות כניסה."),
            T("Choose the matching problem in the guide before any reset. Avoid deleting Office sign-in data just because local prerequisites look healthy.",
              "Выберите подходящую проблему в справочнике до сброса. Не удаляйте кеши Office только из-за зелёного статуса WAM.",
              "בחר בעיה מתאימה במדריך לפני איפוס."),
            "Microsoft Learn — troubleshooting sign-in events",
            EntraSignInLogs),
        .. EntraErrorCatalog.Articles()
    ];

    internal static SignInHelpArticle Get(string key) =>
        All().First(x => x.Key == key);

    internal static SignInHelpArticle? ByCode(string code) =>
        EntraErrorCatalog.Article(code.ToUpperInvariant()) ?? ((code.ToUpperInvariant()) switch
        {
            "1001" => Get("wam-1001"),
            "80041008" => Get("windows-slmgr-nov2026"),
            "8004DEC5" => Get("onedrive-identities"),
            "8004DE80" or "8004DE86" => Get("onedrive-config"),
            "8004DE85" or "8004DE8A" => Get("onedrive-account"),
            "AADSTS50127" => Get("work-wam"),
            "AADSTS50155" => Get("device-trust"),
            "AADSTS53000" or "AADSTS53001" or "AADSTS53003" or "AADSTS50131"
                => Get("conditional-access"),
            "AADSTS50076" or "AADSTS50079" or "AADSTS50072" or "AADSTS500121"
                => Get("mfa"),
            "AADSTS50126" or "AADSTS50055" or "AADSTS50057" or "AADSTS50034"
                => Get("account"),
            "CAA100D8" => Get("wam-account-mismatch"),
            "CAA5011E" => Get("wam-token-task"),
            "CAA20003" => Get("outlook-caa20003"),
            "AADSTS70008" or "AADSTS700082" or "AADSTS700084" =>
                Get("expired-grant"),
            "AADSTS50058" or "AADSTS70046" => Get("session"),
            "80070005" => Get("access-denied"),
            "80090011" or "80090016" or "80090034" => Get("device-key"),
            "80090030" or "80090031" => Get("tpm-lockout"),
            _ => null
        });

    // Suggestions are deterministic interpretations of *existing* read-only
    // signals. A positive diagnosis never authorizes an automatic repair.
    internal static SignInHelpArticle Recommend(WamHealthResult result, bool ownDesktop)
    {
        if (!ownDesktop) return Get("general");
        var signals = result.Signals.ToDictionary(x => x.Key, StringComparer.Ordinal);
        WamSignalState State(string key) =>
            signals.TryGetValue(key, out var value) ? value.State : WamSignalState.Unknown;

        if (State("DeviceAuthStatus") == WamSignalState.Attention)
            return Get("device-trust");
        if (State("EntraDeviceKey") == WamSignalState.Attention)
            return Get("device-key");
        if (result.TokenEventState == "ACCOUNT_MISMATCH_OBSERVED") return Get("wam-account-mismatch");
        if (result.TokenEventState == "TOKEN_TASK_EXCEPTION_OBSERVED") return Get("wam-token-task");
        if (State("BrokerPlugin") == WamSignalState.Attention)
            return Get("work-wam");
        if (State("AzureAdPrt") == WamSignalState.Attention)
            return Get("prt");
        return Get("general");
    }

    internal static bool IsMicrosoftLearn(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) &&
        uri.Scheme == Uri.UriSchemeHttps &&
        uri.IsDefaultPort && uri.UserInfo.Length == 0 &&
        (uri.Host.Equals("learn.microsoft.com", StringComparison.OrdinalIgnoreCase) ||
         uri.Host.Equals("support.microsoft.com", StringComparison.OrdinalIgnoreCase));

    internal static bool SelfTest()
    {
        var all = All();
        var sample = new WamHealthResult(WamHealthLevel.AttentionRequired, "", "")
        {
            Signals = [
                new WamHealthSignal("BrokerPlugin", "", "", WamSignalState.Attention),
                new WamHealthSignal("DeviceAuthStatus", "", "", WamSignalState.Good)
            ]
        };
        var failedDevice = sample with
        {
            Signals = [
                new WamHealthSignal("BrokerPlugin", "", "", WamSignalState.Attention),
                new WamHealthSignal("DeviceAuthStatus", "", "", WamSignalState.Attention)
            ]
        };
        return all.Count >= 12 &&
            all.Select(x => x.Key).Distinct(StringComparer.Ordinal).Count() == all.Count &&
            all.All(x => IsMicrosoftLearn(x.SourceUrl) &&
                !string.IsNullOrWhiteSpace(x.Symptom) &&
                !string.IsNullOrWhiteSpace(x.Check) &&
                !string.IsNullOrWhiteSpace(x.SafeAction)) &&
            ByCode("1001")?.Key == "wam-1001" &&
            ByCode("80041008")?.Key == "windows-slmgr-nov2026" &&
            ByCode("8004DEC5")?.Key == "onedrive-identities" &&
            ByCode("8004DE86")?.Key == "onedrive-config" &&
            ByCode("8004DE8A")?.Key == "onedrive-account" &&
            Get("office-blank-dialog").Check.Contains("16.0.20625.20142", StringComparison.Ordinal) &&
            !IsMicrosoftLearn("https://support.microsoft.com.evil.test/") &&
            !IsMicrosoftLearn("https://user@support.microsoft.com/") &&
            !IsMicrosoftLearn("https://support.microsoft.com:8443/") &&
            ByCode("AADSTS53003")?.Key == "conditional-access" &&
            ByCode("AADSTS50076")?.Key == "mfa" &&
            ByCode("AADSTS70008")?.Key == "expired-grant" &&
            ByCode("CAA100D8")?.Key == "wam-account-mismatch" &&
            ByCode("CAA5011E")?.Key == "wam-token-task" &&
            ByCode("CAA20003")?.Key == "outlook-caa20003" &&
            Get("outlook-caa20003").Symptom.Contains("New Outlook", StringComparison.Ordinal) &&
            Get("outlook-caa20003").SafeAction.Contains("Deep WAM Repair", StringComparison.Ordinal) &&
            ByCode("AADSTS700082")?.Key == "expired-grant" &&
            ByCode("AADSTS50155")?.Key == "device-trust" &&
            ByCode("80090031")?.Key == "tpm-lockout" &&
            ByCode("80090034")?.Key == "device-key" &&
            ByCode("80070005")?.Key == "access-denied" &&
            Get("new-outlook").Check.Contains("Microsoft.OutlookForWindows", StringComparison.Ordinal) &&
            Get("new-outlook").Check.Contains("WebView2", StringComparison.Ordinal) &&
            Get("new-outlook-access").Check.Contains("OneWinNativeOutlookEnabled", StringComparison.Ordinal) &&
            ByCode("0x80090016") == null &&
            Recommend(sample, true).Key == "work-wam" &&
            Recommend(failedDevice, true).Key == "device-trust" &&
            Recommend(WamHealthAnalysis.Evaluate(
                "BrokerPlugin: MISSING\nKeySignTest: FAILED", true), true).Key ==
                "device-key" &&
            Recommend(sample, false).Key == "general" &&
            !IsMicrosoftLearn("https://evil.example.com/learn.microsoft.com");
    }
}
