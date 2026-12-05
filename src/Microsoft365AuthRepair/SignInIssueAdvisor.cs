using System.Text.RegularExpressions;

namespace Microsoft365AuthRepair;

// Offline-only interpretation of Microsoft 365 sign-in error codes.
// Never receives credentials, uses no HTTP/Graph, makes no account changes.
internal enum SignInIssueScope { LocalRepair, UserAction, Administrator, Investigation }
internal sealed record SignInIssue(string Code, string Title, string Cause,
    string NextStep, SignInIssueScope Scope);

internal static class SignInIssueAdvisor
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static SignInIssue Explain(string text)
    {
        // Match only a known error-code shape; do not show/retain arbitrary
        // pasted account names, tenant IDs, request IDs, tokens or log text.
        string code = ExtractCode(text);
        if (EntraErrorCatalog.Explain(code) is { } additional) return additional;
        return code switch
        {
            "1001" => new("1001",
                T("Desktop Microsoft 365 sign-in failure", "Сбой входа в приложениях Microsoft 365", "כשל כניסה ביישומי Microsoft 365"),
                T("A common cause is WAM/BrokerPlugin interference by security software or unsupported roaming of identity profile data. It does not prove any single cause.",
                  "Частые причины: сбой WAM/BrokerPlugin, блокировка защитным ПО или некорректный перенос данных профиля. Сам по себе код не доказывает причину.",
                  "גורמים אפשריים: WAM/BrokerPlugin, תוכנת אבטחה או נדידת פרופיל שאינה נתמכת."),
                T("Restart Windows; review BrokerPlugin and CloudExperienceHost in the affected session. Microsoft describes both registrations as temporary mitigation. Review security software and profile roaming with IT.",
                  "Перезагрузите Windows, проверьте BrokerPlugin и CloudExperienceHost у проблемного пользователя. Регистрация обоих — временная мера. Проверьте с IT защитное ПО и перенос профилей.",
                  "אתחל ובדוק BrokerPlugin ו-CloudExperienceHost אצל המשתמש. רישום שניהם הוא פתרון זמני. בדוק עם IT תוכנת אבטחה ונדידת פרופיל."),
                SignInIssueScope.LocalRepair),
            "80041008" => new(code,
                T("Windows SLMGR / KMS invalid parameter", "Windows SLMGR / KMS — неверный параметр", "Windows SLMGR / KMS — פרמטר שגוי"),
                T("Microsoft documented failures of some Windows licensing commands after the November 2026 security update. The code alone does not prove the issue or an Office licensing fault.",
                  "Microsoft описала сбой некоторых команд лицензирования Windows после обновления ноября 2026. Код сам по себе не доказывает эту причину или сбой активации Office.",
                  "Microsoft תיעדה כשל בפעולות רישוי Windows אחרי עדכון נובמבר 2026. הקוד אינו הוכחה לסיבה."),
                T("For matching SLMGR symptoms, check the applicable November 13 out-of-band or superseding update with IT. Do not reset WAM or replace keys based on this code alone.",
                  "При совпадении симптомов SLMGR проверьте с IT применимое внеочередное обновление от 13 ноября или заменяющее его. Не сбрасывайте WAM и не заменяйте ключи только по коду.",
                  "אם תסמיני SLMGR תואמים, בדוק עם IT עדכון 13 בנובמבר או מחליף. אין לאפס WAM."),
                SignInIssueScope.Administrator),
            "8004DEC5" => new(code,
                T("OneDrive cached identities", "OneDrive — кешированные учётные записи", "OneDrive — זהויות במטמון"),
                T("Microsoft documents multiple cached identities as a common cause of this OneDrive for Business error.",
                  "Microsoft описывает несколько кешированных учётных записей как частую причину этой ошибки OneDrive for Business.",
                  "Microsoft מתארת ריבוי זהויות במטמון כגורם נפוץ."),
                T("First check OneDrive Web and use OneDrive Repair. Microsoft's shared Office identity cleanup can sign out other apps; review with IT before using it.",
                  "Сначала проверьте OneDrive Web и используйте OneDrive Repair. Очистка общей авторизации Office может нарушить вход в другие приложения; согласуйте её с IT.",
                  "בדוק OneDrive Web והשתמש ב-OneDrive Repair. ניקוי זהות Office משותפת עלול לנתק יישומים אחרים; פנה ל-IT."),
                SignInIssueScope.Administrator),
            "8004DE80" or "8004DE86" => new(code,
                T("OneDrive account or configuration", "OneDrive — аккаунт или конфигурация", "OneDrive — חשבון או תצורה"),
                T("Microsoft documents account configuration and multiple-account identity problems.",
                  "Microsoft описывает проблемы конфигурации аккаунта или нескольких учётных записей.",
                  "Microsoft מתארת בעיות בתצורת חשבון או ריבוי חשבונות."),
                T("Verify the intended account on the web; review OneDrive Repair and Microsoft's unlink/relink or reinstall guidance. Do not automatically reset shared Office sign-in.",
                  "Проверьте нужный аккаунт в браузере; используйте OneDrive Repair и инструкцию Microsoft по переподключению или переустановке. Не сбрасывайте общий вход Office автоматически.",
                  "בדוק חשבון בדפדפן והנחיות OneDrive Repair; אין לאפס זהות Office אוטומטית."),
                SignInIssueScope.UserAction),
            "8004DE85" or "8004DE8A" => new(code,
                T("OneDrive account mismatch", "OneDrive — несоответствие аккаунта", "OneDrive — חשבון לא תואם"),
                T("The account may be missing or personal/work account credentials may not match the intended account.",
                  "Аккаунт может отсутствовать либо данные личного и рабочего аккаунтов перепутаны.",
                  "ייתכן חשבון חסר או אי התאמה בין חשבון אישי וארגוני."),
                T("Verify the correct account on OneDrive Web and in OneDrive settings. Ask IT if work-account access fails; do not reset WAM automatically.",
                  "Проверьте правильный аккаунт в OneDrive Web и настройках клиента. При сбое рабочего аккаунта обратитесь в IT; не сбрасывайте WAM автоматически.",
                  "בדוק חשבון נכון ב-OneDrive Web ובהגדרות. פנה ל-IT אם חשבון ארגוני נכשל."),
                SignInIssueScope.UserAction),
            "AADSTS50155" => new(code,
                T("Entra device authentication rejected", "Entra отклоняет аутентификацию устройства", "אימות המכשיר ב-Entra נדחה"),
                T("The device identity cannot be authenticated to obtain a PRT. Device may be disabled, deleted, or not properly registered.",
                  "Устройство не может пройти проверку для получения PRT. Возможно, его запись отключена, удалена или регистрация нарушена.",
                  "זהות המכשיר לא אומתה לקבלת PRT; ייתכן שהרישום אינו תקין."),
                T("Ask IT to check the Entra device record and join type. WAM re-registration or Office cache resets cannot restore device trust.",
                  "Проверьте в IT запись устройства и тип Entra Join. Перерегистрация WAM и очистка кешей Office не восстановят доверие к устройству.",
                  "על התמיכה לבדוק את רישום המכשיר ואת סוג הצירוף. ניקוי מטמון Office לא יתקן זאת."),
                SignInIssueScope.Administrator),
            "AADSTS53000" or "AADSTS53001" or "AADSTS53003" or "AADSTS50131" => new(code,
                T("Conditional Access / device requirement", "Политика Conditional Access / требования к устройству", "דרישת מכשיר או גישה מותנית"),
                T("Sign-in is blocked by a tenant access policy, device compliance/join requirement, or related restriction.",
                  "Доступ ограничен политикой арендатора, соответствием устройства или требованием присоединения к домену/Entra.",
                  "מדיניות גישה, תאימות מכשיר או צירוף ארגוני חוסמים כניסה."),
                T("Review this event in Entra Sign-in Logs and its Conditional Access tab. Do not bypass MFA, compliance or the policy using local registry edits.",
                  "Откройте событие в Entra Sign-in Logs, вкладку Conditional Access. Не обходите MFA, требования соответствия или политики изменением реестра.",
                  "בדוק יומני כניסה ב-Entra ואת מדיניות הגישה. אין לעקוף MFA או מדיניות."),
                SignInIssueScope.Administrator),
            "AADSTS50076" or "AADSTS50079" or "AADSTS50072" or "AADSTS500121" => new(code,
                T("MFA verification or enrollment required", "Необходима проверка MFA или регистрация", "נדרש אימות MFA או רישום"),
                T("The user needs to satisfy the multifactor authentication prompt or finish registering security information.",
                  "Нужно завершить подтверждение MFA либо регистрацию способа проверки личности.",
                  "נדרש להשלים אימות רב-שלבי או רישום פרטי אבטחה."),
                T("Complete the approved MFA flow in the browser/app. If registration is blocked, contact IT. Resetting Office tokens does not remove MFA requirements.",
                  "Завершите MFA в приложении или браузере. Если регистрация запрещена — обратитесь в IT. Сброс токенов Office не отменяет MFA.",
                  "השלם אימות MFA. אם הרישום חסום, פנה לתמיכה. איפוס Office לא מבטל MFA."),
                SignInIssueScope.UserAction),
            "AADSTS50126" or "AADSTS50055" or "AADSTS50057" or "AADSTS50034" => new(code,
                T("Account, credentials or tenant problem", "Ошибка учётной записи, пароля или арендатора", "בעיה בחשבון, סיסמה או דייר"),
                T("The account may be missing in the tenant, disabled, have an expired password, or be using incorrect credentials; the exact cause depends on the code.",
                  "Причина зависит от кода: неверные данные входа, истёкший пароль, отключённый пользователь или отсутствие учётной записи в нужном tenant.",
                  "החשבון עשוי להיות חסום, הסיסמה שגויה או שפג תוקפה, או שהחשבון אינו קיים בדייר."),
                T("Check the username/UPN and correct tenant; renew expired password or ask IT to verify account status and directory sync. WAM reset is not the first fix.",
                  "Проверьте UPN и tenant, обновите истёкший пароль или попросите IT проверить статус и синхронизацию учётной записи. WAM сбрасывать сначала не нужно.",
                  "בדוק שם משתמש והדייר, חידוש סיסמה וסטטוס חשבון עם התמיכה."),
                SignInIssueScope.UserAction),
            "CAA100D8" => new(code,
                T("WAM account mismatch (0xCAA100D8)", "WAM — несоответствие аккаунта (0xCAA100D8)", "WAM — אי התאמת חשבון (0xCAA100D8)"),
                T("The AAD token broker reports a login hint that does not match any WebAccount. Package status OK does not establish token availability. Confirm the requesting app and account.",
                  "AAD Token Broker сообщает, что login hint не соответствует ни одному WebAccount. Статус пакета OK не подтверждает наличие токена. Уточните приложение и аккаунт.",
                  "מתווך AAD מדווח על רמז כניסה ללא חשבון WebAccount תואם. מצב חבילה תקין אינו מוכיח זמינות אסימון."),
                T("Review Windows Email & accounts and the intended app account. Try interactive sign-in with the correct UPN according to organizational policy. Compare current-user event 1098 before and after. No automatic account disconnect, device join, TPM clear or shared identity reset.",
                  "Проверьте Email & accounts и нужный аккаунт в приложении. Выполните интерактивный вход с правильным UPN согласно политике организации. Сравните события 1098 текущего пользователя до и после. Без автоматического отключения аккаунтов, присоединения, очистки TPM и общих кешей.",
                  "בדוק חשבונות Windows ואת החשבון ביישום. היכנס עם UPN נכון לפי המדיניות. השווה אירוע 1098 לפני ואחרי; אין ניתוק או איפוס אוטומטי."),
                SignInIssueScope.UserAction),
            "CAA5011E" => new(code,
                T("WAM token task exception (0xCAA5011E)", "WAM — исключение задачи токена (0xCAA5011E)", "WAM — חריגה במשימת אסימון (0xCAA5011E)"),
                T("The broker token task failed. This accompanying code alone does not identify the cause; look for the primary error in the same event.",
                  "Задача получения токена завершилась исключением. Сам сопутствующий код не определяет причину; найдите основной код в том же событии.",
                  "משימת האסימון נכשלה. הקוד הנלווה אינו מזהה את הסיבה; בדוק את השגיאה הראשית באותו אירוע."),
                T("Review AAD Operational event 1098. If 0xCAA100D8 occurs in the same event, use WAM account mismatch guidance. Do not reset identity caches from this code alone.",
                  "Проверьте событие 1098 журнала AAD. Если в том же событии есть 0xCAA100D8, используйте диагностику несоответствия WAM. Не сбрасывайте кеши только по сопутствующему коду.",
                  "בדוק אירוע 1098. אם באותו אירוע מופיע 0xCAA100D8, בדוק אי התאמת חשבון; אין לאפס מטמון לפי הקוד הנלווה בלבד."),
                SignInIssueScope.UserAction),
            "CAA20003" => new(code,
                T("Outlook desktop sign-in error (0xCAA20003 / -895352829)",
                  "Ошибка входа Outlook (0xCAA20003 / -895352829)",
                  "שגיאת כניסה ל-Outlook (0xCAA20003 / -895352829)"),
                T("Reported case on 2026-12-01: Outlook Online worked, but New and Classic Outlook failed. Classic Outlook also reported AADSTS70008 / invalid_grant. The outer HRESULT alone does not identify the cause.",
                  "Случай от 01.12.2026: Outlook Online работал, но New и Classic Outlook не выполняли вход. Classic Outlook также показал AADSTS70008 / invalid_grant. Один HRESULT не устанавливает причину.",
                  "מקרה מ-01.12.2026: Outlook בדפדפן עבד, אך New ו-Classic Outlook נכשלו. הופיע גם AADSTS70008 / invalid_grant. קוד HRESULT לבדו אינו קובע את הסיבה."),
                T("Check the accompanying AADSTS code and retry interactive sign-in. In this reported case Re-register WAM and Reset Office sign-in failed, but cleanup-first WAM recovery resolved the issue. Deep WAM Repair implements that recovery sequence. Consider it only for matching symptoms, with explicit confirmation; sign in again and verify Outlook. Do not clear TPM.",
                  "Проверьте сопутствующий AADSTS и повторите интерактивный вход. В этом случае Re-register WAM и Reset Office sign-in не помогли, а восстановление WAM с предварительной очисткой устранило ошибку. Этот порядок реализован в Deep WAM Repair. При совпадении симптомов рассмотрите его с подтверждением; повторите вход и проверьте Outlook. Не очищайте TPM.",
                  "בדוק את קוד AADSTS הנלווה ונסה להתחבר מחדש. במקרה זה רישום WAM ואיפוס Office לא עזרו; תיקון WAM עם ניקוי מקדים פתר את התקלה. Deep WAM Repair מיישם סדר פעולות זה. שקול אותו רק אם התסמינים תואמים ובאישור מפורש; התחבר מחדש ובדוק את Outlook. אין לנקות TPM."),
                SignInIssueScope.Investigation),
            "AADSTS70008" or "AADSTS700082" or "AADSTS700084" => new(code,
                T("Expired sign-in grant: interactive login needed",
                  "Срок действия токена истёк: нужен повторный вход",
                  "פג תוקף ההרשאה: נדרשת התחברות מחדש"),
                T("The authorization grant or refresh token expired or became unusable. This is a normal token lifecycle condition, not proof of a TPM or BitLocker failure.",
                  "Токен обновления или код авторизации истёк либо больше не действует. Это не доказательство неисправности TPM или BitLocker.",
                  "פג תוקף אסימון הרענון או קוד ההרשאה. אין בכך הוכחה לתקלה ב-TPM או ב-BitLocker."),
                T("Restart interactive sign-in from the affected Microsoft 365 application and complete MFA if prompted. If the error repeats, ask IT to review Entra Sign-in Logs and token/session policies. Do not clear TPM or reset all Office identities for an expired token alone. For the documented Outlook AADSTS70008 / 0xCAA20003 case, if web access works and regular repairs failed, consider the separately confirmed Deep WAM Repair fallback.",
                  "Запустите новый интерактивный вход в проблемном приложении Microsoft 365 и завершите MFA при запросе. Если ошибка повторится, проверьте Sign-in Logs и политики сессий Entra. Не очищайте TPM и не сбрасывайте все учётные данные Office из-за одного истёкшего токена. Для зафиксированного случая Outlook AADSTS70008 / 0xCAA20003, если веб-версия работает и обычное восстановление не помогло, рассмотрите Deep WAM Repair с отдельным подтверждением.",
                  "התחבר מחדש ביישום Microsoft 365 והשלים MFA לפי הצורך. אם התקלה נמשכת, בדוק יומני Entra ומדיניות הפעלה. אין לנקות TPM או לאפס את כל זהויות Office בשל אסימון שפג תוקפו. במקרה Outlook AADSTS70008 / 0xCAA20003, אם הכניסה בדפדפן עובדת ותיקונים רגילים נכשלו, שקול Deep WAM Repair באישור נפרד."),
                SignInIssueScope.UserAction),
            "AADSTS50058" or "AADSTS70046" => new(code,
                T("Incomplete or expired sign-in session", "Неполный вход или истекшая сессия", "התחברות לא מלאה או שפג תוקפה"),
                T("A silent sign-in may lack an authenticated session, or session reauthentication is required. This can occur normally and is not proof that WAM is broken.",
                  "Не хватает подтверждённой сессии или требуется повторный вход. Это не всегда неисправность WAM.",
                  "ייתכן שנדרש אימות מחדש. אין בכך הוכחה לתקלה ב-WAM."),
                T("Sign in interactively to the affected app and complete any prompted verification. Check Entra sign-in logs only if the failure repeats.",
                  "Войдите в приложение вручную и завершите запрошенное подтверждение. При повторении проверьте журналы входа Entra.",
                  "התחבר מחדש ליישום והשלים את האימות. בדוק יומני Entra אם התקלה חוזרת."),
                SignInIssueScope.UserAction),
            "80070005" => new(code,
                T("Access denied during Microsoft sign-in (4o6fs)",
                  "Отказ в доступе при входе Microsoft (4o6fs)",
                  "הגישה נדחתה בכניסה ל-Microsoft (4o6fs)"),
                T("Windows HRESULT 0x80070005 (decimal 2147942405) means E_ACCESSDENIED. Tag 4o6fs has also been reported during Microsoft account / Office sign-in and device registration. The code does not identify the denied operation or prove that WAM, Entra policy or TPM is at fault.",
                  "HRESULT 0x80070005 (2147942405) означает E_ACCESSDENIED. Метка 4o6fs встречается при входе Microsoft/Office и регистрации устройства. Код не сообщает, какая операция запрещена, и не доказывает ошибку WAM, Entra или TPM.",
                  "HRESULT 0x80070005 מציין גישה נדחתה. תג 4o6fs תועד בכניסה ל-Office, אך אינו מוכיח תקלה ב-WAM או TPM."),
                T("If the same account signs in successfully in the browser but fails in desktop Office, focus first on the affected Windows user's WAM/BrokerPlugin and Windows profile. Use Check & Diagnose in that user's session before modifying anything. For work accounts, ask IT to correlate the exact timestamp and correlation ID in Entra sign-in logs; for personal accounts, review Windows account integration. Do not clear TPM, disconnect Entra, edit profile ACLs or delete all Office identity caches based only on this code.",
                  "Если через браузер та же учётная запись работает, а в настольном Office нет, сначала проверьте WAM/BrokerPlugin и профиль Windows через Check & Diagnose в сеансе проблемного пользователя. Для рабочей учётной записи проверьте в Entra журнал по времени UTC и Correlation ID; для личной — интеграцию учётной записи в Windows. Не очищайте TPM, не отключайте Entra и не удаляйте все кеши Office лишь по этому коду.",
                  "אם הכניסה בדפדפן מצליחה אך Office במחשב נכשל, בדוק תחילה את WAM/BrokerPlugin ואת פרופיל Windows של המשתמש. בחשבון ארגוני בדוק זמן UTC ומזהה התאמה ביומני Entra. אין לנקות TPM או למחוק מטמוני Office."),
                SignInIssueScope.Investigation),
            "80090016" => new(code,
                T("TPM / keyset problem reported", "Возможная ошибка TPM / ключей", "בעיה אפשרית ב-TPM או במפתחות"),
                T("This HRESULT is often associated with a missing/unavailable cryptographic keyset. The code alone cannot identify whether the TPM, Windows Hello or profile is responsible.",
                  "Этот код часто связан с отсутствующим криптографическим набором ключей. Он не доказывает неисправность самого TPM.",
                  "הקוד עשוי להעיד על בעיית מפתחות, אך לא מוכיח תקלה ב-TPM."),
                T("Check Windows Hello, device identity and user profile with IT. Preserve BitLocker recovery keys. Do NOT clear the TPM, remove device registration or delete key containers automatically.",
                  "Проверьте Windows Hello, регистрацию устройства и профиль вместе с IT. Сохраните ключи восстановления BitLocker. Не очищайте TPM и не удаляйте криптографические контейнеры автоматически.",
                  "בדוק Windows Hello ורישום המכשיר עם התמיכה. שמור מפתחות BitLocker. אין לנקות TPM אוטומטית."),
                SignInIssueScope.Administrator),
            "80090011" => new(code,
                T("Cryptographic object not found", "Криптографический объект не найден", "אובייקט קריפטוגרפי חסר"),
                T("Windows reports NTE_NOT_FOUND. This alone does not identify the missing object or prove a physical TPM failure.",
                  "Windows сообщает NTE_NOT_FOUND. По коду нельзя определить объект или доказать поломку TPM.",
                  "הקוד מציין אובייקט חסר, לא בהכרח תקלה פיזית ב-TPM."),
                T("Review Windows Hello registration, user context and Entra device key diagnostics before modifying any key containers.",
                  "Проверьте Windows Hello, контекст пользователя и ключ устройства Entra. Не удаляйте контейнеры ключей.",
                  "בדוק Windows Hello ומפתח Entra ללא מחיקת מפתחות."),
                SignInIssueScope.Administrator),
            "80090030" => new(code,
                T("Cryptographic device not ready", "Криптографическое устройство не готово", "התקן קריפטוגרפי אינו מוכן"),
                T("NTE_DEVICE_NOT_READY means the required cryptographic device is not ready; it is not proof of permanent TPM hardware failure.",
                  "NTE_DEVICE_NOT_READY — необходимое криптографическое устройство не готово. Это не доказывает поломку TPM.",
                  "התקן ההצפנה אינו מוכן; אין הוכחה לכשל חומרה קבוע."),
                T("Check TPM readiness and firmware state with IT, plus KeySignTest when available. Do not clear TPM as an automatic fix.",
                  "Проверьте готовность TPM и прошивку, а также KeySignTest при наличии прав. Не очищайте TPM автоматически.",
                  "בדוק מוכנות TPM וקושחה; אין לנקות TPM אוטומטית."),
                SignInIssueScope.Administrator),
            "80090031" => new(code,
                T("TPM lockout / dictionary attack protection", "Блокировка TPM из-за защиты от подбора", "חסימת TPM בהגנה מפני ניחוש"),
                T("NTE_AUTHENTICATION_IGNORED indicates that the provider is enforcing dictionary-attack protection. This can be transient.",
                  "NTE_AUTHENTICATION_IGNORED означает срабатывание защиты от подбора. Блокировка бывает временной.",
                  "הופעלה הגנה מניסיונות התחברות חוזרים."),
                T("Stop repeated attempts and allow the documented cooldown; ask IT to check Get-Tpm LockedOut and tpm.msc. Never reset TPM, BitLocker protectors or Windows Hello keys automatically.",
                  "Прекратите повторные попытки, дождитесь снятия блокировки, проверьте Get-Tpm LockedOut и tpm.msc. Не сбрасывайте TPM и ключи автоматически.",
                  "המתן לסיום הנעילה ובדוק מצב TPM; אין למחוק מפתחות."),
                SignInIssueScope.Administrator),
            "80090034" => new(code,
                T("Cryptographic encryption failed", "Сбой криптографического шифрования", "כשל בהצפנה"),
                T("NTE_ENCRYPTION_FAILURE describes a failed encryption operation; it does not prove that TPM hardware, Windows Hello or WAM is the root cause.",
                  "NTE_ENCRYPTION_FAILURE — ошибка операции шифрования, которая сама по себе не указывает на TPM, Windows Hello или WAM.",
                  "ההצפנה נכשלה; הקוד לבדו אינו מזהה את המקור."),
                T("Review TPM readiness, device-key diagnostics and the affected Windows user's sign-in context. Preserve BitLocker recovery information. Do not disable WAM/ADAL or clear TPM.",
                  "Проверьте TPM, ключи устройства и сеанс пользователя. Сохраните BitLocker recovery. Не отключайте WAM/ADAL и не очищайте TPM.",
                  "בדוק TPM ומפתחות מכשיר; אל תכבה WAM/ADAL ואל תנקה TPM."),
                SignInIssueScope.Administrator),
            "AADSTS50127" => new(code,
                T("Broker application required", "Требуется компонент брокера авторизации", "נדרש רכיב Broker"),
                T("The requested sign-in requires a broker application that isn't available to the client.",
                  "Для входа требуется компонент брокера, который недоступен клиенту.",
                  "יישום Broker הדרוש להתחברות אינו זמין."),
                T("Check WAM/BrokerPlugin registration for the affected Windows user and try Re-register WAM if missing. Recheck the error afterward.",
                  "Проверьте регистрацию WAM/BrokerPlugin у проблемного пользователя; при отсутствии попробуйте Re-register WAM и повторите проверку.",
                  "בדוק WAM/BrokerPlugin ובמידת הצורך רשום אותו מחדש למשתמש."),
                SignInIssueScope.LocalRepair),
            _ => new(code.Length == 0 ? "UNKNOWN" : code,
                T("No verified match", "Код не определён достоверно", "לא נמצא קוד מזוהה"),
                T("Enter a displayed AADSTS code, 1001, or 0x800900xx code. A generic error message does not identify the cause.",
                  "Введите AADSTS-код, 1001 или 0x800900xx. Общая надпись не позволяет установить причину.",
                  "הזן קוד AADSTS, 1001 או 0x800900xx. הודעה כללית אינה מספיקה."),
                T("Use Check & Diagnose for local WAM/PRT signals. For a tenant-side failure ask IT for the matching Entra Sign-in Log entry.",
                  "Используйте Check & Diagnose для WAM/PRT. Для серверной ошибки запросите соответствующую запись Entra Sign-in Logs у IT.",
                  "בדוק WAM/PRT והיעזר ביומני כניסה של Entra."),
                SignInIssueScope.Investigation)
        };
    }

    // Codes supported by the local guide. Do not suggest unknown codes as
    // verified fixes, and never query a remote service as the user types.
    private static readonly string[] LegacyReportCodes =
    [
        "1001", "80041008", "8004DEC5", "8004DE80", "8004DE86", "8004DE85", "8004DE8A", "80070005", "80090011", "80090016", "80090030", "80090031", "80090034", "CAA20003", "CAA100D8", "CAA5011E",
        "AADSTS50034", "AADSTS50055", "AADSTS50057", "AADSTS50058",
        "AADSTS50072", "AADSTS50076", "AADSTS50079", "AADSTS500121",
        "AADSTS50126", "AADSTS50127", "AADSTS50131", "AADSTS50155",
        "AADSTS53000", "AADSTS53001", "AADSTS53003",
        "AADSTS70008", "AADSTS700082", "AADSTS700084", "AADSTS70046"
    ];

    private static readonly string[] KnownCodes = [.. LegacyReportCodes, .. EntraErrorCatalog.Codes];

    // New local knowledge entries must not silently widen the receiver's
    // existing categorical error allowlist.
    internal static bool IsKnownReportCode(string code) => LegacyReportCodes.Contains(code, StringComparer.Ordinal);

    internal const int MaxErrorTextLength = 4096;

    internal static bool IsKnownCode(string code) => KnownCodes.Contains(code, StringComparer.Ordinal);

    internal static IReadOnlyList<string> MatchingCodes(string? input)
    {
        if (input is null || input.Length > 64 || string.IsNullOrWhiteSpace(input)) return [];
        var prefix = input.Trim().ToUpperInvariant();
        if (prefix.StartsWith("AADSTS", StringComparison.Ordinal))
            prefix = prefix["AADSTS".Length..];
        else if (prefix.StartsWith("0X", StringComparison.Ordinal))
            prefix = prefix[2..];
        // Support the exact screenshot tag or decimal HRESULT as the user types.
        // Never display raw pasted logs or user identity data.
        if (prefix.Length >= 3 && "4O6FS".StartsWith(prefix, StringComparison.Ordinal))
            return ["80070005"];
        if (prefix.Length >= 5 && ("2147942405".StartsWith(prefix, StringComparison.Ordinal) ||
            "-2147024891".StartsWith(prefix, StringComparison.Ordinal)))
            return ["80070005"];
        if (prefix.Length >= 3 && Regex.IsMatch(prefix, @"^CAA[0-9A-F]{0,5}$", RegexOptions.CultureInvariant))
            return KnownCodes.Where(x => x.StartsWith(prefix, StringComparison.Ordinal)).Take(7).ToArray();
        if (prefix.Length >= 5 && ("-895352829".StartsWith(prefix, StringComparison.Ordinal) ||
            "3399614467".StartsWith(prefix, StringComparison.Ordinal)))
            return ["CAA20003"];
        // OneDrive hexadecimal codes include letters. Keep autocomplete
        // restricted to this fixed allowlist and the exact code-shaped prefix.
        if (prefix.Length >= 4 && Regex.IsMatch(prefix, @"^8004[0-9A-F]{0,4}$", RegexOptions.CultureInvariant))
            return KnownCodes.Where(x => x.StartsWith(prefix, StringComparison.Ordinal)).Take(7).ToArray();
        // Avoid echoing or retaining pasted account data, tokens or logs.
        if (prefix.Length == 0 || prefix.Length > 8 ||
            !Regex.IsMatch(prefix, @"^[0-9]{1,8}$", RegexOptions.CultureInvariant))
            return [];

        return KnownCodes
            .Where(x => (x.StartsWith("AADSTS", StringComparison.Ordinal)
                    ? x["AADSTS".Length..] : x).StartsWith(prefix, StringComparison.Ordinal))
            .Take(7).ToArray();
    }

    // Bounded, offline extraction. Only the canonical code leaves this
    // method. Distinct AADSTS values or contradictory independent HRESULTs
    // are ambiguous, not a reason to select a potentially destructive repair.
    internal static string ExtractCode(string? text)
    {
        if (text is null || text.Length > MaxErrorTextLength ||
            string.IsNullOrWhiteSpace(text)) return "";
        var normalized = text.Trim();
        var timeout = TimeSpan.FromMilliseconds(100);
        var options = RegexOptions.CultureInvariant | RegexOptions.IgnoreCase;
        try
        {
            if (Regex.IsMatch(normalized, @"^[0-9]{5,6}$", options, timeout))
                return "AADSTS" + normalized;

            var aad = Regex.Matches(normalized, @"\bAADSTS(?<code>[0-9]{5,6})\b",
                options, timeout).Cast<Match>()
                .Select(m => "AADSTS" + m.Groups["code"].Value)
                .Distinct(StringComparer.Ordinal).Take(2).ToArray();
            if (aad.Length > 1) return "";

            var local = new HashSet<string>(StringComparer.Ordinal);
            foreach (Match match in Regex.Matches(normalized,
                @"\b(?:0x)?(?<code>CAA100D8|CAA5011E)\b", options, timeout))
                local.Add(match.Groups["code"].Value.ToUpperInvariant());
            foreach (Match match in Regex.Matches(normalized,
                @"\b(?:0x)?(?<code>80041008|8004DE(?:C5|80|86|85|8A))\b", options, timeout))
                local.Add(match.Groups["code"].Value.ToUpperInvariant());
            foreach (Match match in Regex.Matches(normalized,
                @"\b(?:0x)?(?<code>800900(?:11|16|30|31|34))\b", options, timeout))
                local.Add(match.Groups["code"].Value);
            if (Regex.IsMatch(normalized,
                @"(?:\b(?:0x)?CAA20003\b|(?<![\w-])(?:-895352829|3399614467)(?!\w))",
                options, timeout))
                local.Add("CAA20003");
            if (Regex.IsMatch(normalized,
                @"(?:\b(?:0x)?80070005\b|(?<![\w-])(?:-2147024891|2147942405)(?!\w))",
                options, timeout) ||
                Regex.IsMatch(normalized,
                    @"(?:^\s*4o6fs\s*$|\[\s*4o6fs\s*\]|^\s*tag\s*:\s*4o6fs\s*$)",
                    options | RegexOptions.Multiline, timeout))
                local.Add("80070005");
            if (Regex.IsMatch(normalized,
                @"(?:^1001$|(?:error|ошибка|שגיאה)\W*1001\b|\[\s*1001\s*\])",
                options, timeout))
                local.Add("1001");

            // CAA20003 is a documented outer HRESULT for an accompanying
            // AADSTS error. Other independent codes must not be silently
            // discarded to make an escalation appear eligible.
            if (aad.Length == 1)
                return local.All(x => x == "CAA20003") ? aad[0] : "";
            // Observed primary/wrapper pair; no destructive action follows.
            if (local.SetEquals(["CAA100D8", "CAA5011E"])) return "CAA100D8";
            return local.Count == 1 ? local.Single() : "";
        }
        catch (RegexMatchTimeoutException) { return ""; }
    }

    internal static bool SelfTest()
    {
        return MatchingCodes("AADSTS530").Contains("AADSTS53003") &&
            MatchingCodes("530").ToHashSet(StringComparer.Ordinal).SetEquals(
                ["AADSTS53000", "AADSTS53001", "AADSTS53002", "AADSTS53003", "AADSTS530035"]) &&
            MatchingCodes("AADSTS530").SequenceEqual(MatchingCodes("530")) &&
            MatchingCodes("AADSTS53003").FirstOrDefault() == "AADSTS53003" &&
            MatchingCodes("AADSTS530035").SequenceEqual(["AADSTS530035"]) &&
            MatchingCodes("530035").SequenceEqual(["AADSTS530035"]) &&
            MatchingCodes("AADSTS5007").Contains("AADSTS50076") &&
            MatchingCodes("0x8009").Contains("80090016") &&
            MatchingCodes("8009003").Contains("80090030") &&
            MatchingCodes("0x800700").Contains("80070005") &&
            MatchingCodes("4o6").Contains("80070005") &&
            MatchingCodes("21479424").Contains("80070005") &&
            ExtractCode("Something went wrong. [4o6fs]") == "80070005" &&
            ExtractCode("Tag: 4o6fs") == "80070005" &&
            ExtractCode("Code: 2147942405") == "80070005" &&
            ExtractCode("0x80070005") == "80070005" &&
            ExtractCode("21479424059") == "" &&
            Explain("4o6fs").Scope == SignInIssueScope.Investigation &&
            Explain("2147942405").Code == "80070005" &&
            MatchingCodes("email@example.com").Count == 0 &&
            MatchingCodes("").Count == 0 &&
            ExtractCode("AADSTS53003: blocked") == "AADSTS53003" &&
            Explain("AADSTS53003: blocked").Scope == SignInIssueScope.Administrator &&
            Explain("AADSTS50076").Scope == SignInIssueScope.UserAction &&
            Explain("AADSTS50155").Scope == SignInIssueScope.Administrator &&
            Explain("Something went wrong [1001]").Scope == SignInIssueScope.LocalRepair &&
            Explain("0x80041008").Scope == SignInIssueScope.Administrator &&
            Explain("0x8004dec5").Code == "8004DEC5" &&
            Explain("0x8004de80").Scope == SignInIssueScope.UserAction &&
            MatchingCodes("0x8004DE").Contains("8004DEC5") &&
            ExtractCode("0x8004dec5 0x80090016") == "" &&
            ExtractCode("0x80041008 AADSTS70008") == "" &&
            Explain("0x80090016").Scope == SignInIssueScope.Administrator &&
            Explain("0x80090034").Scope == SignInIssueScope.Administrator &&
            Explain("0x80090031").NextStep.Length > 30 &&
            ExtractCode("Error code: 80090030") == "80090030" &&
            ExtractCode("0x80090011") == "80090011" &&
            Explain("AADSTS50127").Scope == SignInIssueScope.LocalRepair &&
            Explain("AADSTS50058").Scope == SignInIssueScope.UserAction &&
            Explain("AADSTS70008").Scope == SignInIssueScope.UserAction &&
            Explain("AADSTS700082").Scope == SignInIssueScope.UserAction &&
            Explain("AADSTS700084").Scope == SignInIssueScope.UserAction &&
            MatchingCodes("70008").Contains("AADSTS70008") &&
            MatchingCodes("0xCAA").Contains("CAA20003") &&
            MatchingCodes("0xcaa10").Contains("CAA100D8") &&
            MatchingCodes("CAA5").Contains("CAA5011E") &&
            ExtractCode("0xcaa100d8") == "CAA100D8" &&
            ExtractCode("0xcaa5011e") == "CAA5011E" &&
            ExtractCode("Error: 0xCAA100D8; Log: 0xcaa5011e") == "CAA100D8" &&
            ExtractCode("0xCAA100D8 0xCAA5011E 0x80090016") == "" &&
            ExtractCode("0xCAA100D8 AADSTS70008") == "" &&
            Explain("CAA100D8").Scope == SignInIssueScope.UserAction &&
            Explain("CAA5011E").Scope == SignInIssueScope.UserAction &&
            MatchingCodes("-89535").Contains("CAA20003") &&
            MatchingCodes("3399614467").Contains("CAA20003") &&
            ExtractCode("-895352829") == "CAA20003" &&
            ExtractCode("Code: 3399614467") == "CAA20003" &&
            ExtractCode("0xCAA20003") == "CAA20003" &&
            ExtractCode("CAA20003 AADSTS70008") == "AADSTS70008" &&
            ExtractCode("-8953528290") == "" &&
            ExtractCode("xCAA20003") == "" &&
            Explain("CAA20003").Scope == SignInIssueScope.Investigation &&
            Explain("CAA20003").NextStep.Contains("Deep WAM Repair", StringComparison.Ordinal) &&
            Explain("AADSTS70008").NextStep.Contains("Deep WAM Repair", StringComparison.Ordinal) &&
            ExtractCode("Message: AADSTS70008: token expired; request-id: abc") == "AADSTS70008" &&
            !Explain("AADSTS70008").NextStep.Contains("Clear TPM", StringComparison.Ordinal) &&
            Explain("person@example.com").Scope == SignInIssueScope.Investigation &&
            ExtractCode("12345 other details") == "" &&
            ExtractCode("1001") == "1001" &&
            ExtractCode("Error code: -2147024891") == "80070005" &&
            MatchingCodes("-214702").Contains("80070005") &&
            ExtractCode("CAA20003 AADSTS70008 AADSTS53003") == "" &&
            ExtractCode("AADSTS70008 AADSTS70008 CAA20003") == "AADSTS70008" &&
            ExtractCode("AADSTS70008 0x80090016") == "" &&
            ExtractCode("0x80070005 0x80090016") == "" &&
            ExtractCode("AADSTS７０００８") == "" &&
            ExtractCode(new string('x', MaxErrorTextLength) + " AADSTS70008") == "" &&
            ExtractCode(new string('x', MaxErrorTextLength - 12) + " AADSTS70008") == "AADSTS70008" &&
            MatchingCodes(new string('1', 100)).Count == 0;
    }
}
