using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Optional categorical evidence only. A protocol is not proof of a VDI
// topology, and a per-SID registry record is not an attachment or lock test.
// https://learn.microsoft.com/en-us/fslogix/troubleshooting-error-codes
// https://learn.microsoft.com/en-us/fslogix/reference-configuration-settings
// https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_info_class
internal sealed record DesktopEnvironmentSnapshot(
    string Context, string Protocol, string ServiceRegistration, string ProfileEnabled,
    string OdfcEnabled, string RoamIdentity, string ProfileRecord,
    string OdfcMachineRecord, string OdfcUserRecord)
{
    internal static DesktopEnvironmentSnapshot Unknown { get; } = new(
        "UNVERIFIED", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN",
        "UNKNOWN", "UNKNOWN", "UNKNOWN");

    internal WtsSessionEvidence Wts { get; init; } = WtsSessionEvidence.Unknown;
    internal WamServiceRow FsLogixService { get; init; } = WamServiceProbe.UnknownFsLogixService;
    internal FsLogixStorageSnapshot Storage { get; init; } = FsLogixStorageSnapshot.Unknown;
    internal string ProfileReason { get; init; } = "UNKNOWN";
    internal string OdfcMachineReason { get; init; } = "UNKNOWN";
    internal string OdfcUserReason { get; init; } = "UNKNOWN";
    internal string ProfileError { get; init; } = "UNKNOWN";
    internal string OdfcMachineError { get; init; } = "UNKNOWN";
    internal string OdfcUserError { get; init; } = "UNKNOWN";

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    // Service configuration/status and registry registration are distinct
    // observations, not an atomic view of SCM or a container attachment test.
    private string? ServiceFinding()
    {
        var service = FsLogixService;
        bool enabled = ProfileEnabled == "ENABLED" || OdfcEnabled == "ENABLED";
        bool missing = service.Presence == "MISSING" &&
            service.ConfigEvidence == "MISSING" && service.StatusEvidence == "MISSING";
        bool present = service.Presence == "PRESENT" &&
            (service.ConfigEvidence == "OK" || service.StatusEvidence == "OK");
        if (missing && (enabled || ServiceRegistration == "PRESENT") ||
            present && ServiceRegistration == "NOT_DETECTED")
            return T("FSLogix service and recorded configuration/registration disagree. Ask IT to verify installation and current configuration. Do not install or start the service automatically.",
                "Служба FSLogix и записанная конфигурация или регистрация не согласуются. Проверьте с IT установку и текущую конфигурацию. Не устанавливайте и не запускайте службу автоматически.",
                "שירות FSLogix והתצורה או הרישום המתועדים אינם תואמים. בדוק עם IT את ההתקנה והתצורה הנוכחית. אין להתקין או להפעיל את השירות אוטומטית.");
        if (!enabled || !present) return null;
        if (service.ConfigEvidence == "OK" && service.Startup == "DISABLED")
            return T("A container feature is explicitly enabled but the FSLogix service startup is disabled. Review intended configuration with IT; no startup changes.",
                "Функция контейнеров явно включена, но запуск службы FSLogix отключён. Сверьте настройки с IT; тип запуска не изменяется.",
                "תכונת מכולה מופעלת במפורש אך הפעלת שירות FSLogix מושבתת. בדוק את התצורה עם IT; אין שינוי סוג הפעלה.");
        if (service.StatusEvidence == "OK" && service.Runtime is ("STOPPED" or "PAUSED"))
            return T("A container feature is explicitly enabled but the service was observed stopped or paused. Review the service and session logs with IT; do not restart it.",
                "Функция контейнеров явно включена, но служба остановлена или приостановлена по результату проверки. Проверьте службу и журналы сеанса с IT; не перезапускайте её.",
                "תכונת מכולה מופעלת במפורש אך השירות נצפה כעצור או מושהה. בדוק עם IT את השירות ויומני ההפעלה; אין להפעילו מחדש.");
        if (service.StatusEvidence == "OK" && service.Runtime is ("START_PENDING" or "STOP_PENDING" or "CONTINUE_PENDING" or "PAUSE_PENDING"))
            return T("FSLogix service is in a transitional state. Repeat Check after stabilization before considering identity repair.",
                "Служба FSLogix находится в переходном состоянии. Повторите Check после стабилизации до рассмотрения ремонта авторизации.",
                "שירות FSLogix במצב מעבר. חזור על Check לאחר התייצבות לפני שקילת תיקון זהות.");
        return null;
    }

    // No success classification. This is advisory interpretation of records,
    // which may refer to an earlier session or configuration.
    // Findings are selected by categorical inputs, not by parsing UI text.
    // The detailed report retains its neutral fallback when nothing is found.
    internal string[] ReviewFindings()
    {
        if (Context != "CURRENT_USER") return [];
        var messages = new List<string>();
        if (ServiceFinding() is { } service) messages.Add(service);
        messages.AddRange(Storage.ReviewFindings(ProfileEnabled, OdfcEnabled));
        foreach (var (label, status, error) in new[]
        {
            ("Profile", ProfileRecord, ProfileError),
            ("ODFC machine", OdfcMachineRecord, OdfcMachineError),
            ("ODFC user", OdfcUserRecord, OdfcUserError)
        })
            if (FsLogixRecordedError.Guidance(status, error) is { } guidance)
                messages.Add(label + " — " + guidance);
        var states = new[] { ProfileRecord, OdfcMachineRecord, OdfcUserRecord };
        var reasons = new[] { ProfileReason, OdfcMachineReason, OdfcUserReason };
        if (states.Contains("OPEN_ATTACH_ERROR_RECORDED"))
            messages.Add(T("Recorded open/attach error: ask IT to review FSLogix logs, container availability, permissions and storage connectivity. Do not detach or reset the profile.",
                "Записана ошибка открытия/подключения: проверьте с IT журналы FSLogix, доступность контейнера, права и связь с хранилищем. Не отключайте контейнер и не сбрасывайте профиль.",
                "נרשמה שגיאת פתיחה או חיבור: בדוק עם IT יומני FSLogix, זמינות מכולה, הרשאות וקישוריות לאחסון. אין לנתק או לאפס פרופיל."));
        if (states.Contains("SESSION_LIMIT_RECORDED"))
            messages.Add(T("Recorded session limit: ask IT to review concurrent sessions and container access mode. Do not log off another session.",
                "Записано достижение лимита сеансов: проверьте с IT параллельные сеансы и режим доступа к контейнеру. Не завершайте другой сеанс.",
                "נרשמה מגבלת הפעלות: בדוק עם IT הפעלות מקבילות ומצב גישה למכולה. אין לסיים הפעלה אחרת."));
        if (states.Contains("OTHER_DOCUMENTED_ERROR_RECORDED"))
            messages.Add(T("A recorded FSLogix error requires review of the relevant session logs.", "Записанная ошибка FSLogix требует проверки журналов соответствующего сеанса.", "שגיאת FSLogix שנרשמה דורשת בדיקת יומני ההפעלה המתאימה."));
        if (states.Contains("SETUP_PENDING_RECORDED"))
            messages.Add(T("Setup was recorded as pending. Recheck after the intended session has stabilized.", "Записано незавершённое подключение. Повторите Check после стабилизации нужного сеанса.", "נרשמה הגדרה ממתינה. חזור על Check לאחר התייצבות ההפעלה."));
        if (reasons.Any(x => x is "TEMP_PROFILE_RECORDED" or "PROFILE_LOAD_FAILED_RECORDED"))
            messages.Add(T("Recorded profile-load/temporary-profile reason: compare Windows User Profile Health and FSLogix logs before identity repair.",
                "Записана причина временного профиля/ошибки загрузки: до ремонта авторизации сопоставьте Windows User Profile Health и журналы FSLogix.",
                "נרשמה סיבת פרופיל זמני או כשל טעינה: השווה בריאות פרופיל Windows ויומני FSLogix לפני תיקון זהות."));
        if (reasons.Any(x => x is "INCLUDE_GROUP_MISMATCH_RECORDED" or "EXCLUDED_GROUP_RECORDED" or "LOCAL_PROFILE_EXISTS_RECORDED"))
            messages.Add(T("A recorded eligibility/local-profile reason may explain why a container was not used. Review intended configuration with IT; do not remove the local profile or change group membership.",
                "Записанная причина отбора или наличия локального профиля может объяснить неиспользование контейнера. Сверьте конфигурацию с IT; не удаляйте профиль и не меняйте группы.",
                "סיבת התאמה או פרופיל מקומי שנרשמה עשויה להסביר אי שימוש במכולה. בדוק תצורה עם IT; אין למחוק פרופיל או לשנות קבוצות."));
        if (RoamIdentity == "ENABLED")
            messages.Add(T("Legacy identity roaming is explicitly configured. Review Microsoft guidance; do not enable it on Intune-managed or Entra-joined devices and do not change this value automatically.",
                "Явно настроен устаревший перенос данных авторизации. Проверьте рекомендации Microsoft: не включайте его на устройствах под Intune или Entra joined; не меняйте параметр автоматически.",
                "נדידת זהות מדור קודם מוגדרת במפורש. בדוק הנחיות Microsoft; אין להפעילה במכשירים מנוהלי Intune או מצורפים ל-Entra, ואין לשנות ערך זה אוטומטית."));
        return messages.ToArray();
    }

    internal string Review()
    {
        if (Context != "CURRENT_USER")
            return T("Current-user desktop evidence unavailable.", "Данные текущего сеанса недоступны.", "מידע על ההפעלה הנוכחית אינו זמין.");
        var findings = ReviewFindings();
        return findings.Length == 0
            ? T("No specific review finding was established; current container state and cloud sign-in remain unverified.",
                "Конкретный признак для проверки не установлен; фактическое состояние контейнера и облачный вход не подтверждены.",
                "לא נקבע ממצא מסוים לבדיקה; מצב המכולה בפועל והכניסה בענן לא אומתו.")
            : string.Join(Environment.NewLine, findings);
    }

    internal string Format() => string.Join(Environment.NewLine, new[]
    {
        T("REMOTE DESKTOP / FSLOGIX — READ ONLY", "УДАЛЁННЫЙ РАБОЧИЙ СТОЛ / FSLOGIX — ТОЛЬКО ЧТЕНИЕ", "שולחן עבודה מרוחק / FSLOGIX — קריאה בלבד"),
        "Context: " + Context,
        "Session protocol: " + Protocol,
        Wts.Format(),
        "FSLogix service registration: " + ServiceRegistration,
        T("FSLogix service (SCM, read only)", "Служба FSLogix (SCM, только чтение)", "שירות FSLogix (SCM, קריאה בלבד)") +
            ": " + FsLogixService.Presence + " | " + FsLogixService.Startup + " | " + FsLogixService.Runtime +
            " | config=" + FsLogixService.ConfigEvidence + "; status=" + FsLogixService.StatusEvidence,
        "Profile Enabled: " + ProfileEnabled,
        "ODFC Enabled: " + OdfcEnabled,
        "Profile RoamIdentity: " + RoamIdentity,
        Storage.Format(),
        "Profile record (current user): " + ProfileRecord + " / " + ProfileReason + " | Error: " + ProfileError,
        "ODFC machine record (current user): " + OdfcMachineRecord + " / " + OdfcMachineReason + " | Error: " + OdfcMachineError,
        "ODFC user record: " + OdfcUserRecord + " / " + OdfcUserReason + " | Error: " + OdfcUserError,
        Review(),
        T("Registry records are hints and can be stale or shared across this user's sessions. RDP is not proof of RDS/AVD/VDI topology. Missing or inaccessible records, policy defaults, and recorded success do not verify a mounted or healthy container.",
            "Записи реестра — признаки: они могут быть устаревшими или общими для сеансов этого пользователя. RDP не доказывает топологию RDS/AVD/VDI. Отсутствие записи, отказ доступа, значения по умолчанию и записанный успех не подтверждают подключение или исправность контейнера.",
            "רשומות הרישום הן רמזים ועשויות להיות ישנות או משותפות להפעלות של משתמש זה. RDP אינו מוכיח טופולוגיית RDS/AVD/VDI. רשומות חסרות או לא נגישות, ברירות מחדל והצלחה רשומה אינן מוכיחות חיבור או תקינות מכולה."),
        T("Review container and identity-roaming configuration with IT. No paths, identifiers or raw values exported; no storage access, profile changes, service actions, mounts or logoff.",
            "Проверьте настройки контейнеров и переноса данных авторизации с IT. Пути, идентификаторы и необработанные значения не выводятся; нет доступа к хранилищу, изменения профиля, служб, подключения дисков или выхода из сеанса.",
            "בדוק תצורת מכולות ונדידת זהות עם IT. אין ייצוא נתיבים, מזהים או ערכים גולמיים; אין גישה לאחסון, שינוי פרופיל, פעולות שירות, חיבור דיסקים או יציאה מהפעלה.")
    });
}

internal static class DesktopEnvironmentProbe
{
    private const string Profiles = @"SOFTWARE\FSLogix\Profiles";
    private const string Odfc = @"SOFTWARE\Policies\FSLogix\ODFC";
    private const string OdfcUser = @"SOFTWARE\FSLogix\ODFC\Sessions";
    private const string Service = @"SYSTEM\CurrentControlSet\Services\frxsvc";
    private const int WtsClientProtocolType = 16;

    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Query(IntPtr server, int session, int infoClass,
        out IntPtr buffer, out uint bytes);

    [DllImport("wtsapi32.dll", EntryPoint = "WTSFreeMemory", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void Free(IntPtr buffer);

    private static string Protocol(int value) => value switch
    {
        0 => "CONSOLE", 2 => "RDP", 1 => "LEGACY", _ => "UNKNOWN"
    };

    private static string ReadProtocol(int session)
    {
        IntPtr buffer = IntPtr.Zero;
        try
        {
            if (!Query(IntPtr.Zero, session, WtsClientProtocolType, out buffer, out var bytes) ||
                buffer == IntPtr.Zero || bytes != sizeof(ushort)) return "UNKNOWN";
            return Protocol(unchecked((ushort)Marshal.ReadInt16(buffer)));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
        finally { if (buffer != IntPtr.Zero) Free(buffer); }
    }

    private static string Flag(int value) => value switch
    {
        0 => "DISABLED", 1 => "ENABLED", _ => "UNRECOGNIZED"
    };

    // Only documented values are interpreted. Nonzero normal status codes
    // are NOT errors. No raw status, reason, Windows Error or path is exported.
    private static string Status(int value) => value switch
    {
        0 => "SUCCESS_RECORDED",
        100 or 200 => "SETUP_PENDING_RECORDED",
        300 => "ALREADY_ATTACHED_RECORDED",
        11 or 12 => "OPEN_ATTACH_ERROR_RECORDED",
        25 => "SESSION_LIMIT_RECORDED",
        >= 1 and <= 28 => "OTHER_DOCUMENTED_ERROR_RECORDED",
        _ => "UNRECOGNIZED"
    };

    private static string Reason(int value) => value switch
    {
        0 => "ATTACHED_RECORDED",
        1 => "INCLUDE_GROUP_MISMATCH_RECORDED",
        2 => "EXCLUDED_GROUP_RECORDED",
        3 => "LOCAL_PROFILE_EXISTS_RECORDED",
        4 => "USER_TYPE_NOT_ELIGIBLE_RECORDED",
        5 => "UNSET_RECORDED",
        6 => "LEGACY_COMPONENT_DISABLED_RECORDED",
        7 => "TEMP_PROFILE_RECORDED",
        8 => "NOT_AVD_SESSION_RECORDED",
        9 => "PROFILE_LOAD_FAILED_RECORDED",
        _ => "UNRECOGNIZED"
    };

    // Microsoft's Reason codes clarify normal Status codes only.
    private static bool ReasonApplicable(int? status) => status is 0 or 100 or 200 or 300;

    private static int? ReadDword(RegistryKey key, string name)
    {
        var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return value is int number && key.GetValueKind(name) == RegistryValueKind.DWord ? number : null;
    }

    private static (string Status, string Reason, string Error) ReadRecord(RegistryKey root, string path)
    {
        try
        {
            using var key = root.OpenSubKey(path, writable: false);
            if (key is null) return ("NO_RECORD", "NO_RECORD", "NO_RECORD");
            var raw = key.GetValue("Status", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            var category = Classify(raw, raw is null ? null : key.GetValueKind("Status"), Status);
            if (raw is not int number || category is "UNRECOGNIZED" or "NOT_SET")
                return (category, "NOT_EVALUATED", "NOT_EVALUATED");
            if (number is >= 1 and <= 28)
            {
                string error = FsLogixRecordedError.Read(key, number);
                return ReadDword(key, "Status") == number
                    ? (category, "NOT_EVALUATED", error) : ("UNKNOWN", "UNKNOWN", "UNKNOWN");
            }
            if (!ReasonApplicable(number)) return (category, "NOT_EVALUATED", "NOT_EVALUATED");
            // Detect a changing Status around the Reason read. Equal samples
            // are not an atomic transaction or evidence of a current attach.
            // A stale Error value is never interpreted for a normal Status.
            var value = key.GetValue("Reason", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            var reason = Classify(value, value is null ? null : key.GetValueKind("Reason"), Reason);
            return ReadDword(key, "Status") == number
                ? (category, reason, "NOT_EVALUATED") : ("UNKNOWN", "UNKNOWN", "UNKNOWN");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return ("UNKNOWN", "UNKNOWN", "UNKNOWN"); }
    }

    private static string Classify(object? value, RegistryValueKind? kind, Func<int, string> classifier) =>
        value is null ? "NOT_SET" :
        value is int number && kind == RegistryValueKind.DWord ? classifier(number) : "UNRECOGNIZED";

    private static string ReadValue(RegistryKey root, string path, string name, Func<int, string> classifier, string absent)
    {
        try
        {
            using var key = root.OpenSubKey(path, writable: false);
            if (key is null) return absent;
            var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return Classify(value, value is null ? null : key.GetValueKind(name), classifier);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static string Registration(RegistryKey machine)
    {
        try
        {
            using var key = machine.OpenSubKey(Service, writable: false);
            return key is null ? "NOT_DETECTED" : "PRESENT";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static bool Own(DesktopUser target, int session, string sid) =>
        session > 0 && Identity.SessionId() == session && target.Verified && target.SameAsProcess &&
        !string.IsNullOrWhiteSpace(sid) &&
        string.Equals(target.Sid, sid, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(Identity.CurrentSid(), sid, StringComparison.OrdinalIgnoreCase) &&
        UserProfileHealth.IsLimitedCurrentUser();

    internal static DesktopEnvironmentSnapshot Capture(DesktopUser target)
    {
        try
        {
            int session = Identity.SessionId();
            string sid = Identity.CurrentSid();
            if (!Own(target, session, sid)) return DesktopEnvironmentSnapshot.Unknown;
            // SID only from the verified process token, never an arbitrary
            // input; validate the shape before using it as a registry segment.
            if (sid.Length > 184 || !sid.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase) ||
                sid[2..].Any(c => !char.IsAsciiDigit(c) && c != '-'))
                return DesktopEnvironmentSnapshot.Unknown;
            using var machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var user = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64);
            var profileRecord = ReadRecord(machine, Profiles + @"\Sessions\" + sid);
            var odfcRecord = ReadRecord(machine, Odfc + @"\Sessions\" + sid);
            var userRecord = ReadRecord(user, OdfcUser);
            var result = new DesktopEnvironmentSnapshot(
                "CURRENT_USER", ReadProtocol(session), Registration(machine),
                ReadValue(machine, Profiles, "Enabled", Flag, "NOT_SET"),
                ReadValue(machine, Odfc, "Enabled", Flag, "NOT_SET"),
                ReadValue(machine, Profiles, "RoamIdentity", Flag, "NOT_SET"),
                profileRecord.Status, odfcRecord.Status, userRecord.Status)
            {
                Wts = WtsSessionProbe.Capture(session),
                FsLogixService = WamServiceProbe.ReadFsLogixService(),
                Storage = FsLogixStorageProbe.Read(machine),
                ProfileReason = profileRecord.Reason,
                OdfcMachineReason = odfcRecord.Reason,
                OdfcUserReason = userRecord.Reason,
                ProfileError = profileRecord.Error,
                OdfcMachineError = odfcRecord.Error,
                OdfcUserError = userRecord.Error
            };
            return Own(target, session, sid) ? result : DesktopEnvironmentSnapshot.Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return DesktopEnvironmentSnapshot.Unknown; }
    }

    // Same production Capture path as Check; no identifiers or raw values.
    internal static int RunWorker()
    {
        var snapshot = Capture(UserScopeSupport.Resolve());
        Console.WriteLine(string.Join("|", new[]
        {
            "DESKTOP_ENV_V3", snapshot.Context, snapshot.Protocol, snapshot.Wts.CurrentState,
            snapshot.Wts.OtherAccountLabel, snapshot.ServiceRegistration,
            snapshot.ProfileEnabled, snapshot.OdfcEnabled, snapshot.RoamIdentity,
            snapshot.ProfileRecord, snapshot.ProfileReason, snapshot.OdfcMachineRecord,
            snapshot.OdfcMachineReason, snapshot.OdfcUserRecord, snapshot.OdfcUserReason,
            snapshot.FsLogixService.Presence, snapshot.FsLogixService.Startup, snapshot.FsLogixService.Runtime,
            snapshot.FsLogixService.ConfigEvidence, snapshot.FsLogixService.StatusEvidence,
            snapshot.ProfileError, snapshot.OdfcMachineError, snapshot.OdfcUserError
        }));
        return snapshot.Context == "CURRENT_USER" ? 0 : 2;
    }

    internal static bool SelfTest()
    {
        var unknown = DesktopEnvironmentSnapshot.Unknown;
        var fixture = new DesktopEnvironmentSnapshot("CURRENT_USER", "RDP", "PRESENT", "ENABLED",
            "DISABLED", "NOT_SET", "OPEN_ATTACH_ERROR_RECORDED", "NO_RECORD", "UNKNOWN");
        if (Protocol(0) != "CONSOLE" || Protocol(2) != "RDP" || Protocol(1) != "LEGACY" ||
            Protocol(3) != "UNKNOWN" || Flag(0) != "DISABLED" || Flag(1) != "ENABLED" ||
            Flag(2) != "UNRECOGNIZED" || Status(0) != "SUCCESS_RECORDED" ||
            Status(100) != "SETUP_PENDING_RECORDED" || Status(200) != "SETUP_PENDING_RECORDED" ||
            Status(300) != "ALREADY_ATTACHED_RECORDED" || Status(11) != "OPEN_ATTACH_ERROR_RECORDED" ||
            Status(12) != "OPEN_ATTACH_ERROR_RECORDED" || Status(25) != "SESSION_LIMIT_RECORDED" ||
            Status(28) != "OTHER_DOCUMENTED_ERROR_RECORDED" || Status(29) != "UNRECOGNIZED" ||
            Status(-1) != "UNRECOGNIZED" ||
            !ReasonApplicable(0) || !ReasonApplicable(100) || !ReasonApplicable(200) ||
            !ReasonApplicable(300) || ReasonApplicable(null) || ReasonApplicable(11) ||
            ReasonApplicable(25) || ReasonApplicable(999) ||
            Reason(0) != "ATTACHED_RECORDED" || Reason(1) != "INCLUDE_GROUP_MISMATCH_RECORDED" ||
            Reason(2) != "EXCLUDED_GROUP_RECORDED" || Reason(3) != "LOCAL_PROFILE_EXISTS_RECORDED" ||
            Reason(7) != "TEMP_PROFILE_RECORDED" || Reason(9) != "PROFILE_LOAD_FAILED_RECORDED" ||
            Reason(10) != "UNRECOGNIZED" || Reason(-1) != "UNRECOGNIZED" ||
            Classify(null, null, Flag) != "NOT_SET" ||
            Classify("private@example.invalid", RegistryValueKind.String, Flag) != "UNRECOGNIZED" ||
            Classify(1L, RegistryValueKind.QWord, Flag) != "UNRECOGNIZED" ||
            Classify(1, RegistryValueKind.DWord, Flag) != "ENABLED" ||
            Capture(new DesktopUser("fixture", "", false)) != unknown)
            return false;
        string previous = UiStrings.Language;
        try
        {
            var texts = new HashSet<string>(StringComparer.Ordinal);
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var baseline = fixture with { ProfileRecord = "SUCCESS_RECORDED", ProfileReason = "ATTACHED_RECORDED" };
                var limit = baseline with { ProfileRecord = "SESSION_LIMIT_RECORDED", ProfileReason = "NOT_EVALUATED" };
                var temporary = baseline with { ProfileReason = "TEMP_PROFILE_RECORDED" };
                var group = baseline with { ProfileReason = "EXCLUDED_GROUP_RECORDED" };
                var roaming = baseline with { RoamIdentity = "ENABLED" };
                var running = new WamServiceRow("frxsvc", "PRESENT", "AUTOMATIC", "RUNNING", "OK", "OK");
                var missing = new WamServiceRow("frxsvc", "MISSING", "UNKNOWN", "UNKNOWN", "MISSING", "MISSING");
                var stopped = baseline with { FsLogixService = running with { Runtime = "STOPPED" } };
                var disabled = baseline with { FsLogixService = running with { Startup = "DISABLED" } };
                var pending = baseline with { FsLogixService = running with { Runtime = "START_PENDING" } };
                var conflict = baseline with { FsLogixService = missing };
                var absent = baseline with { FsLogixService = missing, ServiceRegistration = "NOT_DETECTED", ProfileEnabled = "NOT_SET", OdfcEnabled = "NOT_SET" };
                var unknownService = baseline with { FsLogixService = running with { Runtime = "UNKNOWN", StatusEvidence = "ACCESS_DENIED" } };
                if ((baseline with { FsLogixService = running }).ReviewFindings().Length != 0 ||
                    absent.ReviewFindings().Length != 0 || unknownService.ReviewFindings().Length != 0 ||
                    (stopped with { ProfileEnabled = "NOT_SET", OdfcEnabled = "NOT_SET" }).ReviewFindings().Length != 0 ||
                    (stopped with { Context = "UNVERIFIED" }).ReviewFindings().Length != 0 ||
                    (stopped with { FsLogixService = running with { Runtime = "STOPPED", StatusEvidence = "ACCESS_DENIED" } }).ReviewFindings().Length != 0 ||
                    (baseline with { ServiceRegistration = "NOT_DETECTED", FsLogixService = running }).ReviewFindings().Length != 1 ||
                    (baseline with { FsLogixService = running with { Runtime = "UNKNOWN", StatusEvidence = "ACCESS_DENIED", Startup = "DISABLED" } }).ReviewFindings().Length != 1 ||
                    !stopped.Format().Contains("PRESENT | AUTOMATIC | STOPPED | config=OK; status=OK", StringComparison.Ordinal))
                    return false;
                var reviews = new[] { baseline.Review(), fixture.Review(), limit.Review(), temporary.Review(), group.Review(), roaming.Review(),
                    stopped.Review(), disabled.Review(), pending.Review(), conflict.Review() };
                if (reviews.Distinct(StringComparer.Ordinal).Count() != reviews.Length ||
                    !texts.Add(fixture.Format()) || !fixture.Format().Contains("OPEN_ATTACH_ERROR_RECORDED", StringComparison.Ordinal) ||
                    !unknown.Format().Contains("UNKNOWN", StringComparison.Ordinal) ||
                    fixture.Format().Contains("private@example.invalid", StringComparison.Ordinal))
                    return false;
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }
}
