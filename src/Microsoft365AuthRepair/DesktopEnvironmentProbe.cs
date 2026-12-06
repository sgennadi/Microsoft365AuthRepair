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

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal string Format() => string.Join(Environment.NewLine, new[]
    {
        T("REMOTE DESKTOP / FSLOGIX — READ ONLY", "УДАЛЁННЫЙ РАБОЧИЙ СТОЛ / FSLOGIX — ТОЛЬКО ЧТЕНИЕ", "שולחן עבודה מרוחק / FSLOGIX — קריאה בלבד"),
        "Context: " + Context,
        "Session protocol: " + Protocol,
        "FSLogix service registration: " + ServiceRegistration,
        "Profile Enabled: " + ProfileEnabled,
        "ODFC Enabled: " + OdfcEnabled,
        "Profile RoamIdentity: " + RoamIdentity,
        "Profile record (current user): " + ProfileRecord,
        "ODFC machine record (current user): " + OdfcMachineRecord,
        "ODFC user record: " + OdfcUserRecord,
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
    // are NOT errors. No raw status, Reason, Windows Error or path is exported.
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
            var result = new DesktopEnvironmentSnapshot(
                "CURRENT_USER", ReadProtocol(session), Registration(machine),
                ReadValue(machine, Profiles, "Enabled", Flag, "NOT_SET"),
                ReadValue(machine, Odfc, "Enabled", Flag, "NOT_SET"),
                ReadValue(machine, Profiles, "RoamIdentity", Flag, "NOT_SET"),
                ReadValue(machine, Profiles + @"\Sessions\" + sid, "Status", Status, "NO_RECORD"),
                ReadValue(machine, Odfc + @"\Sessions\" + sid, "Status", Status, "NO_RECORD"),
                ReadValue(user, OdfcUser, "Status", Status, "NO_RECORD"));
            return Own(target, session, sid) ? result : DesktopEnvironmentSnapshot.Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return DesktopEnvironmentSnapshot.Unknown; }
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
                if (!texts.Add(fixture.Format()) || !fixture.Format().Contains("OPEN_ATTACH_ERROR_RECORDED", StringComparison.Ordinal) ||
                    !unknown.Format().Contains("UNKNOWN", StringComparison.Ordinal) ||
                    fixture.Format().Contains("private@example.invalid", StringComparison.Ordinal))
                    return false;
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }
}
