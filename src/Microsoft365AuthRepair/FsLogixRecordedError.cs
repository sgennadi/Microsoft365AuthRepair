using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Microsoft365AuthRepair;

// FSLogix Error is a separate Windows system error, not the FSLogix Status
// or Reason. Only recognize an explicit DWORD and a narrow direct Win32
// allowlist; never reinterpret a low word of arbitrary HRESULT/NTSTATUS.
internal static class FsLogixRecordedError
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal readonly record struct Number(string State, uint Value)
    {
        internal string Classify(Func<int, string> classifier) =>
            State == "DWORD" ? classifier(unchecked((int)Value)) : State;
    }
    private const uint Dword = 4;
    private const int Success = 0, Missing = 2, MoreData = 234;

    [DllImport("advapi32.dll", EntryPoint = "RegQueryValueExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int Query(SafeRegistryHandle key, string name, IntPtr reserved,
        out uint type, out uint data, ref uint bytes);

    // Fixed scalar names only; a wrong-typed or oversized value cannot
    // cause arbitrary registry text or blobs to enter managed memory.
    internal static Number ReadNumber(RegistryKey key, string name)
    {
        if (name is not ("Status" or "Reason" or "Error" or "Enabled" or "RoamIdentity"))
            return new("UNKNOWN", 0);
        uint bytes = sizeof(uint);
        int status = Query(key.Handle, name, IntPtr.Zero, out uint type, out uint value, ref bytes);
        if (status == Missing) return new("NOT_SET", 0);
        if (status == MoreData || status == Success && (type != Dword || bytes != sizeof(uint)))
            return new("UNRECOGNIZED", 0);
        return status == Success ? new("DWORD", value) : new("UNKNOWN", 0);
    }

    internal static string Category(uint value) => value switch
    {
        0 => "ZERO_RECORDED",
        5 => "ACCESS_DENIED_RECORDED",
        32 or 33 => "SHARING_OR_LOCK_RECORDED",
        2 or 3 => "PATH_NOT_FOUND_RECORDED",
        53 or 67 => "NETWORK_PATH_RECORDED",
        64 or 121 => "NETWORK_INTERRUPTED_RECORDED",
        39 or 112 => "CAPACITY_RECORDED",
        _ => "OTHER_ERROR_RECORDED"
    };

    internal static string Read(RegistryKey key, int expectedStatus)
    {
        if (expectedStatus is < 1 or > 28) return "NOT_EVALUATED";
        try
        {
            var expected = new Number("DWORD", (uint)expectedStatus);
            if (ReadNumber(key, "Status") != expected) return "UNKNOWN";
            var first = ReadNumber(key, "Error");
            var second = ReadNumber(key, "Error");
            if (first != second || ReadNumber(key, "Status") != expected) return "UNKNOWN";
            return first.State == "DWORD" ? Category(first.Value) : first.State;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    // Only matching records with a documented error Status. No cross-record
    // pairing or inference of the affected resource, host or current owner.
    internal static string? Guidance(string status, string category)
    {
        if (status is not ("OPEN_ATTACH_ERROR_RECORDED" or "SESSION_LIMIT_RECORDED" or "OTHER_DOCUMENTED_ERROR_RECORDED"))
            return null;
        return category switch
        {
            "ACCESS_DENIED_RECORDED" => T("Recorded Windows access denial. Review the failed operation and permissions with IT, including SMB/NTFS permissions if applicable. Do not change ACLs automatically.",
                "Записан отказ доступа Windows. Проверьте с IT операцию и права, в том числе SMB/NTFS, если применимо. Не меняйте ACL автоматически.",
                "מתועד סירוב גישה של Windows. בדוק עם IT את הפעולה וההרשאות, כולל SMB/NTFS לפי הצורך. אין לשנות ACL אוטומטית."),
            "SHARING_OR_LOCK_RECORDED" => T("Recorded sharing or lock violation. Ask IT to check session ownership and storage-side handles for the affected operation. This does not establish a current VHDX lock. Do not close handles or detach disks.",
                "Записано нарушение совместного доступа или блокировки. Проверьте с IT владельцев сеансов и открытые дескрипторы на хранилище для этой операции. Текущая блокировка VHDX не доказана. Не закрывайте дескрипторы и не отключайте диски.",
                "מתועדת הפרת שיתוף או נעילה. בדוק עם IT בעלות על הפעלות וידיות פתוחות באחסון לפעולה זו. אין הוכחה לנעילת VHDX כעת. אין לסגור ידיות או לנתק דיסקים."),
            "PATH_NOT_FOUND_RECORDED" => T("Recorded missing file or path. Review the intended location and relevant session logs with IT; do not create or replace a container.",
                "Записано отсутствие файла или пути. Проверьте с IT ожидаемое расположение и журналы сеанса; не создавайте и не заменяйте контейнер.",
                "מתועד קובץ או נתיב חסר. בדוק עם IT את המיקום הצפוי ויומני ההפעלה; אין ליצור או להחליף מכולה."),
            "NETWORK_PATH_RECORDED" => T("Recorded network path/name failure. Review configured storage location, name resolution and connectivity from the affected host with IT.",
                "Записана ошибка сетевого пути или имени. Проверьте с IT конфигурацию хранилища, разрешение имён и связь с проблемного хоста.",
                "מתועד כשל נתיב או שם רשת. בדוק עם IT את תצורת האחסון, פתרון השמות והקישוריות מהמארח המושפע."),
            "NETWORK_INTERRUPTED_RECORDED" => T("Recorded network interruption or timeout. Review storage/network logs and the time of the affected operation with IT.",
                "Записан сетевой обрыв или тайм-аут. Проверьте с IT журналы сети и хранилища и время операции.",
                "מתועד ניתוק רשת או פקיעת זמן. בדוק עם IT את יומני האחסון והרשת ואת זמן הפעולה."),
            "CAPACITY_RECORDED" => T("Recorded disk-full error. Ask IT to check actual free capacity and applicable quotas. Do not resize, compact or delete a live container.",
                "Записана ошибка заполнения диска. Проверьте с IT фактическое свободное место и квоты. Не меняйте размер, не сжимайте и не удаляйте рабочий контейнер.",
                "מתועדת שגיאת דיסק מלא. בדוק עם IT נפח פנוי ומכסות. אין לשנות גודל, לכווץ או למחוק מכולה פעילה."),
            _ => null
        };
    }

    internal static bool SelfTest()
    {
        var cases = new (uint Code, string Expected)[]
        {
            (0, "ZERO_RECORDED"), (5, "ACCESS_DENIED_RECORDED"),
            (32, "SHARING_OR_LOCK_RECORDED"), (33, "SHARING_OR_LOCK_RECORDED"),
            (2, "PATH_NOT_FOUND_RECORDED"), (3, "PATH_NOT_FOUND_RECORDED"),
            (53, "NETWORK_PATH_RECORDED"), (67, "NETWORK_PATH_RECORDED"),
            (64, "NETWORK_INTERRUPTED_RECORDED"), (121, "NETWORK_INTERRUPTED_RECORDED"),
            (39, "CAPACITY_RECORDED"), (112, "CAPACITY_RECORDED"),
            (0x80070005, "OTHER_ERROR_RECORDED"), (uint.MaxValue, "OTHER_ERROR_RECORDED")
        };
        if (cases.Any(x => Category(x.Code) != x.Expected)) return false;
        const string status = "OPEN_ATTACH_ERROR_RECORDED";
        var old = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var known = cases.Select(x => x.Expected).Distinct().Where(x => x is not ("ZERO_RECORDED" or "OTHER_ERROR_RECORDED")).ToArray();
                var messages = known.Select(x => Guidance(status, x)).ToArray();
                if (messages.Any(x => x is null) || messages.Distinct().Count() != known.Length ||
                    Guidance("SUCCESS_RECORDED", "SHARING_OR_LOCK_RECORDED") is not null ||
                    Guidance("SETUP_PENDING_RECORDED", "ACCESS_DENIED_RECORDED") is not null ||
                    Guidance("UNKNOWN", "CAPACITY_RECORDED") is not null ||
                    Guidance(status, "UNKNOWN") is not null || Guidance(status, "UNRECOGNIZED") is not null)
                    return false;
                var env = new DesktopEnvironmentSnapshot("CURRENT_USER", "RDP", "PRESENT", "ENABLED",
                    "DISABLED", "NOT_SET", status, "NO_RECORD", "SUCCESS_RECORDED")
                {
                    ProfileError = "SHARING_OR_LOCK_RECORDED",
                    OdfcUserError = "CAPACITY_RECORDED"
                };
                if (env.ReviewFindings().Length != 2 ||
                    !env.ReviewFindings().Any(x => x.StartsWith("Profile — ", StringComparison.Ordinal)) ||
                    env.ReviewFindings().Any(x => x.StartsWith("ODFC user — ", StringComparison.Ordinal)) ||
                    (env with { Context = "UNVERIFIED" }).ReviewFindings().Length != 0)
                    return false;
            }
        }
        finally { UiStrings.Language = old; }
        return true;
    }
}
