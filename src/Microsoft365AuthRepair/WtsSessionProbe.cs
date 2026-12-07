using System.Diagnostics;
using System.Runtime.InteropServices;

namespace Microsoft365AuthRepair;

// Advisory evidence only. WTS account labels are not SID attribution.
// No account labels, session IDs or station names leave this probe.
// https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsenumeratesessionsw
// https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/ne-wtsapi32-wts_connectstate_class
internal sealed record WtsSessionEvidence(string CurrentState, string OtherAccountLabel)
{
    internal static WtsSessionEvidence Unknown { get; } = new("UNKNOWN", "UNVERIFIED");
    internal string Format() => string.Join(Environment.NewLine, new[]
    {
        "WTS current connection state: " + CurrentState,
        "WTS other session (matching account label): " + OtherAccountLabel,
        UpdateUiText.T(
            "Only visible local sessions are sampled. Account-label matches are not SID verification; a disconnected session can retain user data and applications. Missing or denied observations do not prove isolation. RemoteApp mode and sessions on other hosts are not established.",
            "Проверяются только видимые локальные сеансы. Совпадение имени аккаунта не подтверждает SID; отключённый сеанс может сохранять данные и приложения. Отсутствие данных или отказ доступа не доказывают изоляцию. Режим RemoteApp и сеансы на других узлах не подтверждены.",
            "נדגמות רק הפעלות מקומיות גלויות. התאמת שם חשבון אינה אימות SID; הפעלה מנותקת עשויה לשמור נתוני משתמש ויישומים. מידע חסר או גישה חסומה אינם מוכיחים בידוד. מצב RemoteApp והפעלות במארחים אחרים לא אומתו.")
    });
}

internal static class WtsSessionProbe
{
    private const int UserNameClass = 5, DomainClass = 7, StateClass = 8;
    private const int MaxSessions = 64;
    [StructLayout(LayoutKind.Sequential)]
    private struct SessionInfo
    {
        internal uint Id;
        internal IntPtr StationName;
        internal int State;
    }

    [DllImport("wtsapi32.dll", EntryPoint = "WTSEnumerateSessionsW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Enumerate(IntPtr server, uint reserved, uint version, out IntPtr buffer, out uint count);

    [DllImport("wtsapi32.dll", EntryPoint = "WTSQuerySessionInformationW", ExactSpelling = true, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool Query(IntPtr server, uint session, int infoClass, out IntPtr buffer, out uint bytes);

    [DllImport("wtsapi32.dll", EntryPoint = "WTSFreeMemory", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern void Free(IntPtr buffer);

    private static string State(int? value) => value switch
    {
        0 => "ACTIVE", 1 => "CONNECTED", 2 => "CONNECTING", 3 => "SHADOW",
        4 => "DISCONNECTED", 5 => "IDLE", 6 => "LISTEN", 7 => "RESET",
        8 => "DOWN", 9 => "INITIALIZING", _ => "UNKNOWN"
    };

    private static int? ReadState(uint session)
    {
        IntPtr buffer = IntPtr.Zero;
        try
        {
            return Query(IntPtr.Zero, session, StateClass, out buffer, out var bytes) &&
                buffer != IntPtr.Zero && bytes == sizeof(int) ? Marshal.ReadInt32(buffer) : null;
        }
        finally { if (buffer != IntPtr.Zero) Free(buffer); }
    }

    private static string? ReadLabel(uint session, int infoClass)
    {
        IntPtr buffer = IntPtr.Zero;
        try
        {
            if (!Query(IntPtr.Zero, session, infoClass, out buffer, out var bytes) ||
                buffer == IntPtr.Zero || bytes < 2 || bytes > 1024 || bytes % 2 != 0)
                return null;
            var raw = Marshal.PtrToStringUni(buffer, (int)(bytes / 2));
            if (raw is null || raw[^1] != '\0') return null;
            var value = raw[..^1];
            return string.IsNullOrWhiteSpace(value) || value.Any(char.IsControl) ? null : value;
        }
        finally { if (buffer != IntPtr.Zero) Free(buffer); }
    }

    private static (string User, string Domain)? Account(uint session)
    {
        var user = ReadLabel(session, UserNameClass);
        var domain = ReadLabel(session, DomainClass);
        return user is not null && domain is not null ? (user, domain) : null;
    }

    private static bool Match((string User, string Domain)? first, (string User, string Domain)? second) =>
        first is { } a && second is { } b &&
        string.Equals(a.User, b.User, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Domain, b.Domain, StringComparison.OrdinalIgnoreCase);

    private static string Category(bool disconnected, bool other, bool incomplete) =>
        disconnected ? "DISCONNECTED_LABEL_MATCH" : other ? "OTHER_LABEL_MATCH" :
        incomplete ? "UNVERIFIED" : "NOT_OBSERVED";

    // Called only within the existing optional, single-flight desktop probe.
    // The iteration budget is not a native-call cancellation guarantee.
    internal static WtsSessionEvidence Capture(int session)
    {
        if (session <= 0 || Identity.SessionId() != session) return WtsSessionEvidence.Unknown;
        IntPtr buffer = IntPtr.Zero;
        string current = "UNKNOWN";
        try
        {
            uint id = (uint)session;
            current = State(ReadState(id));
            var first = Account(id);
            if (first is null || !Enumerate(IntPtr.Zero, 0, 1, out buffer, out var count) ||
                buffer == IntPtr.Zero || count == 0 || count > MaxSessions)
                return new(current, "UNVERIFIED");
            var watch = Stopwatch.StartNew();
            bool seenCurrent = false, disconnected = false, other = false, incomplete = false;
            var seen = new HashSet<uint>();
            int stride = Marshal.SizeOf<SessionInfo>();
            for (int index = 0; index < count; index++)
            {
                if (watch.ElapsedMilliseconds >= 1000) { incomplete = true; break; }
                var row = Marshal.PtrToStructure<SessionInfo>(IntPtr.Add(buffer, index * stride));
                if (row.Id == 0) continue;
                if (!seen.Add(row.Id)) { incomplete = true; continue; }
                if (row.Id == id) { seenCurrent = true; continue; }
                // Listeners have no logged-on user. Other uncertain states
                // are still sampled; a missing label stays unverified.
                if (row.State == 6) continue;
                var label = Account(row.Id);
                if (label is null) { incomplete = true; continue; }
                if (!Match(first, label)) continue;
                var state = ReadState(row.Id);
                // Recheck label and state, not an atomic session transaction.
                if (!Match(label, Account(row.Id)) || state is null || State(state) == "UNKNOWN")
                { incomplete = true; continue; }
                if (state == 4) disconnected = true;
                else if (state != 6) other = true;
            }
            if (Identity.SessionId() != session || !Match(first, Account(id))) return WtsSessionEvidence.Unknown;
            string after = State(ReadState(id));
            if (current != after) current = "UNKNOWN";
            return new(current, Category(disconnected, other, incomplete || !seenCurrent));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new(current, "UNVERIFIED"); }
        finally { if (buffer != IntPtr.Zero) Free(buffer); }
    }

    internal static bool SelfTest()
    {
        var first = ("fixture-person", "fixture-domain");
        var evidence = new WtsSessionEvidence("ACTIVE", Category(true, false, true));
        return State(0) == "ACTIVE" && State(4) == "DISCONNECTED" &&
            State(6) == "LISTEN" && State(9) == "INITIALIZING" &&
            State(null) == "UNKNOWN" && State(10) == "UNKNOWN" &&
            Match(first, ("FIXTURE-PERSON", "FIXTURE-DOMAIN")) &&
            !Match(first, ("fixture-person", "different")) && !Match(first, null) &&
            Category(false, false, true) == "UNVERIFIED" &&
            Category(false, false, false) == "NOT_OBSERVED" &&
            Category(false, true, true) == "OTHER_LABEL_MATCH" &&
            Category(true, true, true) == "DISCONNECTED_LABEL_MATCH" &&
            Capture(0) == WtsSessionEvidence.Unknown &&
            !evidence.Format().Contains(first.Item1, StringComparison.Ordinal) &&
            !evidence.Format().Contains(first.Item2, StringComparison.Ordinal);
    }
}
