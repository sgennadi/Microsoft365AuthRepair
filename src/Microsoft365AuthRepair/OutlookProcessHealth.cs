using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Microsoft365AuthRepair;

// Fixed categorical UI observations only. Never used in Allowed(), repair
// decisions, operation history, anonymous reports, or process termination.
internal enum OutlookWindowState { Unverified, NotObserved, NoMainWindow, Responsive, RepeatedTimeout, MixedOrChanging }

internal sealed record OutlookProcessSnapshot(OutlookWindowState Classic, OutlookWindowState New)
{
    internal static OutlookProcessSnapshot Unknown { get; } = new(OutlookWindowState.Unverified, OutlookWindowState.Unverified);
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private static string Label(OutlookWindowState state) => state switch
    {
        OutlookWindowState.NotObserved => T("No matching process observed in this session", "Подходящий процесс в сеансе не обнаружен", "לא נצפה תהליך מתאים בהפעלה זו"),
        OutlookWindowState.NoMainWindow => T("Process observed; no main window found", "Процесс обнаружен; главное окно не найдено", "נמצא תהליך; לא נמצא חלון ראשי"),
        OutlookWindowState.Responsive => T("Main-window samples responded", "Главное окно ответило на проверки", "דגימות החלון הראשי הגיבו"),
        OutlookWindowState.RepeatedTimeout => T("Two bounded window checks timed out", "Две ограниченные проверки окна завершились тайм-аутом", "שתי בדיקות חלון מוגבלות חרגו מהזמן"),
        OutlookWindowState.MixedOrChanging => T("Mixed or changing window observations", "Неоднородные или изменившиеся результаты проверки окна", "תצפיות חלון מעורבות או משתנות"),
        _ => T("Unverified", "Не подтверждено", "לא אומת")
    };
    internal string Format() =>
        T("Outlook process health (local advisory)", "Состояние процессов Outlook (локальная проверка)", "מצב תהליכי Outlook (בדיקה מקומית)") +
        Environment.NewLine + "Classic Outlook: " + Label(Classic) +
        Environment.NewLine + "New Outlook: " + Label(New) +
        Environment.NewLine + T(
            "Fixed process-name sample in this user's desktop session only. Window responses do not prove application health, Loading state or sign-in. Shared WebView2 processes are not attributed. No process is stopped.",
            "Выборка по фиксированным именам процессов только в сеансе текущего пользователя. Ответ окна не доказывает исправность приложения, состояние Loading или вход. Общие процессы WebView2 не привязаны к Outlook. Процессы не завершаются.",
            "דגימה לפי שמות תהליכים קבועים בהפעלת המשתמש בלבד. תגובת חלון אינה מאמתת תקינות, טעינה או כניסה. תהליכי WebView2 משותפים אינם משויכים. אין סיום תהליכים.");
}

internal static class OutlookProcessHealth
{
    private const int MaxCandidates = 3;
    private const uint QueryLimitedInformation = 0x1000, TokenQuery = 0x0008;
    private const uint WindowTimeoutMs = 500;
    private const uint WmNull = 0, Flags = 0x0001 | 0x0002 | 0x0020;
    private const int ErrorTimeout = 1460;
    private const int WorkerSeconds = 18;
    private enum Ownership { Own, Other, Unknown }
    private enum WindowReply { Response, Timeout, Unknown }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, uint pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool OpenProcessToken(SafeProcessHandle process, uint access, out SafeAccessTokenHandle token);
    [DllImport("user32.dll", SetLastError = true)]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", SetLastError = true)]
    private static extern IntPtr SendMessageTimeout(IntPtr window, uint message, UIntPtr wParam,
        IntPtr lParam, uint flags, uint timeout, out UIntPtr result);

    private static bool Context(string sid, int session) =>
        session != 0 && Identity.SessionId() == session &&
        string.Equals(sid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase) &&
        UserProfileHealth.IsLimitedCurrentUser();

    private static Ownership Owner(SafeProcessHandle handle, string sid)
    {
        if (handle.IsInvalid || !OpenProcessToken(handle, TokenQuery, out var token)) return Ownership.Unknown;
        using (token)
        using (var identity = new WindowsIdentity(token.DangerousGetHandle()))
        {
            string? owner = identity.User?.Value;
            return owner is null ? Ownership.Unknown :
                string.Equals(owner, sid, StringComparison.OrdinalIgnoreCase) ? Ownership.Own : Ownership.Other;
        }
    }

    // Revalidate window ownership around both observations. No title, path,
    // command line or memory read. A zero return with an unspecified Win32
    // error is not a timeout (Microsoft SendMessageTimeoutW documentation).
    private static bool WindowMatches(Process process, IntPtr window, string sid, int session, SafeProcessHandle handle)
    {
        if (window == IntPtr.Zero || process.HasExited || process.SessionId != session ||
            Owner(handle, sid) != Ownership.Own || !IsWindowVisible(window) ||
            GetWindowThreadProcessId(window, out uint pid) == 0 || pid != (uint)process.Id)
            return false;
        process.Refresh();
        return !process.HasExited && process.MainWindowHandle == window;
    }

    private static WindowReply Reply(IntPtr window)
    {
        IntPtr returned = SendMessageTimeout(window, WmNull, UIntPtr.Zero, IntPtr.Zero, Flags,
            WindowTimeoutMs, out _);
        int error = Marshal.GetLastWin32Error();
        return returned != IntPtr.Zero ? WindowReply.Response :
            error == ErrorTimeout ? WindowReply.Timeout : WindowReply.Unknown;
    }

    private static OutlookWindowState Interpret(WindowReply first, WindowReply second) =>
        first == WindowReply.Response && second == WindowReply.Response ? OutlookWindowState.Responsive :
        first == WindowReply.Timeout && second == WindowReply.Timeout ? OutlookWindowState.RepeatedTimeout :
        first == WindowReply.Unknown || second == WindowReply.Unknown ? OutlookWindowState.Unverified :
        OutlookWindowState.MixedOrChanging;

    private static OutlookWindowState Observe(Process process, SafeProcessHandle handle, string sid, int session)
    {
        process.Refresh();
        var window = process.MainWindowHandle;
        if (window == IntPtr.Zero) return process.HasExited ? OutlookWindowState.Unverified : OutlookWindowState.NoMainWindow;
        if (!WindowMatches(process, window, sid, session, handle)) return OutlookWindowState.Unverified;
        var first = Reply(window);
        if (!WindowMatches(process, window, sid, session, handle)) return OutlookWindowState.Unverified;
        Thread.Sleep(250);
        if (!WindowMatches(process, window, sid, session, handle)) return OutlookWindowState.Unverified;
        var second = Reply(window);
        return WindowMatches(process, window, sid, session, handle)
            ? Interpret(first, second) : OutlookWindowState.Unverified;
    }

    private static OutlookWindowState Summarize(IReadOnlyList<OutlookWindowState> observations)
    {
        if (observations.Count == 0) return OutlookWindowState.NotObserved;
        if (observations.Any(x => x == OutlookWindowState.Unverified)) return OutlookWindowState.Unverified;
        return observations.All(x => x == observations[0]) ? observations[0] : OutlookWindowState.MixedOrChanging;
    }

    private static OutlookWindowState CaptureClient(string name, string sid, int session)
    {
        var candidates = Process.GetProcessesByName(name);
        try
        {
            var observations = new List<OutlookWindowState>(MaxCandidates);
            int inspected = 0;
            foreach (var process in candidates)
            {
                if (process.SessionId != session) continue;
                if (++inspected > MaxCandidates) return OutlookWindowState.Unverified;
                using var handle = OpenProcess(QueryLimitedInformation, false, (uint)process.Id);
                var owner = Owner(handle, sid);
                if (owner == Ownership.Other) continue;
                if (owner != Ownership.Own || process.HasExited ||
                    !Context(sid, session)) return OutlookWindowState.Unverified;
                observations.Add(Observe(process, handle, sid, session));
            }
            return Summarize(observations);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return OutlookWindowState.Unverified; }
        finally { foreach (var process in candidates) process.Dispose(); }
    }

    // No input other than the fixed worker switch. Exit codes never include
    // exception text. Parent and child both enforce the limited-user guard.
    internal static int RunWorker()
    {
        try
        {
            string sid = Identity.CurrentSid();
            int session = Identity.SessionId();
            if (!Context(sid, session)) return 3;
            var classic = CaptureClient("OUTLOOK", sid, session);
            var modern = CaptureClient("olk", sid, session);
            if (!Context(sid, session)) return 3;
            using var writer = new StreamWriter(Console.OpenStandardOutput(), new System.Text.UTF8Encoding(false),
                1024, leaveOpen: true);
            writer.WriteLine("OUTLOOK_PROCESS_V1|" + classic + "|" + modern);
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    private static bool ParseState(string input, out OutlookWindowState state) =>
        Enum.TryParse(input, ignoreCase: false, out state) && Enum.IsDefined(state) && input == state.ToString();

    internal static OutlookProcessSnapshot Parse(string output)
    {
        if (output.Length > 128) return OutlookProcessSnapshot.Unknown;
        var fields = output.TrimEnd('\r', '\n').Split('|');
        return fields.Length == 3 && fields[0] == "OUTLOOK_PROCESS_V1" &&
            ParseState(fields[1], out var classic) && ParseState(fields[2], out var modern)
            ? new(classic, modern) : OutlookProcessSnapshot.Unknown;
    }

    internal static OutlookProcessSnapshot Capture(string sid)
    {
        try
        {
            int session = Identity.SessionId();
            if (!Context(sid, session)) return OutlookProcessSnapshot.Unknown;
            var result = ExternalCommand.Run(System.Windows.Forms.Application.ExecutablePath,
                ["--read-only-outlook-process-health"], WorkerSeconds);
            return result.ExitCode == 0 && result.StdErr.Length == 0 && Context(sid, session)
                ? Parse(result.StdOut) : OutlookProcessSnapshot.Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return OutlookProcessSnapshot.Unknown; }
    }

    internal static bool SelfTest()
    {
        var expected = new OutlookProcessSnapshot(OutlookWindowState.Responsive, OutlookWindowState.RepeatedTimeout);
        if (Parse("OUTLOOK_PROCESS_V1|Responsive|RepeatedTimeout\r\n") != expected ||
            Parse("OUTLOOK_PROCESS_V1|1|Responsive") != OutlookProcessSnapshot.Unknown ||
            Parse("OUTLOOK_PROCESS_V1|responsive|RepeatedTimeout") != OutlookProcessSnapshot.Unknown ||
            Parse("OUTLOOK_PROCESS_V1|Responsive|person@example.invalid") != OutlookProcessSnapshot.Unknown ||
            Parse("OUTLOOK_PROCESS_V1|Responsive|RepeatedTimeout|extra") != OutlookProcessSnapshot.Unknown ||
            Parse("OUTLOOK_PROCESS_V1|Responsive|RepeatedTimeout\nprivate") != OutlookProcessSnapshot.Unknown ||
            Parse(new string('x', 129)) != OutlookProcessSnapshot.Unknown ||
            Interpret(WindowReply.Response, WindowReply.Response) != OutlookWindowState.Responsive ||
            Interpret(WindowReply.Timeout, WindowReply.Timeout) != OutlookWindowState.RepeatedTimeout ||
            Interpret(WindowReply.Response, WindowReply.Timeout) != OutlookWindowState.MixedOrChanging ||
            Interpret(WindowReply.Timeout, WindowReply.Unknown) != OutlookWindowState.Unverified ||
            Summarize([]) != OutlookWindowState.NotObserved ||
            Summarize([OutlookWindowState.NoMainWindow]) != OutlookWindowState.NoMainWindow ||
            Summarize([OutlookWindowState.Responsive, OutlookWindowState.RepeatedTimeout]) != OutlookWindowState.MixedOrChanging ||
            Summarize([OutlookWindowState.Responsive, OutlookWindowState.Unverified]) != OutlookWindowState.Unverified ||
            Capture("invalid") != OutlookProcessSnapshot.Unknown ||
            (Identity.IsElevated() && RunWorker() != 3)) return false;
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var formatted = expected.Format();
                if (!formatted.Contains("Classic Outlook:", StringComparison.Ordinal) ||
                    !formatted.Contains("New Outlook:", StringComparison.Ordinal) ||
                    !formatted.Contains("WebView2", StringComparison.Ordinal)) return false;
            }
        }
        finally { UiStrings.Language = previous; }
        return true;
    }
}
