using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Microsoft365AuthRepair;

internal sealed record UserProfileHealthSnapshot(string Context, string ProfileType, string Hive,
    string ProfileRoot, string LocalAppData, string Broker, string IdentityCache,
    string OneAuth, string TokenCache, string TokenAccounts)
{
    internal static UserProfileHealthSnapshot Unknown => new("UNVERIFIED", "UNKNOWN", "UNKNOWN",
        "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN");
    private static bool CacheOkay(string state) => state is "ACCESSIBLE" or "MISSING";
    internal bool ReadyForCleanup => Context == "CURRENT_USER" &&
        ProfileType is "LOCAL" or "ROAMING" && Hive == "LOADED" &&
        ProfileRoot == "ACCESSIBLE" && LocalAppData == "ACCESSIBLE" &&
        CacheOkay(Broker) && CacheOkay(IdentityCache) && CacheOkay(OneAuth) &&
        CacheOkay(TokenCache) && CacheOkay(TokenAccounts);

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    // Observed blockers and incomplete coverage are different facts.
    // Do not infer a profile fault from UNKNOWN or from absent optional caches.
    internal bool HasUnverifiedPrerequisites => Context != "CURRENT_USER" ||
        ProfileType == "UNKNOWN" || Hive == "UNKNOWN" ||
        new[] { ProfileRoot, LocalAppData, Broker, IdentityCache, OneAuth, TokenCache, TokenAccounts }
            .Contains("UNKNOWN", StringComparer.Ordinal);

    internal string[] ObservedProblems()
    {
        if (Context != "CURRENT_USER") return [];
        var findings = new List<string>();
        if (ProfileType == "TEMPORARY")
            findings.Add(T("Windows reported a temporary profile.", "Windows сообщает о временном профиле.", "Windows דיווח על פרופיל זמני."));
        else if (ProfileType == "MANDATORY")
            findings.Add(T("Windows reported a mandatory profile.", "Windows сообщает об обязательном профиле (mandatory).", "Windows דיווח על פרופיל חובה."));
        if (Hive == "MISSING")
            findings.Add(T("The current-user registry hive or Software key was not found.", "Не обнаружен раздел реестра текущего пользователя или ключ Software.", "כוורת הרישום של המשתמש הנוכחי או מפתח Software לא נמצאו."));
        else if (Hive == "DENIED")
            findings.Add(T("Read access to the current-user registry hive was denied.", "Отказано в чтении реестра текущего пользователя.", "הגישה לקריאת הרישום של המשתמש הנוכחי נדחתה."));
        void DirectoryFinding(string label, string state, bool required)
        {
            string? reason = state switch
            {
                "MISSING" when required => T("required directory not found", "обязательный каталог не найден", "תיקייה נדרשת לא נמצאה"),
                "DENIED" => T("read access denied", "доступ на чтение запрещён", "גישה לקריאה נדחתה"),
                "REDIRECTED" => T("redirected or unsupported local path", "перенаправленный или неподдерживаемый локальный путь", "נתיב מנותב או מקומי לא נתמך"),
                "NOT_DIRECTORY" => T("expected directory is not a directory", "ожидаемый каталог не является каталогом", "הנתיב הצפוי אינו תיקייה"),
                _ => null
            };
            if (reason is not null) findings.Add(label + ": " + reason);
        }
        DirectoryFinding(T("Profile directory", "Каталог профиля", "תיקיית פרופיל"), ProfileRoot, true);
        DirectoryFinding("LocalAppData", LocalAppData, true);
        DirectoryFinding("AAD BrokerPlugin", Broker, false);
        DirectoryFinding("IdentityCache", IdentityCache, false);
        DirectoryFinding("OneAuth", OneAuth, false);
        DirectoryFinding("TokenBroker Cache", TokenCache, false);
        DirectoryFinding("TokenBroker Accounts", TokenAccounts, false);
        return findings.ToArray();
    }

    internal string Summary()
    {
        if (ReadyForCleanup) return T("User profile: local path and read-access prerequisites verified",
            "Профиль: локальные пути и доступ для чтения проверены", "פרופיל: נתיבים מקומיים וגישה לקריאה אומתו");
        if (Context != "CURRENT_USER") return T(
            "User profile: affected-user context not verified",
            "Профиль: контекст проблемного пользователя не подтверждён",
            "פרופיל: חשבון המשתמש המושפע לא אומת");
        var problems = ObservedProblems();
        return problems.Length == 0
            ? T("User profile: prerequisites not fully verified; no specific blocker established",
                "Профиль: условия проверены не полностью; конкретное препятствие не установлено",
                "פרופיל: התנאים לא אומתו במלואם; לא נמצא חסם מסוים")
            : T("User profile: observed prerequisites need review", "Профиль: обнаружены препятствия, требующие проверки",
                "פרופיל: נמצאו תנאים הדורשים בדיקה") + " (" + problems.Length + ")";
    }

    internal string Format() => string.Join(Environment.NewLine, new[] {
        T("USER PROFILE HEALTH — READ ONLY", "ПРОФИЛЬ ПОЛЬЗОВАТЕЛЯ — ТОЛЬКО ЧТЕНИЕ", "בריאות פרופיל — קריאה בלבד"),
        Summary(),
        T("Observed blockers: ", "Обнаруженные препятствия: ", "חסמים שנצפו: ") + ObservedProblems().Length,
        T("Incomplete prerequisites: ", "Непроверенные условия: ", "תנאים שלא אומתו: ") + (HasUnverifiedPrerequisites ? "YES" : "NO"),
        "Context: " + Context, "Profile type: " + ProfileType, "HKCU: " + Hive,
        "Profile directory: " + ProfileRoot, "LocalAppData: " + LocalAppData,
        "AAD BrokerPlugin cache: " + Broker, "IdentityCache: " + IdentityCache,
        "OneAuth: " + OneAuth, "TokenBroker Cache: " + TokenCache,
        "TokenBroker Accounts: " + TokenAccounts,
        T("Missing caches can be normal. Read access is token-specific and does not prove write/delete access. Redirected paths and mandatory/temporary profiles require IT review. No ACL, owner or file changes.",
            "Отсутствие кешей может быть нормальным. Доступ на чтение не подтверждает права записи/удаления. Перенаправленные, временные и mandatory-профили требуют проверки IT. ACL, владелец и файлы не изменяются.",
            "מטמון חסר יכול להיות תקין. גישה לקריאה אינה מוכיחה כתיבה או מחיקה. פרופיל מנותב, זמני או חובה דורש בדיקת IT. אין שינוי הרשאות או קבצים.")
    });
}

internal static class UserProfileHealth
{
    // Fixed current-user cache paths only. No caller-selected path is
    // accepted by the child worker or returned in its output.
    private static readonly string[] RelativePaths = [
        @"Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy",
        @"Microsoft\IdentityCache", @"Microsoft\OneAuth",
        @"Microsoft\TokenBroker\Cache", @"Microsoft\TokenBroker\Accounts"
    ];
    private static readonly string[] DirectoryStates =
        ["ACCESSIBLE", "MISSING", "DENIED", "REDIRECTED", "NOT_DIRECTORY", "UNKNOWN"];

    [DllImport("userenv.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetProfileType(out uint flags);

    [DllImport("kernel32.dll", EntryPoint = "CreateFileW", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeFileHandle OpenDirectory(string path, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [StructLayout(LayoutKind.Sequential)]
    private struct AttributeTagInfo { internal uint Attributes; internal uint ReparseTag; }

    [DllImport("kernel32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle handle, int infoClass,
        out AttributeTagInfo info, uint size);

    private static string ClassifyProfile(uint flags)
    {
        // PT_TEMPORARY=1, PT_ROAMING=2, PT_MANDATORY=4,
        // PT_ROAMING_PREEXISTING=8 (implies roaming).
        if ((flags & ~15u) != 0) return "UNKNOWN";
        if ((flags & 1) != 0) return "TEMPORARY";
        if ((flags & 4) != 0) return "MANDATORY";
        if ((flags & 10) != 0) return "ROAMING";
        return "LOCAL";
    }

    // Distinguish a missing Explorer observation (custom shell/RDS) from
    // conflicting observations. The latter must never fall back to the
    // process account, even for a non-elevated user.
    internal static string ClassifyContext(string sid, bool elevated, IReadOnlyCollection<string>? owners)
    {
        if (string.IsNullOrWhiteSpace(sid)) return "UNVERIFIED";
        if (owners is { Count: > 0 })
            return owners.Count == 1 && owners.Contains(sid, StringComparer.OrdinalIgnoreCase)
                ? "CURRENT_USER" : "WRONG_USER";
        return elevated ? "UNVERIFIED" : "CURRENT_USER";
    }

    internal static string CurrentContext()
    {
        try
        {
            Identity.RequireInteractiveUser();
            var sid = Identity.CurrentSid();
            var sessions = Native.FindExplorerSessions();
            sessions.TryGetValue(Identity.SessionId(), out var owners);
            return ClassifyContext(sid, Identity.IsElevated(), owners);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNVERIFIED"; }
    }

    internal static bool LimitedUserContextAllowed(bool elevated, string context) =>
        !elevated && context == "CURRENT_USER";

    internal static bool IsLimitedCurrentUser()
    {
        try
        {
            Identity.RequireInteractiveUser();
            if (Identity.IsElevated()) return false;
            return LimitedUserContextAllowed(false, CurrentContext());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static string ReadHive()
    {
        try
        {
            using var own = Registry.Users.OpenSubKey(Identity.CurrentSid(), writable: false);
            if (own is null) return "MISSING";
            using var software = Registry.CurrentUser.OpenSubKey("Software", writable: false);
            return software is null ? "MISSING" : "LOADED";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        { return "DENIED"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static bool IsDosAbsolute(string path) =>
        path.Length is >= 4 and <= 2048 && char.IsAsciiLetter(path[0]) && path[1] == ':' &&
        path[2] == '\\' && !path[3..].Contains(':') && !path.Contains('/') &&
        !path.Contains('\0') && Path.IsPathFullyQualified(path);

    private static bool IsChild(string parent, string child) =>
        child.StartsWith(Path.TrimEndingDirectorySeparator(parent) + "\\", StringComparison.OrdinalIgnoreCase);

    private static string ErrorState(int code) => code switch
    { 2 or 3 => "MISSING", 5 => "DENIED", 267 => "NOT_DIRECTORY", _ => "UNKNOWN" };

    private static string AttributeState(uint attrs) =>
        (attrs & (uint)FileAttributes.ReparsePoint) != 0 ? "REDIRECTED" :
        (attrs & (uint)FileAttributes.Directory) == 0 ? "NOT_DIRECTORY" : "ACCESSIBLE";

    // Walk ancestors before opening the leaf; never deliberately follow a
    // junction or UNC path. This is a point-in-time check, not an atomic
    // guarantee against another process changing the directory later.
    internal static string InspectDirectory(string path)
    {
        try
        {
            if (string.IsNullOrWhiteSpace(path)) return "UNKNOWN";
            if (!IsDosAbsolute(path)) return "REDIRECTED";
            path = Path.GetFullPath(path);
            if (!IsDosAbsolute(path)) return "REDIRECTED";
            var root = Path.GetPathRoot(path)!;
            if (new DriveInfo(root).DriveType != DriveType.Fixed) return "REDIRECTED";
            string cursor = root;
            foreach (var segment in path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                cursor = Path.Combine(cursor, segment);
                var state = AttributeState((uint)File.GetAttributes(cursor));
                if (state != "ACCESSIBLE") return state;
            }

            // Request directory list/read attributes, OPEN_EXISTING only.
            // No write/delete access or enabled backup privileges requested.
            using var handle = OpenDirectory(path, 0x81u, 7u, IntPtr.Zero, 3u,
                0x02000000u | 0x00200000u, IntPtr.Zero);
            if (handle.IsInvalid) return ErrorState(Marshal.GetLastWin32Error());
            return GetFileInformationByHandleEx(handle, 9, out var info,
                (uint)Marshal.SizeOf<AttributeTagInfo>()) ? AttributeState(info.Attributes) : "UNKNOWN";
        }
        catch (FileNotFoundException) { return "MISSING"; }
        catch (DirectoryNotFoundException) { return "MISSING"; }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException)
        { return "DENIED"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static string CacheState(string localRoot, string relative)
    {
        if (!RelativePaths.Contains(relative, StringComparer.Ordinal)) return "UNKNOWN";
        if (!IsDosAbsolute(localRoot)) return "REDIRECTED";
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(localRoot));
        var target = Path.GetFullPath(Path.Combine(root, relative));
        return IsChild(root, target) ? InspectDirectory(target) : "REDIRECTED";
    }

    private static UserProfileHealthSnapshot Read()
    {
        string context = CurrentContext();
        if (context != "CURRENT_USER") return UserProfileHealthSnapshot.Unknown with { Context = context };
        string type;
        try { type = GetProfileType(out var flags) ? ClassifyProfile(flags) : "UNKNOWN"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { type = "UNKNOWN"; }

        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        var rootState = InspectDirectory(profile);
        var localState = rootState != "ACCESSIBLE" || string.IsNullOrWhiteSpace(local) ? "UNKNOWN" :
            !IsDosAbsolute(local) || !IsChild(Path.GetFullPath(profile), Path.GetFullPath(local))
                ? "REDIRECTED" : InspectDirectory(local);
        var caches = RelativePaths.Select(path => localState == "ACCESSIBLE"
            ? CacheState(local, path) : "UNKNOWN").ToArray();

        return new(context, type, ReadHive(), rootState, localState,
            caches[0], caches[1], caches[2], caches[3], caches[4]);
    }

    private static string Encode(UserProfileHealthSnapshot s) =>
        string.Join("|", "PROFILE", s.Context, s.ProfileType, s.Hive, s.ProfileRoot,
            s.LocalAppData, s.Broker, s.IdentityCache, s.OneAuth, s.TokenCache, s.TokenAccounts);

    internal static UserProfileHealthSnapshot? Parse(string output)
    {
        if (output.Length > 256) return null;
        var p = output.Trim().Split('|');
        if (p.Length != 11 || p[0] != "PROFILE" ||
            p[1] is not ("CURRENT_USER" or "UNVERIFIED" or "WRONG_USER") ||
            p[2] is not ("LOCAL" or "ROAMING" or "MANDATORY" or "TEMPORARY" or "UNKNOWN") ||
            p[3] is not ("LOADED" or "MISSING" or "DENIED" or "UNKNOWN") ||
            p.Skip(4).Any(s => !DirectoryStates.Contains(s, StringComparer.Ordinal)) ||
            (p[1] != "CURRENT_USER" && p.Skip(2).Any(s => s != "UNKNOWN")) ||
            (p[4] != "ACCESSIBLE" && p[5] != "UNKNOWN") ||
            (p[5] != "ACCESSIBLE" && p.Skip(6).Any(s => s != "UNKNOWN")))
            return null;
        return new(p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9], p[10]);
    }

    internal static int RunWorker()
    {
        try
        {
            UserProfileHealthSnapshot result;
            try { result = Read(); }
            catch (Exception ex) when (ex is not OutOfMemoryException) { result = UserProfileHealthSnapshot.Unknown; }
            using var writer = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false), 1024, leaveOpen: true);
            writer.WriteLine(Encode(result));
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    private static UserProfileHealthSnapshot Capture()
    {
        try
        {
            var exe = Environment.ProcessPath ?? throw new IOException("Application path unavailable.");
            var result = ExternalCommand.Run(exe, ["--read-only-profile-health"], 12);
            return result.ExitCode == 0 && Parse(result.StdOut) is { } snapshot
                ? snapshot : UserProfileHealthSnapshot.Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return UserProfileHealthSnapshot.Unknown; }
    }

    // Keep the worker slot until the actual read finishes, including after
    // cancellation of a caller's wait. A new Check cannot use old evidence.
    private static Task<UserProfileHealthSnapshot?>? profileInFlight;

    internal static async Task<UserProfileHealthSnapshot> CaptureAsync(bool currentUser,
        CancellationToken cancellationToken = default)
    {
        if (!currentUser) return UserProfileHealthSnapshot.Unknown with { Context = "WRONG_USER" };
        cancellationToken.ThrowIfCancellationRequested();
        var task = ReadOnlyDiagnosticScan.SingleFlight(ref profileInFlight, Capture);
        return await task.WaitAsync(cancellationToken).ConfigureAwait(false) ?? UserProfileHealthSnapshot.Unknown;
    }

    internal static void RequireSafeForCleanup()
    {
        if (!Capture().ReadyForCleanup)
            throw new IOException("Current-user profile type, HKCU, local directory or cache access was not verified. Review User Profile Health before identity cleanup.");
    }

    // Recheck individual paths immediately before each destructive call.
    // Missing cache is normal. Denied, unknown, or redirected is not missing.
    internal static bool RequireLocalCacheDirectory(string localRoot, string relative)
    {
        var state = CacheState(localRoot, relative);
        if (state == "MISSING") return false;
        if (state != "ACCESSIBLE")
            throw new IOException("Cache path failed the local directory guard (" + state + ").");
        return true;
    }

    internal static bool SelfTest()
    {
        var ready = new UserProfileHealthSnapshot("CURRENT_USER", "LOCAL", "LOADED",
            "ACCESSIBLE", "ACCESSIBLE", "MISSING", "ACCESSIBLE", "MISSING", "ACCESSIBLE", "MISSING");
        var denied = ready with { Broker = "DENIED" };
        const string own = "S-1-5-21-1-2-3-1001";
        const string other = "S-1-5-21-1-2-3-1002";
        return ClassifyContext(own, false, [own]) == "CURRENT_USER" &&
            ClassifyContext(own, true, [own]) == "CURRENT_USER" &&
            ClassifyContext(own, false, [other]) == "WRONG_USER" &&
            ClassifyContext(own, false, [own, other]) == "WRONG_USER" &&
            ClassifyContext(own, true, [own, other]) == "WRONG_USER" &&
            ClassifyContext(own, false, null) == "CURRENT_USER" &&
            ClassifyContext(own, true, []) == "UNVERIFIED" &&
            ClassifyContext("", false, []) == "UNVERIFIED" &&
            LimitedUserContextAllowed(false, "CURRENT_USER") &&
            !LimitedUserContextAllowed(true, "CURRENT_USER") &&
            !LimitedUserContextAllowed(false, "WRONG_USER") &&
            !LimitedUserContextAllowed(false, "UNVERIFIED") &&
            !LimitedUserContextAllowed(false, "UNKNOWN") &&
            ClassifyProfile(0) == "LOCAL" && ClassifyProfile(1) == "TEMPORARY" &&
            ClassifyProfile(2) == "ROAMING" && ClassifyProfile(4) == "MANDATORY" &&
            ClassifyProfile(8) == "ROAMING" && ClassifyProfile(16) == "UNKNOWN" &&
            ready.ReadyForCleanup && (ready with { ProfileType = "ROAMING" }).ReadyForCleanup &&
            !(ready with { ProfileType = "TEMPORARY" }).ReadyForCleanup &&
            !(ready with { ProfileType = "MANDATORY" }).ReadyForCleanup &&
            !(ready with { Hive = "MISSING" }).ReadyForCleanup &&
            !(ready with { LocalAppData = "REDIRECTED" }).ReadyForCleanup &&
            !denied.ReadyForCleanup && !UserProfileHealthSnapshot.Unknown.ReadyForCleanup &&
            ready.ObservedProblems().Length == 0 && !ready.HasUnverifiedPrerequisites &&
            denied.ObservedProblems().Length == 1 && !denied.HasUnverifiedPrerequisites &&
            (ready with { Hive = "MISSING" }).ObservedProblems().Length == 1 &&
            (ready with { Hive = "DENIED", ProfileType = "TEMPORARY" }).ObservedProblems().Length == 2 &&
            (ready with { ProfileType = "MANDATORY" }).ObservedProblems().Length == 1 &&
            (ready with { Broker = "REDIRECTED", OneAuth = "NOT_DIRECTORY" }).ObservedProblems().Length == 2 &&
            (ready with { Broker = "UNKNOWN" }).ObservedProblems().Length == 0 &&
            (ready with { Broker = "UNKNOWN" }).HasUnverifiedPrerequisites &&
            (denied with { Context = "WRONG_USER" }).ObservedProblems().Length == 0 &&
            UserProfileHealthSnapshot.Unknown.HasUnverifiedPrerequisites &&
            InspectDirectory("") == "UNKNOWN" &&
            Parse(Encode(ready) + "\r\n") == ready && Parse(Encode(denied)) == denied &&
            Parse(Encode(UserProfileHealthSnapshot.Unknown)) == UserProfileHealthSnapshot.Unknown &&
            Parse(Encode(ready with { Context = "WRONG_USER" })) is null &&
            Parse(Encode(ready with { LocalAppData = "DENIED" })) is null &&
            Parse(Encode(ready with { Broker = "user@example.test" })) is null &&
            Parse(Encode(ready) + "\nPRIVATE") is null &&
            IsDosAbsolute(@"C:\Users\Someone") && !IsDosAbsolute(@"\\server\share\profile") &&
            !IsDosAbsolute(@"\\?\C:\Users\Someone") && !IsDosAbsolute(@"C:\dir:stream") &&
            !IsDosAbsolute(@"C:relative") && IsChild(@"C:\Users\A", @"C:\Users\A\AppData\Local") &&
            !IsChild(@"C:\Users\A", @"C:\Users\AB\AppData") &&
            AttributeState((uint)FileAttributes.Directory | (uint)FileAttributes.ReparsePoint) == "REDIRECTED" &&
            ErrorState(5) == "DENIED" && ErrorState(2) == "MISSING" &&
            ErrorState(32) == "UNKNOWN" && CacheState(@"C:\Users\A", @"..\Other") == "UNKNOWN";
    }
}
