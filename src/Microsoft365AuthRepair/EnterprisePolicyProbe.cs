using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Registry-backed configuration evidence, not Resultant Set of Policy,
// effective Conditional Access, or a determination of root cause.
internal enum PolicyValue { Unknown, Absent, Zero, One, Two, Three }

internal sealed record EnterprisePolicySnapshot(
    PolicyValue AppxBlockNonAdmin,
    PolicyValue WorkplaceJoinBlock,
    PolicyValue OfficeSignInPolicy,
    PolicyValue OfficeSignInLocal,
    PolicyValue DisableAadWamPolicy,
    PolicyValue DisableAadWamLocal,
    PolicyValue DisableAdalAtopWamPolicy,
    PolicyValue DisableAdalAtopWamLocal,
    PolicyValue FslogixEnabled,
    PolicyValue FslogixRoamIdentity)
{
    internal static EnterprisePolicySnapshot Unknown { get; } = new(
        PolicyValue.Unknown, PolicyValue.Unknown, PolicyValue.Unknown, PolicyValue.Unknown,
        PolicyValue.Unknown, PolicyValue.Unknown, PolicyValue.Unknown, PolicyValue.Unknown,
        PolicyValue.Unknown, PolicyValue.Unknown);

    // An explicit block or WAM override is sufficient to pause guided repair,
    // not sufficient to prove policy enforcement or a sign-in failure.
    internal bool NeedsRepairReview => AppxBlockNonAdmin == PolicyValue.One ||
        OfficeSignInPolicy == PolicyValue.Three || OfficeSignInLocal == PolicyValue.Three ||
        DisableAadWamPolicy == PolicyValue.One || DisableAadWamLocal == PolicyValue.One ||
        DisableAdalAtopWamPolicy == PolicyValue.One || DisableAdalAtopWamLocal == PolicyValue.One;

    internal bool? AppxRestricted => AppxBlockNonAdmin switch
    {
        PolicyValue.One => true,
        PolicyValue.Zero => false,
        _ => null
    };

    internal bool FullyReadForScope(bool includeUser) =>
        !new[] { AppxBlockNonAdmin, WorkplaceJoinBlock, FslogixEnabled,
            FslogixRoamIdentity }.Contains(PolicyValue.Unknown) &&
        (!includeUser || !new[] { OfficeSignInPolicy, OfficeSignInLocal,
            DisableAadWamPolicy, DisableAadWamLocal, DisableAdalAtopWamPolicy,
            DisableAdalAtopWamLocal }.Contains(PolicyValue.Unknown));

    private bool HasUnknown => !FullyReadForScope(true);

    private bool HasContext => WorkplaceJoinBlock == PolicyValue.One ||
        OfficeSignInPolicy is PolicyValue.One or PolicyValue.Two ||
        OfficeSignInLocal is PolicyValue.One or PolicyValue.Two ||
        FslogixEnabled == PolicyValue.One || FslogixRoamIdentity == PolicyValue.One;

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal string Summary() => NeedsRepairReview
        ? T("Enterprise settings need IT review before guided repair.",
            "Корпоративные настройки требуют проверки IT перед восстановлением.",
            "יש לבדוק את הגדרות הארגון לפני תיקון מודרך.")
        : HasUnknown
            ? T("Enterprise settings: partially unverified.",
                "Корпоративные настройки: проверены не полностью.",
                "הגדרות הארגון אומתו חלקית.")
            : HasContext
                ? T("Enterprise settings: contextual restrictions found; see details.",
                    "Корпоративные настройки: найдены контекстные ограничения; см. подробности.",
                    "הגדרות הארגון: נמצאו הגדרות תלויות הקשר; ראה פרטים.")
                : T("Enterprise settings: no selected restriction found.",
                    "Корпоративные настройки: проверяемые ограничения не обнаружены.",
                    "הגדרות הארגון: לא נמצאו מגבלות שנבדקו.");

    private static string Display(PolicyValue v) => v switch
    {
        PolicyValue.Zero => "0",
        PolicyValue.One => "1",
        PolicyValue.Two => "2",
        PolicyValue.Three => "3",
        PolicyValue.Absent => T("Not present", "Отсутствует", "לא קיים"),
        _ => T("Unverified", "Не проверено", "לא אומת")
    };

    private static string SignIn(PolicyValue v) => v switch
    {
        PolicyValue.Zero => "0 — " + T("Both account types", "Оба типа учётных записей", "שני סוגי החשבונות"),
        PolicyValue.One => "1 — " + T("Microsoft accounts only", "Только личные аккаунты Microsoft", "חשבונות Microsoft בלבד"),
        PolicyValue.Two => "2 — " + T("Organization accounts only", "Только организационные аккаунты", "חשבונות ארגוניים בלבד"),
        PolicyValue.Three => "3 — " + T("Neither account type", "Оба типа входа запрещены", "שני סוגי החשבונות חסומים"),
        _ => Display(v)
    };

    internal string Format() => string.Join(Environment.NewLine, new[]
    {
        T("ENTERPRISE SETTINGS (read-only)", "КОРПОРАТИВНЫЕ НАСТРОЙКИ (только чтение)", "הגדרות ארגוניות (קריאה בלבד)"),
        "HKLM AppX / BlockNonAdminUserInstall: " + Display(AppxBlockNonAdmin),
        "HKLM WorkplaceJoin / BlockAADWorkplaceJoin: " + Display(WorkplaceJoinBlock),
        "HKCU Office policy / SignInOptions: " + SignIn(OfficeSignInPolicy),
        "HKCU Office local / SignInOptions: " + SignIn(OfficeSignInLocal),
        "HKCU Office policy / DisableAADWAM: " + Display(DisableAadWamPolicy),
        "HKCU Office local / DisableAADWAM: " + Display(DisableAadWamLocal),
        "HKCU Office policy / DisableADALatopWAMOverride: " + Display(DisableAdalAtopWamPolicy),
        "HKCU Office local / DisableADALatopWAMOverride: " + Display(DisableAdalAtopWamLocal),
        "HKLM FSLogix Profiles / Enabled: " + Display(FslogixEnabled),
        "HKLM FSLogix Profiles / RoamIdentity: " + Display(FslogixRoamIdentity),
        T("These are selected local values, not effective GPO/MDM or Conditional Access results. A missing value does not prove that sign-in is unrestricted. FSLogix configuration does not prove that a container is attached.",
            "Это отдельные локальные параметры, а не результирующая политика GPO/MDM или Conditional Access. Отсутствие значения не доказывает, что вход разрешён. Настройки FSLogix не подтверждают подключение контейнера.",
            "אלה ערכים מקומיים נבחרים, לא מדיניות GPO/MDM אפקטיבית או גישה מותנית. ערך חסר אינו מוכיח שהכניסה מותרת. הגדרות FSLogix אינן מוכיחות חיבור מכולה.")
    });
}

internal static class EnterprisePolicyProbe
{
    internal static PolicyValue Classify(object? value, RegistryValueKind kind, bool signIn = false)
    {
        if (value is null) return PolicyValue.Absent;
        if (kind != RegistryValueKind.DWord || value is not int number) return PolicyValue.Unknown;
        return number switch
        {
            0 => PolicyValue.Zero,
            1 => PolicyValue.One,
            2 when signIn => PolicyValue.Two,
            3 when signIn => PolicyValue.Three,
            _ => PolicyValue.Unknown
        };
    }

    // Only fixed names; no registry enumeration, writes, SID lookup, policy
    // refresh, account IDs or export of raw values. Wrong-user HKCU is skipped.
    private static PolicyValue Read(RegistryHive hive, string path, string name, bool signIn = false)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive,
                Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default);
            using var key = root.OpenSubKey(path, writable: false);
            if (key is null) return PolicyValue.Absent;
            var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value is null) return PolicyValue.Absent;
            return Classify(value, key.GetValueKind(name), signIn);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or
            System.Security.SecurityException or IOException or ArgumentException)
        {
            return PolicyValue.Unknown;
        }
    }

    internal static EnterprisePolicySnapshot Capture(bool currentUserContext)
    {
        const string officePolicy = @"SOFTWARE\Policies\Microsoft\Office\16.0\Common\";
        const string officeLocal = @"SOFTWARE\Microsoft\Office\16.0\Common\";
        const string profiles = @"SOFTWARE\FSLogix\Profiles";
        PolicyValue User(string path, string name, bool signIn = false) => currentUserContext
            ? Read(RegistryHive.CurrentUser, path, name, signIn)
            : PolicyValue.Unknown;
        return new(
            Read(RegistryHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\Appx", "BlockNonAdminUserInstall"),
            Read(RegistryHive.LocalMachine, @"SOFTWARE\Policies\Microsoft\Windows\WorkplaceJoin", "BlockAADWorkplaceJoin"),
            User(officePolicy + "SignIn", "SignInOptions", true),
            User(officeLocal + "SignIn", "SignInOptions", true),
            User(officePolicy + "Identity", "DisableAADWAM"),
            User(officeLocal + "Identity", "DisableAADWAM"),
            User(officePolicy + "Identity", "DisableADALatopWAMOverride"),
            User(officeLocal + "Identity", "DisableADALatopWAMOverride"),
            Read(RegistryHive.LocalMachine, profiles, "Enabled"),
            Read(RegistryHive.LocalMachine, profiles, "RoamIdentity"));
    }

    internal static bool SelfTest()
    {
        var empty = EnterprisePolicySnapshot.Unknown;
        var wrongUser = Capture(false);
        return Classify(null, RegistryValueKind.Unknown) == PolicyValue.Absent &&
            Classify(1, RegistryValueKind.DWord) == PolicyValue.One &&
            Classify(3, RegistryValueKind.DWord, true) == PolicyValue.Three &&
            Classify(3, RegistryValueKind.DWord) == PolicyValue.Unknown &&
            Classify("1", RegistryValueKind.String) == PolicyValue.Unknown &&
            Classify(-1, RegistryValueKind.DWord) == PolicyValue.Unknown &&
            !empty.NeedsRepairReview && empty.AppxRestricted is null &&
            (empty with { AppxBlockNonAdmin = PolicyValue.Zero }).AppxRestricted == false &&
            (empty with { AppxBlockNonAdmin = PolicyValue.One }).NeedsRepairReview &&
            (empty with { OfficeSignInPolicy = PolicyValue.Three }).NeedsRepairReview &&
            (empty with { OfficeSignInLocal = PolicyValue.Three }).NeedsRepairReview &&
            (empty with { DisableAadWamLocal = PolicyValue.One }).NeedsRepairReview &&
            (empty with { DisableAdalAtopWamPolicy = PolicyValue.One }).NeedsRepairReview &&
            !(empty with { OfficeSignInPolicy = PolicyValue.Two,
                WorkplaceJoinBlock = PolicyValue.One, FslogixEnabled = PolicyValue.One,
                FslogixRoamIdentity = PolicyValue.One }).NeedsRepairReview &&
            wrongUser.OfficeSignInPolicy == PolicyValue.Unknown &&
            wrongUser.OfficeSignInLocal == PolicyValue.Unknown &&
            wrongUser.DisableAadWamLocal == PolicyValue.Unknown &&
            wrongUser.DisableAdalAtopWamPolicy == PolicyValue.Unknown;
    }
}
