using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Office 16.0 Classic Outlook only. Read-only local hints, not MAPI,
// tenant/cloud policy evaluation, profile health or a network test.
// https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/profiles-and-accounts/control-autodiscover-via-group-policy
// https://learn.microsoft.com/en-us/previous-versions/troubleshoot/outlook/unexpected-autodiscover-behavior
internal static class ClassicOutlookProfileProbe
{
    private const string OutlookPath = @"Software\Microsoft\Office\16.0\Outlook";
    private const string UserPath = OutlookPath + @"\AutoDiscover";
    private const string PolicyPath = @"Software\Policies\Microsoft\Office\16.0\Outlook\AutoDiscover";
    private const int MaxProfiles = 64;

    private static readonly string[] FlagNames =
    [
        "PreferLocalXML", "PreferProvidedEmailInAutoDiscoverAuthPrompts",
        "ExcludeHttpRedirect", "ExcludeHttpsAutoDiscoverDomain", "ExcludeHttpsRootDomain",
        "ExcludeScpLookup", "ExcludeSrvRecord", "ExcludeLastKnownGoodURL", "ExcludeExplicitO365Endpoint"
    ];

    private sealed record ProfileSummary(string State, int? Count, string DefaultState);
    private static readonly ProfileSummary UnknownProfile = new("UNKNOWN", null, "UNKNOWN");
    private static readonly ProfileSummary TooManyProfiles = new("LIMIT_EXCEEDED", null, "UNKNOWN");

    private static ProfileSummary ClassifyProfiles(string[] names, object? defaultValue, RegistryValueKind? kind)
    {
        if (names.Length > MaxProfiles) return TooManyProfiles;
        var state = names.Length == 0 ? "NONE_DETECTED" : "PRESENT";
        string defaultState = defaultValue switch
        {
            null => "NOT_SET",
            string name when kind == RegistryValueKind.String &&
                !string.IsNullOrWhiteSpace(name) && name.Length <= 255 =>
                    names.Contains(name, StringComparer.OrdinalIgnoreCase) ? "MATCHES_LOCAL_PROFILE" : "NOT_FOUND",
            _ => "OTHER"
        };
        // No profile names or arbitrary registry data leave this method.
        return new(state, names.Length, defaultState);
    }

    private static ProfileSummary ReadProfiles(RegistryKey root)
    {
        try
        {
            using var outlook = root.OpenSubKey(OutlookPath, writable: false);
            if (outlook is null) return ClassifyProfiles([], null, null);
            using var profiles = outlook.OpenSubKey("Profiles", writable: false);
            int count = profiles?.SubKeyCount ?? 0;
            if (count > MaxProfiles) return TooManyProfiles;
            var names = profiles?.GetSubKeyNames() ?? [];
            if (names.Length > MaxProfiles) return TooManyProfiles;
            if (names.Length != count || (profiles?.SubKeyCount ?? 0) != count) return UnknownProfile;

            var value = outlook.GetValue("DefaultProfile", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            RegistryValueKind? kind = value is null ? null : outlook.GetValueKind("DefaultProfile");
            // Compare only names of immediate child keys. Do not open profile
            // contents, enumerate mailbox properties or resolve any path/URL.
            return ClassifyProfiles(names, value, kind);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return UnknownProfile; }
    }

    private static string ClassifyFlag(object? value, RegistryValueKind? kind) =>
        value is null ? "NOT_SET" :
        value is int number && kind == RegistryValueKind.DWord
            ? number switch { 0 => "0", 1 => "1", _ => "OTHER" }
            : "OTHER";

    private static string ReadFlag(RegistryKey? key, string name)
    {
        try
        {
            if (key is null) return "NOT_SET";
            var value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            RegistryValueKind? kind = value is null ? null : key.GetValueKind(name);
            return ClassifyFlag(value, kind);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static string[] UnknownFlags() => Enumerable.Repeat("UNKNOWN", FlagNames.Length).ToArray();

    private static string[] ReadFlags(RegistryKey root, string path)
    {
        try
        {
            using var key = root.OpenSubKey(path, writable: false);
            return FlagNames.Select(name => ReadFlag(key, name)).ToArray();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return UnknownFlags(); }
    }

    // This is intentionally not a computation of effective Outlook settings:
    // a flag can be appropriate, and other policy/tenant sources may exist.
    private static string ReviewState(string[] user, string[] policy)
    {
        if (user.Concat(policy).Any(value => value is "UNKNOWN" or "OTHER"))
            return "INCOMPLETE_OR_UNRECOGNIZED";
        if (policy.Any(value => value != "NOT_SET")) return "GROUP_POLICY_HINTS_PRESENT";
        if (user.Any(value => value != "NOT_SET")) return "USER_HINTS_PRESENT";
        return "NO_LISTED_OVERRIDES_DETECTED";
    }

    // Convert the same fixed registry reads into immutable categorical
    // evidence, without parsing a translated report or exporting names.
    private static ClassicOutlookEvidence Summarize(ProfileSummary profiles, string[] user, string[] policy)
    {
        var profile = profiles.State is "UNKNOWN" or "LIMIT_EXCEEDED"
            ? ClassicProfileFinding.Unverified
            : profiles.DefaultState switch
            {
                "NOT_FOUND" => ClassicProfileFinding.DefaultNotFound,
                "OTHER" => ClassicProfileFinding.DefaultInvalid,
                "MATCHES_LOCAL_PROFILE" => ClassicProfileFinding.DefaultMatches,
                "NOT_SET" when profiles.State == "NONE_DETECTED" => ClassicProfileFinding.NoProfiles,
                "NOT_SET" when profiles.State == "PRESENT" => ClassicProfileFinding.DefaultNotSet,
                _ => ClassicProfileFinding.Unverified
            };
        var discovery = ReviewState(user, policy) switch
        {
            "INCOMPLETE_OR_UNRECOGNIZED" => ClassicDiscoveryFinding.Unverified,
            "GROUP_POLICY_HINTS_PRESENT" when user.Zip(policy).Any(pair =>
                pair.First is "0" or "1" && pair.Second is "0" or "1" && pair.First != pair.Second)
                => ClassicDiscoveryFinding.DifferingUserPolicyHints,
            "GROUP_POLICY_HINTS_PRESENT" => ClassicDiscoveryFinding.PolicyHints,
            "USER_HINTS_PRESENT" => ClassicDiscoveryFinding.UserHints,
            "NO_LISTED_OVERRIDES_DETECTED" => ClassicDiscoveryFinding.NoListedOverrides,
            _ => ClassicDiscoveryFinding.Unverified
        };
        return new(profile, discovery);
    }

    internal static ClassicOutlookEvidence CaptureReview(DesktopUser target)
    {
        // Optional Smart Repair observation only. Never borrow another
        // administrator's HKCU. Recheck the same user/session after reading.
        try
        {
            int session = Identity.SessionId();
            bool Own() => session != 0 && Identity.SessionId() == session &&
                target.Verified && target.SameAsProcess &&
                UserProfileHealth.IsLimitedCurrentUser() &&
                string.Equals(target.Sid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase);
            if (!Own()) return ClassicOutlookEvidence.Unknown;
            OutlookToolsService.RequireTarget(target.Sid);
            using var root = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
            var evidence = Summarize(ReadProfiles(root), ReadFlags(root, UserPath), ReadFlags(root, PolicyPath));
            OutlookToolsService.RequireTarget(target.Sid);
            return Own() ? evidence : ClassicOutlookEvidence.Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return ClassicOutlookEvidence.Unknown; }
    }

    private static string Format(ProfileSummary profiles, string[] user, string[] policy)
    {
        var report = new System.Text.StringBuilder();
        report.AppendLine(UpdateUiText.T("Classic Outlook profiles and Autodiscover (local evidence)",
            "Профили Classic Outlook и Autodiscover (локальные признаки)",
            "פרופילי Classic Outlook ו-Autodiscover (מידע מקומי)"));
        report.AppendLine("Office16Profiles: " + profiles.State);
        report.AppendLine("ProfileCount: " + (profiles.Count?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "UNKNOWN"));
        report.AppendLine("DefaultProfileReference: " + profiles.DefaultState);
        report.AppendLine("AutodiscoverSettings: " + ReviewState(user, policy));
        for (int i = 0; i < FlagNames.Length; i++)
            report.AppendLine(FlagNames[i] + ": User=" + user[i] + "; GroupPolicy=" + policy[i]);

        report.AppendLine(ClassicOutlookReview.Describe(Summarize(profiles, user, policy)));
        report.Append(UpdateUiText.T(
            "Read-only hints. Missing profiles may be normal before setup. Review configured discovery methods against your Exchange environment; exclusions may be intentional. No effective policy, server reachability, mailbox access or profile health is verified. No names or account properties exported.",
            "Только локальные признаки. До настройки отсутствие профилей может быть нормальным. Сверьте методы обнаружения с вашей конфигурацией Exchange: исключения могут быть намеренными. Итоговые политики, доступность сервера, почта и здоровье профиля не проверены. Имена и свойства аккаунтов не экспортируются.",
            "מידע מקומי לקריאה בלבד. היעדר פרופילים לפני הגדרה עשוי להיות תקין. בדוק את שיטות הגילוי מול סביבת Exchange; החרגות עשויות להיות מכוונות. מדיניות אפקטיבית, זמינות שרת, גישה לדואר ותקינות פרופיל לא אומתו. שמות ומאפייני חשבון אינם מיוצאים."));
        return report.ToString();
    }

    internal static string Capture()
    {
        // The caller validates the affected interactive user before and
        // after this observation. All keys are fixed HKCU read-only paths.
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Default);
            return Format(ReadProfiles(root), ReadFlags(root, UserPath), ReadFlags(root, PolicyPath));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Format(UnknownProfile, UnknownFlags(), UnknownFlags()); }
    }

    internal static bool SelfTest()
    {
        const string privateName = "private-user@example.invalid";
        var match = ClassifyProfiles([privateName, "Second private profile"], privateName.ToUpperInvariant(), RegistryValueKind.String);
        var unset = ClassifyProfiles(["profile"], null, null);
        var missing = ClassifyProfiles(["profile"], privateName, RegistryValueKind.String);
        var none = ClassifyProfiles([], null, null);
        var allUnset = Enumerable.Repeat("NOT_SET", FlagNames.Length).ToArray();
        var user = allUnset.ToArray();
        var policy = allUnset.ToArray();
        int direct = Array.IndexOf(FlagNames, "ExcludeExplicitO365Endpoint");
        if (direct < 0) return false;
        user[direct] = "1";
        policy[direct] = "0";
        string report = Format(match, user, policy);
        return Summarize(match, user, policy) == new ClassicOutlookEvidence(
                ClassicProfileFinding.DefaultMatches, ClassicDiscoveryFinding.DifferingUserPolicyHints) &&
            Summarize(missing, allUnset, allUnset).Profile == ClassicProfileFinding.DefaultNotFound &&
            Summarize(unset, allUnset, allUnset).Profile == ClassicProfileFinding.DefaultNotSet &&
            Summarize(none, allUnset, allUnset).Profile == ClassicProfileFinding.NoProfiles &&
            Summarize(UnknownProfile, UnknownFlags(), policy) == ClassicOutlookEvidence.Unknown &&
            Summarize(match, allUnset, policy).Discovery == ClassicDiscoveryFinding.PolicyHints &&
            Summarize(match, user, allUnset).Discovery == ClassicDiscoveryFinding.UserHints &&
            Summarize(match, allUnset, allUnset).Discovery == ClassicDiscoveryFinding.NoListedOverrides &&
            CaptureReview(new DesktopUser("fixture", "", false)) == ClassicOutlookEvidence.Unknown &&
            match == new ProfileSummary("PRESENT", 2, "MATCHES_LOCAL_PROFILE") &&
            unset == new ProfileSummary("PRESENT", 1, "NOT_SET") &&
            missing.DefaultState == "NOT_FOUND" && none == new ProfileSummary("NONE_DETECTED", 0, "NOT_SET") &&
            ClassifyProfiles([], "profile", RegistryValueKind.String).DefaultState == "NOT_FOUND" &&
            ClassifyProfiles(["profile"], "", RegistryValueKind.String).DefaultState == "OTHER" &&
            ClassifyProfiles(["profile"], "profile", RegistryValueKind.ExpandString).DefaultState == "OTHER" &&
            ClassifyProfiles(Enumerable.Repeat("profile", MaxProfiles + 1).ToArray(), null, null) == TooManyProfiles &&
            ClassifyFlag(null, null) == "NOT_SET" &&
            ClassifyFlag(0, RegistryValueKind.DWord) == "0" &&
            ClassifyFlag(1, RegistryValueKind.DWord) == "1" &&
            ClassifyFlag(1, RegistryValueKind.QWord) == "OTHER" &&
            ClassifyFlag(2, RegistryValueKind.DWord) == "OTHER" &&
            ClassifyFlag("1", RegistryValueKind.String) == "OTHER" &&
            ClassifyFlag(privateName, RegistryValueKind.String) == "OTHER" &&
            ReviewState(allUnset, allUnset) == "NO_LISTED_OVERRIDES_DETECTED" &&
            ReviewState(user, allUnset) == "USER_HINTS_PRESENT" &&
            ReviewState(user, policy) == "GROUP_POLICY_HINTS_PRESENT" &&
            ReviewState(UnknownFlags(), policy) == "INCOMPLETE_OR_UNRECOGNIZED" &&
            !FlagNames.Contains("ExcludeSrvLookup", StringComparer.OrdinalIgnoreCase) &&
            report.Contains("ExcludeExplicitO365Endpoint: User=1; GroupPolicy=0", StringComparison.Ordinal) &&
            !report.Contains(privateName, StringComparison.OrdinalIgnoreCase) &&
            !report.Contains("Second private profile", StringComparison.Ordinal) &&
            !Format(missing, allUnset, allUnset).Contains(privateName, StringComparison.OrdinalIgnoreCase) &&
            Format(UnknownProfile, UnknownFlags(), UnknownFlags()).Contains("DefaultProfileReference: UNKNOWN", StringComparison.Ordinal);
    }
}
