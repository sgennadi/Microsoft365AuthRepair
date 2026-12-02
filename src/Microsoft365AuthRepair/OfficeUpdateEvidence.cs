using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Read-only local assignment/installation hints, not a resultant Cloud
// Update policy or proof that a build from the assigned channel is installed.
internal sealed record OfficeUpdateEvidence(string UpdateChannel, string InstallChannel,
    string CloudUpdateSettings, string MachineUpdateSettings, string CustomUpdateSource)
{
    internal static OfficeUpdateEvidence Unknown { get; } =
        new("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN");

    private const string Configuration = @"SOFTWARE\Microsoft\Office\ClickToRun\Configuration";
    private const string Cloud = @"SOFTWARE\Policies\Microsoft\cloud\office\16.0\Common\officeupdate";
    private const string Policy = @"SOFTWARE\Policies\Microsoft\office\16.0\Common\officeupdate";

    internal static string Channel(string? value)
    {
        if (value is null) return "NOT_CONFIGURED";
        if (value.Length > 256 || !Uri.TryCreate(value, UriKind.Absolute, out var uri) ||
            uri.Scheme is not ("http" or "https") || !uri.IsDefaultPort ||
            !uri.Host.Equals("officecdn.microsoft.com", StringComparison.OrdinalIgnoreCase) ||
            uri.UserInfo.Length != 0 || uri.Query.Length != 0 || uri.Fragment.Length != 0 ||
            !uri.AbsolutePath.StartsWith("/pr/", StringComparison.OrdinalIgnoreCase))
            return "UNKNOWN_OR_CUSTOM";
        var id = uri.AbsolutePath[4..].TrimEnd('/');
        if (!Guid.TryParseExact(id, "D", out var guid)) return "UNKNOWN_OR_CUSTOM";
        return guid.ToString("D") switch
        {
            "492350f6-3a01-4f97-b9c0-c7c6ddf67d60" => "Current Channel",
            "55336b82-a18d-4dd6-b5f6-9e5095c314a6" => "Monthly Enterprise Channel",
            "7ffbc6bf-bc32-4f92-8982-f9dd17fd3114" => "Semi-Annual Enterprise Channel",
            "64256afe-f5d9-4f86-8936-8840a6a4f5be" => "Current Channel (Preview)",
            "b8f9b850-328d-4355-9145-c59439a0c4cf" => "Semi-Annual Enterprise Channel (Preview)",
            "5440fd1f-7ecb-4221-8110-145efaa6372f" => "Beta Channel",
            "7983bac0-e531-40cf-be00-fd24fe66619c" => "PerpetualVL2024",
            "5030841d-c919-4594-8d2d-84ae4f96e58e" => "PerpetualVL2021",
            "f2e724c1-748f-4b47-8fb8-8e0d210e9208" => "PerpetualVL2019",
            _ => "UNKNOWN_OR_CUSTOM"
        };
    }

    private static object? Read(RegistryKey root, string path, string name)
    {
        using var key = root.OpenSubKey(path, writable: false);
        return key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
    }

    private static string ReadChannel(RegistryKey root, string name)
    {
        var value = Read(root, Configuration, name);
        return value is null ? "NOT_CONFIGURED" :
            value is string text ? Channel(text) : "UNKNOWN";
    }

    private static string Present(RegistryKey root, string path, params string[] names) =>
        names.Any(name => Read(root, path, name) is not null) ? "CONFIGURED" : "NOT_CONFIGURED";

    internal static OfficeUpdateEvidence Capture()
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine,
                Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default);
            return new(ReadChannel(root, "UpdateChannel"), ReadChannel(root, "CDNBaseUrl"),
                Present(root, Cloud, "UpdatePath", "UpdateBranch"),
                Present(root, Policy, "UpdatePath", "UpdateBranch"),
                Present(root, Configuration, "UpdateUrl", "UnmanagedUpdateURL"));
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or
            System.Security.SecurityException or IOException or ArgumentException)
        { return Unknown; }
    }

    internal string Format() => string.Join(Environment.NewLine, new[]
    {
        "Office UpdateChannel (local assignment): " + UpdateChannel,
        "Office CDNBaseUrl (installation): " + InstallChannel,
        "Cloud Update settings: " + CloudUpdateSettings,
        "Machine update policy: " + MachineUpdateSettings,
        "Configured update source: " + CustomUpdateSource,
        UpdateUiText.T(
            "Channel values may differ after reassignment. The installed build, policy precedence and approved channel must be considered separately. No channel or policy is changed.",
            "Каналы могут отличаться после переназначения. Установленная сборка, приоритет политик и разрешённый канал оцениваются отдельно. Канал и политики не меняются.",
            "ערוצים עשויים להיות שונים לאחר שינוי שיוך. יש לבדוק בנפרד גרסה מותקנת ומדיניות. אין שינוי ערוץ או מדיניות.")
    });

    internal static string BlankDialogContext(OfficeLicenseSnapshot? office)
    {
        if (office is null || !office.Installed ||
            office.ProductFamily != "Microsoft 365 Apps subscription" ||
            !Version.TryParse(office.OfficeVersion, out var version) ||
            version.Major != 16 || version.Minor != 0 || version.Revision < 0)
            return UpdateUiText.T("Applicable Microsoft 365 Apps build not verified. Run Check first.",
                "Подходящая сборка Microsoft 365 Apps не подтверждена. Сначала выполните Check.",
                "גרסת Microsoft 365 Apps מתאימה לא אומתה. הפעל בדיקה תחילה.");
        var fixedBuild = new Version(16, 0, 20625, 20142);
        return "Office: " + version + Environment.NewLine + office.UpdateEvidence.Format() +
            Environment.NewLine + (version < fixedBuild
                ? UpdateUiText.T("Numerically below the documented fix; this is not proof of applicability to this channel.",
                    "Номер сборки ниже исправления; это не доказывает применимость к данному каналу.",
                    "מספר הגרסה נמוך מהתיקון; אין זו הוכחה להתאמה לערוץ.")
                : UpdateUiText.T("Numerically at or above the documented fix; verify the actual symptom and channel.",
                    "Номер сборки не ниже исправления; проверьте симптом и канал.",
                    "מספר הגרסה אינו נמוך מהתיקון; בדוק תסמין וערוץ."));
    }

    internal static bool SelfTest() =>
        Channel("http://officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60") == "Current Channel" &&
        Channel("https://officecdn.microsoft.com/pr/55336b82-a18d-4dd6-b5f6-9e5095c314a6/") == "Monthly Enterprise Channel" &&
        Channel("https://officecdn.microsoft.com/pr/7983bac0-e531-40cf-be00-fd24fe66619c") == "PerpetualVL2024" &&
        Channel("https://officecdn.microsoft.com.evil.test/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60") == "UNKNOWN_OR_CUSTOM" &&
        Channel("https://user@officecdn.microsoft.com/pr/492350f6-3a01-4f97-b9c0-c7c6ddf67d60") == "UNKNOWN_OR_CUSTOM" &&
        Channel(null) == "NOT_CONFIGURED" && Channel(@"\\private\share") == "UNKNOWN_OR_CUSTOM" &&
        !Unknown.Format().Contains(@"\\private", StringComparison.Ordinal);
}
