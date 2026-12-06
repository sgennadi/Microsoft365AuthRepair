using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Local Click-to-Run and ADMX registry hints only; never calculate effective
// policy, read tokens, resolve a configured path or contact a file share.
// https://learn.microsoft.com/en-us/microsoft-365-apps/licensing-activation/overview-shared-computer-activation
// https://learn.microsoft.com/en-us/microsoft-365-apps/licensing-activation/troubleshoot-shared-computer-activation
internal sealed record SharedActivationSource(string Activation, string Override, string Directory)
{
    internal static SharedActivationSource Unknown { get; } = new("UNKNOWN", "UNKNOWN", "UNKNOWN");
}

internal sealed record SharedComputerActivationEvidence(SharedActivationSource Configuration64,
    SharedActivationSource Configuration32, SharedActivationSource Policy64, SharedActivationSource Policy32)
{
    internal static SharedComputerActivationEvidence Unknown { get; } = new(
        SharedActivationSource.Unknown, SharedActivationSource.Unknown,
        SharedActivationSource.Unknown, SharedActivationSource.Unknown);

    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private SharedActivationSource[] Sources => [Configuration64, Configuration32, Policy64, Policy32];

    private static bool Differ(IEnumerable<string> values)
    {
        var explicitFlags = values.Where(x => x is "ENABLED" or "DISABLED").Distinct(StringComparer.Ordinal);
        return explicitFlags.Count() > 1;
    }

    internal string[] ReviewFindings()
    {
        var findings = new List<string>();
        var sources = Sources;
        if (Differ(sources.Select(x => x.Activation)) || Differ(sources.Select(x => x.Override)))
            findings.Add(T("Explicit registry settings disagree. Review the intended deployment and Group Policy with IT; effective licensing mode is not established.",
                "Явные настройки реестра различаются. Проверьте конфигурацию развёртывания и групповую политику с IT; действующий режим лицензирования не установлен.",
                "הגדרות רישום מפורשות שונות. בדוק עם IT את הפריסה והמדיניות; מצב הרישוי בפועל לא נקבע."));
        if (sources.Any(x => x.Override == "ENABLED"))
        {
            findings.Add(T("Token roaming is explicitly configured in at least one source. Default-folder counts cannot establish whether a license is present at the configured location. Review user-specific storage and permissions with IT.",
                "Перенос токенов явно настроен хотя бы в одном источнике. Число файлов в стандартной папке не подтверждает наличие лицензии в заданном месте. Проверьте персональное хранилище и права с IT.",
                "נדידת אסימונים מוגדרת במפורש במקור אחד לפחות. ספירה בתיקיית ברירת המחדל אינה מוכיחה רישיון במיקום שהוגדר. בדוק אחסון ייחודי למשתמש והרשאות עם IT."));
            if (sources.Any(x => x.Override == "ENABLED" && x.Directory is ("NOT_SET" or "EMPTY" or "UNRECOGNIZED")))
                findings.Add(T("An enabled override has a missing, empty or unexpected directory value in the same source. Other sources may apply; review configuration rather than changing it.",
                    "В одном источнике включён перенос, но каталог отсутствует, пуст или имеет неожиданный формат. Могут действовать другие источники; проверьте настройки без изменений.",
                    "במקור אחד העקיפה מופעלת אך ערך התיקייה חסר, ריק או לא מוכר. מקורות אחרים עשויים לחול; בדוק תצורה ללא שינוי."));
        }
        if (sources.Any(x => new[] { x.Activation, x.Override, x.Directory }.Any(v => v is "UNKNOWN" or "UNRECOGNIZED")))
            findings.Add(T("Some registry evidence is unavailable or unrecognized. Do not assume that shared activation or roaming is disabled.",
                "Часть данных реестра недоступна или не распознана. Не считайте общую активацию или перенос токенов отключёнными.",
                "חלק מנתוני הרישום אינו זמין או לא מוכר. אין להניח שהפעלה משותפת או נדידה כבויות."));
        return findings.ToArray();
    }

    internal string Review()
    {
        var findings = ReviewFindings();
        return findings.Length == 0
            ? T("No specific registry inconsistency established. For shared RDS/VDI deployments, review SCA requirements and verify actual activation in Office File > Account.",
                "Конкретное противоречие в реестре не установлено. Для общих RDS/VDI проверьте требования SCA и фактическую активацию в Office: Файл > Учётная запись.",
                "לא נקבעה סתירה מסוימת ברישום. בפריסת RDS/VDI משותפת בדוק דרישות SCA והפעלה בפועל ב-Office תחת חשבון.")
            : string.Join(Environment.NewLine, findings);
    }

    internal string Format()
    {
        string Line(string label, SharedActivationSource source) =>
            label + ": SharedComputerLicensing=" + source.Activation +
            "; SCLCacheOverride=" + source.Override + "; SCLCacheOverrideDirectory=" + source.Directory;
        return string.Join(Environment.NewLine, new[]
        {
            T("SHARED COMPUTER ACTIVATION — CONFIGURATION HINTS", "SHARED COMPUTER ACTIVATION — ПРИЗНАКИ КОНФИГУРАЦИИ", "הפעלה במחשב משותף — נתוני תצורה"),
            Line("Click-to-Run (64-bit registry view)", Configuration64),
            Line("Click-to-Run (32-bit registry view)", Configuration32),
            Line("Office policy (64-bit registry view)", Policy64),
            Line("Office policy (32-bit registry view)", Policy32),
            Review(),
            T("Registry views can be shared. Path categories only; no expansion, access or comparison of actual configured locations. NOT_SET is not an effective setting. No entitlement, activation, token validity, write access or RDS/VDI topology is verified.",
                "Представления реестра могут быть общими. Только категории путей; без раскрытия, доступа и сравнения заданных каталогов. NOT_SET не означает действующую настройку. Права на лицензию, активация, токены, доступ на запись и топология RDS/VDI не подтверждены.",
                "תצוגות הרישום עשויות להיות משותפות. קטגוריות נתיבים בלבד; אין הרחבה, גישה או השוואת מיקומים. NOT_SET אינו הגדרה אפקטיבית. זכאות, הפעלה, תקפות אסימונים, הרשאת כתיבה וטופולוגיית RDS/VDI לא אומתו.")
        });
    }
}

internal static class SharedComputerActivationProbe
{
    private const string Configuration = @"SOFTWARE\Microsoft\Office\ClickToRun\Configuration";
    private const string Policy = @"SOFTWARE\Policies\Microsoft\Office\16.0\Common\Licensing";

    private static string Flag(object? value, RegistryValueKind? kind)
    {
        if (value is null) return "NOT_SET";
        if (value is int number && kind == RegistryValueKind.DWord)
            return number switch { 0 => "DISABLED", 1 => "ENABLED", _ => "UNRECOGNIZED" };
        if (value is string text && kind == RegistryValueKind.String)
            return text switch { "0" => "DISABLED", "1" => "ENABLED", _ => "UNRECOGNIZED" };
        return "UNRECOGNIZED";
    }

    private static string DirectoryKind(object? value, RegistryValueKind? kind)
    {
        if (value is null) return "NOT_SET";
        if (value is not string text || kind is not (RegistryValueKind.String or RegistryValueKind.ExpandString) ||
            text.Length > 2048 || text.Contains('\0') || text.Any(char.IsControl))
            return "UNRECOGNIZED";
        if (string.IsNullOrWhiteSpace(text)) return "EMPTY";
        if (text.StartsWith(@"\\?\", StringComparison.Ordinal) || text.StartsWith(@"\\.\", StringComparison.Ordinal))
            return "OTHER_TEXT";
        if (text.StartsWith(@"\\", StringComparison.Ordinal)) return "UNC_TEXT";
        if (text.Length >= 3 && char.IsAsciiLetter(text[0]) && text[1] == ':' && text[2] == '\\')
            return "DRIVE_PATH_TEXT";
        return text.Contains('%') ? "VARIABLE_TEMPLATE" : "OTHER_TEXT";
    }

    private static string Read(RegistryKey? key, string name, Func<object?, RegistryValueKind?, string> classify)
    {
        try
        {
            var value = key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return classify(value, value is null ? null : key!.GetValueKind(name));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static SharedActivationSource ReadSource(RegistryView view, string path)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = root.OpenSubKey(path, writable: false);
            return new(Read(key, "SharedComputerLicensing", Flag),
                Read(key, "SCLCacheOverride", Flag), Read(key, "SCLCacheOverrideDirectory", DirectoryKind));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return SharedActivationSource.Unknown; }
    }

    internal static SharedComputerActivationEvidence Capture() => new(
        ReadSource(RegistryView.Registry64, Configuration), ReadSource(RegistryView.Registry32, Configuration),
        ReadSource(RegistryView.Registry64, Policy), ReadSource(RegistryView.Registry32, Policy));

    internal static bool SelfTest()
    {
        var unset = new SharedActivationSource("NOT_SET", "NOT_SET", "NOT_SET");
        var baseline = new SharedComputerActivationEvidence(unset, unset, unset, unset);
        const string privatePath = @"\\private-server\private-share\%USERNAME%";
        if (Flag(1, RegistryValueKind.DWord) != "ENABLED" ||
            Flag("1", RegistryValueKind.String) != "ENABLED" ||
            Flag("0", RegistryValueKind.String) != "DISABLED" ||
            Flag(0, RegistryValueKind.DWord) != "DISABLED" ||
            Flag(null, null) != "NOT_SET" || Flag(2, RegistryValueKind.DWord) != "UNRECOGNIZED" ||
            Flag(1L, RegistryValueKind.QWord) != "UNRECOGNIZED" ||
            Flag("1", RegistryValueKind.ExpandString) != "UNRECOGNIZED" ||
            DirectoryKind(privatePath, RegistryValueKind.String) != "UNC_TEXT" ||
            DirectoryKind(@"C:\Users\private-person", RegistryValueKind.String) != "DRIVE_PATH_TEXT" ||
            DirectoryKind(@"%APPDATA%\Microsoft", RegistryValueKind.ExpandString) != "VARIABLE_TEMPLATE" ||
            DirectoryKind(@"\\?\C:\private", RegistryValueKind.String) != "OTHER_TEXT" ||
            DirectoryKind(" ", RegistryValueKind.String) != "EMPTY" ||
            DirectoryKind(null, null) != "NOT_SET" ||
            DirectoryKind(123, RegistryValueKind.DWord) != "UNRECOGNIZED" ||
            DirectoryKind(new string('x', 2049), RegistryValueKind.String) != "UNRECOGNIZED")
            return false;
        var roaming = baseline with { Configuration64 = new("ENABLED", "ENABLED", DirectoryKind(privatePath, RegistryValueKind.String)) };
        var missing = roaming with { Configuration64 = new("ENABLED", "ENABLED", "NOT_SET") };
        var conflict = roaming with { Policy64 = new("DISABLED", "DISABLED", "NOT_SET") };
        string previous = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var texts = new[] { baseline.Review(), roaming.Review(), missing.Review(), conflict.Review(),
                    SharedComputerActivationEvidence.Unknown.Review() };
                if (texts.Distinct(StringComparer.Ordinal).Count() != texts.Length ||
                    roaming.Format().Contains("private-server", StringComparison.Ordinal) ||
                    roaming.Format().Contains("private-share", StringComparison.Ordinal) ||
                    roaming.Format().Contains("%USERNAME%", StringComparison.Ordinal) ||
                    !roaming.Format().Contains("UNC_TEXT", StringComparison.Ordinal)) return false;
            }
            return true;
        }
        finally { UiStrings.Language = previous; }
    }
}
