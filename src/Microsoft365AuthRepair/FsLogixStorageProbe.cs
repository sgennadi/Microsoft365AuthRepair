using System.Runtime.InteropServices;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace Microsoft365AuthRepair;

// Location settings may contain credentials. Read registry metadata only.
internal sealed record FsLogixStorageRow(string Vhd, string Ccd, string Volume, string Mode)
{
    internal static FsLogixStorageRow Unknown { get; } = new("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN");
    internal static FsLogixStorageRow Unset { get; } = new("NOT_SET", "NOT_SET", "NOT_SET", "NOT_SET");
    private static bool Set(string value) => value is "STRING_TYPE_SET" or "MULTI_STRING_TYPE_SET" or
        "SHORT_OR_ODD_TEXT_DATA" or "UNSUPPORTED_TYPE";
    private static bool Unusual(string value) => value is "SHORT_OR_ODD_TEXT_DATA" or "UNSUPPORTED_TYPE";
    internal bool MetadataNeedsReview => Unusual(Vhd) || Unusual(Ccd);
    internal string LocationConfiguration =>
        Set(Vhd) && Set(Ccd) ? "BOTH_SET" :
        Vhd == "NOT_SET" && Ccd == "NOT_SET" ? "NEITHER_SET" :
        Vhd == "UNKNOWN" || Ccd == "UNKNOWN" ? "UNKNOWN" :
        MetadataNeedsReview ? "METADATA_REVIEW" :
        Set(Vhd) && Ccd == "NOT_SET" ? "VHD_SETTING_ONLY" :
        Set(Ccd) && Vhd == "NOT_SET" ? "CCD_SETTING_ONLY" : "UNKNOWN";
}

internal sealed record FsLogixStorageSnapshot(FsLogixStorageRow Profile, FsLogixStorageRow Odfc)
{
    internal static FsLogixStorageSnapshot Unknown { get; } = new(FsLogixStorageRow.Unknown, FsLogixStorageRow.Unknown);
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal string Format() => string.Join(Environment.NewLine, new[]
    {
        T("FSLogix storage configuration (metadata only)", "Конфигурация хранилища FSLogix (только метаданные)", "תצורת אחסון FSLogix (מטא-נתונים בלבד)"),
        "Profile: " + Profile.LocationConfiguration + " | VHDLocations=" + Profile.Vhd +
            " | CCDLocations=" + Profile.Ccd + " | VolumeType=" + Profile.Volume + " | ProfileType=" + Profile.Mode,
        "ODFC: " + Odfc.LocationConfiguration + " | VHDLocations=" + Odfc.Vhd +
            " | CCDLocations=" + Odfc.Ccd + " | VolumeType=" + Odfc.Volume + " | VHDAccessMode=" + Odfc.Mode,
        T("Location contents are not read or expanded. Effective settings, storage availability, actual disk type, attachment and concurrent access are not verified.",
            "Содержимое расположений не читается и не раскрывается. Действующие настройки, доступность хранилища, фактический тип диска, подключение и параллельный доступ не подтверждены.",
            "תוכן המיקומים אינו נקרא או מורחב. הגדרות בפועל, זמינות אחסון, סוג דיסק, חיבור וגישה במקביל לא אומתו.")
    });

    internal string[] ReviewFindings(string profileEnabled, string odfcEnabled)
    {
        var result = new List<string>();
        void Review(string label, FsLogixStorageRow row, string enabled)
        {
            if (enabled != "ENABLED") return;
            if (row.LocationConfiguration == "BOTH_SET")
                result.Add(label + " — " + T(
                    "VHDLocations and CCDLocations are both present; Microsoft documents them as mutually exclusive. Review with IT.",
                    "Заданы VHDLocations и CCDLocations одновременно; по документации Microsoft они взаимоисключающие. Проверьте с IT.",
                    "שני הערכים VHDLocations ו-CCDLocations קיימים; לפי Microsoft הם סותרים. בדוק עם IT."));
            if (row.LocationConfiguration == "NEITHER_SET")
                result.Add(label + " — " + T(
                    "Feature explicitly enabled; neither location setting found at this documented key. Review intended configuration; effective settings are not verified.",
                    "Функция явно включена; в документированном ключе не найдены настройки расположения. Проверьте конфигурацию; действующие настройки не подтверждены.",
                    "התכונה מופעלת במפורש; לא נמצאו ערכי מיקום במפתח המתועד. בדוק תצורה; הגדרות בפועל לא אומתו."));
            if (row.MetadataNeedsReview)
                result.Add(label + " — " + T(
                    "Unusual location value type or text size. Review with IT; contents were not read.",
                    "Нетипичный тип или размер текста расположения. Проверьте с IT; содержимое не прочитано.",
                    "סוג או גודל טקסט חריג של ערך מיקום. בדוק עם IT; התוכן לא נקרא."));
            if (row.Volume == "UNRECOGNIZED" || row.Mode == "UNRECOGNIZED")
                result.Add(label + " — " + T(
                    "Unrecognized explicit disk format or access mode. Review documented settings; do not change a live container.",
                    "Не распознан заданный формат диска или режим доступа. Сверьте документацию; не меняйте рабочий контейнер.",
                    "פורמט דיסק או מצב גישה מפורש לא מוכר. בדוק תיעוד; אין לשנות מכולה פעילה."));
        }
        Review("Profile", Profile, profileEnabled);
        Review("ODFC", Odfc, odfcEnabled);
        if (odfcEnabled == "ENABLED" && Odfc.Mode is ("NETWORK_DIFFERENCE_DISK" or "LOCAL_DIFFERENCE_DISK"))
            result.Add("ODFC — " + T(
                "Recorded difference-disk mode. If Outlook uses Cached Exchange Mode, Microsoft documents restrictions. Review with IT; actual Outlook mode and access are not verified.",
                "Записан режим разностного диска. Если Outlook использует Cached Exchange Mode, Microsoft документирует ограничения. Проверьте с IT; фактический режим Outlook и доступ не подтверждены.",
                "מתועד מצב דיסק הפרשים. אם Outlook משתמש במצב Exchange במטמון, Microsoft מתעדת מגבלות. בדוק עם IT; מצב Outlook והגישה בפועל לא אומתו."));
        return result.ToArray();
    }
}

internal static class FsLogixStorageProbe
{
    private const string Profiles = @"SOFTWARE\FSLogix\Profiles";
    private const string Odfc = @"SOFTWARE\Policies\FSLogix\ODFC";
    private const int Success = 0, FileNotFound = 2, MoreData = 234;
    private const uint RegSz = 1, RegDword = 4, RegMultiSz = 7;
    private const int BufferSize = 10;

    [DllImport("advapi32.dll", EntryPoint = "RegQueryValueExW", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int QueryValue(SafeRegistryHandle key, string name, IntPtr reserved,
        out uint type, IntPtr data, ref uint bytes);

    internal static string LocationMetadata(int status, uint type, uint bytes)
    {
        if (status == FileNotFound) return "NOT_SET";
        if (status != Success) return "UNKNOWN";
        if (type is not (RegSz or RegMultiSz)) return "UNSUPPORTED_TYPE";
        if ((bytes & 1) != 0 || bytes <= (type == RegSz ? 2u : 4u)) return "SHORT_OR_ODD_TEXT_DATA";
        return type == RegSz ? "STRING_TYPE_SET" : "MULTI_STRING_TYPE_SET";
    }

    private static string ReadLocation(RegistryKey key, string name)
    {
        try
        {
            uint size = 0;
            // NULL data pointer: contents never read, no expansion.
            int status = QueryValue(key.Handle, name, IntPtr.Zero, out var type, IntPtr.Zero, ref size);
            return LocationMetadata(status, type, size);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    internal static string Mode(bool profile, uint value) => profile
        ? value switch { 0 => "NORMAL", 1 => "RW_ROLE", 2 => "RO_ROLE", 3 => "RW_OR_RO_FALLBACK", _ => "UNRECOGNIZED" }
        : value switch { 0 => "DIRECT", 1 => "NETWORK_DIFFERENCE_DISK", 2 => "LOCAL_DIFFERENCE_DISK", 3 => "PER_SESSION_DISK", _ => "UNRECOGNIZED" };

    // No managed string created from unexpected scalar content. Match
    // exactly the documented literal, with at most one trailing NUL.
    internal static string Volume(ReadOnlySpan<char> value)
    {
        if (!value.IsEmpty && value[^1] == '\0') value = value[..^1];
        return value.Equals("vhd".AsSpan(), StringComparison.OrdinalIgnoreCase) ? "VHD" :
            value.Equals("vhdx".AsSpan(), StringComparison.OrdinalIgnoreCase) ? "VHDX" : "UNRECOGNIZED";
    }

    private static string ReadScalar(RegistryKey key, bool volume, bool profile)
    {
        var buffer = Marshal.AllocHGlobal(BufferSize);
        try
        {
            string name = volume ? "VolumeType" : profile ? "ProfileType" : "VHDAccessMode";
            uint size = 0;
            int status = QueryValue(key.Handle, name, IntPtr.Zero, out var type, IntPtr.Zero, ref size);
            if (status == FileNotFound) return "NOT_SET";
            if (status != Success) return "UNKNOWN";
            bool Shape(uint kind, uint bytes) => volume
                ? kind == RegSz && bytes is (6 or 8 or 10)
                : kind == RegDword && bytes == 4;
            if (!Shape(type, size)) return "UNRECOGNIZED";
            uint actual = BufferSize;
            int read = QueryValue(key.Handle, name, IntPtr.Zero, out var actualType, buffer, ref actual);
            if (read != Success || type != actualType || size != actual || !Shape(actualType, actual)) return "UNKNOWN";
            if (!volume) return Mode(profile, unchecked((uint)Marshal.ReadInt32(buffer)));
            Span<char> text = stackalloc char[5];
            int chars = checked((int)actual / 2);
            for (int i = 0; i < chars; i++) text[i] = unchecked((char)Marshal.ReadInt16(buffer, i * 2));
            string result = Volume(text[..chars]);
            text.Clear();
            return result;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
        finally
        {
            for (int i = 0; i < BufferSize; i++) Marshal.WriteByte(buffer, i, 0);
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static FsLogixStorageRow ReadRow(RegistryKey machine, bool profile)
    {
        try
        {
            using var key = machine.OpenSubKey(profile ? Profiles : Odfc, writable: false);
            if (key is null) return FsLogixStorageRow.Unset;
            return ReadValues(key, profile);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return FsLogixStorageRow.Unknown; }
    }

    private static FsLogixStorageRow ReadValues(RegistryKey key, bool profile) =>
        new(ReadLocation(key, "VHDLocations"), ReadLocation(key, "CCDLocations"),
            ReadScalar(key, true, profile), ReadScalar(key, false, profile));

    internal static FsLogixStorageSnapshot Read(RegistryKey machine) => new(ReadRow(machine, true), ReadRow(machine, false));

    // Explicit self-test only. Real native reads of synthetic values in a
    // unique disposable HKCU key, never the production FSLogix namespace.
    // Read back through a read-only handle; delete only our own test key.
    private static bool NativeRegistrySelfTest()
    {
        string path = @"Software\Microsoft365AuthRepair-StorageFixture-" + Guid.NewGuid().ToString("N");
        const string sentinel = "fixture-private-location-never-export";
        bool created = false, passed = false, cleaned = false;
        try
        {
            using (var existing = Registry.CurrentUser.OpenSubKey(path, writable: false))
                if (existing is not null) return false;
            using (var key = Registry.CurrentUser.CreateSubKey(path, writable: true))
            {
                if (key is null) return false;
                created = true;
                if (ReadValues(key, true) != FsLogixStorageRow.Unset) return false;
                key.SetValue("VHDLocations", sentinel, RegistryValueKind.String);
                key.SetValue("CCDLocations", new[] { sentinel, sentinel + "-2" }, RegistryValueKind.MultiString);
                key.SetValue("VolumeType", "vhdx", RegistryValueKind.String);
                key.SetValue("ProfileType", 3, RegistryValueKind.DWord);
                key.SetValue("VHDAccessMode", 2, RegistryValueKind.DWord);
                key.Flush();
            }
            using (var reader = Registry.CurrentUser.OpenSubKey(path, writable: false))
            {
                if (reader is null) return false;
                var p = ReadValues(reader, true);
                var o = ReadValues(reader, false);
                if (p != new FsLogixStorageRow("STRING_TYPE_SET", "MULTI_STRING_TYPE_SET", "VHDX", "RW_OR_RO_FALLBACK") ||
                    o != (p with { Mode = "LOCAL_DIFFERENCE_DISK" }) ||
                    p.LocationConfiguration != "BOTH_SET" ||
                    new FsLogixStorageSnapshot(p, o).Format().Contains(sentinel, StringComparison.Ordinal))
                    return false;
            }
            using (var key = Registry.CurrentUser.OpenSubKey(path, writable: true))
            {
                if (key is null) return false;
                key.SetValue("VHDLocations", "", RegistryValueKind.String);
                key.SetValue("CCDLocations", 1, RegistryValueKind.DWord);
                key.SetValue("VolumeType", sentinel, RegistryValueKind.String);
                key.SetValue("ProfileType", "3", RegistryValueKind.String);
                key.DeleteValue("VHDAccessMode", throwOnMissingValue: true);
                key.Flush();
            }
            using (var reader = Registry.CurrentUser.OpenSubKey(path, writable: false))
            {
                if (reader is null) return false;
                var p = ReadValues(reader, true);
                var o = ReadValues(reader, false);
                passed = p == new FsLogixStorageRow("SHORT_OR_ODD_TEXT_DATA", "UNSUPPORTED_TYPE", "UNRECOGNIZED", "UNRECOGNIZED") &&
                    o == (p with { Mode = "NOT_SET" }) &&
                    !new FsLogixStorageSnapshot(p, o).Format().Contains(sentinel, StringComparison.Ordinal);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { passed = false; }
        finally
        {
            if (created)
            {
                try
                {
                    Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
                    using var verify = Registry.CurrentUser.OpenSubKey(path, writable: false);
                    cleaned = verify is null;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException) { cleaned = false; }
            }
        }
        return passed && cleaned;
    }

    internal static bool SelfTest()
    {
        if (LocationMetadata(FileNotFound, 0, 0) != "NOT_SET" ||
            LocationMetadata(5, RegSz, 128) != "UNKNOWN" ||
            LocationMetadata(MoreData, RegSz, 128) != "UNKNOWN" ||
            LocationMetadata(Success, RegSz, 2) != "SHORT_OR_ODD_TEXT_DATA" ||
            LocationMetadata(Success, RegMultiSz, 4) != "SHORT_OR_ODD_TEXT_DATA" ||
            LocationMetadata(Success, RegSz, 7) != "SHORT_OR_ODD_TEXT_DATA" ||
            LocationMetadata(Success, RegSz, 128) != "STRING_TYPE_SET" ||
            LocationMetadata(Success, RegMultiSz, 128) != "MULTI_STRING_TYPE_SET" ||
            LocationMetadata(Success, 2, 128) != "UNSUPPORTED_TYPE" ||
            LocationMetadata(Success, RegDword, 4) != "UNSUPPORTED_TYPE" ||
            Volume("vHdX") != "VHDX" || Volume("VHD\0") != "VHD" ||
            Volume("vhd\0\0") != "UNRECOGNIZED" || Volume("private@example.invalid") != "UNRECOGNIZED" ||
            Mode(true, 0) != "NORMAL" || Mode(true, 1) != "RW_ROLE" ||
            Mode(true, 2) != "RO_ROLE" || Mode(true, 3) != "RW_OR_RO_FALLBACK" ||
            Mode(false, 0) != "DIRECT" || Mode(false, 1) != "NETWORK_DIFFERENCE_DISK" ||
            Mode(false, 2) != "LOCAL_DIFFERENCE_DISK" || Mode(false, 3) != "PER_SESSION_DISK" ||
            Mode(false, 4) != "UNRECOGNIZED" || Mode(true, uint.MaxValue) != "UNRECOGNIZED") return false;
        var unset = FsLogixStorageRow.Unset;
        var normal = unset with { Vhd = "STRING_TYPE_SET", Volume = "VHDX", Mode = "NORMAL" };
        var cache = unset with { Ccd = "MULTI_STRING_TYPE_SET", Volume = "VHDX" };
        var conflict = normal with { Ccd = "STRING_TYPE_SET" };
        var invalid = unset with { Vhd = "UNSUPPORTED_TYPE", Volume = "UNRECOGNIZED" };
        var unknown = unset with { Vhd = "UNKNOWN" };
        var odfc = normal with { Mode = "NETWORK_DIFFERENCE_DISK" };
        var old = UiStrings.Language;
        try
        {
            foreach (var language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                if (normal.LocationConfiguration != "VHD_SETTING_ONLY" || cache.LocationConfiguration != "CCD_SETTING_ONLY" ||
                    conflict.LocationConfiguration != "BOTH_SET" || unset.LocationConfiguration != "NEITHER_SET" ||
                    invalid.LocationConfiguration != "METADATA_REVIEW" || unknown.LocationConfiguration != "UNKNOWN" ||
                    FsLogixStorageSnapshot.Unknown.ReviewFindings("ENABLED", "ENABLED").Length != 0 ||
                    new FsLogixStorageSnapshot(normal, cache).ReviewFindings("ENABLED", "ENABLED").Length != 0 ||
                    new FsLogixStorageSnapshot(conflict, unset).ReviewFindings("ENABLED", "ENABLED").Length != 2 ||
                    new FsLogixStorageSnapshot(invalid, odfc).ReviewFindings("ENABLED", "ENABLED").Length != 3 ||
                    new FsLogixStorageSnapshot(conflict, invalid).ReviewFindings("DISABLED", "UNKNOWN").Length != 0)
                    return false;
                var environment = new DesktopEnvironmentSnapshot("CURRENT_USER", "RDP", "PRESENT", "ENABLED",
                    "DISABLED", "NOT_SET", "NO_RECORD", "NO_RECORD", "NO_RECORD") { Storage = new(conflict, unset) };
                if (environment.ReviewFindings().Length != 1 ||
                    (environment with { Context = "UNVERIFIED" }).ReviewFindings().Length != 0 ||
                    !environment.Format().Contains("BOTH_SET", StringComparison.Ordinal) ||
                    environment.Format().Contains("private@example.invalid", StringComparison.Ordinal)) return false;
            }
        }
        finally { UiStrings.Language = old; }
        return NativeRegistrySelfTest();
    }
}
