using System.Diagnostics;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Documented Evergreen registration, and a sample of the standard installed
// layout. Not a WebView2 launch or a test of app-specific fixed runtimes.
// https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution
// https://learn.microsoft.com/en-us/deployedge/microsoft-edge-update-policies
internal sealed record WebView2Registration(string State, string Version);
internal sealed record WebView2FileEvidence(string State, string Architecture);
internal sealed record WebView2PolicyEvidence(string Install, string Update);

internal sealed record WebView2RuntimeSnapshot(WebView2Registration Machine, WebView2Registration User,
    WebView2FileEvidence MachineFile, WebView2FileEvidence UserFile,
    WebView2PolicyEvidence Policy64, WebView2PolicyEvidence Policy32, string OsArchitecture)
{
    internal string Format()
    {
        static string Registration(WebView2Registration value) => value.State + " / " + value.Version;
        static string FileEvidence(WebView2FileEvidence value) => value.State + " / " + value.Architecture;
        return string.Join(Environment.NewLine, new[]
        {
            "WebView2 Evergreen Runtime — local evidence",
            "Windows architecture: " + OsArchitecture,
            "Machine registration (documented 32-bit view): " + Registration(Machine),
            "Current-user registration: " + Registration(User),
            "Machine standard-layout executable: " + FileEvidence(MachineFile),
            "Current-user standard-layout executable: " + FileEvidence(UserFile),
            "WebView2 EdgeUpdate policy / 64-bit view: Install=" + Policy64.Install + "; Update=" + Policy64.Update,
            "WebView2 EdgeUpdate policy / 32-bit view: Install=" + Policy32.Install + "; Update=" + Policy32.Update,
            "",
            "Registry and PE evidence only. MISSING_STANDARD_FILE is not proof of corruption or absence from a nonstandard location.",
            "Architecture is observed, not an app compatibility verdict. Runtime launch, DLL loading, network and actual sign-in are NOT TESTED.",
            "Policy values are local hints, not a calculation of effective policy. Managed installation restrictions must be reviewed by IT.",
            "No registry, file, policy, cache or account changes; no paths or raw registry data exported."
        });
    }
}

internal enum WebView2ReviewReason { Unverified, NoSpecificFinding, RegistrationNotDetected, StandardFileNeedsReview }

internal static class WebView2RuntimeProbe
{
    // Local evidence only, not an SDK or launch verdict.
    internal static WebView2ReviewReason ReviewReason(WebView2RuntimeSnapshot? snapshot)
    {
        if (snapshot is null ||
            snapshot.Machine.State is not ("PRESENT" or "NOT_REGISTERED") ||
            snapshot.User.State is not ("PRESENT" or "NOT_REGISTERED"))
            return WebView2ReviewReason.Unverified;
        if (snapshot.Machine.State == "NOT_REGISTERED" && snapshot.User.State == "NOT_REGISTERED")
            return WebView2ReviewReason.RegistrationNotDetected;
        var files = new List<WebView2FileEvidence>();
        if (snapshot.Machine.State == "PRESENT") files.Add(snapshot.MachineFile);
        if (snapshot.User.State == "PRESENT") files.Add(snapshot.UserFile);
        if (files.Any(x => x.State is "PE_PRESENT" or "PE_PRESENT_PARTIAL"))
            return WebView2ReviewReason.NoSpecificFinding;
        return files.All(x => x.State is "MISSING_STANDARD_FILE" or "PE_UNVERIFIED")
            ? WebView2ReviewReason.StandardFileNeedsReview : WebView2ReviewReason.Unverified;
    }

    internal static bool NeedsReview(WebView2RuntimeSnapshot? snapshot) =>
        ReviewReason(snapshot) is WebView2ReviewReason.RegistrationNotDetected or WebView2ReviewReason.StandardFileNeedsReview;

    internal static string ReviewText(WebView2RuntimeSnapshot? snapshot) => ReviewReason(snapshot) switch
    {
        WebView2ReviewReason.RegistrationNotDetected => UpdateUiText.T(
            "Neither standard Evergreen registration was found. Actual Runtime absence is not yet proven.",
            "Обе стандартные регистрации Evergreen не обнаружены. Фактическое отсутствие Runtime не доказано.",
            "לא נמצא רישום Evergreen בשני התחומים. היעדרות סביבת הריצה טרם הוכחה."),
        WebView2ReviewReason.StandardFileNeedsReview => UpdateUiText.T(
            "Registered Runtime has no verified PE in the checked standard layout. Nonstandard installation or access issues remain possible.",
            "В стандартном расположении зарегистрированного Runtime не подтверждён PE. Возможны нестандартная установка или проблемы доступа.",
            "לא אומת קובץ PE במיקום התקני של סביבת הריצה הרשומה. ייתכן מיקום לא תקני או בעיית גישה."),
        _ => UpdateUiText.T("No specific local WebView2 fault established.", "Конкретная локальная неисправность WebView2 не установлена.", "לא זוהתה תקלה מקומית מסוימת ב-WebView2.")
    };

    internal const string ProductId = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    private const string RuntimeKey = @"SOFTWARE\Microsoft\EdgeUpdate\Clients\" + ProductId;
    private const string PolicyKey = @"SOFTWARE\Policies\Microsoft\EdgeUpdate";
    private static readonly WebView2Registration Unknown = new("UNKNOWN", "UNKNOWN");

    internal static WebView2Registration ClassifyVersion(object? value, RegistryValueKind? kind)
    {
        if (value is null) return new("NOT_REGISTERED", "UNKNOWN");
        if (kind != RegistryValueKind.String || value is not string text) return Unknown;
        if (text.Length == 0) return new("NOT_REGISTERED", "UNKNOWN");
        if (text.Length > 48 || !Version.TryParse(text, out var version) ||
            version.Revision < 0 || version.ToString() != text) return Unknown;
        return version == new Version(0, 0, 0, 0)
            ? new("NOT_REGISTERED", "UNKNOWN") : new("PRESENT", version.ToString());
    }

    private static WebView2Registration ReadRegistration(RegistryHive hive, RegistryView view)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var key = root.OpenSubKey(RuntimeKey, false);
            var value = key?.GetValue("pv", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return ClassifyVersion(value, value is null ? null : key!.GetValueKind("pv"));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Unknown; }
    }

    internal static string ClassifyPolicy(object? value, RegistryValueKind? kind, bool install)
    {
        if (value is null) return "NOT_SET";
        if (kind != RegistryValueKind.DWord || value is not int number) return "OTHER";
        return number switch
        {
            0 => "DISABLED",
            1 => "ALLOWED",
            4 when install => "MACHINE_ONLY",
            5 when install => "FORCE_MACHINE",
            _ => "OTHER"
        };
    }

    private static WebView2PolicyEvidence ReadPolicy(RegistryView view)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = root.OpenSubKey(PolicyKey, false);
            string Read(string name, bool install)
            {
                try
                {
                    var value = key?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    return ClassifyPolicy(value, value is null ? null : key!.GetValueKind(name), install);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
            }
            return new(Read("Install" + ProductId, true), Read("Update" + ProductId, false));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return new("UNKNOWN", "UNKNOWN"); }
    }

    internal static string ArchitectureName(ushort machine) => machine switch
    {
        0x014c => "X86", 0x8664 => "X64", 0xaa64 => "ARM64",
        0xa641 => "ARM64EC", 0xa64e => "ARM64X", _ => "OTHER"
    };

    // Accept only fixed local roots. Reject redirected components; never
    // follow a registry-supplied path or launch a discovered executable.
    private static WebView2FileEvidence InspectFile(string path)
    {
        try
        {
            if (!Path.IsPathFullyQualified(path)) return new("UNKNOWN", "UNKNOWN");
            string full = Path.GetFullPath(path);
            string? root = Path.GetPathRoot(full);
            if (root is null || root.Length != 3 || root[1] != ':' ||
                full[root.Length..].Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
                return new("UNKNOWN", "UNKNOWN");
            var parts = full[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
            string current = root;
            for (int i = 0; i < parts.Length; i++)
            {
                current = Path.Combine(current, parts[i]);
                var attributes = File.GetAttributes(current);
                if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                    ((attributes & FileAttributes.Directory) != 0) != (i < parts.Length - 1))
                    return new("UNKNOWN", "UNKNOWN");
            }
            using var file = new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!Native.IsExpectedLocalFile(file.SafeFileHandle, full)) return new("UNKNOWN", "UNKNOWN");
            if (file.Length is < 64 or > 536870912) return new("PE_UNVERIFIED", "UNKNOWN");
            using var pe = new PEReader(file, PEStreamOptions.LeaveOpen);
            var headers = pe.PEHeaders;
            if (headers.PEHeader is null) return new("PE_UNVERIFIED", "UNKNOWN");
            return new("PE_PRESENT", ArchitectureName((ushort)headers.CoffHeader.Machine));
        }
        catch (FileNotFoundException) { return new("MISSING_STANDARD_FILE", "UNKNOWN"); }
        catch (DirectoryNotFoundException) { return new("MISSING_STANDARD_FILE", "UNKNOWN"); }
        catch (BadImageFormatException) { return new("PE_UNVERIFIED", "UNKNOWN"); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return new("UNKNOWN", "UNKNOWN"); }
    }

    internal static WebView2FileEvidence CombineFiles(WebView2FileEvidence[] candidates)
    {
        if (candidates.Length == 0) return new("UNKNOWN", "UNKNOWN");
        var found = candidates.Where(x => x.State == "PE_PRESENT").ToArray();
        if (found.Length > 0)
        {
            var arch = found.Select(x => x.Architecture).Distinct(StringComparer.Ordinal).ToArray();
            return new(candidates.Any(x => x.State is "UNKNOWN" or "PE_UNVERIFIED")
                ? "PE_PRESENT_PARTIAL" : "PE_PRESENT", arch.Length == 1 ? arch[0] : "MULTIPLE");
        }
        if (candidates.Any(x => x.State == "UNKNOWN")) return new("UNKNOWN", "UNKNOWN");
        if (candidates.Any(x => x.State == "PE_UNVERIFIED")) return new("PE_UNVERIFIED", "UNKNOWN");
        return new("MISSING_STANDARD_FILE", "UNKNOWN");
    }

    private static WebView2FileEvidence ReadFiles(WebView2Registration registration, bool machine)
    {
        if (registration.State != "PRESENT")
            return new("NOT_CHECKED", "UNKNOWN");
        string[] roots = machine
            ? [Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
               Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles)]
            : [Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)];
        return CombineFiles(roots.Where(root => !string.IsNullOrWhiteSpace(root))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Select(root => InspectFile(Path.Combine(root, "Microsoft", "EdgeWebView", "Application",
                registration.Version, "msedgewebview2.exe"))).ToArray());
    }

    internal static void RequireContext(DesktopUser target)
    {
        if (!target.SameAsProcess || !WamTokenSample.CorrectContext())
            throw new UnauthorizedAccessException("Affected non-elevated user required.");
    }

    internal static WebView2RuntimeSnapshot Capture(DesktopUser target)
    {
        RequireContext(target);
        var machine = ReadRegistration(RegistryHive.LocalMachine, RegistryView.Registry32);
        var user = ReadRegistration(RegistryHive.CurrentUser, RegistryView.Default);
        var result = new WebView2RuntimeSnapshot(machine, user, ReadFiles(machine, true), ReadFiles(user, false),
            ReadPolicy(RegistryView.Registry64), ReadPolicy(RegistryView.Registry32),
            RuntimeInformation.OSArchitecture.ToString());
        RequireContext(target);
        return result;
    }

    internal static bool SelfTest()
    {
        var missing = new WebView2FileEvidence("MISSING_STANDARD_FILE", "UNKNOWN");
        var unknown = new WebView2FileEvidence("UNKNOWN", "UNKNOWN");
        var pe = new WebView2FileEvidence("PE_PRESENT", "X64");
        var absent = new WebView2Registration("NOT_REGISTERED", "UNKNOWN");
        var present = new WebView2Registration("PRESENT", "142.0.1.2");
        var policy = new WebView2PolicyEvidence("NOT_SET", "NOT_SET");
        var snapshot = new WebView2RuntimeSnapshot(absent, absent, missing, missing, policy, policy, "X64");
        return ReviewReason(null) == WebView2ReviewReason.Unverified &&
            ReviewReason(snapshot) == WebView2ReviewReason.RegistrationNotDetected &&
            ReviewReason(snapshot with { Machine = present }) == WebView2ReviewReason.StandardFileNeedsReview &&
            ReviewReason(snapshot with { Machine = present, MachineFile = unknown }) == WebView2ReviewReason.Unverified &&
            ReviewReason(snapshot with { Machine = present, MachineFile = pe }) == WebView2ReviewReason.NoSpecificFinding &&
            ReviewReason(snapshot with { Machine = present, User = present, UserFile = pe }) == WebView2ReviewReason.NoSpecificFinding &&
            ReviewReason(snapshot with { Machine = Unknown }) == WebView2ReviewReason.Unverified &&
            NeedsReview(snapshot) && !NeedsReview(null) &&
            ClassifyVersion(null, null).State == "NOT_REGISTERED" &&
            ClassifyVersion("", RegistryValueKind.String).State == "NOT_REGISTERED" &&
            ClassifyVersion("0.0.0.0", RegistryValueKind.String).State == "NOT_REGISTERED" &&
            ClassifyVersion("142.0.1.2", RegistryValueKind.String) == new WebView2Registration("PRESENT", "142.0.1.2") &&
            ClassifyVersion("142.0", RegistryValueKind.String) == Unknown &&
            ClassifyVersion(@"..\private", RegistryValueKind.String) == Unknown &&
            ClassifyVersion("142.0.1.2", RegistryValueKind.ExpandString) == Unknown &&
            ClassifyPolicy(0, RegistryValueKind.DWord, true) == "DISABLED" &&
            ClassifyPolicy(4, RegistryValueKind.DWord, true) == "MACHINE_ONLY" &&
            ClassifyPolicy(5, RegistryValueKind.DWord, true) == "FORCE_MACHINE" &&
            ClassifyPolicy(4, RegistryValueKind.DWord, false) == "OTHER" &&
            ClassifyPolicy("1", RegistryValueKind.String, true) == "OTHER" &&
            ClassifyPolicy(null, null, false) == "NOT_SET" &&
            ArchitectureName(0x014c) == "X86" && ArchitectureName(0x8664) == "X64" &&
            ArchitectureName(0xaa64) == "ARM64" && ArchitectureName(0xa641) == "ARM64EC" &&
            ArchitectureName(0xffff) == "OTHER" &&
            CombineFiles([missing, pe]) == pe &&
            CombineFiles([pe, unknown]).State == "PE_PRESENT_PARTIAL" &&
            CombineFiles([pe, pe with { Architecture = "ARM64" }]).Architecture == "MULTIPLE" &&
            CombineFiles([missing, unknown]) == unknown &&
            CombineFiles([missing]) == missing && CombineFiles([]) == unknown;
    }
}

internal static class WebView2InstallerTrust
{
    internal const string DownloadUrl = "https://developer.microsoft.com/en-us/microsoft-edge/webview2/#download-section";
    private const string Bootstrapper = "MicrosoftEdgeWebview2Setup.exe";
    private const string Prefix = "MicrosoftEdgeWebView2RuntimeInstaller";

    // Verified fixed Microsoft distribution URL (linkid=2124701), actual
    // vendor installation on hosted Windows x64, 2026-12-04:
    // https://github.com/sgennadi/Microsoft365AuthRepair/actions/runs/47294889013
    // This narrowly identifies the observed x64 fixture, not Edge Update
    // executables in general. A rotated package must be re-validated.
    internal const string ObservedX64Digest =
        "E5B687C6AC28691E4D367F2F697E702F387CAC7D41C3EACB28A81AF1661AD81B";

    internal static bool IsObservedMetadata(string? selected, string? original, string? product) =>
        string.Equals(selected, Prefix + "X64.exe", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(original, "MicrosoftEdgeUpdateSetup.exe", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(product, "Microsoft Edge Update", StringComparison.Ordinal);

    internal static bool ObservedPackageMatches(string? selected, string? original, string? product, string? digest) =>
        IsObservedMetadata(selected, original, product) &&
        string.Equals(digest, ObservedX64Digest, StringComparison.OrdinalIgnoreCase);

    internal static bool KnownName(string? name) =>
        string.Equals(name, Bootstrapper, StringComparison.OrdinalIgnoreCase) ||
        new[] { "X86", "X64", "ARM64" }.Any(arch =>
            string.Equals(name, Prefix + arch + ".exe", StringComparison.OrdinalIgnoreCase));

    internal static bool ArchitectureAllowed(string? name, Architecture os) =>
        string.Equals(name, Bootstrapper, StringComparison.OrdinalIgnoreCase) ||
        (os is Architecture.X86 or Architecture.X64 or Architecture.Arm64 &&
         string.Equals(name, Prefix + os.ToString() + ".exe", StringComparison.OrdinalIgnoreCase));

    // Conservative signed metadata allowlist. An authentic installer whose
    // signed metadata differs is unverified, never silently accepted.
    // The actual Authenticode leaf and Microsoft-root check are shared with
    // OneDriveInstallerTrust; no verification result authorizes execution.
    internal static bool ProductMatches(string? selected, string? original, string? product) =>
        KnownName(selected) && KnownName(original) &&
        string.Equals(selected, original, StringComparison.OrdinalIgnoreCase) &&
        product is { Length: <= 128 } && product.Contains("WebView2", StringComparison.OrdinalIgnoreCase);

    internal static bool SelfTest() =>
        KnownName(Bootstrapper) && KnownName(Prefix + "ARM64.exe") &&
        !KnownName("OneDriveSetup.exe") && !KnownName("MicrosoftEdgeSetup.exe") &&
        !KnownName("MicrosoftEdgeWebview2Setup.exe.cmd") &&
        ArchitectureAllowed(Bootstrapper, Architecture.Arm64) &&
        ArchitectureAllowed(Prefix + "X64.exe", Architecture.X64) &&
        !ArchitectureAllowed(Prefix + "X64.exe", Architecture.Arm64) &&
        ProductMatches(Bootstrapper, Bootstrapper, "Microsoft Edge WebView2 Runtime") &&
        !ProductMatches(Bootstrapper, "OneDriveSetup.exe", "Microsoft Edge WebView2 Runtime") &&
        !ProductMatches(Prefix + "X64.exe", Prefix + "ARM64.exe", "Microsoft Edge WebView2 Runtime") &&
        !ProductMatches(Bootstrapper, Bootstrapper, "Microsoft Edge") &&
        !ProductMatches(Prefix + "X64.exe", "MicrosoftEdgeUpdateSetup.exe", "Microsoft Edge Update") &&
        ObservedPackageMatches(Prefix + "X64.exe", "MicrosoftEdgeUpdateSetup.exe", "Microsoft Edge Update", ObservedX64Digest) &&
        !ObservedPackageMatches(Prefix + "X64.exe", "MicrosoftEdgeUpdateSetup.exe", "Microsoft Edge Update", new string('0', 64)) &&
        !ObservedPackageMatches(Prefix + "ARM64.exe", "MicrosoftEdgeUpdateSetup.exe", "Microsoft Edge Update", ObservedX64Digest) &&
        !ObservedPackageMatches(Bootstrapper, "MicrosoftEdgeUpdateSetup.exe", "Microsoft Edge Update", ObservedX64Digest) &&
        !ObservedPackageMatches(Prefix + "X64.exe", "MicrosoftEdgeUpdateSetup.exe", "Other product", ObservedX64Digest);
}

internal sealed class WebView2ToolsForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly DesktopUser target;
    private readonly bool allowed;
    private bool working;
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new()
    { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, BackColor = SystemColors.Window };
    private readonly Button check = AppToolsLayout.CheckButton();
    private readonly Button copy = AppToolsLayout.CopyButton();
    private readonly Button close = AppToolsLayout.CloseButton();
    private readonly Button settings = UiTheme.CreateActionButton(T("Installed apps", "Установленные приложения", "יישומים מותקנים"));
    private readonly Button download = UiTheme.CreateActionButton(T("Official download", "Официальная загрузка", "הורדה רשמית"));
    private readonly Button verify = UiTheme.CreateActionButton(T("Verify installer", "Проверить установщик", "אמת מתקין"));
    private readonly Button initialize = UiTheme.CreateActionButton(T("Test initialization", "Проверить запуск", "בדוק אתחול"));
    private readonly Button install = UiTheme.CreateActionButton(T("Install missing Runtime", "Установить отсутствующий Runtime", "התקן סביבת ריצה חסרה"));
    private readonly Button reviewSetup = UiTheme.CreateActionButton(T("Review pending setup", "Проверить предыдущую установку", "בדוק התקנה ממתינה"));
    private WebView2RuntimeSnapshot? lastRuntime;
    private DateTimeOffset? missingObservedUtc;
    private string setupState = "UNKNOWN";

    internal WebView2ToolsForm(DesktopUser target, bool elevated)
    {
        this.target = target;
        allowed = !elevated && target.SameAsProcess;
        AppToolsLayout.Configure(this, "WebView2");
        description.Text = allowed
            ? T("Check Evergreen registration, standard Runtime files and update policies. For recovery use the Windows installed-app settings or Microsoft's official download, subject to IT policy. Verify a selected installer without running it.",
                "Проверка регистрации Evergreen, стандартных файлов Runtime и политик обновления. Для восстановления используйте параметры приложений Windows или официальную загрузку Microsoft с учётом правил IT. Проверка выбранного установщика не запускает его.",
                "בדוק רישום Evergreen, קבצים תקניים ומדיניות עדכון. לשחזור השתמש בהגדרות Windows או בהורדה הרשמית של Microsoft בהתאם למדיניות IT. אימות מתקין אינו מפעיל אותו.")
            : T("Open as the affected non-elevated Windows user.", "Запустите от проблемного пользователя без повышения прав.", "פתח כמשתמש המושפע ללא הרשאות מנהל.");
        AppToolsLayout.Mount(this, "WebView2", description, output, status,
            AppToolsLayout.Actions(initialize, settings, download, verify, install, reviewSetup), check, copy, close);
        UiIcons.Assign(initialize, UiGlyph.Search);
        UiIcons.Assign(install, UiGlyph.Repair);
        UiIcons.Assign(reviewSetup, UiGlyph.Info);
        UiIcons.Assign(settings, UiGlyph.Settings);
        UiIcons.Assign(download, UiGlyph.Download);
        UiIcons.Assign(verify, UiGlyph.Search);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        status.Text = T("Not checked.", "Не проверено.", "לא נבדק.");
        check.Click += async (_, _) => await CheckAsync();
        settings.Click += (_, _) => OpenFixed("ms-settings:appsfeatures", false);
        download.Click += (_, _) => OpenFixed(WebView2InstallerTrust.DownloadUrl, true);
        verify.Click += async (_, _) => await VerifyAsync();
        initialize.Click += async (_, _) => await InitializeAsync();
        install.Click += async (_, _) => await InstallAsync();
        reviewSetup.Click += async (_, _) => await ReviewSetupAsync();
        copy.Click += (_, _) =>
        {
            if (!copy.Enabled) return;
            try { Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (working) e.Cancel = true; };
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        check.Enabled = settings.Enabled = download.Enabled = verify.Enabled =
            initialize.Enabled = allowed && !working;
        install.Enabled = allowed && !working && setupState == "CLEAR" &&
            WebView2SetupService.Eligible(lastRuntime, missingObservedUtc, DateTimeOffset.UtcNow);
        reviewSetup.Enabled = allowed && !working && setupState == "PENDING";
        copy.Enabled = allowed && !working && output.TextLength > 0;
        close.Enabled = !working;
    }

    private bool Ready()
    {
        if (!allowed || working) return false;
        try { WebView2RuntimeProbe.RequireContext(target); return true; }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            status.Text = T("User context unavailable.", "Контекст пользователя недоступен.", "הקשר המשתמש אינו זמין.");
            return false;
        }
    }

    private void OpenFixed(string destination, bool web)
    {
        if (!Ready() || (destination != "ms-settings:appsfeatures" && destination != WebView2InstallerTrust.DownloadUrl)) return;
        var message = web
            ? T("Open Microsoft's official WebView2 download page? Use the architecture matching Windows, and follow your organization's installation rules. No installer is downloaded or executed by this app.",
                "Открыть официальный сайт WebView2? Выберите архитектуру Windows и соблюдайте правила организации. Программа не скачивает и не запускает установщик.",
                "לפתוח את דף ההורדה הרשמי? בחר ארכיטקטורה תואמת ופעל לפי מדיניות הארגון. היישום אינו מוריד או מפעיל מתקין.")
            : T("Open Windows Installed apps? Locate Microsoft Edge WebView2 Runtime and use Modify/Repair only if available and permitted. Do not uninstall shared Runtime. Opening settings is not proof of repair.",
                "Открыть список приложений Windows? Найдите Microsoft Edge WebView2 Runtime и используйте Modify/Repair, только если доступно и разрешено. Не удаляйте общий Runtime. Открытие настроек не подтверждает ремонт.",
                "לפתוח את היישומים המותקנים? השתמש בשינוי/תיקון של WebView2 אם זמין ומותר. אין להסיר Runtime משותף. פתיחת הגדרות אינה הוכחת תיקון.");
        if (MessageBox.Show(this, message, Text, MessageBoxButtons.YesNo,
            MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        try
        {
            WebView2RuntimeProbe.RequireContext(target);
            using var process = Process.Start(new ProcessStartInfo(destination) { UseShellExecute = true });
            status.Text = T("Requested opening external settings/page. No repair verified.", "Запрошено открытие настроек/страницы. Ремонт не подтверждён.", "התבקשה פתיחת הגדרות או דף; תיקון לא אומת.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { status.Text = T("Could not open destination.", "Не удалось открыть.", "לא ניתן לפתוח."); }
    }

    private async Task CheckAsync()
    {
        if (!Ready()) return;
        working = true;
        lastRuntime = null;
        missingObservedUtc = null;
        setupState = "UNKNOWN";
        output.Clear();
        UpdateButtons();
        status.Text = T("Checking local Runtime...", "Проверка Runtime...", "בודק Runtime מקומי...");
        try
        {
            var result = await Task.Run(() => WebView2RuntimeProbe.Capture(target));
            lastRuntime = result;
            setupState = await Task.Run(() => WebView2SetupService.PendingState(target));
            output.Text = result.Format() + Environment.NewLine + "Setup state: " + setupState;
            status.Text = T("Local check complete. Launch and sign-in not tested.", "Локальная проверка завершена. Запуск и вход не проверены.", "הבדיקה המקומית הסתיימה. הפעלה וכניסה לא נבדקו.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { status.Text = T("Check unavailable.", "Проверка недоступна.", "הבדיקה אינה זמינה."); }
        finally { working = false; UpdateButtons(); }
    }

    private Task<AppOperationEntry?> StartRuntimeHistoryAsync(AppOperationKind kind,
        WebView2RuntimeSnapshot? before, string pending) =>
        Task.Run(() => AppOperationHistory.TryStart(target.Sid, kind, AppOperationEvidence.FromWebView2(before, pending)));

    private Task<AppOperationEntry?> FinishRuntimeHistoryAsync(AppOperationEntry? entry, string result) =>
        Task.Run(() => AppOperationHistory.TryFinishRuntime(target.Sid, entry, result));

    private async Task RecordRuntimeFollowUpAsync(AppOperationEntry? entry)
    {
        try
        {
            if (entry?.Outcome == AppOperationOutcome.Started)
                entry = await Task.Run(() => AppOperationHistory.TryFinish(target.Sid, entry, AppOperationOutcome.NotVerified));
            if (entry is not null && lastRuntime is { } snapshot)
            {
                string pending = setupState;
                entry = await Task.Run(() => AppOperationHistory.TryObserve(target.Sid, entry,
                    AppOperationEvidence.FromWebView2(snapshot, pending)));
            }
            output.AppendText(Environment.NewLine + (entry is not null
                ? T("Local repair history: saved.", "Локальная история: сохранена.", "היסטוריית תיקון מקומית: נשמרה.")
                : T("Local repair history: not fully saved.", "Локальная история: сохранена не полностью.", "היסטוריית תיקון מקומית: לא נשמרה במלואה.")));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            output.AppendText(Environment.NewLine + T("Local repair history unavailable.", "Локальная история недоступна.", "היסטוריית התיקון אינה זמינה."));
        }
    }

    private async Task InitializeAsync()
    {
        if (!Ready()) return;
        if (MessageBox.Show(this, T(
            "Start a blank isolated WebView2 controller using a new temporary user-data directory? No sign-in or external page is requested; the Runtime itself may perform normal background network activity. Existing app profiles are not used. If shutdown or cleanup cannot be confirmed, the temporary directory is retained.",
            "Запустить пустой изолированный контроллер WebView2 с новым временным профилем? Вход и внешние страницы не запрашиваются; сам Runtime может выполнять обычные фоновые сетевые обращения. Существующие профили не используются. При неподтверждённом завершении временная папка сохраняется.",
            "להפעיל בקר WebView2 מבודד וריק עם תיקיית נתונים זמנית חדשה? לא תתבצע כניסה או טעינת דף חיצוני; סביבת הריצה עשויה לבצע פעילות רשת רגילה ברקע. פרופילים קיימים לא ישמשו. אם הסגירה לא אומתה התיקייה הזמנית תישמר."),
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var before = lastRuntime;
        string beforePending = setupState;
        AppOperationEntry? history = null;
        working = true;
        UpdateButtons();
        status.Text = T("Testing Runtime initialization...", "Проверка запуска Runtime...", "בודק אתחול סביבת הריצה...");
        missingObservedUtc = null;
        lastRuntime = null;
        setupState = "UNKNOWN";
        output.Clear();
        try
        {
            history = await StartRuntimeHistoryAsync(AppOperationKind.WebView2Initialize, before, beforePending);
            var result = await WebView2InitializationProbe.CaptureAsync(target);
            history = await FinishRuntimeHistoryAsync(history, result.ToString());
            // Keep worker evidence even if the follow-up registry scan fails.
            output.Text = WebView2InitializationProbe.Format(result);
            if (result == WebView2InitializationProbe.Result.RuntimeNotFound)
                missingObservedUtc = DateTimeOffset.UtcNow;
            lastRuntime = await Task.Run(() => WebView2RuntimeProbe.Capture(target));
            setupState = await Task.Run(() => WebView2SetupService.PendingState(target));
            output.AppendText(Environment.NewLine + Environment.NewLine +
                lastRuntime.Format() + Environment.NewLine +
                "Setup state: " + setupState + Environment.NewLine +
                WebView2SetupService.FormatEligibility(lastRuntime, missingObservedUtc, DateTimeOffset.UtcNow));
            status.Text = T("Initialization sample ended. Actual application sign-in is not tested.",
                "Проверка запуска завершена. Фактический вход в приложение не проверен.",
                "בדיקת האתחול הסתיימה. הכניסה ליישום לא נבדקה.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            missingObservedUtc = null;
            lastRuntime = null;
            setupState = "UNKNOWN";
            output.AppendText(Environment.NewLine + "Follow-up local evidence unavailable. Installation not eligible.");
            status.Text = T("Initialization or follow-up check incomplete.", "Проверка запуска или повторная диагностика не завершена.", "בדיקת האתחול או הבדיקה החוזרת לא הושלמה.");
        }
        finally
        {
            await RecordRuntimeFollowUpAsync(history);
            working = false; UpdateButtons();
        }
    }

    private async Task InstallAsync()
    {
        if (!Ready() || !install.Enabled ||
            !WebView2SetupService.Eligible(lastRuntime, missingObservedUtc, DateTimeOffset.UtcNow)) return;
        using var picker = new OpenFileDialog
        {
            Filter = "Microsoft WebView2 Evergreen Standalone (*.exe)|*.exe",
            CheckFileExists = true, RestoreDirectory = true, Multiselect = false, DereferenceLinks = false
        };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        if (!WebView2SetupService.StandaloneForOs(Path.GetFileName(picker.FileName), RuntimeInformation.OSArchitecture))
        {
            status.Text = T("Select the official offline installer matching Windows architecture.",
                "Выберите официальный автономный установщик для архитектуры Windows.",
                "בחר מתקין לא מקוון רשמי התואם לארכיטקטורת Windows.");
            return;
        }
        if (MessageBox.Show(this, T(
            "Install the missing Evergreen Runtime using this Microsoft standalone installer? Close Microsoft 365 apps first. Proceed only on a computer you are authorized to manage. The file is staged and its Microsoft signature checked again before launch. No elevation requested by this app; Windows or the vendor installer may apply its own installation rules. No automatic retries. Shared or managed installations must be handled by IT.",
            "Установить отсутствующий Evergreen Runtime выбранным установщиком Microsoft? Закройте Microsoft 365. Выполняйте только на компьютере, которым имеете право управлять. Перед запуском проверяются защищённая копия и подпись Microsoft. Программа не запрашивает повышение прав, но Windows и установщик применяют собственные правила. Автоповторов нет. Общие и управляемые установки — через IT.",
            "להתקין את Evergreen החסר באמצעות המתקין הנבחר של Microsoft? סגור יישומי Microsoft 365. בצע רק במחשב שאתה מורשה לנהל. לפני הפעלה ייבדקו עותק מקומי וחתימת Microsoft. היישום אינו מבקש הרשאה מוגברת; Windows והמתקין עשויים להחיל כללים משלהם. אין ניסיונות חוזרים אוטומטיים."),
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var stamp = missingObservedUtc;
        var before = lastRuntime;
        string beforePending = setupState;
        AppOperationEntry? history = null;
        working = true;
        missingObservedUtc = null;
        lastRuntime = null;
        setupState = "UNKNOWN";
        output.Text = before is null ? "" : "Before setup:" + Environment.NewLine + before.Format();
        UpdateButtons();
        status.Text = T("Checking prerequisites and installer trust...", "Проверка условий и подписи установщика...", "בודק תנאים ואמון במתקין...");
        try
        {
            history = await StartRuntimeHistoryAsync(AppOperationKind.WebView2Setup, before, beforePending);
            string result = await Task.Run(() => WebView2SetupService.Install(target, picker.FileName, stamp));
            history = await FinishRuntimeHistoryAsync(history, result);
            output.AppendText(Environment.NewLine + Environment.NewLine +
                "Setup result: " + result + Environment.NewLine +
                "Installer exit is not proof of Runtime initialization or app sign-in. No automatic retry.");
            lastRuntime = await Task.Run(() => WebView2RuntimeProbe.Capture(target));
            setupState = await Task.Run(() => WebView2SetupService.PendingState(target));
            output.AppendText(Environment.NewLine + Environment.NewLine +
                "After setup:" + Environment.NewLine + lastRuntime.Format() + Environment.NewLine +
                "Setup state: " + setupState + Environment.NewLine +
                WebView2SetupService.FormatFollowUp(before, lastRuntime, setupState));
            status.Text = T("Setup attempt ended or was blocked. Review results.", "Попытка установки завершена или заблокирована. Проверьте результат.", "ניסיון ההתקנה הסתיים או נחסם. בדוק תוצאה.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            setupState = "UNKNOWN";
            lastRuntime = null;
            output.AppendText(Environment.NewLine + WebView2SetupService.FormatFollowUp(before, null, setupState));
            status.Text = T("Setup state unverified. Do not retry before review.", "Состояние установки не подтверждено. Не повторяйте до проверки.", "מצב התקנה לא אומת. אין לחזור לפני בדיקה.");
        }
        finally
        {
            await RecordRuntimeFollowUpAsync(history);
            working = false; UpdateButtons();
        }
    }

    private async Task ReviewSetupAsync()
    {
        if (!Ready() || !reviewSetup.Enabled) return;
        if (MessageBox.Show(this, T(
            "Confirm that you have reviewed the previous installer, checked Windows installation status, and no installation is still in progress. This only acknowledges the local pending record; it is not a repair result and does not rerun setup. The staged file is retained for manual review.",
            "Подтвердите, что проверили предыдущую установку и состояние Windows, и установка больше не выполняется. Это только подтверждение локальной записи, а не результат ремонта. Повторного запуска нет. Копия установщика сохранена для ручной проверки.",
            "אשר שבדקת את ההתקנה הקודמת ואת מצב Windows ושאין התקנה פעילה. פעולה זו רק מאשרת את הרשומה המקומית, אינה תוצאת תיקון ואינה מפעילה התקנה מחדש. העותק נשמר לבדיקה ידנית."),
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        var before = lastRuntime;
        string beforePending = setupState;
        AppOperationEntry? history = null;
        working = true;
        missingObservedUtc = null;
        lastRuntime = null;
        setupState = "UNKNOWN";
        UpdateButtons();
        status.Text = T("Reviewing setup and rechecking Runtime...", "Проверка предыдущей установки и Runtime...", "בודק התקנה קודמת וסביבת ריצה...");
        try
        {
            history = await StartRuntimeHistoryAsync(AppOperationKind.WebView2ReviewPending, before, beforePending);
            bool reviewed = await Task.Run(() => WebView2SetupService.Acknowledge(target));
            history = await FinishRuntimeHistoryAsync(history, reviewed ? "ACKNOWLEDGED" : "NOT_CLEARED");
            setupState = await Task.Run(() => WebView2SetupService.PendingState(target));
            lastRuntime = await Task.Run(() => WebView2RuntimeProbe.Capture(target));
            output.AppendText(Environment.NewLine + Environment.NewLine +
                "Pending setup acknowledgement: " + (reviewed ? "ACKNOWLEDGED" : "NOT_CLEARED") +
                Environment.NewLine + lastRuntime.Format() + Environment.NewLine +
                "Setup state: " + setupState + Environment.NewLine +
                WebView2SetupService.FormatFollowUp(null, lastRuntime, setupState));
            status.Text = reviewed && setupState == "CLEAR"
                ? T("Runtime rechecked. Review the recommended next action.", "Runtime проверен повторно. Выполните рекомендованное действие.", "סביבת הריצה נבדקה שוב. בדוק את הפעולה המומלצת.")
                : T("Pending setup not confirmed. Review results or contact IT.", "Предыдущая установка не подтверждена. Проверьте результат или обратитесь к IT.", "ההתקנה הקודמת לא אומתה. בדוק תוצאות או פנה ל-IT.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            setupState = "UNKNOWN";
            lastRuntime = null;
            output.AppendText(Environment.NewLine + WebView2SetupService.FormatFollowUp(null, null, setupState));
            status.Text = T("Setup follow-up unavailable.", "Повторная проверка установки недоступна.", "בדיקת ההמשך אינה זמינה.");
        }
        finally
        {
            await RecordRuntimeFollowUpAsync(history);
            working = false; UpdateButtons();
        }
    }

    private async Task VerifyAsync()
    {
        if (!Ready()) return;
        using var picker = new OpenFileDialog { Filter = "Microsoft WebView2 installer (*.exe)|*.exe",
            CheckFileExists = true, Multiselect = false, RestoreDirectory = true, DereferenceLinks = false };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        string path = picker.FileName;
        string name = Path.GetFileName(path);
        if (!WebView2InstallerTrust.KnownName(name) ||
            !WebView2InstallerTrust.ArchitectureAllowed(name, RuntimeInformation.OSArchitecture))
        {
            status.Text = T("Installer name or target architecture not accepted.", "Имя установщика или архитектура не приняты.", "שם המתקין או הארכיטקטורה אינם מתאימים.");
            return;
        }
        if (MessageBox.Show(this, T("Check the selected local file's Authenticode signature and product identity? Windows trust checks may access certificate services. This does not execute the file or guarantee later file contents.",
            "Проверить подпись Authenticode и идентичность выбранного файла? Проверка доверия Windows может обращаться к службам сертификатов. Файл не запускается; его последующее содержимое не гарантируется.",
            "לאמת חתימת Authenticode וזהות מוצר? בדיקות אמון Windows עשויות לפנות לשירותי תעודות. הקובץ לא יופעל ואין ערובה לתוכנו בעתיד."),
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        working = true;
        UpdateButtons();
        status.Text = T("Verifying installer...", "Проверка установщика...", "מאמת מתקין...");
        try
        {
            WebView2RuntimeProbe.RequireContext(target);
            var result = await OneDriveInstallerTrust.CaptureAsync(path, webView: true);
            WebView2RuntimeProbe.RequireContext(target);
            output.AppendText(Environment.NewLine + Environment.NewLine +
                "Selected installer trust sample: " + result + Environment.NewLine +
                "File not executed. Verification is conservative; official metadata variants may be unverified. No persistent trust or repair authorization.");
            status.Text = T("Verification ended. No installation performed.", "Проверка завершена. Установка не выполнялась.", "האימות הסתיים. לא בוצעה התקנה.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { status.Text = T("Installer verification unavailable.", "Проверка установщика недоступна.", "אימות המתקין אינו זמין."); }
        finally { working = false; UpdateButtons(); }
    }

    internal static bool SelfTest()
    {
        using var form = new WebView2ToolsForm(new DesktopUser("UI self-test", "", false), true);
        form.CreateControl();
        return AppToolsLayout.Verify(form, form.check, form.copy, form.close, form.output) &&
            !form.check.Enabled && !form.copy.Enabled && !form.settings.Enabled &&
            !form.download.Enabled && !form.verify.Enabled && !form.initialize.Enabled &&
            !form.install.Enabled && !form.reviewSetup.Enabled && form.close.Enabled &&
            form.output.TextLength == 0 && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 9);
    }
}
