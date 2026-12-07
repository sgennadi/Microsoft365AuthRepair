using System.ComponentModel;
using System.Drawing;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

namespace Microsoft365AuthRepair;

internal sealed record WamServiceRow(string Name, string Presence, string Startup,
    string Runtime, string ConfigEvidence, string StatusEvidence)
{
    // Manual services can legitimately be stopped until triggered.
    internal bool NeedsReview => Presence == "MISSING" || Startup == "DISABLED" ||
        (Startup == "AUTOMATIC" && Runtime == "STOPPED");
    internal bool Verified => Presence == "PRESENT" &&
        ConfigEvidence == "OK" && StatusEvidence == "OK" &&
        Startup != "UNKNOWN" && Runtime != "UNKNOWN";
}

internal sealed record WamServiceSnapshot(IReadOnlyList<WamServiceRow> Rows)
{
    private static IEnumerable<WamServiceRow> CoreRows(IReadOnlyList<WamServiceRow> rows) =>
        rows.Where(row => row.Name is "TokenBroker" or "VaultSvc" or "AppXSvc" or "StateRepository");

    internal bool NeedsCoreReview => CoreRows(Rows).Any(row => row.NeedsReview);
    internal bool CoreReadyForReview => CoreRows(Rows).Count() == 4 &&
        CoreRows(Rows).All(row => row.Verified && !row.NeedsReview &&
            row.Runtime is ("RUNNING" or "STOPPED"));

    internal string Format()
    {
        var output = new StringBuilder();
        output.AppendLine("Windows machine services (read-only)");
        output.AppendLine("Manual + Stopped can be normal. These are configuration/status observations, not a sign-in test.");
        output.AppendLine("Core status: " + (NeedsCoreReview ? "REVIEW" :
            CoreReadyForReview ? "NO_BLOCKING_CONFIG" : "UNKNOWN"));
        output.AppendLine();
        foreach (var row in Rows)
            output.AppendLine($"{row.Name,-18} {row.Presence,-14} {row.Startup,-12} {row.Runtime,-16} | config={row.ConfigEvidence}; status={row.StatusEvidence}" +
                (row.NeedsReview ? " | REVIEW" : ""));
        return output.ToString();
    }

    internal static WamServiceSnapshot Sample(bool disabledCore = false) =>
        new(WamServiceProbe.Names.Select(name => new WamServiceRow(name, "PRESENT",
            disabledCore && name == "TokenBroker" ? "DISABLED" : "MANUAL",
            "STOPPED", "OK", "OK")).ToArray());
}

internal static class WamServiceProbe
{
    internal static readonly string[] Names =
        ["TokenBroker", "VaultSvc", "AppXSvc", "StateRepository", "ClipSVC", "wlidsvc"];
    internal const int TimeoutSeconds = 10;

    private const uint ScManagerConnect = 0x0001;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ErrorAccessDenied = 5;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorServiceDoesNotExist = 1060;

    private sealed class ServiceHandle : SafeHandleZeroOrMinusOneIsInvalid
    {
        public ServiceHandle() : base(true) { }
        protected override bool ReleaseHandle() => CloseServiceHandle(handle);
    }

    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenSCManager(string? machineName, string? databaseName, uint desiredAccess);
    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern ServiceHandle OpenService(ServiceHandle manager, string serviceName, uint desiredAccess);
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll", EntryPoint = "QueryServiceConfigW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfig(ServiceHandle service, IntPtr config, uint size, out uint bytesNeeded);

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        internal uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode,
            ServiceSpecificExitCode, CheckPoint, WaitHint;
    }
    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatus(ServiceHandle service, out ServiceStatus status);

    private static string ErrorState(int error) => error switch
    {
        ErrorAccessDenied => "ACCESS_DENIED",
        ErrorServiceDoesNotExist => "MISSING",
        _ => "UNAVAILABLE"
    };

    internal static string StartupName(uint value) => value switch
    {
        0 => "BOOT", 1 => "SYSTEM", 2 => "AUTOMATIC", 3 => "MANUAL", 4 => "DISABLED", _ => "UNKNOWN"
    };
    internal static string RuntimeName(uint value) => value switch
    {
        1 => "STOPPED", 2 => "START_PENDING", 3 => "STOP_PENDING",
        4 => "RUNNING", 5 => "CONTINUE_PENDING", 6 => "PAUSE_PENDING",
        7 => "PAUSED", _ => "UNKNOWN"
    };

    private static WamServiceRow Unknown(string name, string reason) =>
        new(name, reason == "MISSING" ? "MISSING" : "UNKNOWN",
            "UNKNOWN", "UNKNOWN", reason, reason);
    private static WamServiceSnapshot UnknownAll(string reason) =>
        new(Names.Select(name => Unknown(name, reason)).ToArray());

    private static (string Value, string Evidence) ReadConfig(ServiceHandle manager, string name)
    {
        // Separate handles allow a standard user with only QUERY_STATUS
        // permission to retain that evidence if QUERY_CONFIG is denied.
        using var service = OpenService(manager, name, ServiceQueryConfig);
        if (service.IsInvalid) return ("UNKNOWN", ErrorState(Marshal.GetLastWin32Error()));
        bool first = QueryServiceConfig(service, IntPtr.Zero, 0, out uint needed);
        int error = Marshal.GetLastWin32Error();
        if (first || error != ErrorInsufficientBuffer || needed < 8 || needed > 65536)
            return ("UNKNOWN", first ? "UNAVAILABLE" : ErrorState(error));
        var buffer = Marshal.AllocHGlobal(checked((int)needed));
        try
        {
            if (!QueryServiceConfig(service, buffer, needed, out _))
                return ("UNKNOWN", ErrorState(Marshal.GetLastWin32Error()));
            // QUERY_SERVICE_CONFIG starts with two DWORDs: service type,
            // start type. Do not marshal or read the remaining pointer fields
            // (binary paths, account names, dependencies or display names).
            return (StartupName(unchecked((uint)Marshal.ReadInt32(buffer, 4))), "OK");
        }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static (string Value, string Evidence) ReadStatus(ServiceHandle manager, string name)
    {
        using var service = OpenService(manager, name, ServiceQueryStatus);
        if (service.IsInvalid) return ("UNKNOWN", ErrorState(Marshal.GetLastWin32Error()));
        if (!QueryServiceStatus(service, out var status))
            return ("UNKNOWN", ErrorState(Marshal.GetLastWin32Error()));
        return (RuntimeName(status.CurrentState), "OK");
    }

    private static WamServiceSnapshot ReadNative()
    {
        using var manager = OpenSCManager(null, null, ScManagerConnect);
        if (manager.IsInvalid) return UnknownAll(ErrorState(Marshal.GetLastWin32Error()) == "ACCESS_DENIED"
            ? "ACCESS_DENIED" : "UNAVAILABLE");
        var rows = new List<WamServiceRow>();
        foreach (var name in Names)
            rows.Add(ReadOne(manager, name));
        return new(rows);
    }

    private static WamServiceRow ReadOne(ServiceHandle manager, string name)
    {
        var (config, ce) = ReadConfig(manager, name);
        var (runtime, se) = ReadStatus(manager, name);
        string presence = ce == "OK" || se == "OK" ? "PRESENT" :
            ce == "MISSING" && se == "MISSING" ? "MISSING" : "UNKNOWN";
        return new(name, presence, config, runtime, ce, se);
    }

    // Separate from the WAM worker and its fixed protocol/core health gate.
    // Only this fixed local service; the same query-only access rights.
    internal static WamServiceRow UnknownFsLogixService { get; } = Unknown("frxsvc", "UNAVAILABLE");

    internal static WamServiceRow ReadFsLogixService()
    {
        const string name = "frxsvc";
        try
        {
            using var manager = OpenSCManager(null, null, ScManagerConnect);
            if (manager.IsInvalid)
                return Unknown(name, Marshal.GetLastWin32Error() == ErrorAccessDenied
                    ? "ACCESS_DENIED" : "UNAVAILABLE");
            return ReadOne(manager, name);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return UnknownFsLogixService; }
    }

    internal static int RunReadOnlyWorker()
    {
        try
        {
            var snapshot = ReadNative();
            using var writer = new StreamWriter(Console.OpenStandardOutput(),
                new UTF8Encoding(false), 1024, leaveOpen: true);
            foreach (var row in snapshot.Rows)
                writer.WriteLine(string.Join("|", row.Name, row.Presence, row.Startup,
                    row.Runtime, row.ConfigEvidence, row.StatusEvidence));
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    private static bool Allowed(string value, params string[] options) =>
        options.Contains(value, StringComparer.Ordinal);

    internal static WamServiceSnapshot Parse(string output)
    {
        if (output.Length > 4096) return UnknownAll("INVALID_OUTPUT");
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length != Names.Length) return UnknownAll("INVALID_OUTPUT");
        var rows = new List<WamServiceRow>();
        for (int i = 0; i < Names.Length; i++)
        {
            var p = lines[i].Split('|');
            if (p.Length != 6 || p[0] != Names[i] ||
                !Allowed(p[1], "PRESENT", "MISSING", "UNKNOWN") ||
                !Allowed(p[2], "BOOT", "SYSTEM", "AUTOMATIC", "MANUAL", "DISABLED", "UNKNOWN") ||
                !Allowed(p[3], "STOPPED", "START_PENDING", "STOP_PENDING", "RUNNING",
                    "CONTINUE_PENDING", "PAUSE_PENDING", "PAUSED", "UNKNOWN") ||
                !Allowed(p[4], "OK", "MISSING", "ACCESS_DENIED", "UNAVAILABLE") ||
                !Allowed(p[5], "OK", "MISSING", "ACCESS_DENIED", "UNAVAILABLE") ||
                (p[4] != "OK" && p[2] != "UNKNOWN") ||
                (p[5] != "OK" && p[3] != "UNKNOWN"))
                return UnknownAll("INVALID_OUTPUT");
            var expected = p[4] == "OK" || p[5] == "OK" ? "PRESENT" :
                p[4] == "MISSING" && p[5] == "MISSING" ? "MISSING" : "UNKNOWN";
            if (p[1] != expected) return UnknownAll("INVALID_OUTPUT");
            rows.Add(new(p[0], p[1], p[2], p[3], p[4], p[5]));
        }
        return new(rows);
    }

    // Reuse an in-flight short-lived worker. Do not run service reads on
    // the UI thread or launch an unbounded number of children on cancellation.
    private static readonly object Sync = new();
    private static Task<WamServiceSnapshot>? active;
    internal static async Task<WamServiceSnapshot> CaptureAsync(CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Task<WamServiceSnapshot> task;
        lock (Sync)
        {
            if (active is null || active.IsCompleted)
                active = Task.Run(Capture);
            task = active;
        }
        return await task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private static WamServiceSnapshot Capture()
    {
        try
        {
            var response = ExternalCommand.Run(Application.ExecutablePath,
                ["--read-only-wam-services"], TimeoutSeconds);
            return response.ExitCode == 0 ? Parse(response.StdOut) : UnknownAll("UNAVAILABLE");
        }
        catch (TimeoutException) { return UnknownAll("TIMEOUT"); }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorAccessDenied)
        { return UnknownAll("ACCESS_DENIED"); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return UnknownAll("UNAVAILABLE"); }
    }

    internal static bool SelfTest()
    {
        var good = WamServiceSnapshot.Sample();
        var bad = WamServiceSnapshot.Sample(disabledCore: true);
        var wire = string.Join("\n", good.Rows.Select(row => string.Join("|", row.Name,
            row.Presence, row.Startup, row.Runtime, row.ConfigEvidence, row.StatusEvidence)));
        var partial = Parse(wire.Replace("TokenBroker|PRESENT|MANUAL|STOPPED|OK|OK",
            "TokenBroker|PRESENT|UNKNOWN|STOPPED|ACCESS_DENIED|OK", StringComparison.Ordinal));
        var optionalDisabled = Parse(wire.Replace("wlidsvc|PRESENT|MANUAL",
            "wlidsvc|PRESENT|DISABLED", StringComparison.Ordinal));
        var missing = Parse(wire.Replace("TokenBroker|PRESENT|MANUAL|STOPPED|OK|OK",
            "TokenBroker|MISSING|UNKNOWN|UNKNOWN|MISSING|MISSING", StringComparison.Ordinal));
        return StartupName(3) == "MANUAL" && StartupName(4) == "DISABLED" &&
            RuntimeName(1) == "STOPPED" && RuntimeName(4) == "RUNNING" &&
            good.CoreReadyForReview && !good.NeedsCoreReview &&
            bad.NeedsCoreReview && !bad.CoreReadyForReview &&
            Parse(wire).CoreReadyForReview && optionalDisabled.CoreReadyForReview &&
            missing.NeedsCoreReview && !missing.CoreReadyForReview &&
            !partial.CoreReadyForReview && !partial.NeedsCoreReview &&
            partial.Rows[0].Runtime == "STOPPED" &&
            !Parse(wire.Replace("STOPPED", "person@example.test", StringComparison.Ordinal)).CoreReadyForReview &&
            Parse(wire + "\nEXTRA").Rows.All(row => row.ConfigEvidence == "INVALID_OUTPUT") &&
            !new WamServiceRow("TokenBroker","PRESENT","MANUAL","STOPPED","OK","OK").NeedsReview &&
            new WamServiceRow("TokenBroker","PRESENT","AUTOMATIC","STOPPED","OK","OK").NeedsReview;
    }
}

internal sealed class WamServiceForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = false,
        ScrollBars = ScrollBars.Both, BackColor = SystemColors.Window
    };
    private readonly Button refresh = UiTheme.CreateActionButton(T("Check services", "Проверить службы", "בדוק שירותים"), primary: true);
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy summary", "Копировать сводку", "העתק סיכום"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private bool checking;

    internal WamServiceForm()
    {
        Text = T("WAM services", "Службы WAM", "שירותי WAM");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(460, 330);
        ResponsiveLayout.FitInitialWindow(this, new Size(920, 560), new Size(1160, 800),
            widthFraction: 0.82, heightFraction: 0.76);
        description.Text = T(
            "Read-only native Windows service check. Manual services may stop when idle. Disabled, missing or automatically configured but stopped services need review, not automatic modification.",
            "Проверка служб Windows только для чтения. Службы с ручным запуском могут быть остановлены в простое. Отключённые, отсутствующие либо остановленные при автоматическом запуске службы требуют проверки, а не автоматического изменения.",
            "בדיקת שירותי Windows לקריאה בלבד. שירותים ידניים עשויים להיעצר במנוחה. שירותים מושבתים, חסרים או עצורים במצב אוטומטי דורשים בדיקה, לא שינוי אוטומטי.");
        status.Text = T("Ready", "Готово", "מוכן");
        copy.Enabled = false;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 4 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(description, 0, 0);
        root.Controls.Add(output, 0, 1);
        root.Controls.Add(status, 0, 2);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([refresh, copy, close]);
        root.Controls.Add(actions, 0, 3);
        root.SizeChanged += (_, _) =>
            description.MaximumSize = status.MaximumSize = new Size(Math.Max(180,
                root.ClientSize.Width - root.Padding.Horizontal - 14), 0);
        Controls.Add(ResponsiveLayout.Center(this, root, 1150));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(refresh, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
        UiIcons.TrackDpi(this);
        refresh.Click += async (_, _) => await CheckAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        copy.Click += (_, _) =>
        {
            try { if (output.TextLength != 0) Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable", "Буфер обмена недоступен", "הלוח אינו זמין"); }
        };
        FormClosing += (_, e) => { if (checking) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        output.RightToLeft = RightToLeft.No;
    }

    private async Task CheckAsync()
    {
        if (checking) return;
        checking = true;
        refresh.Enabled = copy.Enabled = close.Enabled = false;
        output.Clear();
        status.Text = T("Reading service status...", "Проверка служб...", "בודק שירותים...");
        try
        {
            var snapshot = await WamServiceProbe.CaptureAsync();
            output.Text = snapshot.Format();
            status.Text = T("Check finished. No service settings were changed.",
                "Проверка завершена. Настройки служб не изменялись.",
                "הבדיקה הסתיימה. הגדרות השירותים לא שונו.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { status.Text = T("Service check unavailable", "Проверка служб недоступна", "בדיקת שירותים אינה זמינה"); }
        finally
        {
            checking = false;
            refresh.Enabled = close.Enabled = true;
            copy.Enabled = output.TextLength != 0;
        }
    }

    internal static bool SelfTest()
    {
        using var form = new WamServiceForm();
        form.CreateControl();
        return form.output.ReadOnly && form.output.TextLength == 0 &&
            !form.copy.Enabled && form.refresh.Enabled &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 3);
    }
}
