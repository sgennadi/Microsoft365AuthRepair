using System.Drawing;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal enum RepairComparisonResult { Running, Completed, Failed }

// A snapshot contains fixed keys and allowlisted states, not provider output,
// account names, tokens, host identifiers or license keys. Language changes
// cannot introduce false differences between measurements.
internal sealed record RepairComparisonSnapshot(DateTimeOffset CapturedUtc,
    bool Complete, IReadOnlyDictionary<string, string> States)
{
    // Existing V1 records retain their exact field set. New observations add
    // optional app evidence; absent legacy fields are displayed as UNKNOWN.
    internal static readonly string[] LegacyFields =
    [
        "BrokerPlugin", "AzureAdJoined", "DomainJoined", "DeviceAuthStatus",
        "AzureAdPrt", "WamDefaultSet", "EntraDeviceKey", "NgcSet",
        "NewOutlook", "NewOutlookPackageStatus", "WebView2Runtime",
        "OfficeInstalled", "OfficeActivation", "OfficeLicenseHints",
        "MicrosoftLoginHTTPS", "ClockAlignment", "AppxDeploymentRestricted",
        "TpmPresent", "TpmReady", "BitLockerProtection", "CoreWamServices", "LoginTransportOutcome"
    ];

    internal static readonly string[] Fields = [.. LegacyFields, "NewTeams", "NewTeamsPackageStatus"];

    private static string Known(string? value, params string[] allowed) =>
        value is not null && allowed.Contains(value, StringComparer.Ordinal) ? value : "UNKNOWN";
    private static string Flag(bool? value) => value switch
    { true => "YES", false => "NO", _ => "UNKNOWN" };

    private static string Field(string report, string name, params string[] allowed)
    {
        // Only exact one-line states. Do not retain arbitrary error text.
        return Known(WindowsJoinEvidence.ReadField(report, name), allowed);
    }

    internal static RepairComparisonSnapshot Capture(ReadOnlyDiagnosticResult result, DateTimeOffset utc)
    {
        var states = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var key in Fields) states[key] = "UNKNOWN";
        var missing = new HashSet<string>(result.UnverifiedSections, StringComparer.Ordinal);
        if (!missing.Contains("WAM_ENTRA"))
        {
            var wam = WamHealthAnalysis.Evaluate(result.WamReport, true);
            string Signal(string key, string good, string attention, string neutral = "UNKNOWN") =>
                wam.Signals.FirstOrDefault(x => x.Key == key)?.State switch
                {
                    WamSignalState.Good => good,
                    WamSignalState.Attention => attention,
                    WamSignalState.Neutral => neutral,
                    _ => "UNKNOWN"
                };
            states["BrokerPlugin"] = Signal("BrokerPlugin", "PRESENT", "MISSING");
            states["AzureAdJoined"] = Signal("AzureAdJoined", "YES", "UNKNOWN", "NO");
            states["DomainJoined"] = Signal("DomainJoined", "YES", "UNKNOWN", "NO");
            states["DeviceAuthStatus"] = Signal("DeviceAuthStatus", "SUCCESS", "FAILED");
            // Preserve the actual observed NO even when it is normal for
            // an unregistered PC. Do not equate severity with measurement.
            states["AzureAdPrt"] = Field(result.WamReport, "AzureAdPrt", "YES", "NO");
            states["WamDefaultSet"] = Signal("WamDefaultSet", "YES", "NO");
            states["EntraDeviceKey"] = Signal("EntraDeviceKey", "VERIFIED", "REVIEW");
            states["NgcSet"] = Signal("NgcSet", "YES", "UNKNOWN", "NO");
            states["NewOutlook"] = Field(result.WamReport, "NewOutlook", "PRESENT", "NOT_REGISTERED");
            states["NewOutlookPackageStatus"] = Field(result.WamReport, "NewOutlookPackageStatus", "OK", "ATTENTION");
            states["WebView2Runtime"] = Field(result.WamReport, "WebView2Runtime", "PRESENT", "NOT_DETECTED");
            states["NewTeams"] = Field(result.WamReport, "NewTeams", "PRESENT", "NOT_REGISTERED");
            if (states["NewTeams"] == "PRESENT")
                states["NewTeamsPackageStatus"] = Field(result.WamReport, "NewTeamsPackageStatus", "OK", "ATTENTION");
        }
        if (!missing.Contains("OFFICE_LICENSE") && result.OfficeLicense is { } office)
        {
            // No inference that Office is unlicensed from missing files.
            states["OfficeInstalled"] = Flag(office.Installed);
            if (office.UserLicenseScopeChecked)
                states["OfficeLicenseHints"] = office.HasLocalLicensingHints ? "PRESENT" :
                    office.VNextLicenseFiles is not null || office.SharedLicenseFiles is not null
                        ? "NOT_OBSERVED" : "UNKNOWN";
            if (result.OfficeActivation is { } activation)
                states["OfficeActivation"] = activation.VerifiedActivation ? "VERIFIED" :
                    activation.RequiresReview ? "REVIEW" : "UNKNOWN";
        }
        if (!missing.Contains("NETWORK_PREFLIGHT") && result.Preflight is { } preflight)
        {
            states["MicrosoftLoginHTTPS"] = Flag(preflight.MicrosoftLoginReachable);
            states["ClockAlignment"] = Flag(preflight.ClockAcceptable);
            states["AppxDeploymentRestricted"] = Flag(preflight.AppxDeploymentRestricted);
            states["CoreWamServices"] = preflight.Services is { NeedsCoreReview: true } ? "REVIEW" :
                preflight.Services is { CoreReadyForReview: true } ? "NO_BLOCKING_CONFIG" : "UNKNOWN";
            states["LoginTransportOutcome"] = preflight.LoginTransport is { } transport &&
                MicrosoftNetworkProbe.IsKnownOutcome(transport.Outcome) ? transport.Outcome : "UNKNOWN";
        }
        if (!missing.Contains("TPM_BITLOCKER"))
        {
            var device = result.DeviceProtection;
            states["TpmPresent"] = Known(device.TpmPresent, "YES", "NO");
            states["TpmReady"] = Flag(device.TpmReady);
            states["BitLockerProtection"] = Known(device.OsVolumeProtection, "ON", "OFF");
        }
        return new(utc, missing.Count == 0 && !result.ReachedDeadline,
            new System.Collections.ObjectModel.ReadOnlyDictionary<string, string>(states));
    }

    internal string Value(string key) => States.TryGetValue(key, out var value) ? value : "UNKNOWN";

    internal bool CanUseBefore(DateTimeOffset repairStart) => Complete &&
        CapturedUtc <= repairStart && repairStart - CapturedUtc <= TimeSpan.FromMinutes(15);
}

internal sealed record RepairComparison(GuidedRepairKind Kind, string RunId,
    DateTimeOffset StartedUtc, DateTimeOffset? FinishedUtc, RepairComparisonResult Result,
    RepairComparisonSnapshot? Before, RepairComparisonSnapshot? After, SignInTrial AppSignIn)
{
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public SignInApplication TargetApplication { get; init; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingDefault)]
    public SignInApplication ReportedApplication { get; init; }

    // Optional fields: legacy sign-in observations remain undated.
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? ReportedUtc { get; init; }
    [System.Text.Json.Serialization.JsonIgnore(Condition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? FirstFailureReportedUtc { get; init; }

    internal bool CanReportSignIn => FinishedUtc is not null && Result != RepairComparisonResult.Running &&
        TargetApplication != SignInApplication.Multiple && LocalRepairHistory.Valid(this);

    internal RepairComparison? TryReportApplication(SignInApplication app, SignInTrial trial, DateTimeOffset? reportedAt = null)
    {
        var now = reportedAt ?? DateTimeOffset.UtcNow;
        if (FinishedUtc is not { } finished || Result == RepairComparisonResult.Running ||
            now.Offset != TimeSpan.Zero || now < finished ||
            (ReportedUtc is { } previous && (now < previous || now == previous && trial != AppSignIn)) ||
            trial is not (SignInTrial.Works or SignInTrial.Fails) ||
            !AppSignInAttribution.IsSpecific(app) ||
            (TargetApplication != SignInApplication.Unspecified && TargetApplication != app) ||
            (ReportedApplication != SignInApplication.Unspecified && ReportedApplication != app))
            return null;
        return this with
        {
            AppSignIn = trial, ReportedApplication = app, ReportedUtc = now,
            FirstFailureReportedUtc = FirstFailureReportedUtc ??
                (trial == SignInTrial.Fails ? now : (DateTimeOffset?)null)
        };
    }

    internal static RepairComparison Start(GuidedRepairKind kind, string runId,
        RepairComparisonSnapshot? before, DateTimeOffset started)
    {
        if (!RepairLog.ValidRunId(runId)) throw new ArgumentException("Invalid repair run ID.");
        return new(kind, runId, started, null, RepairComparisonResult.Running,
            before?.CanUseBefore(started) == true ? before : null, null, SignInTrial.Unknown);
    }

    internal RepairComparison Finish(bool failed, DateTimeOffset finished) =>
        this with { FinishedUtc = finished < StartedUtc ? StartedUtc : finished,
            Result = failed ? RepairComparisonResult.Failed : RepairComparisonResult.Completed };

    internal RepairComparison Observe(RepairComparisonSnapshot snapshot, DateTimeOffset scanStarted)
    {
        // Never attach a pre-existing scan or a running/queued operation.
        // Freeze the first completed post-check. A partial scan can be replaced
        // by a later completed scan, never the other way around.
        if (FinishedUtc is not { } finished || Result == RepairComparisonResult.Running ||
            scanStarted < finished || snapshot.CapturedUtc < scanStarted || After?.Complete == true)
            return this;
        return this with { After = snapshot };
    }

    internal static string Difference(string before, string after) =>
        before == "UNKNOWN" || after == "UNKNOWN" ? "NOT_COMPARABLE" :
        before == after ? "UNCHANGED" : "CHANGED";

    internal string Format()
    {
        var sb = new StringBuilder();
        sb.AppendLine(Kind switch
        {
            GuidedRepairKind.Reregister => "Re-register WAM",
            GuidedRepairKind.Reset => "Reset Office sign-in",
            _ => "Deep WAM Repair"
        });
        sb.AppendLine("Run ID: " + RunId);
        sb.AppendLine("Local log: " + RepairLog.RunLogName(RunId));
        sb.AppendLine("Started UTC: " + StartedUtc.ToUniversalTime().ToString("u"));
        sb.AppendLine("Command result: " + (Result == RepairComparisonResult.Running
            ? "NOT VERIFIED (started; completion not recorded)" : Result.ToString()));
        sb.AppendLine("Finished UTC: " + (FinishedUtc?.ToUniversalTime().ToString("u") ?? "PENDING"));
        sb.AppendLine("Before: " + (Before is null ? "NOT AVAILABLE (no complete scan in the preceding 15 minutes)" :
            Before.CapturedUtc.ToUniversalTime().ToString("u")));
        sb.AppendLine("After: " + (After is null ? "NOT CHECKED (run Check & Diagnose)" :
            After.CapturedUtc.ToUniversalTime().ToString("u") + (After.Complete ? " | scan completed" : " | partial scan")));
        sb.AppendLine("Affected application at repair start: " + TargetApplication);
        sb.AppendLine("App sign-in (user reported): " + (AppSignIn == SignInTrial.Unknown ? "NOT CHECKED" : AppSignIn.ToString()) +
            " | Application: " + (ReportedApplication == SignInApplication.Unspecified ? "UNSPECIFIED" : ReportedApplication.ToString()));
        if (AppSignIn is SignInTrial.Works or SignInTrial.Fails)
        {
            sb.AppendLine("Reported UTC: " + (ReportedUtc?.ToUniversalTime().ToString("u") ?? "NOT RECORDED (legacy)"));
            if (FirstFailureReportedUtc is { } failure)
                sb.AppendLine("First failure reported UTC: " + failure.ToUniversalTime().ToString("u"));
            if (RecoveryObservation.Describe(AppSignIn, FinishedUtc, FirstFailureReportedUtc, ReportedUtc) is { } timing)
                sb.AppendLine(timing);
        }
        sb.AppendLine();
        sb.AppendLine(PostRepairVerification.Analyze(this, DateTimeOffset.UtcNow).Format());
        sb.AppendLine();
        sb.AppendLine("Field                         Before -> After | Comparison");
        foreach (var field in RepairComparisonSnapshot.Fields)
        {
            string before = Before?.Value(field) ?? "UNKNOWN";
            string after = After?.Value(field) ?? "UNKNOWN";
            sb.AppendLine(field.PadRight(30) + before + " -> " + after + " | " + Difference(before, after));
        }
        sb.AppendLine();
        sb.AppendLine("CHANGED is not proof of improvement or causation. UNKNOWN is not a failure.");
        sb.AppendLine("Local measurements and command results do not independently verify cloud sign-in.");
        return sb.ToString();
    }

    internal static RepairComparison Sample()
    {
        var now = DateTimeOffset.Parse("2026-12-01T10:00:00Z", System.Globalization.CultureInfo.InvariantCulture);
        var missing = new ReadOnlyDiagnosticResult("BrokerPlugin: MISSING\nWamDefaultSet: NO\nNewOutlook: PRESENT\nWebView2Runtime: PRESENT",
            null, null, null, TpmBitLockerSnapshot.Unknown, [], false);
        var present = missing with { WamReport = "BrokerPlugin: PRESENT\nWamDefaultSet: YES\nNewOutlook: PRESENT\nWebView2Runtime: PRESENT" };
        var before = RepairComparisonSnapshot.Capture(missing, now);
        var after = RepairComparisonSnapshot.Capture(present, now.AddMinutes(3));
        return Start(GuidedRepairKind.Reregister, "abcdef0123456789abcdef0123456789", before, now.AddMinutes(1))
            .Finish(false, now.AddMinutes(2)).Observe(after, now.AddMinutes(2));
    }

    internal static bool SelfTest()
    {
        var sample = Sample();
        var before = sample.Before!;
        var after = sample.After!;
        var noBefore = Start(GuidedRepairKind.Deep, sample.RunId, before, sample.StartedUtc.AddHours(1));
        var pending = Start(GuidedRepairKind.Reset, sample.RunId, before, sample.StartedUtc);
        var finished = pending.Finish(true, sample.FinishedUtc!.Value);
        var partial = after with { Complete = false };
        var changed = finished.Observe(partial, sample.FinishedUtc.Value)
            .Observe(after, sample.FinishedUtc.Value);
        var redacted = RepairComparisonSnapshot.Capture(new ReadOnlyDiagnosticResult(
            "NewOutlook: someone@example.test\nAccount: secret\nBrokerPlugin: PRESENT",
            null, null, null, TpmBitLockerSnapshot.Unknown, ["WAM_ENTRA"], false), sample.StartedUtc);
        var teamsScan = RepairComparisonSnapshot.Capture(new ReadOnlyDiagnosticResult(
            "NewTeams: PRESENT\nNewTeamsPackageStatus: ATTENTION", null, null, null,
            TpmBitLockerSnapshot.Unknown, [], false), sample.StartedUtc);
        var missingTeams = RepairComparisonSnapshot.Capture(new ReadOnlyDiagnosticResult(
            "NewTeams: NOT_REGISTERED\nNewTeamsPackageStatus: OK", null, null, null,
            TpmBitLockerSnapshot.Unknown, [], false), sample.StartedUtc);
        return teamsScan.Value("NewTeams") == "PRESENT" &&
            teamsScan.Value("NewTeamsPackageStatus") == "ATTENTION" &&
            missingTeams.Value("NewTeams") == "NOT_REGISTERED" &&
            missingTeams.Value("NewTeamsPackageStatus") == "UNKNOWN" &&
            sample.Result == RepairComparisonResult.Completed &&
            before.Value("BrokerPlugin") == "MISSING" && after.Value("BrokerPlugin") == "PRESENT" &&
            Difference("MISSING", "PRESENT") == "CHANGED" &&
            Difference("YES", "YES") == "UNCHANGED" && Difference("UNKNOWN", "YES") == "NOT_COMPARABLE" &&
            noBefore.Before is null && pending.Observe(after, sample.StartedUtc).After is null &&
            finished.Observe(after, sample.StartedUtc).After is null &&
            finished.Observe(partial, sample.FinishedUtc.Value).After?.Complete == false &&
            changed.After?.Complete == true && changed.Result == RepairComparisonResult.Failed &&
            sample.Observe(partial, sample.FinishedUtc.Value).After == after &&
            redacted.Value("NewOutlook") == "UNKNOWN" && redacted.Value("BrokerPlugin") == "UNKNOWN" &&
            !redacted.Complete && sample.Format().Contains("NOT CHECKED", StringComparison.Ordinal) &&
            !sample.Format().Contains("example.test", StringComparison.Ordinal);
    }
}

internal sealed class RepairComparisonForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = false,
        ScrollBars = ScrollBars.Both, BackColor = SystemColors.Window
    };
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy comparison", "Копировать сравнение", "העתק השוואה"), primary: true);
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private readonly Label note = UiTheme.Caption(string.Empty);

    internal RepairComparisonForm(RepairComparison comparison)
    {
        Text = T("Before / After diagnostics", "Диагностика до / после", "אבחון לפני / אחרי");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(460, 330);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        ResponsiveLayout.FitInitialWindow(this, new Size(920, 640), new Size(1160, 830),
            widthFraction: 0.82, heightFraction: 0.78);
        note.Text = T(
            "Latest direct repair in this window. Before requires a complete recent scan; after uses the first completed post-check. A failed command may also be checked manually. Differences are local evidence, not proof of a successful sign-in.",
            "Последнее локальное восстановление в этом окне. Для сравнения нужна недавняя полная проверка до операции. После операции используется первая завершённая проверка. После ошибки команды можно запустить диагностику вручную. Изменения не доказывают успешный вход.",
            "התיקון המקומי האחרון בחלון זה. נדרשת בדיקה מלאה ועדכנית לפני הפעולה; לאחריה מוצגת הבדיקה המלאה הראשונה. לאחר כשל ניתן לבדוק ידנית. שינויים אינם מוכיחים כניסה מוצלחת.");
        output.Text = comparison.Format();
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 3 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(note, 0, 0);
        root.Controls.Add(output, 0, 1);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([copy, close]);
        root.Controls.Add(actions, 0, 2);
        root.SizeChanged += (_, _) =>
            note.MaximumSize = new Size(Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 14), 0);
        Controls.Add(ResponsiveLayout.Center(this, root, 1150));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(copy, UiGlyph.Save, primary: true);
        UiIcons.TrackDpi(this);
        copy.Click += (_, _) =>
        {
            try { if (output.TextLength > 0) Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { note.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        output.RightToLeft = RightToLeft.No;
    }

    internal static bool SelfTest()
    {
        using var form = new RepairComparisonForm(RepairComparison.Sample());
        form.CreateControl();
        return form.output.ReadOnly && form.output.Text.Contains("MISSING -> PRESENT | CHANGED", StringComparison.Ordinal) &&
            form.output.Parent is not null && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 2);
    }
}
