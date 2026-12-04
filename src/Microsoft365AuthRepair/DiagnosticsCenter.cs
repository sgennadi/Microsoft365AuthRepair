using System.Diagnostics;
using System.Drawing;
using System.Text.Json;
using System.Windows.Forms;
using Microsoft365AuthRepair.DiagnosticsEmbedded;

namespace Microsoft365AuthRepair;

internal sealed class DiagnosticsCenter : Form
{
    private const string Project = M365DiagnosticPayload.Project;
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly Button generate = UiTheme.CreateActionButton(
        UpdateUiText.T("Generate report", "Создать отчёт", "צור דוח"), true);
    private readonly Button load = UiTheme.CreateActionButton(
        UpdateUiText.T("Send saved report", "Отправить сохранённый отчёт", "שלח דוח שמור"));
    private readonly LinkLabel open = new()
    {
        AutoSize = true, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Open report queue", "Открыть очередь отчётов",
            "פתח תור דוחות"),
        Margin = new Padding(0, 7, 18, 5)
    };
    private readonly LinkLabel repairLogs = new()
    {
        AutoSize = true, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Open this account's logs", "Журналы текущей учётной записи",
            "פתח יומני חשבון זה"),
        Margin = new Padding(0, 7, 6, 5)
    };
    private readonly LinkLabel windowsEvents = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Windows event logs", "Журналы событий Windows", "יומני אירועים של Windows"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly LinkLabel liveSignIn = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Live Sign-in Monitor", "Монитор входа", "ניטור כניסה בזמן אמת"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly LinkLabel webView2 = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("WebView2 Tools", "Инструменты WebView2", "כלי WebView2"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly LinkLabel wamServices = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("WAM services", "Службы WAM", "שירותי WAM"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly LinkLabel networkDiagnostics = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Network & time", "Сеть и время", "רשת וזמן"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly LinkLabel repairHistory = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Repair history", "История восстановления", "היסטוריית תיקונים"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly LinkLabel subscriptionCheck = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Text = UpdateUiText.T("Subscription check (PowerShell)", "Проверка подписки (PowerShell)", "בדיקת מנוי (PowerShell)"),
        Margin = new Padding(0, 7, 8, 5)
    };
    private readonly Button close = UiTheme.CreateActionButton(
        UpdateUiText.T("Close", "Закрыть", "סגור"));
    private bool collecting;
    private readonly DiagnosticCaseMetadata caseMetadata;
    private readonly CheckBox includeCase = new()
    {
        AutoSize = true, Checked = false, Margin = new Padding(0, 2, 0, 10)
    };

    internal DiagnosticsCenter(bool uiSelfTest = false, DiagnosticCaseMetadata? caseMetadata = null)
    {
        this.caseMetadata = caseMetadata is { } value && value.IsAllowed
            ? value : DiagnosticCaseMetadata.Default;
        Text = $"Microsoft 365 Auth Repair v{Repair.Version} - " +
            UpdateUiText.T("Diagnostics & reports", "Диагностика и отчёты", "אבחון ודוחות");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        Size = new Size(820, 380);
        MinimumSize = new Size(560, 310);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        ResponsiveLayout.FitInitialWindow(this, new Size(820, 380),
            new Size(1050, 480), widthFraction: 0.76, heightFraction: 0.42);
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Padding = new Padding(18),
            AutoScroll = true, ColumnCount = 1, RowCount = 6
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 6; i++)
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        root.Controls.Add(UiTheme.Caption(UpdateUiText.T(
            "Diagnostics & reports", "Диагностика и отчёты", "אבחון ודוחות"), heading: true), 0, 0);
        var description = UiTheme.Caption(UpdateUiText.T(
            "Generate a local report and immediately review it in the Send anonymously dialog. No data is uploaded until you press Send.",
            "Создайте локальный отчёт — затем сразу откроется окно просмотра и отправки. Без нажатия «Отправить» данные не передаются.",
            "יצירת דוח מקומי תפתח חלון לבדיקת הדוח ושליחתו. אין שליחה ללא לחיצה על שלח."));
        description.MaximumSize = new Size(780, 0);
        root.Controls.Add(description, 0, 1);

        var actions = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, WrapContents = true,
            Margin = new Padding(0, 10, 0, 10)
        };
        actions.Controls.Add(generate);
        actions.Controls.Add(load);
        actions.Controls.Add(close);
        root.Controls.Add(actions, 0, 2);
        includeCase.Text = UpdateUiText.T(
            "Include current case category and direct repair result (no history or logs)",
            "Добавить категорию текущего случая и результат локального восстановления (без истории и журналов)",
            "כלול קטגוריית מקרה נוכחי ותוצאת תיקון ישיר (ללא היסטוריה או יומנים)");
        includeCase.AccessibleDescription = UpdateUiText.T(
            "Optional fixed metadata. The code for a direct repair is the reported pre-repair code. Review the exact public report before sending.",
            "Необязательные фиксированные поля. Код для локального восстановления — сообщённый до операции. Проверьте публичный отчёт перед отправкой.",
            "שדות קבועים אופציונליים. הקוד לתיקון ישיר דווח לפני התיקון. בדוק את הדוח הציבורי לפני השליחה.");
        includeCase.Visible = !this.caseMetadata.IsDefault;
        includeCase.Enabled = !this.caseMetadata.IsDefault;
        includeCase.MaximumSize = new Size(780, 0);
        root.Controls.Add(includeCase, 0, 3);
        var links = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, WrapContents = true,
            Margin = new Padding(0, 0, 0, 10)
        };
        links.Controls.Add(open);
        links.Controls.Add(repairLogs);
        links.Controls.Add(repairHistory);
        repairHistory.LinkClicked += (_, _) =>
        {
            if (collecting) return;
            using var viewer = new LocalRepairHistoryForm();
            viewer.ShowDialog(this);
        };
        links.Controls.Add(windowsEvents);
        links.Controls.Add(liveSignIn);
        liveSignIn.Enabled = !Identity.IsElevated();
        liveSignIn.LinkClicked += (_, _) =>
        {
            if (collecting || !liveSignIn.Enabled || Identity.IsElevated()) return;
            using var viewer = new LiveSignInMonitorForm(UserScopeSupport.Resolve(), Identity.IsElevated());
            viewer.ShowDialog(this);
        };
        links.Controls.Add(webView2);
        webView2.Enabled = !Identity.IsElevated();
        webView2.LinkClicked += (_, _) =>
        {
            if (collecting || !webView2.Enabled || Identity.IsElevated()) return;
            using var viewer = new WebView2ToolsForm(UserScopeSupport.Resolve(), Identity.IsElevated());
            viewer.ShowDialog(this);
        };
        links.Controls.Add(wamServices);
        links.Controls.Add(networkDiagnostics);
        links.Controls.Add(subscriptionCheck);
        subscriptionCheck.Enabled = !Identity.IsElevated();
        subscriptionCheck.LinkClicked += (_, _) =>
        {
            if (collecting || !subscriptionCheck.Enabled) return;
            using var viewer = new OfficeSubscriptionCheckForm();
            viewer.ShowDialog(this);
        };
        networkDiagnostics.LinkClicked += (_, _) =>
        {
            if (collecting) return;
            using var viewer = new MicrosoftNetworkForm();
            viewer.ShowDialog(this);
        };
        wamServices.LinkClicked += (_, _) =>
        {
            if (collecting) return;
            using var viewer = new WamServiceForm();
            viewer.ShowDialog(this);
        };
        windowsEvents.LinkClicked += (_, _) =>
        {
            if (collecting) return;
            using var viewer = new WindowsEventLogForm();
            viewer.ShowDialog(this);
        };
        if (Identity.IsElevated())
        {
            var taskLogs = new LinkLabel
            {
                AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
                Text = UpdateUiText.T("Task status & user logs", "Задания и журналы пользователей", "משימות ויומני משתמשים"),
                Margin = new Padding(0, 7, 6, 5)
            };
            taskLogs.LinkClicked += (_, _) =>
            {
                if (collecting) return;
                using var viewer = new AllUsersTaskStatusForm();
                viewer.ShowDialog(this);
            };
            links.Controls.Add(taskLogs);
        }
        root.Controls.Add(links, 0, 4);
        status.Text = UpdateUiText.T(
            "Nothing has been submitted. Reports stay in the local queue until GitHub confirms delivery.",
            "Ничего не отправлено. Отчёты остаются в локальной очереди до подтверждения GitHub.",
            "לא נשלח דבר. דוחות נשמרים מקומית עד לאישור GitHub.");
        status.MaximumSize = new Size(780, 0);
        root.Controls.Add(status, 0, 5);
        root.SizeChanged += (_, _) =>
        {
            int width = Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 15);
            description.MaximumSize = includeCase.MaximumSize = new Size(width, 0);
            status.MaximumSize = new Size(width, 0);
        };
        Controls.Add(ResponsiveLayout.Center(this, root, 1000));

        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(generate, UiGlyph.Reports, primary: true);
        UiIcons.Assign(load, UiGlyph.Folder);
        UiIcons.Assign(close, UiGlyph.Reset);
        UiIcons.TrackDpi(this);

        generate.Click += async (_, _) => await GenerateAsync();
        load.Click += (_, _) => LoadPending();
        open.LinkClicked += (_, _) =>
        {
            try
            {
                var folder = UniversalDiagnosticsEmbedded.QueueDirectory(Project);
                Directory.CreateDirectory(folder);
                Process.Start(new ProcessStartInfo("explorer.exe", folder) { UseShellExecute = true });
            }
            catch (Exception ex) { status.Text = "Open queue: " + ex.GetType().Name; }
        };
        repairLogs.LinkClicked += (_, _) =>
        {
            try
            {
                var folder = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                    "Microsoft365AuthRepair", "Logs");
                Directory.CreateDirectory(folder);
                Process.Start(new ProcessStartInfo("explorer.exe", folder) { UseShellExecute = true });
            }
            catch (Exception ex) { status.Text = "Open repair logs: " + ex.GetType().Name; }
        };
        close.Click += (_, _) => Close();

        if (uiSelfTest)
            status.Text = "UI-only diagnostics self-test; no data collected or sent.";
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
    }

    internal bool HasLocalUtilities =>
        open.Parent is FlowLayoutPanel &&
        repairLogs.Parent == open.Parent && windowsEvents.Parent == open.Parent &&
        liveSignIn.Parent == open.Parent && !string.IsNullOrWhiteSpace(liveSignIn.Text) &&
        webView2.Parent == open.Parent && !string.IsNullOrWhiteSpace(webView2.Text) &&
        repairHistory.Parent == open.Parent && !string.IsNullOrWhiteSpace(repairHistory.Text) &&
        wamServices.Parent == open.Parent && !string.IsNullOrWhiteSpace(wamServices.Text) &&
        networkDiagnostics.Parent == open.Parent && !string.IsNullOrWhiteSpace(networkDiagnostics.Text) &&
        subscriptionCheck.Parent == open.Parent && !string.IsNullOrWhiteSpace(subscriptionCheck.Text) &&
        !string.IsNullOrWhiteSpace(windowsEvents.Text) &&
        !string.IsNullOrWhiteSpace(open.Text) &&
        !string.IsNullOrWhiteSpace(repairLogs.Text);

    internal static bool CaseSelectionSelfTest()
    {
        using var empty = new DiagnosticsCenter(uiSelfTest: true);
        using var contextual = new DiagnosticsCenter(uiSelfTest: true,
            caseMetadata: DiagnosticCaseMetadata.FromCase("CAA20003", RepairComparison.Sample()));
        empty.CreateControl();
        contextual.CreateControl();
        return !empty.includeCase.Enabled && !empty.includeCase.Checked &&
            contextual.includeCase.Enabled && !contextual.includeCase.Checked &&
            !contextual.caseMetadata.IsDefault && contextual.caseMetadata.IsAllowed &&
            contextual.HasLocalUtilities;
    }

    private void Review(PreparedDiagnostic payload, string? path)
    {
        if (IsDisposed || Disposing) return;
        status.Text = UpdateUiText.T("Review report in the confirmation dialog.",
            "Проверьте отчёт в окне подтверждения.", "בדוק דוח בחלון האישור.");
        using var confirmation = new ReportSendDialog(payload, path);
        if (confirmation.ShowDialog(this) == DialogResult.OK && confirmation.ConfirmedIssue is not null)
        {
            status.Text = "GitHub confirmed: " + confirmation.ConfirmedIssue.AbsoluteUri;
            DialogResult = DialogResult.OK;
            Close();
        }
        else
        {
            status.Text = UpdateUiText.T(
                "Report kept locally. Delivery is not confirmed. Check GitHub Issues before retrying.",
                "Отчёт сохранён локально. Доставка не подтверждена. Перед повтором проверьте GitHub Issues.",
                "הדוח נשמר מקומית. השליחה לא אומתה. בדוק את GitHub לפני ניסיון נוסף.");
        }
    }

    private async Task GenerateAsync()
    {
        if (collecting || IsDisposed) return;
        collecting = true;
        var metadata = includeCase.Checked && !caseMetadata.IsDefault
            ? caseMetadata : DiagnosticCaseMetadata.Default;
        includeCase.Enabled = false;
        generate.Enabled = load.Enabled = open.Enabled = repairLogs.Enabled = false;
        status.Text = UpdateUiText.T(
            "Collecting Entra/WAM, Office and TPM/BitLocker signals locally. Nothing is uploaded.",
            "Собираю Entra/WAM, Office и TPM/BitLocker локально. Ничего не отправляется.",
            "איסוף מקומי של WAM, Office ו-TPM/BitLocker. אין שליחה ברשת.");
        try
        {
            // AppX and dsregcmd can be slow. Keep the UI responsive.
            // Only the sanitized allowlist can be offered for publication.
            // Keep slow native providers out of process. A BitLocker WMI
            // timeout must not block the report window forever.
            var wamAndOffice = Task.Run(() =>
            {
                var wam = M365DiagnosticPayload.SafeSummary(Repair.DiagnoseReport());
                OfficeDiagnosticEvidence office;
                try
                {
                    office = OfficeDiagnosticEvidence.Capture();
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                    or InvalidOperationException or System.Management.ManagementException
                    or System.Runtime.InteropServices.COMException
                    or System.Security.SecurityException or PlatformNotSupportedException)
                {
                    office = OfficeDiagnosticEvidence.Unknown;
                }
                return wam + "; " + office.ToSafeSummary();
            });
            DeviceProbeRun? device = null;
            try { device = await IsolatedDeviceProbe.CaptureAsync(); }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Fail closed to unknown; no exception text or provider data
                // is added to the local or anonymous diagnostic event.
            }
            var coverage = device is null ||
                device.UnverifiedParts.Length == TpmBitLockerProbe.PartNames.Length
                ? "NOT_VERIFIED" : device.UnverifiedParts.Length == 0
                ? "COMPLETE" : "PARTIAL";
            var summary = await wamAndOffice +
                "; " + (device?.Snapshot ?? TpmBitLockerSnapshot.Unknown).ToSafeSummary() +
                "; DeviceProbeCoverage: " + coverage;
            if (IsDisposed || Disposing) return;
            var capture = JsonSerializer.Serialize(new
            {
                project = Project,
                component = metadata.Component,
                error_type = metadata.ErrorType, code = metadata.Code,
                level = "info", version = Repair.Version, summary
            });
            var receipt = UniversalDiagnosticsEmbedded.Capture(capture);
            Review(M365DiagnosticPayload.Prepare(File.ReadAllText(receipt.Path)), receipt.Path);
        }
        catch (Exception ex)
        {
            if (!IsDisposed && !Disposing)
                status.Text = "Diagnostic capture failed: " + ex.GetType().Name;
        }
        finally
        {
            collecting = false;
            if (!IsDisposed && !Disposing)
            {
                generate.Enabled = load.Enabled = open.Enabled = repairLogs.Enabled = true;
                includeCase.Enabled = !caseMetadata.IsDefault;
            }
        }
    }

    private void LoadPending()
    {
        var folder = UniversalDiagnosticsEmbedded.QueueDirectory(Project);
        Directory.CreateDirectory(folder);
        using var picker = new OpenFileDialog
        {
            InitialDirectory = folder,
            Title = UpdateUiText.T("Open pending diagnostic JSON",
                "Открыть ожидающий отчёт JSON", "פתח דוח JSON ממתין"),
            Filter = "Diagnostic JSON (*.json)|*.json",
            CheckFileExists = true,
            Multiselect = false
        };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        try
        {
            var json = File.ReadAllText(picker.FileName);
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.TryGetProperty("delivery", out var delivery) &&
                delivery.ValueKind == JsonValueKind.Object &&
                delivery.TryGetProperty("status", out var result) &&
                result.ValueKind == JsonValueKind.String &&
                result.GetString() == "submitted")
            {
                status.Text = UpdateUiText.T(
                    "Already marked submitted. Choose another pending report.",
                    "Уже отмечен как отправленный. Выберите другой отчёт.",
                    "הדוח כבר סומן כנשלח.");
                return;
            }
            Review(M365DiagnosticPayload.Prepare(json), picker.FileName);
        }
        catch (Exception ex)
        {
            status.Text = "Cannot open report: " + ex.GetType().Name;
        }
    }
}
