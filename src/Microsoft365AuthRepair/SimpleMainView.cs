using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed partial class MainForm
{
    // Both views share the same form, repair engine, scope, activity journal
    // and updater. The advanced controls are never reconstructed or duplicated.
    private Control? advancedHost;
    private Control? simpleHost;
    private Panel? simpleViewport;
    private TableLayoutPanel? simpleLayout;
    private bool advancedMode;
    private bool checkingForUpdates;
    private readonly Label simpleTitle = UiTheme.Caption(string.Empty, heading: true);
    private readonly Label simpleVersion = UiTheme.Caption(string.Empty);
    private readonly Label simpleAccount = UiTheme.Caption(string.Empty);
    private readonly Label simpleStatus = UiTheme.Caption(string.Empty);
    private readonly Label simpleNext = UiTheme.Caption(string.Empty);
    private readonly PictureBox simpleStatusGlyph = UiIcons.CreateStatus();
    private readonly Button simpleCheck = UiTheme.CreateActionButton(string.Empty);
    private readonly Button simpleRepair = UiTheme.CreateActionButton(string.Empty, primary: true);
    private readonly LinkLabel simpleAdvanced = NewModeLink();
    private readonly LinkLabel simpleUpdate = NewModeLink();
    private readonly LinkLabel simpleCancel = NewModeLink();
    private readonly LinkLabel simpleVerify = NewModeLink();
    private readonly LinkLabel simpleSymptoms = NewModeLink();
    private readonly LinkLabel backToSimple = NewModeLink();

    private static LinkLabel NewModeLink() => new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(0, 6, 14, 6)
    };

    private void BuildSimpleView()
    {
        var viewport = new Panel
        {
            Dock = DockStyle.Fill, AutoScroll = true,
            BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas
        };
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(22), ColumnCount = 1, RowCount = 6
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int row = 0; row < 6; row++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var header = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
            Margin = new Padding(0, 0, 0, 8)
        };
        header.Controls.Add(UiIcons.CreateBrand());
        simpleTitle.Margin = new Padding(10, 4, 0, 3);
        header.Controls.Add(simpleTitle);
        root.Controls.Add(header, 0, 0);
        var versionRow = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
            Margin = new Padding(0, 0, 0, 8)
        };
        simpleVersion.Margin = new Padding(0, 6, 14, 6);
        versionRow.Controls.Add(simpleVersion);
        versionRow.Controls.Add(simpleUpdate);
        root.Controls.Add(versionRow, 0, 1);
        root.Controls.Add(simpleAccount, 0, 2);

        var statusCard = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 2, RowCount = 2,
            Padding = new Padding(12), Margin = new Padding(0, 12, 0, 12),
            BackColor = SystemInformation.HighContrast ? SystemColors.Window : Color.FromArgb(236, 242, 249)
        };
        statusCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        statusCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        statusCard.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        statusCard.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        simpleStatus.Font = new Font(Font, FontStyle.Bold);
        statusCard.Controls.Add(simpleStatusGlyph, 0, 0);
        statusCard.Controls.Add(simpleStatus, 1, 0);
        statusCard.Controls.Add(simpleNext, 1, 1);
        root.Controls.Add(statusCard, 0, 3);

        var actions = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
            Margin = new Padding(0, 0, 0, 8)
        };
        // Only two main action buttons. Additional functions stay behind
        // Advanced; Update is a compact link independent of repair status.
        simpleCheck.MinimumSize = simpleRepair.MinimumSize = new Size(125, 42);
        // Symmetric margins work with mirrored WinForms flow layouts too.
        simpleCheck.Margin = simpleRepair.Margin = new Padding(5, 5, 5, 5);
        actions.Controls.Add(simpleCheck);
        actions.Controls.Add(simpleRepair);
        root.Controls.Add(actions, 0, 4);
        var links = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
            Margin = Padding.Empty
        };
        links.Controls.Add(simpleAdvanced);
        links.Controls.Add(simpleSymptoms);
        links.Controls.Add(simpleVerify);
        links.Controls.Add(simpleCancel);
        root.Controls.Add(links, 0, 5);
        root.SizeChanged += (_, _) =>
        {
            int width = Math.Max(170, root.ClientSize.Width - root.Padding.Horizontal - 20);
            simpleTitle.MaximumSize = simpleAccount.MaximumSize = new Size(width, 0);
            simpleStatus.MaximumSize = simpleNext.MaximumSize = new Size(Math.Max(140, width - 76), 0);
            QueueAutoHeight();
        };
        viewport.Controls.Add(root);
        simpleLayout = root;
        simpleViewport = viewport;
        simpleHost = ResponsiveLayout.Center(this, viewport, 790);
        Controls.Add(simpleHost);
        UiIcons.Assign(simpleCheck, UiGlyph.Search);
        UiIcons.Assign(simpleRepair, UiGlyph.Repair, primary: true);
        if (!visualFixture)
        {
            simpleCheck.Click += async (_, _) => await RunDiagnoseAsync();
            simpleRepair.Click += async (_, _) => await RunSimpleRepairAsync();
            simpleAdvanced.LinkClicked += (_, _) => SwitchView(true);
            simpleSymptoms.LinkClicked += (_, _) => EditSignInSymptoms();
            simpleUpdate.LinkClicked += async (_, _) => await OpenUpdateCenterAsync();
            simpleCancel.LinkClicked += (_, _) => CancelReadOnlyCheck();
            simpleVerify.LinkClicked += (_, _) =>
            {
                if (busy || lastRawDiagnostic is null) return;
                SwitchView(true);
                SetDiagnosticsCollapsed(false);
                scrollViewport?.ScrollControlIntoView(verificationPanel);
            };
        }
    }

    private void ApplyViewMode(bool resize)
    {
        if (advancedHost is null || simpleHost is null) return;
        bool previousAutoHeight = autoHeightApplying;
        autoHeightApplying = true;
        SuspendLayout();
        try
        {
            advancedHost.Visible = advancedMode;
            simpleHost.Visible = !advancedMode;
            (advancedMode ? advancedHost : simpleHost).BringToFront();
            progress.BringToFront();
            // Work-area caps apply even to the minimum size: on a 1080p
            // screen at 200% DPI the nominal Advanced minimum is too tall.
            // Keep the inner scrollable viewport rather than forcing the
            // outer window beyond the taskbar or off the active monitor.
            var work = Screen.FromControl(this).WorkingArea;
            var geometry = ModeGeometry(work.Size, DeviceDpi, advancedMode);
            MinimumSize = geometry.Minimum;
            if (WindowState == FormWindowState.Normal)
            {
                // Preserve manual sizing where possible, but clamp an
                // oversized/offscreen window when switching monitors/modes.
                Size desired = resize && !userChangedWindowSize ? geometry.Preferred : Size;
                int width = Math.Clamp(desired.Width, geometry.Minimum.Width, geometry.Maximum.Width);
                int height = Math.Clamp(desired.Height, geometry.Minimum.Height, geometry.Maximum.Height);
                int left = Math.Clamp(Left, work.Left, Math.Max(work.Left, work.Right - width));
                int top = Math.Clamp(Top, work.Top, Math.Max(work.Top, work.Bottom - height));
                SetBounds(left, top, width, height);
            }
        }
        finally
        {
            ResumeLayout(true);
            autoHeightApplying = previousAutoHeight;
        }
        RefreshSimpleState();
        QueueAutoHeight();
    }

    private static (Size Minimum, Size Preferred, Size Maximum) ModeGeometry(
        Size work, int dpi, bool advanced)
    {
        int Scale(int value) => (int)Math.Ceiling(value * Math.Max(96, dpi) / 96d);
        var maximum = new Size(Math.Max(1, work.Width - Scale(24)),
            Math.Max(1, work.Height - Scale(24)));
        var minimum = new Size(Math.Min(maximum.Width, Scale(advanced ? 820 : 480)),
            Math.Min(maximum.Height, Scale(advanced ? 560 : 300)));
        var preferred = new Size(Math.Clamp(Scale(advanced ? 1120 : 660), minimum.Width, maximum.Width),
            Math.Clamp(Scale(advanced ? 760 : 420), minimum.Height, maximum.Height));
        return (minimum, preferred, maximum);
    }

    private static bool ModeGeometrySelfTest()
    {
        var simple = ModeGeometry(new Size(1920, 1040), 192, false);
        var advanced = ModeGeometry(new Size(1920, 1040), 192, true);
        var tiny = ModeGeometry(new Size(1024, 720), 192, true);
        var large = ModeGeometry(new Size(3840, 2080), 192, true);
        return simple.Preferred == new Size(1320, 840) &&
            advanced.Minimum == new Size(1640, 992) &&
            advanced.Preferred.Width <= 1872 && advanced.Preferred.Height == 992 &&
            tiny.Minimum == tiny.Preferred && tiny.Preferred == new Size(976, 672) &&
            large.Preferred == new Size(2240, 1520) &&
            ModeGeometry(new Size(1920, 1040), 96, false).Preferred == new Size(660, 420);
    }

    private void SwitchView(bool advanced)
    {
        if (busy || advanced == advancedMode || allUsersWizardOpen) return;
        // Never leave a hidden All users scope selected behind Simple Repair.
        // Selecting Current user uses the existing scope transition, which
        // discards stale case/comparison evidence.
        if (!advanced && scope.SelectedIndex != 0) scope.SelectedIndex = 0;
        if (!advanced && scope.SelectedIndex != 0) return;
        advancedMode = advanced;
        ApplyViewMode(resize: true);
        if (advanced)
        {
            if (lastRawDiagnostic is not null) DisplayDiagnosis(lastRawDiagnostic);
            if (repairDetailsAvailable && lastRawDiagnostic is null)
                SetWamResultsVisible(false);
        }
        else if (lastRawDiagnostic is not null) RefreshSimpleDiagnosis();
    }

    private void RefreshSimpleText()
    {
        simpleTitle.Text = UiStrings.T("title");
        simpleVersion.Text = $"v{Repair.Version} · " +
            (UpdaterIntegration.InstalledIsPreview
                ? UpdateUiText.T("Preview", "Предварительная", "תצוגה מקדימה")
                : UpdateUiText.T("Stable", "Стабильная", "יציבה"));
        simpleAccount.Text = elevated
            ? UpdateUiText.T(
                "Administrator mode. Check reads this account; scheduled user repairs are available in Advanced.",
                "Режим администратора. Check проверяет этот аккаунт; задания восстановления — в Advanced.",
                "מצב מנהל. הבדיקה בודקת חשבון זה; משימות תיקון נמצאות במתקדם.")
            : UpdateUiText.T("Current Windows user", "Текущий пользователь Windows", "משתמש Windows נוכחי") +
                ": " + desktopUser.Name;
        simpleCheck.Text = UpdateUiText.T("Check", "Проверить", "בדוק");
        simpleRepair.Text = UpdateUiText.T("Repair", "Восстановить", "תקן");
        simpleAdvanced.Text = UpdateUiText.T("Advanced", "Дополнительно", "מתקדם");
        backToSimple.Text = UpdateUiText.T("Back to Simple", "Простой режим", "חזרה למצב פשוט");
        simpleCancel.Text = UpdateUiText.T("Cancel check", "Отменить проверку", "בטל בדיקה");
        simpleVerify.Text = UpdateUiText.T("Report sign-in result", "Указать результат входа", "דווח תוצאת כניסה");
        simpleSymptoms.Text = UpdateUiText.T("Affected app / symptoms", "Приложение / симптомы", "יישום / תסמינים");
        simpleCheck.AccessibleDescription = UpdateUiText.T(
            "Read-only check of the current process account.",
            "Проверка учётной записи текущего процесса без изменений.", "בדיקת חשבון התהליך לקריאה בלבד.");
        simpleRepair.AccessibleDescription = UpdateUiText.T(
            "Check first; offer a confirmed targeted WAM repair, OneDrive review, or Advanced.",
            "Сначала проверка; затем точечное восстановление WAM с подтверждением, OneDrive или Advanced.",
            "בדיקה תחילה; תיקון WAM באישור, בדיקת OneDrive או מתקדם.");
        foreach (Control control in new Control[] {simpleCheck, simpleRepair, simpleAdvanced,
            backToSimple, simpleCancel, simpleVerify, simpleSymptoms, simpleUpdate})
            control.AccessibleName = control.Text;
        RefreshSimpleState();
    }

    private void UpdateUpdateLabels()
    {
        updates.Text = availableUpdate is null ? UiStrings.T("updater") :
            $"{UiStrings.T("updater")}  •  v{availableUpdate.Version}";
        updates.AccessibleDescription = availableUpdate is null
            ? UpdateUiText.T("Check for Stable and Preview updates", "Проверить стабильные и предварительные версии", "בדוק עדכונים יציבים ומקדימים")
            : UpdateUiText.T($"Update available: {availableUpdate.Version}",
                $"Доступно обновление: {availableUpdate.Version}", $"עדכון זמין: {availableUpdate.Version}");
        updates.AccessibleName = updates.Text;
        simpleUpdate.Text = availableUpdate is null
            ? UpdateUiText.T("Updates", "Обновления", "עדכונים")
            : UpdateUiText.T("Update available: ", "Доступно обновление: ", "עדכון זמין: ") +
                "v" + availableUpdate.Version;
        simpleUpdate.AccessibleName = simpleUpdate.Text;
        simpleUpdate.AccessibleDescription = updates.AccessibleDescription;
        if (!SystemInformation.HighContrast && updates is ModernButton modern)
        {
            modern.BackColor = availableUpdate is null ? Color.White : Color.FromArgb(221, 245, 230);
            modern.Invalidate();
        }
        QueueAutoHeight();
    }

    private async Task OpenUpdateCenterAsync()
    {
        if (busy || IsDisposed || Disposing) return;
        using var window = new UpdateCenter();
        window.ShowDialog(this);
        if (!IsDisposed && !Disposing) await CheckForUpdatesAsync();
    }

    private void RefreshSimpleState()
    {
        simpleCheck.Enabled = simpleRepair.Enabled = simpleAdvanced.Enabled =
            backToSimple.Enabled = simpleUpdate.Enabled = !busy && !allUsersWizardOpen;
        simpleCancel.Visible = busy && diagnosticCancellation is { IsCancellationRequested: false };
        simpleCancel.Enabled = simpleCancel.Visible;
        simpleSymptoms.Visible = !busy && lastRawDiagnostic is not null &&
            scope.SelectedIndex == 0 && !elevated;
        simpleSymptoms.Enabled = simpleSymptoms.Visible;
        simpleVerify.Visible = !busy && lastRawDiagnostic is not null &&
            scope.SelectedIndex == 0 && !elevated && !appSignInReportedWorking;
        if (lastRawDiagnostic is null)
        {
            simpleNext.Text = busy ? "" : UpdateUiText.T(
                "Check first. Repair never changes TPM, BitLocker or Entra automatically.",
                "Сначала проверка. Repair не меняет TPM, BitLocker или Entra автоматически.",
                "בדוק תחילה. התיקון אינו משנה TPM, BitLocker או Entra אוטומטית.");
        }
        QueueAutoHeight();
    }

    private void RefreshSimpleDiagnosis()
    {
        if (lastRawDiagnostic is null || lastSmartDecision is null) return;
        simpleStatus.Text = lastDiagnosticComplete ? lastSmartDecision.Heading :
            UpdateUiText.T("Check incomplete", "Проверка не завершена полностью", "הבדיקה חלקית");
        UiIcons.SetStatus(simpleStatusGlyph,
            appSignInReportedWorking && lastDiagnosticComplete && lastSmartDecision.Action == SmartRepairAction.None
                ? UiGlyph.Success : UiGlyph.Info, simpleStatus.Text);
        simpleNext.Text = !lastDiagnosticComplete
            ? UpdateUiText.T("Some checks were not verified. Repeat Check or review Advanced; no guided repair is offered.",
                "Часть проверок не подтверждена. Повторите Check или откройте Advanced.",
                "חלק מהבדיקות לא אומתו. בדוק שוב או פתח מתקדם.")
            : lastSmartDecision.NextAction;
        RefreshSimpleState();
    }

    private static bool CanSimpleRepair(SmartRepairDecision? decision, bool complete,
        bool ownContext, bool reportedWorking, DateTimeOffset started, DateTimeOffset now)
    {
        return complete && ownContext && !reportedWorking &&
            started != default && started <= now && now - started <= TimeSpan.FromMinutes(15) &&
            decision is { Action: SmartRepairAction.ReRegisterWam, SafeToOfferRepair: true };
    }

    private async Task RunSimpleRepairAsync()
    {
        if (busy || advancedMode || scope.SelectedIndex != 0) return;
        if (elevated)
        {
            SwitchView(true);
            return;
        }
        if (lastRawDiagnostic is null || !lastDiagnosticComplete ||
            diagnosticStartedUtc == default || diagnosticStartedUtc > DateTimeOffset.UtcNow ||
            DateTimeOffset.UtcNow - diagnosticStartedUtc > TimeSpan.FromMinutes(15))
        {
            // Repair without a fresh scan performs a read-only check ONLY.
            // User must press Repair again; no implicit follow-on mutation.
            await RunDiagnoseAsync();
            return;
        }
        if (lastSmartDecision?.Action == SmartRepairAction.ReviewOneDrive && !appSignInReportedWorking)
        {
            await OpenOneDriveToolsAsync(requireGuided: true);
            return;
        }
        if (lastSmartDecision?.Action == SmartRepairAction.ReviewTeams && !appSignInReportedWorking)
        {
            await OpenTeamsToolsAsync(requireGuided: true);
            return;
        }
        if (CanSimpleRepair(lastSmartDecision, lastDiagnosticComplete,
            !elevated && scope.SelectedIndex == 0, appSignInReportedWorking,
            diagnosticStartedUtc, DateTimeOffset.UtcNow))
        {
            await RunRepairAsync(false, guided: true);
            return;
        }
        // Outlook-specific, session, device-trust, network, license and
        // destructive fallback cases all remain reviewable in Advanced.
        // The same decision and existing explicit confirmation gates apply.
        SwitchView(true);
        if (lastRawDiagnostic is not null)
        {
            SetDiagnosticsCollapsed(false);
            scrollViewport?.ScrollControlIntoView(smartPanel);
        }
    }

    private void CancelReadOnlyCheck()
    {
        if (diagnosticCancellation is null || diagnosticCancellation.IsCancellationRequested) return;
        diagnosticCancellation.Cancel();
        activityJournal.SetCancellationAvailable(false);
        diagnosticTimer.Stop();
        RefreshSimpleState();
        ShowStatus(UpdateUiText.T(
            "Stopping read-only checks. No changes were made.",
            "Останавливаю ожидание диагностики. Изменений нет.",
            "עצירת האבחון לקריאה בלבד. לא נעשו שינויים."), UiGlyph.Info);
    }

    // Only the explicit CI visual fixture uses this entry point. No repair
    // or scope wizard is invoked; it uses the normal mode-switch layout.
    internal bool VisualSimpleGeometryValid()
    {
        if (!visualFixture || advancedMode ||
            simpleCheck.Parent is not FlowLayoutPanel actions ||
            simpleRepair.Parent != actions || !simpleCheck.Visible || !simpleRepair.Visible)
            return false;
        var check = simpleCheck.Bounds;
        var repair = simpleRepair.Bounds;
        int gap = (int)Math.Ceiling(4d * DeviceDpi / 96d);
        return actions.ClientRectangle.Contains(check) && actions.ClientRectangle.Contains(repair) &&
            check.Width >= simpleCheck.MinimumSize.Width && repair.Width >= simpleRepair.MinimumSize.Width &&
            (check.Right + gap <= repair.Left || repair.Right + gap <= check.Left ||
             check.Bottom + gap <= repair.Top || repair.Bottom + gap <= check.Top);
    }

    internal bool SelectVisualFixtureMode(bool advanced)
    {
        if (!visualFixture) return false;
        SwitchView(advanced);
        return advancedMode == advanced;
    }

    internal bool SimpleModeSelfTest()
    {
        if (!ModeGeometrySelfTest() || advancedMode || simpleHost is null || advancedHost is null ||
            simpleLayout is null || simpleViewport is null ||
            simpleCheck.Parent is not FlowLayoutPanel actions ||
            simpleRepair.Parent != actions || actions.Controls.Count != 2 ||
            simpleUpdate.Parent == actions || simpleUpdate.Parent is null ||
            simpleAdvanced.Parent is null || reset.Parent == actions ||
            !simpleViewport.AutoScroll || string.IsNullOrWhiteSpace(simpleUpdate.Text) ||
            !UiTheme.VerifyButtons(simpleHost, 2)) return false;
        var now = DateTimeOffset.UtcNow;
        var decision = new SmartRepairDecision(SmartRepairAction.ReRegisterWam, "", "", "", true, false);
        bool guards = CanSimpleRepair(decision, true, true, false, now.AddMinutes(-1), now) &&
            !CanSimpleRepair(decision, false, true, false, now, now) &&
            !CanSimpleRepair(decision, true, false, false, now, now) &&
            !CanSimpleRepair(decision, true, true, true, now, now) &&
            !CanSimpleRepair(decision, true, true, false, now.AddMinutes(-16), now) &&
            !CanSimpleRepair(decision, true, true, false, now.AddMinutes(1), now) &&
            !CanSimpleRepair(decision with { Action = SmartRepairAction.ConsiderDeepWamRepair },
                true, true, false, now, now) &&
            !CanSimpleRepair(decision with { SafeToOfferRepair = false }, true, true, false, now, now);
        SwitchView(true);
        bool advanced = advancedMode && backToSimple.Parent is not null &&
            MinimumSize.Width >= 820;
        SwitchView(false);
        return guards && advanced && !advancedMode && scope.SelectedIndex == 0 &&
            MinimumSize.Width >= 480 && MinimumSize.Height >= 300;
    }
}
