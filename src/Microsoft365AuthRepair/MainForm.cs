using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed partial class MainForm : Form
{
    private readonly bool elevated = Identity.IsElevated();
    private readonly DesktopUser desktopUser;
    private readonly bool visualFixture;
    internal bool StartupUpdateActionsEnabled { get; }
    private readonly Label title = UiTheme.Caption(string.Empty, true);
    private readonly Label subtitle = UiTheme.Caption(string.Empty);
    private readonly Label account = UiTheme.Caption(string.Empty);
    private readonly Label privilege = UiTheme.Caption(string.Empty);
    private readonly Label scopeLabel = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly PictureBox statusGlyph = UiIcons.CreateStatus();
    private readonly DiagnosticResultCard diagnosticResult = new();
    private readonly DeviceSecurityCard deviceSecurityCard = new();
    private readonly Label officeLicenseSummary = UiTheme.Caption(string.Empty);
    private readonly LinkLabel officeVolumeLink = new()
    {
        AutoSize = true, Visible = false, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(7, 4, 0, 8)
    };
    private OfficeLicenseSnapshot? lastOfficeLicense;
    private OfficeActivationHealth? lastOfficeActivation;
    private RepairPreflight? lastPreflight;
    private WebView2RuntimeSnapshot? lastWebView2;
    private OutlookProcessSnapshot? lastOutlookProcesses;
    private ClassicOutlookEvidence? lastClassicOutlook;
    private RecentRepairSnapshot? lastRecentHistory;
    private TpmBitLockerSnapshot? lastDeviceProtection;
    // The device card may push Activity below the fold on smaller 200%-DPI
    // windows. A compact status-banner link jumps to the existing journal;
    // no duplicate diagnostic action or re-query is created.
    private readonly LinkLabel activityLink = new()
    {
        AutoSize = true, TabStop = true, Visible = false,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(12, 5, 0, 5)
    };
    private SmartRepairDecision? lastSmartDecision;
    private bool lastDiagnosticComplete;
    private RepairComparisonSnapshot? lastComparisonSnapshot;
    private RepairComparison? lastComparison;
    // Expected version last successfully saved by this window.
    private RepairComparison? lastPersistedComparison;
    private string reportCodeBeforeDirectRepair = "";
    private bool comparisonHistorySaved = true;
    private SignInScenarioEvidence signInScenario = SignInScenarioEvidence.Empty;
    private GuidedRepairKind? lastDirectRepair;
    private bool awaitingAppSignInCheck;
    private bool appSignInReportedWorking;
    private bool appSignInReportedFailed;
    private SignInApplication lastReportedApplication;
    private SignInTrial lastReportedTrial;
    private readonly TableLayoutPanel smartPanel = new()
    {
        AutoSize = true, Dock = DockStyle.Fill, ColumnCount = 1,
        RowCount = 5, Margin = new Padding(0, 7, 0, 3),
        Padding = new Padding(10, 8, 10, 8), Visible = false,
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : Color.FromArgb(240, 246, 252)
    };
    private readonly Label smartHeading = UiTheme.Caption(string.Empty, heading: true);
    private readonly Label smartExplanation = UiTheme.Caption(string.Empty);
    private readonly Label preflightSummary = UiTheme.Caption(string.Empty);
    private readonly Label activationDetail = UiTheme.Caption(string.Empty);
    private readonly Button applyRecommendation = UiTheme.CreateActionButton(string.Empty, primary: true);
    private readonly LinkLabel signInSymptoms = new()
    {
        AutoSize = true, TabStop = true, LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(8, 10, 0, 6)
    };
    private readonly LinkLabel recoveryPlan = new()
    {
        AutoSize = true, TabStop = true, Visible = false,
        LinkBehavior = LinkBehavior.HoverUnderline, Margin = new Padding(8, 10, 0, 6)
    };
    private readonly LinkLabel entraReview = new()
    {
        AutoSize = true, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline, Margin = new Padding(0, 6, 0, 6)
    };
    private readonly FlowLayoutPanel verificationPanel = new()
    {
        AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
        Visible = false, Margin = new Padding(0, 8, 0, 6)
    };
    private readonly Label verificationSummary = UiTheme.Caption(string.Empty);
    private readonly Button signInWorks = UiTheme.CreateActionButton(string.Empty, primary: true);
    private readonly Button signInFailed = UiTheme.CreateActionButton(string.Empty);
    private string? recommendedHelpKey;
    private readonly LinkLabel technicalToggle = new()
    {
        AutoSize = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(4, 5, 0, 4),
        Visible = false,
        TabStop = true
    };
    private readonly LinkLabel comparisonLink = new()
    {
        AutoSize = true, Visible = false, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(12, 5, 0, 5)
    };
    private readonly LinkLabel diagnosticToggle = new()
    {
        AutoSize = true, Visible = false, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(12, 5, 0, 5)
    };
    private bool diagnosticsCollapsed;
    private bool technicalWasOpen;
    private bool repairDetailsAvailable;
    private bool suppressScopeWizard;
    private bool allUsersWizardOpen;
    private readonly AllUsersWizardAction pendingAction;
    private string? lastRawDiagnostic;
    private FlowLayoutPanel? statusBanner;
    private readonly Label repairExplanation = UiTheme.Caption(string.Empty);
    private readonly Label resetExplanation = UiTheme.Caption(string.Empty);
    private readonly Label allUsersSettingsSummary = UiTheme.Caption(string.Empty);
    private readonly LinkLabel taskStatusLink = new()
    {
        AutoSize = true, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(0, 6, 0, 7)
    };
    private readonly ComboBox scope = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 420, Margin = new Padding(0, 4, 0, 8) };
    // All-users options are configured in its mini wizard; UAC continues to
    // receive only the two existing, validated command-line flags.
    private ScheduledWorkerMode allUsersTaskMethod = ScheduledWorkerMode.Exe;
    private bool allUsersScheduleOnly;
    private readonly ComboBox language = new()
    {
        DropDownStyle = ComboBoxStyle.DropDownList, Width = 138,
        Margin = new Padding(0, 0, 0, 0),
        AccessibleName = "Interface language"
    };
    private readonly Label languageLabel = UiTheme.Caption(string.Empty);
    private TableLayoutPanel? headerRow;
    private TableLayoutPanel? subtitleRow;
    private readonly Button repair = UiTheme.CreateActionButton(string.Empty, primary: true);
    private readonly Button reset = UiTheme.CreateActionButton(string.Empty, destructive: true);
    private readonly Button reinstallTokenBroker = UiTheme.CreateActionButton(string.Empty, destructive: true);
    private readonly Button diagnose = UiTheme.CreateActionButton(string.Empty);
    private readonly LinkLabel signInErrors = new()
    {
        AutoSize = true, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(7, 15, 6, 8)
    };
    private readonly Button updates = UiTheme.CreateActionButton(string.Empty);
    private readonly Button diagnostics = UiTheme.CreateActionButton(string.Empty);
    private readonly Button outlookTools = UiTheme.CreateActionButton(string.Empty);
    private readonly Button oneDriveTools = UiTheme.CreateActionButton(string.Empty);
    private readonly Button teamsTools = UiTheme.CreateActionButton(string.Empty);
    // Scope-specific Setup is for All users only; Current user has direct actions.
    private readonly LinkLabel settings = new()
    {
        AutoSize = true, TabStop = true,
        LinkBehavior = LinkBehavior.HoverUnderline,
        Margin = new Padding(14, 8, 0, 0)
    };
    private readonly TextBox detail = new()
    {
        Multiline = true, ReadOnly = true, Dock = DockStyle.Top, Height = 210,
        ScrollBars = ScrollBars.Vertical, WordWrap = true,
        Margin = new Padding(0, 6, 0, 0), Font = new Font("Segoe UI", 9.5f),
        BorderStyle = BorderStyle.FixedSingle, BackColor = SystemColors.Window,
        Visible = false
    };
    private readonly ProgressBar progress = new() { Dock = DockStyle.Top, Height = 5, Visible = false, Style = ProgressBarStyle.Marquee };
    private readonly ActivityJournalView activityJournal = new();
    private readonly System.Windows.Forms.Timer diagnosticTimer = new() { Interval = 1000 };
    private CancellationTokenSource? diagnosticCancellation;
    private DateTimeOffset diagnosticStartedUtc;
    private int diagnosticCompletedCount;
    private string diagnosticLastCompleted = string.Empty;
    private TableLayoutPanel? mainLayout;
    private Panel? scrollViewport;
    private bool activityExpanded;
    private bool autoHeightReady;
    private bool autoHeightQueued;
    private bool autoHeightApplying;
    private bool userChangedWindowSize;
    private bool userResizingWindow;
    private Size resizeStartSize;
    private readonly System.Windows.Forms.Timer updateTimer = new() { Interval = 6 * 60 * 60 * 1000 };
    private bool busy;
    private UniversalUpdater.UpdateRelease? availableUpdate;

    internal MainForm(bool preferAllUsers = false,
        bool usePowerShellTasks = false, bool scheduleOnlyAtLogon = false,
        AllUsersWizardAction pendingAction = AllUsersWizardAction.SaveOnly, bool visualFixture = false,
        bool uiSelfTest = false)
    {
        this.visualFixture = visualFixture;
        // A health probe must not consume receipts, delete a backup, start a
        // release check or act on a pending UAC action. Only normal startup may.
        StartupUpdateActionsEnabled = !visualFixture && !uiSelfTest;
        desktopUser = visualFixture ? new DesktopUser("Fixture user", "", false) : UserScopeSupport.Resolve();
        this.pendingAction = pendingAction;
        allUsersTaskMethod = usePowerShellTasks ? ScheduledWorkerMode.PowerShell : ScheduledWorkerMode.Exe;
        allUsersScheduleOnly = scheduleOnlyAtLogon;
        Text = $"Microsoft 365 Auth Repair v{Repair.Version}";
        StartPosition = FormStartPosition.CenterScreen;
        AutoScaleMode = AutoScaleMode.Dpi;
        MinimumSize = new Size(820, 560);
        Size = new Size(1120, 760);
        Font = UiTheme.BodyFont();
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        // Apply the selected mode's dimensions once the monitor DPI is known.
        Load += (_, _) => ApplyViewMode(resize: true);
        DpiChanged += (_, _) =>
        {
            if (IsHandleCreated && !IsDisposed && !Disposing)
                BeginInvoke((MethodInvoker)(() =>
                {
                    if (!IsDisposed && !Disposing) ApplyViewMode(resize: false);
                }));
        };

        // A scrollable Panel owns viewport scrolling. TableLayoutPanel's own
        // AutoScroll + mixed AutoSize/percent rows can clip the bottom at high DPI
        // and retain empty row height after collapse.
        var viewport = new Panel
        {
            Dock = DockStyle.Fill, AutoScroll = true, Padding = Padding.Empty,
            BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas
        };
        scrollViewport = viewport;
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Top, AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(20), AutoScroll = false,
            ColumnCount = 1, RowCount = 17,
            BackColor = viewport.BackColor
        };
        mainLayout = root;
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int row = 0; row < 17; row++)
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        // Distinct header zones: Settings belongs with the app title on the
        // upper right; language has its own labeled selector below. Neither
        // is squeezed against the other, including in RU/HE at 200% DPI.
        var top = new TableLayoutPanel
        {
            ColumnCount = 3, RowCount = 1, Dock = DockStyle.Fill,
            AutoSize = true, Margin = new Padding(0, 0, 0, 3)
        };
        headerRow = top;
        top.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        top.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        top.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        top.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        top.Controls.Add(UiIcons.CreateBrand(), 0, 0);
        title.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        title.Margin = new Padding(12, 0, 15, 0);
        top.Controls.Add(title, 1, 0);
        settings.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        settings.Margin = new Padding(18, 0, 0, 0);
        var headerActions = new FlowLayoutPanel
        {
            AutoSize = true, WrapContents = false, Dock = DockStyle.Fill,
            Margin = Padding.Empty
        };
        headerActions.Controls.Add(settings);
        headerActions.Controls.Add(backToSimple);
        top.Controls.Add(headerActions, 2, 0);

        language.Items.AddRange(["English", "Русский", "עברית"]);
        language.SelectedIndex = UiStrings.Language switch { "ru" => 1, "he" => 2, _ => 0 };
        languageLabel.Margin = new Padding(0, 5, 9, 0);
        languageLabel.Anchor = AnchorStyles.Left;
        var chooser = new FlowLayoutPanel
        {
            AutoSize = true, WrapContents = false,
            FlowDirection = FlowDirection.LeftToRight,
            Dock = DockStyle.Fill,
            Padding = new Padding(10, 5, 0, 5),
            Margin = new Padding(18, 2, 0, 2)
        };
        chooser.Controls.Add(languageLabel);
        chooser.Controls.Add(language);
        var subline = new TableLayoutPanel
        {
            ColumnCount = 2, RowCount = 1,
            AutoSize = true, Dock = DockStyle.Fill,
            Margin = new Padding(0, 0, 0, 9)
        };
        subtitleRow = subline;
        subline.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        subline.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        subline.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        subtitle.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        subtitle.Margin = new Padding(0, 8, 10, 2);
        subline.Controls.Add(subtitle, 0, 0);
        subline.Controls.Add(chooser, 1, 0);
        top.SizeChanged += (_, _) =>
        {
            int available = Math.Max(150, top.ClientSize.Width -
                headerActions.GetPreferredSize(Size.Empty).Width - 105);
            title.MaximumSize = new Size(available, 0);
        };
        subline.SizeChanged += (_, _) =>
        {
            int available = Math.Max(150, subline.ClientSize.Width -
                chooser.GetPreferredSize(Size.Empty).Width - 40);
            subtitle.MaximumSize = new Size(available, 0);
        };
        root.Controls.Add(top, 0, 0);
        root.Controls.Add(subline, 0, 1);
        root.Controls.Add(account, 0, 2);

        // Standard users may SELECT All users. Only executing that scope
        // requires a consented UAC restart; current-user operations never do.
        scope.Items.AddRange([CurrentUserOption(), UiStrings.T("all")]);
        scope.SelectedIndex = preferAllUsers && elevated ? 1 : 0;
        scope.Enabled = true;
        root.Controls.Add(BuildAdvancedScope(), 0, 3);
        root.Controls.Add(BuildAdvancedActions(), 0, 4);

        // All-users task choices are summarized here; all controls now live
        // in the scope-specific Setup wizard.
        allUsersSettingsSummary.MaximumSize = new Size(1100, 0);
        var allUsersOverview = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true,
            ColumnCount = 1, RowCount = 2, Margin = Padding.Empty
        };
        advancedTaskOverview = allUsersOverview;
        allUsersOverview.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        allUsersOverview.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        allUsersOverview.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        allUsersOverview.Controls.Add(allUsersSettingsSummary, 0, 0);
        allUsersOverview.Controls.Add(taskStatusLink, 0, 1);
        root.Controls.Add(allUsersOverview, 0, 5);

        var banner = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, WrapContents = true,
            Padding = new Padding(12, 9, 12, 9),
            Margin = new Padding(0, 10, 0, 4)
        };
        if (!SystemInformation.HighContrast)
            banner.BackColor = Color.FromArgb(236, 242, 249);
        statusBanner = banner;
        banner.Controls.Add(statusGlyph);
        banner.Controls.Add(status);
        banner.Controls.Add(diagnosticToggle);
        banner.Controls.Add(activityLink);
        banner.Controls.Add(comparisonLink);
        root.Controls.Add(banner, 0, 6);

        // WAM and Office evidence belong together and appear directly after
        // the diagnosis banner (not below 14 large TPM/BitLocker tiles).
        // The TPM card remains independent and is visible DURING a scan,
        // while these WAM/Office rows remain collapsed until results exist.
        root.Controls.Add(diagnosticResult, 0, 7);
        officeLicenseSummary.Visible = false;
        officeLicenseSummary.Margin = new Padding(4, 8, 0, 4);
        root.Controls.Add(officeLicenseSummary, 0, 8);
        root.Controls.Add(officeVolumeLink, 0, 9);
        smartPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 5; i++)
            smartPanel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        smartPanel.Controls.Add(smartHeading, 0, 0);
        smartPanel.Controls.Add(smartExplanation, 0, 1);
        smartPanel.Controls.Add(preflightSummary, 0, 2);
        var recommendationRow = new FlowLayoutPanel
        {
            AutoSize = true, Dock = DockStyle.Fill, WrapContents = true
        };
        recommendationRow.Controls.Add(applyRecommendation);
        recommendationRow.Controls.Add(signInSymptoms);
        recommendationRow.Controls.Add(recoveryPlan);
        smartPanel.Controls.Add(recommendationRow, 0, 3);
        smartPanel.Controls.Add(entraReview, 0, 4);
        root.Controls.Add(smartPanel, 0, 10);
        activationDetail.Visible = false;
        activationDetail.Margin = new Padding(6, 8, 0, 4);
        root.Controls.Add(activationDetail, 0, 11);
        verificationPanel.Controls.Add(verificationSummary);
        verificationPanel.Controls.Add(signInWorks);
        verificationPanel.Controls.Add(signInFailed);
        root.Controls.Add(verificationPanel, 0, 12);
        root.Controls.Add(technicalToggle, 0, 13);
        root.Controls.Add(detail, 0, 14);
        root.Controls.Add(deviceSecurityCard, 0, 15);
        activityJournal.Height = 188;
        activityJournal.Visible = false;
        root.Controls.Add(activityJournal, 0, 16);
        SetActivityVisible(false);
        SetWamResultsVisible(false);
        root.SizeChanged += (_, _) =>
        {
            ReflowAdvancedActions();
            int available = Math.Max(190, root.ClientSize.Width - root.Padding.Horizontal - 45);
            smartHeading.MaximumSize = new Size(available, 0);
            smartExplanation.MaximumSize = new Size(available, 0);
            preflightSummary.MaximumSize = new Size(available, 0);
            activationDetail.MaximumSize = new Size(available, 0);
            verificationSummary.MaximumSize = new Size(available, 0);
        };
        viewport.Controls.Add(root);
        advancedHost = ResponsiveLayout.Center(this, viewport, 1340);
        Controls.Add(advancedHost);
        BuildSimpleView();
        // Explicit administrator handoff into the All users wizard is the
        // one exception to the default compact current-user view.
        advancedMode = preferAllUsers && elevated;
        ApplyViewMode(resize: true);

        // Fit vertically when actual results change. Preserve user-selected
        // sizes and maximized windows; never alter window width.
        root.SizeChanged += (_, _) => QueueAutoHeight();
        ResizeBegin += (_, _) =>
        {
            userResizingWindow = true;
            resizeStartSize = Size;
        };
        ResizeEnd += (_, _) =>
        {
            userResizingWindow = false;
            if (Size != resizeStartSize) userChangedWindowSize = true;
        };
        SizeChanged += (_, _) =>
        {
            // Windows snap can change size without ResizeBegin.
            if (autoHeightReady && !autoHeightApplying && !userResizingWindow)
                userChangedWindowSize = true;
        };
        Shown += (_, _) =>
        {
            autoHeightReady = true;
            QueueAutoHeight();
        };
        Controls.Add(progress);
        progress.BringToFront();

        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(repair, UiGlyph.Repair, primary: true);
        UiIcons.Assign(reset, UiGlyph.Reset, destructive: true);
        UiIcons.Assign(reinstallTokenBroker, UiGlyph.Reset, destructive: true);
        UiIcons.Assign(diagnose, UiGlyph.Search);
        UiIcons.Assign(applyRecommendation, UiGlyph.Repair, primary: true);
        UiIcons.Assign(signInWorks, UiGlyph.Success, primary: true);
        UiIcons.Assign(signInFailed, UiGlyph.Search);
        UiIcons.Assign(outlookTools, UiGlyph.Repair);
        UiIcons.Assign(oneDriveTools, UiGlyph.Repair);
        UiIcons.Assign(teamsTools, UiGlyph.Repair);
        UiIcons.Assign(diagnostics, UiGlyph.Reports);
        diagnostics.UseMnemonic = false; // show literal & instead of treating it as accelerator
        UiIcons.Assign(updates, UiGlyph.Updates);
        UiIcons.TrackDpi(this);
        technicalToggle.LinkClicked += (_, _) =>
        {
            // A collapsed TableLayoutPanel row is Absolute(0); Visible alone
            // cannot reopen it after a repair without WAM diagnostic results.
            technicalWasOpen = !technicalWasOpen;
            bool detailsAvailable = repairDetailsAvailable ||
                lastRawDiagnostic is not null && !diagnosticsCollapsed;
            SetContentRow(detail, detailsAvailable && technicalWasOpen);
            UpdateTechnicalLink();
            scrollViewport?.PerformLayout();
            QueueAutoHeight();
            if (detailsAvailable && technicalWasOpen)
                scrollViewport?.ScrollControlIntoView(detail);
        };
        diagnosticToggle.LinkClicked += (_, _) => SetDiagnosticsCollapsed(!diagnosticsCollapsed);
        if (!visualFixture) comparisonLink.LinkClicked += (_, _) =>
        {
            if (busy || elevated || scope.SelectedIndex != 0 || lastComparison is null) return;
            using var viewer = new RepairComparisonForm(lastComparison);
            viewer.ShowDialog(this);
        };
        if (!visualFixture) officeVolumeLink.LinkClicked += (_, _) =>
        {
            using var licensing = new OfficeVolumeLicenseForm();
            licensing.ShowDialog(this);
        };
        root.SizeChanged += (_, _) =>
        {
            int available = Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 25);
            status.MaximumSize = new Size(Math.Max(160, available - 115), 0);
            officeLicenseSummary.MaximumSize = new Size(available, 0);
        };
        var hints = new ToolTip { AutoPopDelay = 12000, InitialDelay = 500, ReshowDelay = 200 };
        hints.SetToolTip(repair, "Re-register Microsoft.AAD.BrokerPlugin for the selected user. No credentials or sign-in caches are deleted; apps may briefly close.");
        hints.SetToolTip(reinstallTokenBroker, "Alternative to Full Reset: clear matching Microsoft generic credentials and three identity caches, then register BrokerPlugin. Requires confirmation and fresh sign-in.");
        hints.SetToolTip(reset, "Destructive: remove Office/WAM identity and sign-in caches for the selected users. Re-authentication required; explicit confirmation.");
        hints.SetToolTip(diagnose, "Read-only check of this application's Windows account and session, NOT every profile. It does not prove Office app sign-in works.");
        hints.SetToolTip(signInErrors, "Offline Microsoft 365 error-code guide: no report is sent and no account is changed.");
        hints.SetToolTip(diagnostics, "Generate a sanitized report, review the exact JSON and explicitly choose whether to send.");
        hints.SetToolTip(updates, "Check Stable / Preview releases and safely update with rollback.");
        hints.SetToolTip(scope, "Current user never requires UAC. All users needs UAC and per-user tasks.");
        hints.SetToolTip(settings, "Configure all-users repair tasks and review old scheduled workers.");
        hints.SetToolTip(applyRecommendation, "Open the specifically recommended review tools or confirm an eligible WAM action; no automatic repair.");
        hints.SetToolTip(entraReview, "Optional read-only Microsoft Graph sign-in audit using Device Code or an approved certificate.");
        hints.SetToolTip(activityLink,
            "Expand or collapse the existing local Activity log; no new checks are started.");
        hints.SetToolTip(signInWorks, "You confirm that an actual Microsoft 365 application completed sign-in; this is not independently tested.");
        hints.SetToolTip(signInFailed, "App sign-in still failed. Review the error and optional Entra audit.");

        scope.SelectedIndexChanged += async (_, _) =>
        {
            if (visualFixture || suppressScopeWizard) return;
            lastComparison = null;
            lastPersistedComparison = null;
            reportCodeBeforeDirectRepair = "";
            comparisonHistorySaved = true;
            lastComparisonSnapshot = null;
            UpdateComparisonLink();
            lastWebView2 = null;
            lastOutlookProcesses = null;
            lastClassicOutlook = null;
            lastRecentHistory = null;
            // Changing scope invalidates authorization from the previous
            // scan. Historical details may still be viewed as incomplete.
            lastDiagnosticComplete = false;
            signInScenario = SignInScenarioEvidence.Empty;
            lastDirectRepair = null;
            appSignInReportedWorking = appSignInReportedFailed = awaitingAppSignInCheck = false;
            lastReportedApplication = SignInApplication.Unspecified;
            lastReportedTrial = SignInTrial.Unknown;
            if (scope.SelectedIndex == 1 && !allUsersWizardOpen)
            {
                bool confirmed = await ShowAllUsersWizardAsync();
                if (IsDisposed || Disposing) return;
                if (!confirmed)
                {
                    // Cancel doesn't silently leave All users selected.
                    suppressScopeWizard = true;
                    try { scope.SelectedIndex = 0; }
                    finally { suppressScopeWizard = false; }
                    UpdateScopeExplanation();
                    if (lastRawDiagnostic is not null) DisplayDiagnosis(lastRawDiagnostic);
                    return;
                }
            }
            UpdateScopeExplanation();
            if (lastRawDiagnostic is not null) DisplayDiagnosis(lastRawDiagnostic);
        };
        backToSimple.LinkClicked += (_, _) => SwitchView(false);
        if (!visualFixture) settings.LinkClicked += async (_, _) =>
        {
            if (busy || scope.SelectedIndex != 1) return;
            await ShowAllUsersWizardAsync();
        };
        if (!visualFixture) taskStatusLink.LinkClicked += (_, _) =>
        {
            if (busy || !elevated || scope.SelectedIndex == 0 && !desktopUser.Verified) return;
            using var viewer = new AllUsersTaskStatusForm(scope.SelectedIndex == 0 ? desktopUser.Sid : null);
            viewer.ShowDialog(this);
        };
        diagnosticTimer.Tick += (_, _) =>
        {
            if (diagnosticCancellation is not null && busy &&
                !diagnosticCancellation.IsCancellationRequested)
                ShowDiagnosticProgress();
        };
        activityJournal.CancelRequested += (_, _) =>
        {
            CancelReadOnlyCheck();
        };
        FormClosed += (_, _) =>
        {
            diagnosticCancellation?.Cancel();
            diagnosticTimer.Stop();
            diagnosticTimer.Dispose();
        };
        // Visual fixtures use the real control tree but do not wire live actions.
        if (!visualFixture)
        {
            repair.Click += async (_, _) => await RunRepairAsync(false);
            reset.Click += async (_, _) => await RunRepairAsync(true);
            reinstallTokenBroker.Click += async (_, _) => await RunRepairAsync(true, reinstall: true);
            diagnose.Click += async (_, _) => await RunDiagnoseAsync();
            applyRecommendation.Click += async (_, _) =>
            {
                if (busy || scope.SelectedIndex != 0 || !lastDiagnosticComplete ||
                    appSignInReportedWorking || lastSmartDecision is null ||
                    (elevated && !desktopUser.SameAsProcess)) return;
                if (lastSmartDecision.Action == SmartRepairAction.ReviewRepairHistory)
                {
                    if (elevated || !desktopUser.SameAsProcess) return;
                    using var viewer = new LocalRepairHistoryForm();
                    viewer.ShowDialog(this);
                    // A history report may supersede prior failures. Re-read
                    // it through Check instead of dropping a history hold.
                    if (!IsDisposed && !Disposing) await RunDiagnoseAsync();
                    return;
                }
                if (lastSmartDecision.Action == SmartRepairAction.ReviewOneDrive)
                {
                    await OpenOneDriveToolsAsync(requireGuided: true);
                    return;
                }
                if (lastSmartDecision.Action == SmartRepairAction.ReviewTeams)
                {
                    await OpenTeamsToolsAsync(requireGuided: true);
                    return;
                }
                if (lastSmartDecision.Action == SmartRepairAction.ReviewWebView2)
                {
                    if (elevated || !desktopUser.SameAsProcess) return;
                    using (var toolsWindow = new WebView2ToolsForm(desktopUser, elevated))
                        toolsWindow.ShowDialog(this);
                    // A guided operation can change Runtime; refresh rather than
                    // continue to recommend from the old snapshot.
                    if (!IsDisposed && !Disposing) await RunDiagnoseAsync();
                    return;
                }
                if (lastSmartDecision.Action == SmartRepairAction.ReviewOutlook)
                {
                    await OpenOutlookToolsAsync();
                    return;
                }
                if (!lastSmartDecision.SafeToOfferRepair) return;
                if (lastSmartDecision.Action == SmartRepairAction.ReRegisterWam)
                    await RunRepairAsync(false, guided: true);
                else if (lastSmartDecision.Action == SmartRepairAction.ConsiderDeepWamRepair)
                    await RunRepairAsync(true, reinstall: true, guided: true);
            };
            signInSymptoms.LinkClicked += (_, _) => EditSignInSymptoms();
            recoveryPlan.LinkClicked += (_, _) => OpenRecoveryPlan();
            entraReview.LinkClicked += (_, _) =>
            {
                if (busy) return;
                using var reviewer = new EntraSignInReviewDialog();
                reviewer.ShowDialog(this);
            };
            activityLink.LinkClicked += (_, _) =>
                SetActivityVisible(!activityExpanded, scrollWhenExpanded: true);
            deviceSecurityCard.DetailsRequested += (_, _) =>
            {
                if (lastDeviceProtection is null) return;
                // Inspect the current snapshot without starting any new WMI query.
                using var inspector = new TpmBitLockerDialog(lastDeviceProtection);
                inspector.ShowDialog(this);
            };
            deviceSecurityCard.AdvancedRequested += (_, _) =>
            {
                if (busy || lastDeviceProtection is null) return;
                // Never elevate implicitly or run actions from Check & Diagnose.
                // A non-admin can inspect the dialog but cannot execute operations.
                using var advanced = new DeviceSecurityAdvancedForm();
                advanced.ShowDialog(this);
            };
            deviceSecurityCard.BitLockerSettingsRequested += (_, _) =>
            {
                if (busy || lastDeviceProtection is null) return;
                try { DeviceSecurityAdvancedActions.OpenBitLockerManagement(); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    ShowStatus(UpdateUiText.T(
                        "Windows BitLocker settings unavailable.",
                        "Не удалось открыть настройки BitLocker Windows.",
                        "הגדרות BitLocker של Windows אינן זמינות."), UiGlyph.Info);
                }
            };
            signInWorks.Click += (_, _) => ReportAppSignIn(SignInTrial.Works);
            signInFailed.Click += (_, _) => ReportAppSignIn(SignInTrial.Fails);
            signInErrors.LinkClicked += async (_, _) =>
            {
                if (busy) return;
                using var errorGuide = new SignInErrorDialog(recommendedHelpKey,
                    allowCloudRepair: scope.SelectedIndex == 0 && !elevated, officeInventory: lastOfficeLicense);
                errorGuide.ShowDialog(this);
                if (errorGuide.CloudRepairAttempted && !IsDisposed && !Disposing)
                    await RunDiagnoseAsync();
            };
            outlookTools.Click += async (_, _) => await OpenOutlookToolsAsync();
            oneDriveTools.Click += async (_, _) => await OpenOneDriveToolsAsync();
            teamsTools.Click += async (_, _) => await OpenTeamsToolsAsync();
            diagnostics.Click += (_, _) =>
            {
                if (busy) return;
                // Never read another profile's case or reuse persisted history.
                var ownContext = scope.SelectedIndex == 0 && !elevated;
                var context = ownContext
                    ? DiagnosticCaseMetadata.FromCase(
                        lastComparison is null ? signInScenario.ErrorCode : reportCodeBeforeDirectRepair,
                        lastComparison)
                    : DiagnosticCaseMetadata.Default;
                using var window = new DiagnosticsCenter(caseMetadata: context);
                window.ShowDialog(this);
            };
            updates.Click += async (_, _) => await OpenUpdateCenterAsync();
        }
        language.SelectedIndexChanged += (_, _) =>
        {
            var index = language.SelectedIndex;
            UiStrings.Language = index == 1 ? "ru" : index == 2 ? "he" : "en";
            ApplyText();
        };
        updateTimer.Tick += async (_, _) => await CheckForUpdatesAsync();
        if (StartupUpdateActionsEnabled) Shown += async (_, _) =>
        {
            // A successful update retains its rollback .bak until this
            // exact installed version has opened a real interactive UI.
            // --ui-self-test / worker / unsuccessful updates never clean it.
            UpdateHandoff.CleanupSuccessfulBackupAfterStartup();
            updateTimer.Start();
            // UAC handoff can only request this explicit, independently
            // confirmed action; no repair runs on wizard completion or UAC.
            if (UserScopeSupport.SafePendingAction(pendingAction, elevated,
                scope.SelectedIndex == 1))
            {
                await RunRepairAsync(pendingAction != AllUsersWizardAction.RepairWam,
                    reinstall: pendingAction == AllUsersWizardAction.ReinstallTokenBroker);
                if (IsDisposed || Disposing) return;
            }
            await CheckForUpdatesAsync();
        };
        ApplyText();
        var lastUpdate = StartupUpdateActionsEnabled ? UpdateHandoff.ConsumeResult() : null;
        if (lastUpdate is not null) ShowStatus(lastUpdate, lastUpdate.StartsWith("Updated successfully", StringComparison.Ordinal)
            ? UiGlyph.Success : UiGlyph.Error);
    }

    private async Task<bool> ShowAllUsersWizardAsync()
    {
        if (allUsersWizardOpen || busy) return false;
        allUsersWizardOpen = true;
        AllUsersWizardAction action = AllUsersWizardAction.SaveOnly;
        bool confirmed;
        try
        {
            using var wizard = new AllUsersWizard(allUsersTaskMethod,
                allUsersScheduleOnly, elevated);
            confirmed = wizard.ShowDialog(this) == DialogResult.OK;
            if (confirmed)
            {
                allUsersTaskMethod = wizard.TaskMethod;
                allUsersScheduleOnly = wizard.ScheduleOnly;
                action = wizard.SelectedAction;
            }
        }
        finally { allUsersWizardOpen = false; }
        if (!confirmed) return false;

        UpdateScopeExplanation();
        if (action != AllUsersWizardAction.SaveOnly)
            await RunRepairAsync(action != AllUsersWizardAction.RepairWam,
                reinstall: action == AllUsersWizardAction.ReinstallTokenBroker);
        return true;
    }

    // UI-only scope transition. Suppress the modal All users wizard for the
    // Windows smoke test, then restore the default Current user selection.
    internal bool ScopeWorkflowSelfTest()
    {
        if (scope.SelectedIndex != 0 || scope.Items.Count != 2 ||
            allUsersWizardOpen || repair.Parent is null || reset.Parent is null)
            return false;
        bool previousSuppression = suppressScopeWizard;
        suppressScopeWizard = true;
        try
        {
            scope.SelectedIndex = 1;
            UpdateScopeExplanation();
            bool bulk = scope.SelectedIndex == 1 &&
                allUsersSettingsSummary.Text.Length > 10 &&
                settings.Text.Length > 3 &&
                taskStatusLink.Parent is not null &&
                diagnose.Text == UpdateUiText.T("Check this account only",
                    "Проверить только этот аккаунт", "בדיקת חשבון זה בלבד");
            scope.SelectedIndex = 0;
            UpdateScopeExplanation();
            return bulk && scope.SelectedIndex == 0 &&
                repair.Parent is not null && reset.Parent is not null &&
                diagnose.Text == UpdateUiText.T("Check & Diagnose",
                    "Проверить и объяснить", "בדוק ואבחן");
        }
        finally
        {
            suppressScopeWizard = previousSuppression;
            if (scope.SelectedIndex != 0)
            {
                suppressScopeWizard = true;
                scope.SelectedIndex = 0;
                UpdateScopeExplanation();
                suppressScopeWizard = previousSuppression;
            }
        }
    }

    internal bool HeaderLayoutSelfTest()
    {
        if (headerRow is null || subtitleRow is null) return false;
        return settings.Parent is FlowLayoutPanel headerActions &&
            headerActions.Parent == headerRow &&
            backToSimple.Parent == headerActions &&
            headerRow.Controls.Contains(title) &&
            !headerRow.Controls.Contains(language) &&
            subtitleRow.Controls.Contains(subtitle) &&
            subtitleRow.Controls.OfType<FlowLayoutPanel>()
                .Any(group => group.Controls.Contains(language) &&
                    group.Controls.Contains(languageLabel)) &&
            !string.IsNullOrWhiteSpace(languageLabel.Text);
    }

    private void ApplyText()
    {
        title.Text = UiStrings.T("title");
        subtitle.Text = $"{UiStrings.T("subtitle")}  ·  v{Repair.Version}";
        UpdateTechnicalLink();
        UpdateDiagnosticsToggle();
        account.Text = UpdateUiText.T(
            $"Desktop user: {desktopUser.Name}  |  Session {Identity.SessionId()}  |  {(elevated ? "Administrator" : "Standard")}",
            $"Пользователь сеанса: {desktopUser.Name}  |  Сеанс {Identity.SessionId()}  |  {(elevated ? "Администратор" : "Обычный доступ")}",
            $"משתמש פעיל: {desktopUser.Name}  |  הפעלה {Identity.SessionId()}  |  {(elevated ? "מנהל" : "משתמש רגיל")}");
        scopeLabel.Text = UiStrings.T("scope") + ": ";
        var previous = scope.SelectedIndex < 0 ? 0 : scope.SelectedIndex;
        // Translation rebuilds the combo box without re-opening the wizard.
        suppressScopeWizard = true;
        try
        {
            scope.Items.Clear();
            scope.Items.Add(CurrentUserOption());
            scope.Items.Add(UiStrings.T("all"));
            scope.SelectedIndex = Math.Min(previous, scope.Items.Count - 1);
        }
        finally { suppressScopeWizard = false; }
        settings.Text = UpdateUiText.T("All users setup", "Мастер: все пользователи",
            "הגדרות כל המשתמשים");
        taskStatusLink.Text = UpdateUiText.T(
            "Task status & user logs",
            "Состояние заданий и журналы",
            "מצב משימות ויומני משתמשים");
        taskStatusLink.AccessibleName = taskStatusLink.Text;
        settings.AccessibleDescription = UpdateUiText.T(
            "Open the all-users task wizard and review protected worker cleanup",
            "Открыть мастер заданий всех пользователей и очистку worker-файлов",
            "פתח אשף משימות לכל המשתמשים וניקוי קובצי worker");
        activityJournal.RefreshLanguage();
        languageLabel.Text = UpdateUiText.T("Language", "Язык", "שפה");
        languageLabel.AccessibleName = languageLabel.Text;
        language.AccessibleDescription = UpdateUiText.T(
            "Change the interface language", "Изменить язык интерфейса",
            "שינוי שפת הממשק");
        repair.Text = UiStrings.T("repair");
        reset.Text = UiStrings.T("full");
        reinstallTokenBroker.Text = UpdateUiText.T("Deep WAM Repair", "Глубокое восстановление WAM", "תיקון WAM מעמיק");
        repairExplanation.Text = UpdateUiText.T(
            "Check & Diagnose only checks sign-in health. Re-register WAM fixes broker registration without deleting Office sign-in caches.",
            "Диагностика проверяет авторизацию без изменений. Re-register WAM восстанавливает регистрацию без удаления кеша входа Office.",
            "האבחון בודק את מצב הכניסה ללא שינוי. רישום WAM מחדש אינו מוחק מטמוני כניסה של Office.");
        resetExplanation.Text = UpdateUiText.T(
            "Last resort: Reset Office sign-in or Deep WAM Repair. Both delete identity data and require sign-in again. Deep repair uses a cleanup-first sequence.",
            "Крайняя мера: Reset Office sign-in или Deep WAM Repair. Оба удаляют данные входа и требуют повторной авторизации. Глубокое восстановление сначала очищает кеши.",
            "מוצא אחרון: איפוס Office או תיקון WAM מעמיק. שניהם מוחקים נתוני כניסה ומחייבים כניסה מחדש. התיקון המעמיק מתחיל בניקוי.");
        diagnose.Text = UpdateUiText.T("Check & Diagnose", "Проверить и объяснить", "בדוק ואבחן");
        applyRecommendation.Text = UpdateUiText.T(
            "Re-register WAM (confirm first)", "Восстановить WAM (с подтверждением)",
            "תיקון WAM באישור");
        signInSymptoms.Text = UpdateUiText.T("Sign-in symptoms & attempts", "Симптомы и попытки входа", "תסמינים וניסיונות כניסה");
        signInSymptoms.AccessibleName = signInSymptoms.Text;
        recoveryPlan.Text = RecoveryPlan.Title;
        recoveryPlan.AccessibleName = recoveryPlan.Text;
        entraReview.Text = UpdateUiText.T(
            "Entra sign-in log (optional)", "Журнал входов Entra (необязательно)",
            "יומן כניסה ל-Entra (אופציונלי)");
        entraReview.AccessibleName = entraReview.Text;
        deviceSecurityCard.UpdateLanguage();
        RefreshAdvancedSectionText();
        UpdateActivityLink();
        UpdateComparisonLink();
        signInWorks.Text = UpdateUiText.T(
            "App sign-in works", "Вход в приложение работает", "הכניסה לאפליקציה פועלת");
        signInFailed.Text = UpdateUiText.T(
            "Still fails", "Вход всё ещё не работает", "עדיין לא עובד");
        signInErrors.Text = UpdateUiText.T("Explain sign-in error",
            "Объяснить ошибку входа", "הסבר שגיאת התחברות");
        signInErrors.AccessibleName = signInErrors.Text;
        officeVolumeLink.Text = UpdateUiText.T(
            "Office / Visio / Project — Volume KMS / MAK",
            "Office / Visio / Project — лицензирование KMS / MAK",
            "Office / Visio / Project — רישוי KMS / MAK");
        officeVolumeLink.AccessibleName = officeVolumeLink.Text;
        oneDriveTools.Text = AppToolsLayout.Title("OneDrive");
        teamsTools.Text = AppToolsLayout.Title("Teams");
        teamsTools.AccessibleDescription = UpdateUiText.T(
            "Check the current-user Teams package and WebView2. Repair settings require a fresh eligible Teams scenario.",
            "Проверка пакета Teams и WebView2 текущего пользователя. Для перехода к ремонту нужен свежий подходящий сценарий Teams.",
            "בדיקת חבילת Teams ו-WebView2 למשתמש הנוכחי. תיקון מחייב תרחיש Teams עדכני ומתאים.");
        outlookTools.Text = AppToolsLayout.Title("Outlook");
        outlookTools.AccessibleDescription = UpdateUiText.T(
            "Inspect, repair or switch Outlook for the current desktop user.",
            "Проверка, восстановление и переключение Outlook для текущего пользователя.",
            "בדיקה, תיקון והחלפה של Outlook למשתמש הנוכחי.");
        diagnostics.Text = UiStrings.T("debug");
        UpdateUpdateLabels();
        RefreshSimpleText();
        foreach (Control button in new Control[] { repair, reset, reinstallTokenBroker, diagnose, outlookTools, oneDriveTools, teamsTools, diagnostics, updates, settings,
            applyRecommendation, signInWorks, signInFailed })
            button.AccessibleName = button.Text;
        UpdateScopeExplanation();
        if (string.IsNullOrWhiteSpace(status.Text)) ShowStatus(UiStrings.T("statusReady"), UiGlyph.Info);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        if (lastRawDiagnostic is not null) DisplayDiagnosis(lastRawDiagnostic);
        RefreshSimpleState();
    }

    private async Task OpenOutlookToolsAsync()
    {
        if (busy || scope.SelectedIndex != 0) return;
        using var viewer = new OutlookToolsForm(desktopUser, elevated);
        viewer.ShowDialog(this);
        await RefreshAfterAppToolsAsync(SignInApplication.ClassicOutlook, viewer.LocalChangeAttempted);
    }

    private static bool ShouldRecheckAfterAppTools(bool attempted, bool elevated, bool ownContext, bool currentScope) =>
        attempted && !elevated && ownContext && currentScope;

    private static bool IsOutlookApp(SignInApplication app) =>
        app is SignInApplication.ClassicOutlook or SignInApplication.NewOutlook;

    private static bool InvalidatesReportedSuccess(SignInApplication changed, bool sharedAccountReview,
        SignInApplication reported, SignInTrial trial) =>
        trial == SignInTrial.Works && AppSignInAttribution.IsSpecific(reported) &&
        (sharedAccountReview || changed == reported || (IsOutlookApp(changed) && IsOutlookApp(reported)));

    private static SignInScenarioEvidence InvalidateAppToolSuccess(SignInScenarioEvidence evidence,
        SignInApplication changed, bool sharedAccountReview)
    {
        static SignInTrial WithoutSuccess(SignInTrial trial) =>
            trial == SignInTrial.Works ? SignInTrial.Unknown : trial;
        // Preserve symptoms, failures, error codes and pending repair commands.
        // Browser evidence is only invalidated for a shared-account review;
        // an app-local repair does not change an earlier web observation.
        if (sharedAccountReview)
            return evidence with
            {
                Browser = WithoutSuccess(evidence.Browser),
                ClassicOutlook = WithoutSuccess(evidence.ClassicOutlook),
                NewOutlook = WithoutSuccess(evidence.NewOutlook),
                TeamsWeb = WithoutSuccess(evidence.TeamsWeb),
                OneDriveWeb = WithoutSuccess(evidence.OneDriveWeb)
            };
        return IsOutlookApp(changed) ? evidence with
        {
            ClassicOutlook = WithoutSuccess(evidence.ClassicOutlook),
            NewOutlook = WithoutSuccess(evidence.NewOutlook)
        } : evidence;
    }

    private async Task RefreshAfterAppToolsAsync(SignInApplication changed, bool attempted,
        bool sharedAccountReview = false)
    {
        if (IsDisposed || Disposing) return;
        // Both Advanced and guided entry points use the same invalidation.
        lastRecentHistory = null;
        if (IsOutlookApp(changed) || sharedAccountReview)
        {
            lastOutlookProcesses = null;
            lastClassicOutlook = null;
        }
        if (ShouldRecheckAfterAppTools(attempted, elevated,
                desktopUser.Verified && desktopUser.SameAsProcess, scope.SelectedIndex == 0))
        {
            signInScenario = InvalidateAppToolSuccess(signInScenario, changed, sharedAccountReview);
            if (InvalidatesReportedSuccess(changed, sharedAccountReview, lastReportedApplication, lastReportedTrial))
            {
                appSignInReportedWorking = false;
                lastReportedApplication = SignInApplication.Unspecified;
                lastReportedTrial = SignInTrial.Unknown;
            }
            // Read-only check even after an unsuccessful or uncertain change.
            // No external Settings or local command proves a cloud sign-in.
            await RunDiagnoseAsync();
            return;
        }
        if (lastRawDiagnostic is not null) DisplayDiagnosis(lastRawDiagnostic);
    }

    private async Task OpenOneDriveToolsAsync(bool requireGuided = false)
    {
        if (busy || elevated || scope.SelectedIndex != 0) return;
        if (requireGuided && (!lastDiagnosticComplete || appSignInReportedWorking ||
            lastSmartDecision?.Action != SmartRepairAction.ReviewOneDrive || !signInScenario.HasOneDriveScenario))
            return;
        // Preserve existing guided versus direct access and all service gates.
        using var viewer = new OneDriveRepairForm(requireGuided ? signInScenario : null);
        viewer.ShowDialog(this);
        await RefreshAfterAppToolsAsync(SignInApplication.OneDrive, viewer.LocalChangeAttempted,
            viewer.SharedAccountReviewAttempted);
    }

    private static bool CanUseTeamsScenario(SmartRepairDecision? decision, SignInScenarioEvidence scenario,
        bool complete, bool reportedWorking, DateTimeOffset started, DateTimeOffset now) =>
        complete && !reportedWorking && decision?.Action == SmartRepairAction.ReviewTeams &&
        scenario.HasTeamsScenario && !scenario.HasOneDriveScenario &&
        TeamsToolsService.ScenarioFresh(started, now);

    private async Task OpenTeamsToolsAsync(bool requireGuided = false)
    {
        if (busy || elevated || scope.SelectedIndex != 0 || !desktopUser.SameAsProcess) return;
        bool eligible = CanUseTeamsScenario(lastSmartDecision, signInScenario,
            lastDiagnosticComplete, appSignInReportedWorking, diagnosticStartedUtc, DateTimeOffset.UtcNow);
        if (requireGuided && !eligible) return;
        // Direct Advanced access must not bypass Smart Repair or reuse an
        // expired scenario. Always permit a fresh read-only app check.
        using var viewer = new TeamsToolsForm(desktopUser, elevated,
            eligible ? signInScenario : SignInScenarioEvidence.Empty,
            eligible ? diagnosticStartedUtc : null);
        viewer.ShowDialog(this);
        await RefreshAfterAppToolsAsync(SignInApplication.Teams, viewer.LocalChangeAttempted);
    }

    private void OpenRecoveryPlan()
    {
        if (busy || scope.SelectedIndex != 0 || lastRawDiagnostic is null || lastSmartDecision is not { } decision)
            return;
        bool own = !elevated && desktopUser.Verified && desktopUser.SameAsProcess &&
            lastPreflight?.CurrentUserContext != false;
        bool post = lastComparison is { Result: RepairComparisonResult.Completed, FinishedUtc: { } finished,
            After: { Complete: true } } && diagnosticStartedUtc >= finished;
        var evaluated = DateTimeOffset.UtcNow;
        // Reuse only the existing categorical snapshot. Recheck age and
        // ordinary-user scope at dialog opening, not only when displayed.
        RootCauseAssessment? causes = null;
        if (own && lastDiagnosticComplete && !appSignInReportedWorking &&
            lastPreflight?.HasObservedSessionConflict != true &&
            OutlookDecisionEvidence.Fresh(diagnosticStartedUtc, evaluated))
            causes = RootCauseAnalyzer.Evaluate(WamHealthAnalysis.Evaluate(lastRawDiagnostic, true),
                lastOfficeLicense, lastOfficeActivation, lastPreflight, lastDeviceProtection,
                signInScenario, true, true, false, lastWebView2, lastOutlookProcesses,
                correlationEvidenceFresh: true);
        var plan = RecoveryPlan.Build(decision, signInScenario, own, lastDiagnosticComplete,
            appSignInReportedWorking, lastReportedApplication, lastReportedTrial, awaitingAppSignInCheck,
            post, diagnosticStartedUtc, own ? RecentRepairAdvice.ForDecision(lastRecentHistory,
                decision.Action, evaluated, AppSignInAttribution.Target(signInScenario)) : null,
            evaluated, own ? lastRecentHistory : null, own ? lastOutlookProcesses : null,
            own && lastPreflight?.HasObservedSessionConflict != true ? lastPreflight?.DesktopEnvironment : null,
            causes);
        using var viewer = new RecoveryPlanForm(plan);
        viewer.ShowDialog(this);
    }

    private void EditSignInSymptoms()
    {
        if (busy || scope.SelectedIndex != 0 || lastRawDiagnostic is null ||
            (elevated && !desktopUser.SameAsProcess)) return;
        using var dialog = new SignInSymptomsDialog(signInScenario);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        signInScenario = dialog.Evidence;
        lastReportedApplication = SignInApplication.Unspecified;
        lastReportedTrial = SignInTrial.Unknown;
        appSignInReportedWorking = false;
        appSignInReportedFailed = signInScenario.HasOneDriveScenario || signInScenario.HasTeamsScenario ||
            signInScenario.HasOutlookScenario ||
            signInScenario.NewOutlook == SignInTrial.Fails ||
            signInScenario.ClassicOutlook == SignInTrial.Fails || appSignInReportedFailed;
        DisplayDiagnosis(lastRawDiagnostic);
    }

    private void ReportAppSignIn(SignInTrial trial)
    {
        if (busy || lastRawDiagnostic is null || scope.SelectedIndex != 0 ||
            (elevated && !desktopUser.SameAsProcess)) return;
        var pendingTarget = lastDirectRepair is not null
            ? lastComparison?.TargetApplication ?? SignInApplication.Unspecified
            : SignInApplication.Unspecified;
        var suggested = AppSignInAttribution.Target(signInScenario);
        if (suggested == SignInApplication.Unspecified) suggested = pendingTarget;
        using var dialog = new AppSignInResultForm(trial, suggested);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;
        var app = dialog.Application;
        if (!AppSignInAttribution.CanReport(signInScenario, app, pendingTarget))
        {
            MessageBox.Show(this, UpdateUiText.T(
                "This application does not match the current case or pending repair. Review the affected application in Sign-in symptoms & attempts. No previous result was changed.",
                "Приложение не соответствует текущему случаю или ожидающему ремонту. Проверьте симптомы входа. Предыдущий результат не изменён.",
                "היישום אינו תואם למקרה הנוכחי או לתיקון הממתין. בדוק את תסמיני הכניסה. תוצאה קודמת לא שונתה."),
                Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        lastReportedApplication = app;
        lastReportedTrial = trial;
        lastRecentHistory = null; // A report may supersede a cached history hint.
        if (lastComparison is { } comparison &&
            comparison.TryReportApplication(app, trial) is { } recorded)
        {
            lastComparison = recorded;
            PersistComparison();
        }

        // Success of one app is not proof of another app, a browser trial,
        // or OneDrive sync. Keep unresolved evidence and pending operations.
        bool resolves = AppSignInAttribution.CanResolveCase(signInScenario, app, pendingTarget);
        appSignInReportedWorking = trial == SignInTrial.Works && resolves;
        if (appSignInReportedWorking)
        {
            appSignInReportedFailed = false;
            awaitingAppSignInCheck = false;
            signInScenario = SignInScenarioEvidence.Empty;
            lastDirectRepair = null;
        }
        else if (trial == SignInTrial.Fails)
        {
            appSignInReportedFailed = true;
            signInScenario = AppSignInAttribution.RecordFailure(signInScenario, app);
            if (resolves && lastDirectRepair is GuidedRepairKind kind &&
                signInScenario.Outcome(kind) == RepairAttempt.AwaitingSignIn)
            {
                signInScenario = signInScenario.WithOutcome(kind, RepairAttempt.StillFails);
                lastDirectRepair = null;
            }
        }
        DisplayDiagnosis(lastRawDiagnostic);
    }

    private void UpdateVerificationSummary()
    {
        if (lastRawDiagnostic is null)
        {
            verificationPanel.Visible = false;
            return;
        }
        verificationSummary.Text = appSignInReportedWorking
            ? UpdateUiText.T(
                "App sign-in: working (reported by user, not automatically verified).",
                "Вход в приложение: работает (со слов пользователя, без автоматической проверки).",
                "הכניסה פועלת לפי דיווח המשתמש, ללא אימות אוטומטי.")
            : appSignInReportedFailed
                ? UpdateUiText.T(
                    "App sign-in: still failing. Inspect the error code or Entra sign-in audit.",
                    "Вход в приложение всё ещё не работает. Проверьте код ошибки или журнал Entra.",
                    "הכניסה עדיין נכשלת. בדוק יומני Entra.")
                : awaitingAppSignInCheck
                    ? UpdateUiText.T(
                        "Local repair finished; app sign-in NOT tested. Open Word, Outlook or Teams to confirm.",
                        "Локальное восстановление выполнено; вход в Office НЕ проверен. Откройте Word, Outlook или Teams.",
                        "התיקון המקומי הסתיים. כניסה לאפליקציה טרם אומתה.")
                    : UpdateUiText.T(
                        "Office app sign-in has NOT been tested. Try a real sign-in before resetting caches.",
                        "Вход в приложения Office НЕ проверен. Попробуйте войти до сброса кешей.",
                        "כניסה ל-Office טרם אומתה.");
        if (AppSignInAttribution.IsSpecific(lastReportedApplication) &&
            lastReportedTrial is SignInTrial.Works or SignInTrial.Fails)
        {
            verificationSummary.Text = AppSignInAttribution.Label(lastReportedApplication) + ": " +
                (lastReportedTrial == SignInTrial.Works
                    ? UpdateUiText.T("sign-in works (user reported)", "вход работает (со слов пользователя)", "הכניסה פועלת לפי דיווח המשתמש")
                    : UpdateUiText.T("sign-in fails (user reported)", "вход не работает (со слов пользователя)", "הכניסה נכשלת לפי דיווח המשתמש"));
            if (lastReportedTrial == SignInTrial.Works && !appSignInReportedWorking)
                verificationSummary.Text += Environment.NewLine + UpdateUiText.T(
                    "Other symptoms or pending verification remain unresolved.",
                    "Другие симптомы или ожидающие проверки ещё не закрыты.",
                    "תסמינים נוספים או אימות ממתין עדיין לא נפתרו.");
        }
        bool ownAccount = scope.SelectedIndex == 0 && (!elevated || desktopUser.SameAsProcess);
        signInWorks.Enabled = signInFailed.Enabled = !busy && ownAccount;
        verificationPanel.Visible = !diagnosticsCollapsed && ownAccount;
    }

    private void UpdateTechnicalLink()
    {
        technicalToggle.Text = detail.Visible
            ? UpdateUiText.T("Hide technical details", "Скрыть технические подробности", "הסתר פרטים טכניים")
            : UpdateUiText.T("Show technical details", "Показать технические подробности", "הצג פרטים טכניים");
        technicalToggle.AccessibleName = technicalToggle.Text;
    }

    private void DisplayDiagnosis(string raw)
    {
        // Evaluation uses current UI language and this exact user's context.
        // No network call or repeated AppX probe when the language changes.
        var report = WamHealthAnalysis.Evaluate(raw, !elevated || desktopUser.SameAsProcess);
        recommendedHelpKey = SignInKnowledgeBase.Recommend(
            report, !elevated || desktopUser.SameAsProcess).Key;
        if (scope.SelectedIndex == 1)
            report = report with
            {
                Details = report.Details + Environment.NewLine + Environment.NewLine +
                    UpdateUiText.T(
                        "Note: this check reflects only the current Windows session, NOT all user profiles.",
                        "Примечание: проверен только текущий сеанс Windows, а НЕ все пользовательские профили.",
                        "הבדיקה מתייחסת רק להפעלה הנוכחית, ולא לכל הפרופילים.")
            };

        detail.Text = report.Details;
        if (lastOfficeLicense is not null)
        {
            officeLicenseSummary.Text = UpdateUiText.T(
                "OFFICE LICENSING · ", "ЛИЦЕНЗИРОВАНИЕ OFFICE · ", "רישוי OFFICE · ") +
                OfficeLicenseDiagnostics.Summary(lastOfficeLicense);
            detail.Text += Environment.NewLine + Environment.NewLine +
                OfficeLicenseDiagnostics.Details(lastOfficeLicense);
        }
        if (lastOfficeLicense is null)
            officeLicenseSummary.Text = UpdateUiText.T(
                "OFFICE LICENSING · Not verified. Use the Office licensing tools for details.",
                "ЛИЦЕНЗИРОВАНИЕ OFFICE · Не проверено. Откройте инструменты лицензирования.",
                "רישוי OFFICE · לא אומת. פתח את כלי הרישוי לפרטים.");
        var ownSession = !elevated || desktopUser.SameAsProcess;
        var runtime = scope.SelectedIndex == 0 && !elevated && desktopUser.SameAsProcess
            ? lastWebView2 : null;
        // Parent and worker validate the limited user's current session.
        // The optional snapshot only enriches a review recommendation.
        var outlook = scope.SelectedIndex == 0 && !elevated && desktopUser.SameAsProcess &&
            signInScenario.HasOutlookScenario &&
            OutlookDecisionEvidence.Fresh(diagnosticStartedUtc, DateTimeOffset.UtcNow)
            ? lastOutlookProcesses : null;
        var classic = scope.SelectedIndex == 0 && !elevated && desktopUser.Verified && desktopUser.SameAsProcess &&
            signInScenario.HasClassicOutlookScenario && OutlookDecisionEvidence.Fresh(diagnosticStartedUtc, DateTimeOffset.UtcNow)
            ? lastClassicOutlook : null;
        lastSmartDecision = SmartRepairEngine.EvaluateScenario(report, lastOfficeLicense,
            lastPreflight, ownSession, lastDeviceProtection,
            scope.SelectedIndex == 0 ? signInScenario : SignInScenarioEvidence.Empty,
            lastDiagnosticComplete, scope.SelectedIndex == 0 && appSignInReportedWorking, runtime, outlook, classic);
        if (scope.SelectedIndex == 0 && !elevated && desktopUser.Verified && desktopUser.SameAsProcess &&
            lastDiagnosticComplete && !appSignInReportedWorking)
        {
            var target = AppSignInAttribution.Target(signInScenario);
            var evaluated = DateTimeOffset.UtcNow;
            lastSmartDecision = RecentRepairAdvice.ReviewGuidedWamHistory(lastSmartDecision,
                lastRecentHistory?.Wam, target, diagnosticStartedUtc, evaluated);
        }
        // Explanatory only: the existing SmartRepairDecision remains the
        // sole recommendation/repair gate. Never dispatch from a ranked hint.
        bool freshScopedEvidence = scope.SelectedIndex == 0 && !elevated && desktopUser.Verified &&
            desktopUser.SameAsProcess && OutlookDecisionEvidence.Fresh(diagnosticStartedUtc, DateTimeOffset.UtcNow);
        var causes = RootCauseAnalyzer.Evaluate(report, lastOfficeLicense, lastOfficeActivation,
            lastPreflight, lastDeviceProtection,
            scope.SelectedIndex == 0 ? signInScenario : SignInScenarioEvidence.Empty,
            scope.SelectedIndex == 0 && ownSession && desktopUser.SameAsProcess,
            lastDiagnosticComplete, scope.SelectedIndex == 0 && appSignInReportedWorking, runtime, outlook,
            enterpriseEvidenceFresh: freshScopedEvidence, correlationEvidenceFresh: freshScopedEvidence);
        detail.Text = causes.Format() + Environment.NewLine + Environment.NewLine + detail.Text;
        if (appSignInReportedWorking && lastSmartDecision.Action == SmartRepairAction.None &&
            AppSignInAttribution.IsSpecific(lastReportedApplication))
            lastSmartDecision = lastSmartDecision with
            { Heading = AppSignInAttribution.Label(lastReportedApplication) + " — " + lastSmartDecision.Heading };
        smartHeading.Text = UpdateUiText.T(
            "SMART RECOMMENDATION: ", "РЕКОМЕНДАЦИЯ: ", "המלצה חכמה: ") +
            lastSmartDecision.Heading;
        smartExplanation.Text = lastSmartDecision.Explanation +
            Environment.NewLine + UpdateUiText.T("Next: ", "Дальше: ", "הבא: ") +
            lastSmartDecision.NextAction;
        if (scope.SelectedIndex == 0 && !elevated && desktopUser.SameAsProcess &&
            !appSignInReportedWorking &&
            RecentRepairAdvice.ForDecision(lastRecentHistory, lastSmartDecision.Action, DateTimeOffset.UtcNow,
                AppSignInAttribution.Target(signInScenario)) is { } historyHint)
            smartExplanation.Text += Environment.NewLine + Environment.NewLine + historyHint.Format();
        preflightSummary.Text = FormatPreflight(lastPreflight);
        if (lastPreflight?.Services is { } services)
            detail.Text += Environment.NewLine + Environment.NewLine + services.Format();
        if (lastPreflight?.ProfileHealth is { } profileHealth)
            detail.Text += Environment.NewLine + Environment.NewLine + profileHealth.Format();
        if (lastPreflight?.DesktopEnvironment is { } environment)
            detail.Text += Environment.NewLine + Environment.NewLine + environment.Format();
        if (lastPreflight?.EnterprisePolicy is { } policy)
            detail.Text += Environment.NewLine + Environment.NewLine + policy.Format();
        if (lastPreflight?.LoginTransport is { } transport)
            detail.Text += Environment.NewLine + Environment.NewLine + transport.Summary();
        if (outlook is not null)
            detail.Text += Environment.NewLine + Environment.NewLine + outlook.Format();
        if (runtime is not null)
            detail.Text += Environment.NewLine + Environment.NewLine + runtime.Format();
        else if (scope.SelectedIndex == 0 && !elevated && desktopUser.SameAsProcess)
            detail.Text += Environment.NewLine + Environment.NewLine + UpdateUiText.T(
                "Detailed WebView2 local evidence not verified. Use Advanced / WebView2 for a fresh check.",
                "Расширенные локальные данные WebView2 не подтверждены. Выполните свежую проверку в Advanced / WebView2.",
                "מידע מקומי מפורט של WebView2 לא אומת. בדוק מחדש בכלי WebView2 המתקדם.");
        deviceSecurityCard.ShowResult(lastDeviceProtection);
        applyRecommendation.Text = lastSmartDecision.Action switch
        {
            SmartRepairAction.ConsiderDeepWamRepair => UpdateUiText.T(
                "Review Deep WAM Repair", "Рассмотреть Deep WAM Repair", "בדוק תיקון WAM מעמיק"),
            SmartRepairAction.ReviewOneDrive => UpdateUiText.T(
                "Open OneDrive Tools", "Открыть инструменты OneDrive", "פתח כלי OneDrive"),
            SmartRepairAction.ReviewTeams => UpdateUiText.T(
                "Open Teams Tools", "Открыть инструменты Teams", "פתח כלי Teams"),
            SmartRepairAction.ReviewRepairHistory => UpdateUiText.T(
                "Open Repair History", "Открыть историю ремонта", "פתח היסטוריית תיקונים"),
            SmartRepairAction.ReviewWebView2 => UpdateUiText.T(
                "Open WebView2 Tools", "Открыть инструменты WebView2", "פתח כלי WebView2"),
            SmartRepairAction.ReviewOutlook => UpdateUiText.T(
                "Open Outlook Tools", "Открыть инструменты Outlook", "פתח כלי Outlook"),
            _ => UpdateUiText.T("Re-register WAM (confirm first)",
                "Восстановить WAM (с подтверждением)", "תיקון WAM באישור")
        };
        applyRecommendation.AccessibleName = applyRecommendation.Text;
        applyRecommendation.Visible = lastDiagnosticComplete &&
            !appSignInReportedWorking && scope.SelectedIndex == 0 && ownSession &&
            (lastSmartDecision.SafeToOfferRepair ||
             lastSmartDecision.Action == SmartRepairAction.ReviewOutlook ||
             (!elevated && lastSmartDecision.Action is
                (SmartRepairAction.ReviewOneDrive or SmartRepairAction.ReviewTeams or SmartRepairAction.ReviewWebView2 or SmartRepairAction.ReviewRepairHistory)));
        signInSymptoms.Visible = scope.SelectedIndex == 0 && ownSession;
        recoveryPlan.Visible = scope.SelectedIndex == 0;
        smartPanel.Visible = !diagnosticsCollapsed;
        activationDetail.Text = lastOfficeActivation is null ? string.Empty :
            lastOfficeActivation.Summary + Environment.NewLine + lastOfficeActivation.Evidence;
        activationDetail.Visible = lastOfficeActivation is not null && !diagnosticsCollapsed;
        UpdateVerificationSummary();
        officeLicenseSummary.Visible = lastOfficeLicense is not null && !diagnosticsCollapsed;
        officeVolumeLink.Visible = lastOfficeLicense is not null && !diagnosticsCollapsed;
        diagnosticResult.ShowResult(report);
        diagnosticToggle.Visible = true;
        statusBanner!.Visible = true;
        if (diagnosticsCollapsed)
        {
            diagnosticResult.Visible = false;
            officeLicenseSummary.Visible = false;
            officeVolumeLink.Visible = false;
            smartPanel.Visible = false;
            activationDetail.Visible = false;
            verificationPanel.Visible = false;
            technicalToggle.Visible = false;
            detail.Visible = false;
        }
        else
        {
            diagnosticResult.Visible = true;
            deviceSecurityCard.Visible = true;
            officeLicenseSummary.Visible = lastOfficeLicense is not null;
            officeVolumeLink.Visible = lastOfficeLicense is not null;
            technicalToggle.Visible = true;
            detail.Visible = technicalWasOpen;
        }
        ShowStatus(diagnosticsCollapsed
            ? report.Summary
            : UpdateUiText.T("Diagnostic results", "Результаты диагностики", "תוצאות האבחון"),
            report.Level switch
            {
                WamHealthLevel.Healthy => UiGlyph.Success,
                WamHealthLevel.RepairRecommended => UiGlyph.Error,
                _ => UiGlyph.Info
            });
        UpdateTechnicalLink();
        UpdateDiagnosticsToggle();
        SetWamResultsVisible(!diagnosticsCollapsed);
        RefreshSimpleDiagnosis();
    }

    private static string FormatPreflight(RepairPreflight? check)
    {
        if (check is null)
            return UpdateUiText.T("Preflight: unavailable", "Предпроверка: недоступна",
                "בדיקה מוקדמת אינה זמינה");
        string network = check.MicrosoftLoginReachable switch
        {
            true => UpdateUiText.T("HTTPS transport reachable (not signed in)",
                "HTTPS доступен (вход не проверен)", "HTTPS זמין ללא אימות כניסה"),
            false => UpdateUiText.T("HTTPS login endpoint unavailable",
                "HTTPS сервера входа недоступен", "שרת הכניסה אינו זמין"),
            _ => UpdateUiText.T("HTTPS not confirmed", "HTTPS не подтверждён", "HTTPS לא אומת")
        };
        string apps = check.OfficeAppsRunning
            ? UpdateUiText.T("Office apps running: ", "Работают приложения Office: ",
                "יישומי Office פעילים: ") + check.OfficeApps
            : UpdateUiText.T("No Office app processes found",
                "Процессы Office не обнаружены", "לא נמצאו תהליכי Office");
        string clock = check.ClockAcceptable switch
        {
            true => UpdateUiText.T("clock appears aligned", "время согласовано", "השעון תואם"),
            false => UpdateUiText.T("clock requires review", "проверьте время", "יש לבדוק את השעון"),
            _ => UpdateUiText.T("clock unverified", "время не проверено", "השעון לא נבדק")
        };
        if (check.LoginTransport is { Reachable: false } transport)
            network = UpdateUiText.T("Login endpoint requires review: ",
                "Сервер входа требует проверки: ", "שרת הכניסה דורש בדיקה: ") + transport.Outcome;
        string services = check.Services switch
        {
            { NeedsCoreReview: true } => UpdateUiText.T("WAM services need review",
                "Службы WAM требуют проверки", "יש לבדוק שירותי WAM"),
            { CoreReadyForReview: true } => UpdateUiText.T("Core WAM services: no blocking configuration found",
                "Основные службы WAM: блокирующая конфигурация не обнаружена", "שירותי WAM: לא זוהתה תצורה חוסמת"),
            _ => UpdateUiText.T("WAM services not fully verified",
                "Службы WAM проверены не полностью", "שירותי WAM לא אומתו במלואם")
        };
        return UpdateUiText.T("PREFLIGHT", "ПРЕДВАРИТЕЛЬНАЯ ПРОВЕРКА", "בדיקה מוקדמת") +
            ": " + network + " · " + clock + Environment.NewLine + apps +
            Environment.NewLine + services +
            (check.HasObservedSessionConflict ? Environment.NewLine + RepairSessionScope.Summary(check.SessionObservation) : "") +
            (check.ProfileHealth is { } profile ? Environment.NewLine + profile.Summary() : "") +
            (check.EnterprisePolicy is { } policy ? Environment.NewLine + policy.Summary() : "");
    }

    private void SetDiagnosticsCollapsed(bool collapsed)
    {
        if (lastRawDiagnostic is null) return;
        if (collapsed == diagnosticsCollapsed) return;
        if (collapsed) technicalWasOpen = detail.Visible;
        diagnosticsCollapsed = collapsed;
        DisplayDiagnosis(lastRawDiagnostic);
        if (!collapsed)
            scrollViewport?.ScrollControlIntoView(diagnosticResult);
        else
            scrollViewport?.ScrollControlIntoView(statusBanner!);
    }

    // Collapse the actual table rows, not just the child controls. Otherwise a
    // hidden 200%-DPI region can still reserve screen space and the link appears
    // ineffective. Control.Visible cannot be used as an authoritative flag on
    // forms that have not been shown yet.
    private void SetContentRow(Control control, bool show)
    {
        if (mainLayout is null) return;
        var row = mainLayout.GetRow(control);
        if (row < 0 || row >= mainLayout.RowStyles.Count) return;
        control.Visible = show;
        var style = mainLayout.RowStyles[row];
        style.SizeType = show ? SizeType.AutoSize : SizeType.Absolute;
        style.Height = 0;
    }

    private void SetWamResultsVisible(bool expanded)
    {
        if (mainLayout is null) return;
        var show = expanded && lastRawDiagnostic is not null;
        var showTechnicalDetails = show || repairDetailsAvailable;
        mainLayout.SuspendLayout();
        try
        {
            SetContentRow(diagnosticResult, show);
            SetContentRow(officeLicenseSummary, show);
            SetContentRow(officeVolumeLink, show && lastOfficeLicense is not null);
            SetContentRow(smartPanel, show);
            SetContentRow(activationDetail, show && lastOfficeActivation is not null);
            SetContentRow(verificationPanel, show && scope.SelectedIndex == 0 &&
                (!elevated || desktopUser.SameAsProcess));
            SetContentRow(technicalToggle, showTechnicalDetails);
            SetContentRow(detail, showTechnicalDetails && technicalWasOpen);
        }
        finally { mainLayout.ResumeLayout(true); }
        scrollViewport?.PerformLayout();
        QueueAutoHeight();
    }

    // Regression: failed repair details must remain reachable even when
    // no WAM/Office diagnostic scan has ever been run in this window.
    internal bool RepairDetailsVisibilitySelfTest()
    {
        if (mainLayout is null ||
            mainLayout.GetRow(technicalToggle) != 13 ||
            mainLayout.GetRow(detail) != 14) return false;
        var savedAvailable = repairDetailsAvailable;
        var savedOpen = technicalWasOpen;
        try
        {
            repairDetailsAvailable = true;
            technicalWasOpen = false;
            SetWamResultsVisible(false);
            bool canOpen = mainLayout.RowStyles[13].SizeType == SizeType.AutoSize &&
                mainLayout.RowStyles[14].SizeType == SizeType.Absolute;
            technicalWasOpen = true;
            SetWamResultsVisible(false);
            var failure = new InvalidOperationException("scheduler-local-detail");
            var failureDetail = LocalRepairFailureDetail(failure);
            var boundedDetail = LocalRepairFailureDetail(new IOException(new string('x', 5000)));
            return canOpen && mainLayout.RowStyles[14].SizeType == SizeType.AutoSize &&
                failureDetail.Contains("scheduler-local-detail", StringComparison.Ordinal) &&
                failureDetail.Contains($"0x{failure.HResult:X8}", StringComparison.Ordinal) &&
                boundedDetail.EndsWith(" [truncated]", StringComparison.Ordinal) &&
                boundedDetail.Length < 4200;
        }
        finally
        {
            repairDetailsAvailable = savedAvailable;
            technicalWasOpen = savedOpen;
            SetWamResultsVisible(false);
        }
    }

    private void PersistComparison()
    {
        if (!elevated && scope.SelectedIndex == 0 && lastComparison is not null)
        {
            comparisonHistorySaved = LocalRepairHistory.TrySave(lastComparison, lastPersistedComparison);
            if (comparisonHistorySaved) lastPersistedComparison = lastComparison;
        }
        UpdateComparisonLink();
    }

    private void UpdateComparisonLink()
    {
        comparisonLink.Text = comparisonHistorySaved
            ? UpdateUiText.T("Before / After", "До / После", "לפני / אחרי")
            : UpdateUiText.T("Before / After (history not saved)",
                "До / После (история не сохранена)", "לפני / אחרי (היסטוריה לא נשמרה)");
        comparisonLink.AccessibleName = comparisonLink.Text;
        comparisonLink.Visible = !elevated && scope.SelectedIndex == 0 && lastComparison is not null;
        QueueAutoHeight();
    }

    private void UpdateActivityLink()
    {
        activityLink.Text = activityExpanded
            ? UpdateUiText.T("Hide activity log", "Скрыть журнал", "הסתר יומן פעילות")
            : UpdateUiText.T("Show activity log", "Показать журнал", "הצג יומן פעילות");
        activityLink.AccessibleName = activityLink.Text;
    }

    private void SetActivityVisible(bool visible, bool scrollWhenExpanded = false)
    {
        activityExpanded = visible;
        if (mainLayout is not null)
        {
            mainLayout.SuspendLayout();
            try { SetContentRow(activityJournal, visible); }
            finally { mainLayout.ResumeLayout(true); }
        }
        else activityJournal.Visible = visible;
        UpdateActivityLink();
        scrollViewport?.PerformLayout();
        QueueAutoHeight();
        if (visible && scrollWhenExpanded)
            scrollViewport?.ScrollControlIntoView(activityJournal);
    }

    internal bool ResultsAndScrollLayoutSelfTest()
    {
        if (mainLayout is null || scrollViewport is null ||
            !scrollViewport.AutoScroll || mainLayout.AutoScroll ||
            !mainLayout.AutoSize || mainLayout.Dock != DockStyle.Top ||
            mainLayout.GetRow(diagnosticResult) != 7 ||
            mainLayout.GetRow(officeLicenseSummary) != 8 ||
            mainLayout.GetRow(deviceSecurityCard) != 15 ||
            mainLayout.GetRow(activityJournal) != 16) return false;
        SetActivityVisible(true);
        bool expanded = activityExpanded &&
            mainLayout.RowStyles[16].SizeType == SizeType.AutoSize;
        SetActivityVisible(false);
        bool collapsed = !activityExpanded &&
            mainLayout.RowStyles[16].SizeType == SizeType.Absolute &&
            mainLayout.RowStyles[16].Height == 0f;
        SetWamResultsVisible(false);
        bool officeCollapsed = mainLayout.RowStyles[7].SizeType == SizeType.Absolute &&
            mainLayout.RowStyles[8].SizeType == SizeType.Absolute &&
            mainLayout.RowStyles[15].SizeType == SizeType.AutoSize;
        return expanded && collapsed && officeCollapsed;
    }

    // Coalesce many nested TableLayoutPanel events into a single UI-thread
    // resize; no timers, background tasks, or hardware checks involved.
    private void QueueAutoHeight()
    {
        if (!autoHeightReady || autoHeightQueued || autoHeightApplying ||
            userChangedWindowSize || userResizingWindow ||
            WindowState != FormWindowState.Normal || !IsHandleCreated ||
            !Visible || IsDisposed || Disposing) return;
        autoHeightQueued = true;
        BeginInvoke((MethodInvoker)(() =>
        {
            autoHeightQueued = false;
            ApplyAutoHeight();
        }));
    }

    private void ApplyAutoHeight()
    {
        if (!autoHeightReady || autoHeightApplying ||
            userChangedWindowSize || userResizingWindow ||
            WindowState != FormWindowState.Normal || !Visible ||
            IsDisposed || Disposing ||
            mainLayout is null || scrollViewport is null) return;
        autoHeightApplying = true;
        try
        {
            var layout = advancedMode ? mainLayout : simpleLayout;
            var viewport = advancedMode ? scrollViewport : simpleViewport;
            if (layout is null || viewport is null) return;
            layout.PerformLayout();
            viewport.PerformLayout();
            int contentHeight = layout.Height;
            int viewHeight = viewport.ClientSize.Height;
            if (contentHeight < 50 || viewHeight <= 0) return;

            var work = Screen.FromControl(this).WorkingArea;
            int proposed = ResponsiveLayout.WindowHeightForContent(
                Height, viewHeight, contentHeight, work.Height,
                MinimumSize.Height, DeviceDpi);
            int tolerance = (int)Math.Ceiling(12d * Math.Max(96, DeviceDpi) / 96d);
            if (Math.Abs(proposed - Height) < tolerance) return;

            int inset = (int)Math.Ceiling(8d * Math.Max(96, DeviceDpi) / 96d);
            int adjustedTop = Math.Clamp(Top, work.Top + inset,
                Math.Max(work.Top + inset, work.Bottom - proposed - inset));
            SetBounds(Left, adjustedTop, Width, proposed,
                BoundsSpecified.Y | BoundsSpecified.Height);
        }
        finally { autoHeightApplying = false; }
    }

    internal bool AutoHeightLayoutSelfTest =>
        mainLayout is { AutoSize: true, Dock: DockStyle.Top } &&
        scrollViewport is { AutoScroll: true, Dock: DockStyle.Fill } &&
        !userChangedWindowSize && !autoHeightApplying;

    private void UpdateDiagnosticsToggle()
    {
        diagnosticToggle.Text = diagnosticsCollapsed
            ? UpdateUiText.T("Show WAM / Office results", "Показать WAM / Office", "הצג תוצאות WAM / Office")
            : UpdateUiText.T("Hide WAM / Office results", "Скрыть WAM / Office", "הסתר תוצאות WAM / Office");
        diagnosticToggle.AccessibleName = diagnosticToggle.Text;
        diagnosticToggle.Visible = lastRawDiagnostic is not null;
    }

    internal bool CanCollapseDiagnostics => diagnosticToggle.Visible;
    internal bool AreDiagnosticsCollapsed => diagnosticsCollapsed;
    internal bool HasActivityJournal => activityJournal.HasCopyControl &&
        activityJournal.CopyText.Contains("Microsoft 365 Auth Repair", StringComparison.Ordinal);
    internal bool HasDeviceSecuritySection =>
        deviceSecurityCard.Parent == mainLayout &&
        deviceSecurityCard.HasReadOnlyDetailsLink &&
        deviceSecurityCard.HasDirectSecurityShortcuts &&
        mainLayout?.GetRow(deviceSecurityCard) == 15;
    // A hidden WinForms form has no calculated table layout yet, so
    // GetPositionFromControl may report an empty/uncomputed position in CI.
    // Verify the actual control ownership and compact cancel composition;
    // main-screen placement is explicitly defined by Add(..., 0, row).
    internal bool HasLiveDeviceSecurityAndCompactCancel =>
        deviceSecurityCard.Parent == mainLayout &&
        activityJournal.Parent == mainLayout &&
        activityLink.Parent == statusBanner &&
        activityLink.TabStop &&
        activityJournal.HasCompactCancellation;

    private void ShowStatus(string message, UiGlyph glyph)
    {
        status.Text = message;
        UiIcons.SetStatus(statusGlyph, glyph, message);
        simpleStatus.Text = message;
        UiIcons.SetStatus(simpleStatusGlyph, glyph, message);
    }

    private void SetBusy(bool isBusy)
    {
        busy = isBusy;
        repair.Enabled = reset.Enabled = reinstallTokenBroker.Enabled = diagnose.Enabled = outlookTools.Enabled = diagnostics.Enabled =
            updates.Enabled = settings.Enabled = taskStatusLink.Enabled =
            applyRecommendation.Enabled = entraReview.Enabled = signInSymptoms.Enabled = recoveryPlan.Enabled = comparisonLink.Enabled =
            signInWorks.Enabled = signInFailed.Enabled = !isBusy;
        // Read-only device details remain accessible while checking.
        scope.Enabled = !isBusy;
        oneDriveTools.Enabled = !isBusy && !elevated;
        teamsTools.Enabled = !isBusy && !elevated && desktopUser.SameAsProcess && scope.SelectedIndex == 0;
        dpapiTools.Enabled = CanOpenDpapiTools();
        activityJournal.SetCancellationAvailable(isBusy &&
            diagnosticCancellation is not null &&
            !diagnosticCancellation.IsCancellationRequested);
        progress.Visible = isBusy;
        RefreshSimpleState();
    }

    private string CurrentUserOption() =>
        $"{UiStrings.T("current")} — {desktopUser.Name}";

    private void UpdateScopeExplanation()
    {
        if (scope.SelectedIndex < 0) return;
        bool everyone = scope.SelectedIndex == 1;
        // All users uses the scope-specific wizard, not a second set of
        // repair buttons. Current user always acts directly on this screen.
        settings.Visible = everyone;
        taskStatusLink.Visible = elevated && (everyone || desktopUser.Verified);
        // This diagnosis runs as the app's current Windows account only.
        // An elevated All users view must not imply a scan of every profile.
        diagnose.Text = everyone
            ? UpdateUiText.T("Check this account only",
                "Проверить только этот аккаунт", "בדיקת חשבון זה בלבד")
            : UpdateUiText.T("Check & Diagnose",
                "Проверить и объяснить", "בדוק ואבחן");
        diagnose.AccessibleName = diagnose.Text;
        diagnose.AccessibleDescription = UpdateUiText.T(
            "Only the account running this application is diagnosed, not all users.",
            "Диагностируется только учётная запись этой программы, а не все пользователи.",
            "רק החשבון שמפעיל את התוכנה נבדק.");
        repair.Visible = outlookTools.Visible = !everyone;
        oneDriveTools.Visible = !everyone && !elevated;
        teamsTools.Visible = !everyone && !elevated;
        teamsTools.Enabled = !busy && !everyone && !elevated && desktopUser.SameAsProcess;
        dpapiTools.Visible = !everyone && !elevated;
        dpapiTools.Enabled = CanOpenDpapiTools();
        reset.Visible = reinstallTokenBroker.Visible = !everyone;
        if (reset.Parent is not null) reset.Parent.Visible = !everyone;
        UpdateAdvancedScopeSections(everyone);
        repairExplanation.Visible = !everyone;
        resetExplanation.Visible = !everyone;
        repair.Text = UiStrings.T("repair");
        reset.Text = UiStrings.T("full");
        reinstallTokenBroker.Text = UpdateUiText.T("Deep WAM Repair", "Глубокое восстановление WAM", "תיקון WAM מעמיק");
        repair.AccessibleName = repair.Text;
        reset.AccessibleName = reset.Text;
        reinstallTokenBroker.AccessibleName = reinstallTokenBroker.Text;
        allUsersSettingsSummary.Visible = everyone;
        allUsersSettingsSummary.Text = UpdateUiText.T(
            $"All users: {(allUsersTaskMethod == ScheduledWorkerMode.PowerShell ? "PowerShell" : "EXE")} · " +
                (allUsersScheduleOnly ? "at next sign-in" : "now for online users") +
                ". Configure in All users setup. Sign-in diagnostics below check this account only.",
            $"Все пользователи: {(allUsersTaskMethod == ScheduledWorkerMode.PowerShell ? "PowerShell" : "EXE")} · " +
                (allUsersScheduleOnly ? "при следующем входе" : "сейчас для активных") +
                ". Настройка — в мастере. Диагностика ниже относится только к текущей учётной записи.",
            $"כל המשתמשים: {(allUsersTaskMethod == ScheduledWorkerMode.PowerShell ? "PowerShell" : "EXE")} · " +
                (allUsersScheduleOnly ? "בכניסה הבאה" : "כעת למשתמשים מחוברים") +
                ". ההגדרה באשף; הבדיקה להלן מתייחסת לחשבון זה בלבד.");
        var admin = everyone
            ? elevated
                ? UpdateUiText.T("Administrator enabled; each user runs under their own account.",
                    "Права администратора есть; задача выполняется от имени каждого пользователя.",
                    "הרשאת מנהל פעילה; הפעולה מתבצעת בחשבון של כל משתמש.")
                : UpdateUiText.T("Administrator required (UAC when you start). Nothing runs after UAC until you confirm again.",
                    "Нужен администратор (UAC при запуске). После UAC действие не начнётся без повторного подтверждения.",
                    "דרושה הרשאת מנהל (UAC). לאחר האישור הפעולה לא תתחיל ללא לחיצה נוספת.")
            : elevated
                ? UpdateUiText.T("Elevated window; actions will be scheduled as the desktop user (never as a different administrator).",
                    "Окно администратора; действие выполняется под пользователем сеанса, а не чужой учётной записью администратора.",
                    "חלון מנהל: הפעולה תרוץ בחשבון משתמש שולחן העבודה.")
                : UpdateUiText.T("Current-user repairs normally need no elevation. AppX or access restrictions may require IT review. Only this account is affected.",
                    "Для текущего пользователя обычно не нужны права администратора. Ограничения AppX или доступа могут потребовать проверки IT. Затрагивается только этот аккаунт.",
                    "תיקון למשתמש הנוכחי לרוב אינו דורש העלאה. מגבלות AppX או גישה עשויות לדרוש בדיקת IT. רק חשבון זה מושפע.");

        privilege.Text = admin;
        ReflowAdvancedActions();
        var target = everyone
            ? UpdateUiText.T("All existing profiles on this PC",
                "Все существующие профили на этом ПК",
                "כל הפרופילים הקיימים במחשב זה")
            : desktopUser.Name;
        reset.AccessibleDescription = $"Full identity reset, target: {target}. {admin}";
        reinstallTokenBroker.AccessibleDescription = $"Deep WAM Repair after other repair fails, target: {target}. {admin}";
        repair.AccessibleDescription = $"Re-register WAM, target: {target}. {admin}";
    }

    private static bool ShouldRecheckAfterRepair(bool failed, bool everyone, bool elevated) =>
        !failed && !everyone && !elevated;

    internal static bool PostRepairSelfTest() =>
        ShouldRecheckAfterRepair(false, false, false) &&
        !ShouldRecheckAfterRepair(true, false, false) &&
        !ShouldRecheckAfterRepair(false, true, false) &&
        !ShouldRecheckAfterRepair(false, false, true) &&
        ShouldRecheckAfterAppTools(true, false, true, true) &&
        !ShouldRecheckAfterAppTools(false, false, true, true) &&
        !ShouldRecheckAfterAppTools(true, true, true, true) &&
        !ShouldRecheckAfterAppTools(true, false, false, true) &&
        !ShouldRecheckAfterAppTools(true, false, true, false) &&
        AppToolEvidenceSelfTest();

    private static bool AppToolEvidenceSelfTest()
    {
        var scenario = SignInScenarioEvidence.Empty with
        {
            Browser = SignInTrial.Works, ClassicOutlook = SignInTrial.Fails,
            NewOutlook = SignInTrial.Works, TeamsWeb = SignInTrial.Works,
            OneDriveWeb = SignInTrial.Fails, Outlook = OutlookSymptom.ClassicLoading,
            ErrorCode = "CAA20003", Reset = RepairAttempt.AwaitingSignIn
        };
        var local = InvalidateAppToolSuccess(scenario, SignInApplication.NewOutlook, false);
        var shared = InvalidateAppToolSuccess(scenario, SignInApplication.OneDrive, true);
        return local == (scenario with { NewOutlook = SignInTrial.Unknown }) &&
            shared == (scenario with { NewOutlook = SignInTrial.Unknown, Browser = SignInTrial.Unknown,
                TeamsWeb = SignInTrial.Unknown }) &&
            InvalidateAppToolSuccess(scenario, SignInApplication.Teams, false) == scenario &&
            InvalidateAppToolSuccess(scenario, SignInApplication.OneDrive, false) == scenario &&
            InvalidatesReportedSuccess(SignInApplication.Teams, false, SignInApplication.Teams, SignInTrial.Works) &&
            InvalidatesReportedSuccess(SignInApplication.ClassicOutlook, false, SignInApplication.NewOutlook, SignInTrial.Works) &&
            InvalidatesReportedSuccess(SignInApplication.OneDrive, true, SignInApplication.Word, SignInTrial.Works) &&
            !InvalidatesReportedSuccess(SignInApplication.OneDrive, false, SignInApplication.Teams, SignInTrial.Works) &&
            !InvalidatesReportedSuccess(SignInApplication.Teams, false, SignInApplication.Teams, SignInTrial.Fails) &&
            !InvalidatesReportedSuccess(SignInApplication.OneDrive, true, SignInApplication.Unspecified, SignInTrial.Works);
    }

    private bool GuidedContextReady()
    {
        try
        {
            return scope.SelectedIndex == 0 && !elevated && desktopUser.Verified &&
                desktopUser.SameAsProcess && WamTokenSample.CorrectContext();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private bool GuidedRepairReady(SmartRepairAction expected, RepairPreflight? current)
    {
        if (!GuidedContextReady() || !lastDiagnosticComplete || appSignInReportedWorking ||
            lastRawDiagnostic is null || lastSmartDecision?.Action != expected ||
            lastSmartDecision.SafeToOfferRepair != true) return false;
        var freshDecision = SmartRepairEngine.EvaluateScenario(
            WamHealthAnalysis.Evaluate(lastRawDiagnostic, true), lastOfficeLicense,
            current, true, lastDeviceProtection, signInScenario, lastDiagnosticComplete,
            appSignInReportedWorking, lastWebView2);
        return SmartRepairEngine.CanExecuteGuided(expected, freshDecision, current,
            true, lastDiagnosticComplete, diagnosticStartedUtc, DateTimeOffset.UtcNow);
    }

    private void ShowGuidedRepairPaused() => ShowStatus(UpdateUiText.T(
        "Guided repair paused: run a new Check as the affected user, close Office apps, and verify network, time, services, policy and profile.",
        "Рекомендованный ремонт приостановлен: повторите Check от нужного пользователя, закройте Office и проверьте сеть, время, службы, политики и профиль.",
        "התיקון המומלץ נעצר: בצע בדיקה חדשה כמשתמש הרלוונטי, סגור Office ובדוק רשת, שעה, שירותים, מדיניות ופרופיל."), UiGlyph.Info);

    private async Task RunRepairAsync(bool full, bool reinstall = false, bool guided = false)
    {
        if (busy) return;
        if (reinstall && !full) throw new ArgumentException("Reinstall requires destructive repair confirmation.");
        var everyone = scope.SelectedIndex == 1;
        var expectedGuidedAction = reinstall ? SmartRepairAction.ConsiderDeepWamRepair : SmartRepairAction.ReRegisterWam;
        if (guided && (everyone || full != reinstall || !GuidedContextReady() ||
            !lastDiagnosticComplete || appSignInReportedWorking ||
            lastSmartDecision is not { SafeToOfferRepair: true } || lastSmartDecision.Action != expectedGuidedAction ||
            !SmartRepairEngine.GuidedScanFresh(diagnosticStartedUtc, DateTimeOffset.UtcNow)))
        {
            ShowGuidedRepairPaused();
            return;
        }
        var selectedMode = everyone ? allUsersTaskMethod : ScheduledWorkerMode.Exe;
        var onlySchedule = everyone && allUsersScheduleOnly;
        bool verifyCurrentUserAfterSuccess = false;

        if (everyone && full && !reinstall && selectedMode == ScheduledWorkerMode.PowerShell)
        {
            ShowStatus(UpdateUiText.T(
                "Full Office identity reset requires EXE mode. PowerShell supports WAM registration and Deep WAM Repair.",
                "Полный сброс Office требует EXE. PowerShell поддерживает регистрацию WAM и Deep WAM Repair.",
                "איפוס Office מלא דורש EXE. PowerShell תומך ברישום ובתיקון WAM מעמיק."), UiGlyph.Error);
            return;
        }

        // A normal user never needs UAC for their own WAM/Office caches.
        // Elevation is ONLY offered when they explicitly choose all profiles.
        if (UserScopeSupport.RequiresUac(everyone, elevated))
        {
            var prompt = UpdateUiText.T(
                "All users on this PC requires administrator rights. A UAC window will open. The elevated application will select All users, but will NOT start any repair until you confirm the action again. Continue?",
                "Для всех пользователей этого ПК нужны права администратора. Откроется UAC. Новое окно выберет «Все пользователи», но ничего не запустит до повторного подтверждения. Продолжить?",
                "לפעולה על כל המשתמשים נדרשת הרשאת מנהל. ייפתח UAC, אך לא תתחיל פעולה עד לאישור חוזר.");
            if (MessageBox.Show(this, prompt,
                    UpdateUiText.T("Administrator required", "Требуются права администратора", "דרושה הרשאת מנהל"),
                    MessageBoxButtons.YesNo, MessageBoxIcon.Information, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            if (UserScopeSupport.TryElevateForAll(
                selectedMode == ScheduledWorkerMode.PowerShell, onlySchedule,
                reinstall ? AllUsersWizardAction.ReinstallTokenBroker :
                    full ? AllUsersWizardAction.ResetOffice : AllUsersWizardAction.RepairWam,
                out var reason))
            {
                Close(); // Only after Windows confirms the new process started.
            }
            else if (reason == "UAC_CANCELLED")
            {
                ShowStatus(UpdateUiText.T("UAC cancelled. No changes made.",
                    "UAC отменён. Изменений нет.", "ההרשאה בוטלה. לא בוצעו שינויים."), UiGlyph.Info);
            }
            else
            {
                ShowStatus(UpdateUiText.T("Unable to start the administrator window: " + reason,
                    "Не удалось открыть окно администратора: " + reason,
                    "לא ניתן להפעיל חלון מנהל: " + reason), UiGlyph.Error);
            }
            return;
        }

        if (!everyone && !UserScopeSupport.CanRunCurrent(elevated, desktopUser))
        {
            ShowStatus(UpdateUiText.T(
                "Desktop owner cannot be identified. Run as that user, or choose All users with administrator approval.",
                "Не удалось определить пользователя сеанса. Запустите от его имени либо выберите «Все пользователи» с правами администратора.",
                "לא ניתן לזהות את המשתמש הפעיל. הפעל בחשבונו או בחר את כל המשתמשים עם הרשאת מנהל."), UiGlyph.Error);
            return;
        }

        // Read-only preflight before touching WAM or Office identity state.
        // Network failures are advisory for WAM and do not silently prevent
        // an explicitly requested re-registration.
        RepairPreflightAttempt preflightAttempt;
        activityLink.Visible = true;
        activityJournal.Add(ActivityStep.Preflight, ActivityOutcome.Started);
        SetBusy(true);
        ShowStatus(UpdateUiText.T("Checking repair prerequisites (read-only)…",
            "Проверка условий ремонта (без изменений)…", "בדיקת תנאים לתיקון (קריאה בלבד)…"), UiGlyph.Working);
        try
        {
            preflightAttempt = await RepairPreflightProbe.RunForRepairAsync(
                !elevated || desktopUser.SameAsProcess);
        }
        finally { if (!IsDisposed && !Disposing) SetBusy(false); }
        if (IsDisposed || Disposing) return;
        var beforeRepair = preflightAttempt.Snapshot;
        lastPreflight = beforeRepair;
        if (preflightAttempt.State != RepairPreflightState.Finished || beforeRepair is null)
        {
            activityJournal.Add(ActivityStep.Preflight, preflightAttempt.State == RepairPreflightState.TimeLimit
                ? ActivityOutcome.TimeLimit : ActivityOutcome.NotVerified);
            ShowStatus(UpdateUiText.T(
                "Repair paused: a fresh safety check did not complete. No changes were made. Try Check again.",
                "Ремонт остановлен: свежая проверка безопасности не завершена. Изменений нет. Повторите Check.",
                "התיקון נעצר: בדיקת בטיחות עדכנית לא הושלמה. לא בוצעו שינויים. הפעל Check שוב."), UiGlyph.Info);
            return;
        }
        activityJournal.Add(ActivityStep.Preflight, ActivityOutcome.Finished);
        if (!everyone && beforeRepair?.HasObservedSessionConflict == true)
        {
            ShowStatus(RepairSessionScope.Summary(beforeRepair.SessionObservation), UiGlyph.Info);
            return;
        }
        if (guided && !GuidedRepairReady(expectedGuidedAction, beforeRepair))
        {
            ShowGuidedRepairPaused();
            return;
        }
        if (full && !everyone && beforeRepair?.ProfileHealth?.ReadyForCleanup != true)
        {
            ShowStatus(UpdateUiText.T(
                "Identity cleanup paused: current-user profile health was not verified. Check profile loading and local directory access.",
                "Очистка авторизации остановлена: профиль текущего пользователя не проверен. Проверьте загрузку профиля и доступ к каталогам.",
                "ניקוי הזהות נעצר: פרופיל המשתמש לא אומת. בדוק טעינת פרופיל וגישה לתיקיות."), UiGlyph.Info);
            return;
        }
        if (full && beforeRepair is { } check &&
            (check.OfficeAppsRunning && (!everyone || !onlySchedule) ||
             check.ClockAcceptable == false && !everyone))
        {
            ShowStatus(UpdateUiText.T(
                "Full reset paused: close Office apps or review Windows time; for All users choose next-sign-in-only tasks.",
                "Полный сброс остановлен: закройте Office или проверьте время. Для All users выберите запуск только при следующем входе.",
                "איפוס מלא נעצר. סגור Office או בדוק את השעון; לכל המשתמשים בחר הפעלה בכניסה הבאה."),
                UiGlyph.Info);
            return;
        }

        // Preflight the exact list before confirmation. These are existing
        // profile registry entries, not every possible future account.
        // Freeze the reviewed profile list so new profiles cannot silently
        // become targets between confirmation and scheduling.
        List<WindowsProfile>? reviewedProfiles = null;
        int onlineAtReview = 0;
        if (everyone)
        {
            try
            {
                reviewedProfiles = UserProfiles.Enumerate();
                var onlineSids = Native.FindExplorerSessions().Values
                    .SelectMany(x => x).ToHashSet(StringComparer.OrdinalIgnoreCase);
                onlineAtReview = reviewedProfiles.Count(x => onlineSids.Contains(x.Sid));
                if (reviewedProfiles.Count == 0)
                {
                    ShowStatus(UpdateUiText.T(
                        "No existing Windows profiles found. No tasks were created.",
                        "Существующие профили Windows не найдены. Задания не создавались.",
                        "לא נמצאו פרופילים קיימים. לא נוצרו משימות."),
                        UiGlyph.Info);
                    return;
                }
            }
            catch (Exception ex)
            {
                ShowStatus(UpdateUiText.T(
                    "Unable to enumerate existing user profiles: ",
                    "Не удалось получить список существующих профилей: ",
                    "לא ניתן לקבל רשימת פרופילים: ") + ex.GetType().Name, UiGlyph.Error);
                return;
            }
        }

        // Fresh read for every direct limited-user WAM action, not an
        // authorization decision from a stale Check snapshot. A bounded
        // history read never bypasses any of the normal confirmations.
        string historyWarning = "";
        if (!everyone && !elevated && desktopUser.SameAsProcess)
        {
            SetBusy(true);
            try
            {
                var historyStarted = DateTimeOffset.UtcNow;
                var history = await ReadOnlyDiagnosticScan.StartHistory(desktopUser).WaitAsync(TimeSpan.FromSeconds(3));
                var kind = reinstall ? GuidedRepairKind.Deep : full ? GuidedRepairKind.Reset : GuidedRepairKind.Reregister;
                var historyNow = DateTimeOffset.UtcNow;
                var historyTarget = AppSignInAttribution.Target(signInScenario);
                // History might have changed since Check. Apply the same
                // rule to the fresh read, including unfinished operations.
                if (guided && lastSmartDecision is { } currentDecision &&
                    RecentRepairAdvice.ReviewGuidedWamHistory(currentDecision, history?.Wam,
                        historyTarget, historyStarted, historyNow) is { Action: SmartRepairAction.ReviewRepairHistory } review)
                {
                    lastRecentHistory = history;
                    if (lastRawDiagnostic is not null) DisplayDiagnosis(lastRawDiagnostic);
                    ShowStatus(review.Heading + " — " + review.NextAction, UiGlyph.Info);
                    return;
                }
                if (RecentRepairAdvice.HasRepeatedWamFailure(history?.Wam, kind, historyTarget, historyNow))
                    historyWarning = Environment.NewLine + Environment.NewLine + UpdateUiText.T(
                        "Two recent operations for this app were unsuccessful. Review history before repeating; the previous account is not verified.",
                        "Две недавние операции для этого приложения не помогли. Проверьте историю перед повтором; прежний аккаунт не подтверждён.",
                        "שתי פעולות אחרונות ליישום זה לא הצליחו. בדוק היסטוריה לפני חזרה; החשבון הקודם לא אומת.");
                if (RecentRepairAdvice.ForWam(history?.Wam, kind, historyNow, historyTarget) is { } hint)
                    historyWarning += Environment.NewLine + Environment.NewLine + hint.Format();
                else if (history?.Wam.State != "OK" || history.Wam.Skipped != 0)
                    historyWarning = Environment.NewLine + Environment.NewLine + UpdateUiText.T(
                        "Previous repair history is not fully verified.", "История предыдущих ремонтов подтверждена не полностью.", "היסטוריית התיקונים הקודמים לא אומתה במלואה.");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                historyWarning = Environment.NewLine + Environment.NewLine + UpdateUiText.T(
                    "Previous repair history unavailable.", "История предыдущих ремонтов недоступна.", "היסטוריית התיקונים הקודמים אינה זמינה.");
            }
            finally { if (!IsDisposed && !Disposing) SetBusy(false); }
            if (IsDisposed || Disposing) return;
        }

        // Even the non-destructive current-user action makes changes to AppX
        // registration and may interrupt Microsoft apps. Require a clear consent.
        if (!everyone && !full)
        {
            var prompt = UpdateUiText.T(
                "Re-register Microsoft.AAD.BrokerPlugin for " + desktopUser.Name +
                "? This does NOT delete Office tokens or sign-in caches, but Microsoft apps may briefly close. Continue?",
                "Перерегистрировать Microsoft.AAD.BrokerPlugin для " + desktopUser.Name +
                "? Токены и кеши входа Office НЕ удаляются, но приложения Microsoft могут закрыться. Продолжить?",
                "לבצע רישום מחדש של Microsoft.AAD.BrokerPlugin עבור " + desktopUser.Name +
                "? נתוני ההתחברות לא יימחקו, אך יישומי Microsoft עשויים להיסגר. להמשיך?");
            if (MessageBox.Show(this, prompt + historyWarning,
                    UpdateUiText.T("Confirm WAM re-registration", "Подтвердите регистрацию WAM", "אישור רישום WAM מחדש"),
                    MessageBoxButtons.YesNo, MessageBoxIcon.Information, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
        }

        if (everyone || full)
        {
            var target = everyone ? UiStrings.T("confirmAll") : UiStrings.T("confirmCurrent");
            var prompt = everyone && !full
                ? UpdateUiText.T(
                    "Run WAM re-registration for ALL existing user profiles on this PC? Online users may have Office apps interrupted; offline users will run at their next sign-in.",
                    "Запустить восстановление WAM у ВСЕХ пользователей с профилями на этом ПК? У активных пользователей могут закрыться приложения Office; у остальных — при следующем входе.",
                    "להריץ תיקון WAM לכל המשתמשים? ייתכן שיישומי Office ייסגרו.")
                : target;
            if (reinstall)
                prompt += Environment.NewLine + Environment.NewLine + UpdateUiText.T(
                    "Deep WAM Repair: clear Microsoft generic credentials and BrokerPlugin, IdentityCache and OneAuth caches, then register the system package. Close Office, both Outlook variants and Teams. This may sign you out of other Microsoft apps; no TPM or Entra device changes. Each worker acts only in its own Windows account.",
                    "Глубокое восстановление WAM: удалить Microsoft generic credentials и кеши BrokerPlugin, IdentityCache, OneAuth, затем зарегистрировать системный пакет. Закройте Office, оба Outlook и Teams. Возможен выход из других приложений Microsoft; без изменений TPM и регистрации Entra. Каждый worker работает только в своём аккаунте.",
                    "תיקון WAM מעמיק: מחיקת אישורי Microsoft כלליים ומטמוני BrokerPlugin, IdentityCache ו-OneAuth ואז רישום החבילה. סגור Office, Outlook ו-Teams. ייתכן צורך בכניסה מחדש; ללא שינוי TPM או רישום Entra. כל עובד פועל בחשבון שלו.");
            if (everyone)
            {
                prompt += Environment.NewLine + UpdateUiText.T(
                    $"Method: {selectedMode}; " + (onlySchedule ? "next sign-in only" : "run now where online, otherwise next sign-in"),
                    $"Способ: {(selectedMode == ScheduledWorkerMode.PowerShell ? "PowerShell" : "EXE")}; " +
                        (onlySchedule ? "только при следующем входе" : "сразу у активных, у остальных при входе"),
                    $"שיטה: {selectedMode}; " + (onlySchedule ? "רק בכניסה הבאה" : "כעת למשתמשים פעילים"));
                int count = reviewedProfiles!.Count;
                int immediate = onlySchedule ? 0 : onlineAtReview;
                int later = count - immediate;
                prompt += Environment.NewLine + UpdateUiText.T(
                    $"Existing profiles: {count}; start now: {immediate}; at next sign-in: {later}. No new-user profiles are enrolled.",
                    $"Существующих профилей: {count}; запуск сейчас: {immediate}; при следующем входе: {later}. Новые профили не добавляются.",
                    $"פרופילים קיימים: {count}; כעת: {immediate}; בכניסה הבאה: {later}. פרופילים חדשים לא נכללים.");
            }
            if (!everyone)
                prompt += Environment.NewLine + UpdateUiText.T(
                    "Selected desktop user: ", "Выбранный пользователь: ", "המשתמש שנבחר: ") + desktopUser.Name;
            var caption = !full && everyone
                ? UpdateUiText.T("Confirm repair for all users", "Подтвердите восстановление всех пользователей", "אישור תיקון לכל המשתמשים")
                : reinstall ? UpdateUiText.T("Confirm Deep WAM Repair", "Подтвердите глубокое восстановление WAM", "אשר תיקון WAM מעמיק")
                : UiStrings.T("confirmTitle");
            if (MessageBox.Show(this, prompt + historyWarning, caption, MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
        }

        // Modal consent can be left open for a long time. Recheck the
        // context, recommendation lifetime and running apps before creating
        // the record/dispatching a guided operation. This is not a new full
        // network scan; the prior preflight remains advisory evidence.
        if (guided && (!GuidedRepairReady(expectedGuidedAction, beforeRepair) ||
            RepairPreflightProbe.DetectOfficeApps().Item1))
        {
            ShowGuidedRepairPaused();
            return;
        }

        var attemptKind = reinstall ? GuidedRepairKind.Deep :
            full ? GuidedRepairKind.Reset : GuidedRepairKind.Reregister;
        // Only compare an actual direct operation, not an administrator's
        // registration of a task that may run later under a different token.
        string? directRunId = !everyone && !elevated ? Guid.NewGuid().ToString("N") : null;
        reportCodeBeforeDirectRepair = directRunId is not null
            ? DiagnosticCaseMetadata.SafeCode(signInScenario.ErrorCode) : "";
        lastComparison = directRunId is not null
            ? RepairComparison.Start(attemptKind, directRunId, lastComparisonSnapshot, DateTimeOffset.UtcNow) with
                { TargetApplication = AppSignInAttribution.Target(signInScenario) }
            : null;
        comparisonHistorySaved = true;
        lastPersistedComparison = null;
        lastComparisonSnapshot = null;
        PersistComparison();
        lastDirectRepair = null;
        signInScenario = everyone ? SignInScenarioEvidence.Empty : signInScenario.InvalidateTrialResults();
        // Capture WinForms checkbox state on UI thread before Task.Run.
        // Repair invalidates the previous device snapshot. Never show a
        // stale green TPM or BitLocker status after changing sign-in state.
        lastDeviceProtection = null;
        deviceSecurityCard.ClearResult();
        activityLink.Visible = false;
        lastRawDiagnostic = null;
        lastWebView2 = null;
        lastOutlookProcesses = null;
        lastClassicOutlook = null;
        lastRecentHistory = null;
        lastDiagnosticComplete = false;
        lastOfficeLicense = null;
        lastOfficeActivation = null;
        lastSmartDecision = null;
        awaitingAppSignInCheck = false;
        appSignInReportedWorking = appSignInReportedFailed = false;
        lastReportedApplication = SignInApplication.Unspecified;
        lastReportedTrial = SignInTrial.Unknown;
        smartPanel.Visible = activationDetail.Visible = verificationPanel.Visible = false;
        recommendedHelpKey = null;
        officeLicenseSummary.Visible = false;
        officeVolumeLink.Visible = false;
        diagnosticsCollapsed = false;
        technicalWasOpen = false;
        diagnosticToggle.Visible = false;
        diagnosticResult.ClearResult();
        repairDetailsAvailable = false;
        SetWamResultsVisible(false);
        statusBanner!.Visible = true;
        SetBusy(true);
        var operationStep = reinstall ? ActivityStep.TokenBrokerReinstall : full ? ActivityStep.OfficeReset :
            everyone ? ActivityStep.UserTaskScheduling : ActivityStep.WamRegistration;
        activityJournal.Add(operationStep, ActivityOutcome.Started);
        ShowStatus(UiStrings.T("running"), UiGlyph.Working);
        try
        {
            var result = await Task.Run(() =>
            {
                if (!elevated)
                {
                    var runId = directRunId ?? throw new InvalidOperationException("Missing direct repair run ID.");
                    try
                    {
                        int exitCode = reinstall ? Repair.ReinstallTokenBroker(quiet: true, runId: runId) :
                            full ? Repair.Run(quiet: true, runId: runId) : Repair.ReRegister(quiet: true, runId: runId);
                        return new RepairDispatchResult(
                            (exitCode == 0 ? "SUCCESS" : "FAILED") + " | Exit code: " + exitCode +
                            Environment.NewLine + "Local log: " + Path.Combine(RepairLog.LocalLogRoot, RepairLog.RunLogName(runId)),
                            exitCode != 0, false);
                    }
                    catch (Exception ex)
                    {
                        RepairLog.TryRecordRunFailure(runId, "Current user repair", ex);
                        throw;
                    }
                }
                return ScheduleAdminRepair(everyone, reinstall ? "reinstall" : full ? "full" : "reregister",
                    selectedMode, onlySchedule, desktopUser.Sid, reviewedProfiles);
            });
            detail.Text = result.Details;
            technicalWasOpen = false;
            repairDetailsAvailable = true;
            SetWamResultsVisible(false);
            UpdateTechnicalLink();
            var failed = result.Failed;
            if (lastComparison is not null && directRunId == lastComparison.RunId)
            {
                lastComparison = lastComparison.Finish(failed, DateTimeOffset.UtcNow);
                PersistComparison();
            }
            if (!everyone)
            {
                var outcome = elevated ? (failed ? RepairAttempt.CommandFailed : RepairAttempt.Queued) :
                    failed ? RepairAttempt.CommandFailed : RepairAttempt.AwaitingSignIn;
                signInScenario = signInScenario.WithOutcome(attemptKind, outcome);
                if (!elevated && !failed) lastDirectRepair = attemptKind;
            }
            activityJournal.Add(operationStep, failed ? ActivityOutcome.Failed :
                result.RequiresAttention ? ActivityOutcome.Partial :
                elevated ? ActivityOutcome.Scheduled : ActivityOutcome.Finished);
            // The local user has already finished repair synchronously.
            // A scheduled all-users / elevated worker has NOT necessarily
            // finished: never auto-claim a queued task as a successful repair.
            verifyCurrentUserAfterSuccess = ShouldRecheckAfterRepair(failed, everyone, elevated);
            awaitingAppSignInCheck = verifyCurrentUserAfterSuccess;
            ShowStatus(failed
                ? elevated
                    ? UpdateUiText.T(
                        "Repair scheduling was not fully confirmed. Open technical details below; check task status before retrying.",
                        "Не все задания восстановления подтверждены. Откройте технические подробности и проверьте состояние заданий перед повтором.",
                        "לא כל משימות התיקון אושרו. בדוק פרטים טכניים ומצב משימות לפני ניסיון נוסף.")
                    : UpdateUiText.T(
                        "Identity repair did not complete successfully. Open technical details and local repair logs.",
                        "Восстановление не завершилось успешно. Откройте технические подробности и локальные журналы.",
                        "תיקון הזהות לא הושלם בהצלחה. בדוק פרטים טכניים ויומנים מקומיים.")
                : elevated
                    ? result.RequiresAttention
                        ? UpdateUiText.T("Task registered, but start/history needs review. Open task status & user logs.",
                            "Задание зарегистрировано, но запуск или история требуют проверки. Откройте статусы и журналы.",
                            "המשימה נרשמה אך יש לבדוק הפעלה או היסטוריה.")
                        : UpdateUiText.T("Tasks submitted, not yet verified. Open task status & user logs.",
                            "Задания назначены, результат ещё не подтверждён. Откройте статусы и журналы.",
                            "משימות נרשמו אך התוצאה טרם אומתה. בדוק מצב ויומנים.")
                    : UiStrings.T("done"),
                failed ? UiGlyph.Error : elevated ? UiGlyph.Info : UiGlyph.Success);

        }
        catch (Exception ex)
        {
            if (lastComparison is not null && directRunId == lastComparison.RunId)
            {
                lastComparison = lastComparison.Finish(true, DateTimeOffset.UtcNow);
                PersistComparison();
            }
            if (!everyone) signInScenario = signInScenario.WithOutcome(attemptKind, RepairAttempt.CommandFailed);
            activityJournal.Add(operationStep, ActivityOutcome.Failed);
            // Only the exception type goes in the banner; profile paths and
            // user identities, if any, remain in separately opened local detail.
            var type = ex.GetType().Name;
            ShowStatus(elevated
                ? UpdateUiText.T(
                    "Repair scheduling failed (" + type + "). Open technical details below and check task status before retrying.",
                    "Ошибка подготовки заданий (" + type + "). Откройте технические подробности и проверьте задания перед повтором.",
                    "תזמון התיקון נכשל (" + type + "). בדוק פרטים טכניים ומצב המשימה.")
                : UpdateUiText.T(
                    "WAM repair failed (" + type + "). Open technical details and local repair logs.",
                    "Ошибка восстановления WAM (" + type + "). Откройте технические подробности и журналы.",
                    "תיקון WAM נכשל (" + type + "). בדוק פרטים טכניים ויומנים."),
                UiGlyph.Error);
            detail.Text = LocalRepairFailureDetail(ex);
            technicalWasOpen = false;
            repairDetailsAvailable = true;
            SetWamResultsVisible(false);
            UpdateTechnicalLink();
        }
        finally { SetBusy(false); }

        // No second Check button is needed after a successful direct repair.
        // Read-only post-check still cannot prove Word/Teams/OneDrive login.
        // Do not run it for queued per-user jobs.
        if (verifyCurrentUserAfterSuccess && !IsDisposed && !Disposing)
            await RunDiagnoseAsync();
    }

    // Local technical detail only: never include this in anonymous reports or
    // the stage-only activity journal. Keep potentially verbose output bounded.
    private static string LocalRepairFailureDetail(Exception ex)
    {
        const int limit = 4096;
        var message = ex.Message.Trim();
        if (message.Length > limit)
            message = message[..limit] + " [truncated]";
        return $"{ex.GetType().Name} (0x{ex.HResult:X8}): {message}";
    }

    private sealed record RepairDispatchResult(string Details, bool Failed, bool RequiresAttention);

    private static RepairDispatchResult ScheduleAdminRepair(bool everyone, string repairAction,
        ScheduledWorkerMode mode, bool onlySchedule, string confirmedDesktopSid,
        List<WindowsProfile>? reviewedProfiles = null)
    {
        // The administrator dispatch log and the actual per-user worker log
        // are distinct. Never put scheduler details in anonymous reports.
        using var log = new RepairLog(quiet: true);
        log.Info($"Administrator dispatch: action={repairAction}; engine={mode}; allUsers={everyone}; nextSignInOnly={onlySchedule}");
        var results = new List<string>();
        bool failed = false, attention = false;
        try
        {
        var profiles = reviewedProfiles ?? UserProfiles.Enumerate();
        var sessions = Native.FindExplorerSessions();
        var selected = profiles;
        if (!everyone)
        {
            if (!sessions.TryGetValue(Identity.SessionId(), out var owners) || owners.Count != 1 ||
                !owners.Contains(confirmedDesktopSid))
                throw new InvalidOperationException("The confirmed desktop owner changed or could not be determined uniquely. Reopen as the affected user.");
            selected = profiles.Where(p => owners.Contains(p.Sid)).ToList();
            if (selected.Count != 1) throw new InvalidOperationException("The desktop user profile could not be matched.");
        }
        if (selected.Count == 0) throw new InvalidOperationException("No suitable user profiles found.");
        if (mode == ScheduledWorkerMode.PowerShell)
            Scheduling.PrepareProtectedPowerShell();
        else
            Scheduling.PrepareProtectedExe();
        var onlineSids = sessions.Values.SelectMany(s => s).ToHashSet(StringComparer.OrdinalIgnoreCase);
        log.Info($"Reviewed existing profiles selected: {selected.Count}");
        // Preview.5 mistakenly enrolled accounts with NO existing profile.
        // Only actual entries in Windows ProfileList should be processed.
        // Remove our own legacy machine-wide first-logon trigger, if present.
        if (everyone)
        {
            try
            {
                if (FirstLogonDeployment.DisableLegacyIfPresent())
                    results.Add("Legacy new-user auto-run was disabled.");
            }
            catch (Exception ex)
            {
                failed = true;
                results.Add("FAILED to remove legacy new-user trigger: " + LocalRepairFailureDetail(ex));
            }
        }
        foreach (var profile in selected)
        {
            try
            {
                var queued = Scheduling.QueueForSid(profile, onlineSids.Contains(profile.Sid),
                    repairAction, mode, onlySchedule);
                results.Add(queued.Details);
                attention |= queued.RequiresAttention;
            }
            catch (Exception ex)
            {
                failed = true;
                results.Add("FAILED to queue " + profile.Account + ": " + LocalRepairFailureDetail(ex));
            }
        }
        }
        catch (Exception ex)
        {
            failed = true;
            results.Add("Administrator dispatch failed: " + LocalRepairFailureDetail(ex));
        }
        foreach (var item in results) log.Info(item);
        if (failed) log.Error("Some tasks were not confirmed. Review task status before retrying.");
        else if (attention) log.Warn("Registration confirmed; immediate start or history needs review.");
        else log.Info("Task registration confirmed; worker completion and Office sign-in are not verified.");
        results.Add("Administrator dispatch log: " + log.PathName);
        return new RepairDispatchResult(string.Join(Environment.NewLine, results), failed, attention);
    }

    private static string DiagnosticSectionLabel(string key) => key switch
    {
        "WAM_ENTRA" => UpdateUiText.T("WAM / Entra", "WAM / Entra", "WAM / Entra"),
        "OFFICE_LICENSE" => UpdateUiText.T("Office licensing", "Лицензия Office", "רישוי Office"),
        "TPM_BITLOCKER" => UpdateUiText.T("TPM / BitLocker", "TPM / BitLocker", "TPM / BitLocker"),
        "NETWORK_PREFLIGHT" => UpdateUiText.T("Network / preflight", "Сеть / предпроверка", "רשת / בדיקה מקדימה"),
        "TPM_WMI" => "TPM (WMI)",
        "BITLOCKER_WMI" => UpdateUiText.T("BitLocker protection (WMI)",
            "Защита BitLocker (WMI)", "הגנת BitLocker (WMI)"),
        "BITLOCKER_CONVERSION" => UpdateUiText.T("BitLocker encryption (WMI)",
            "Шифрование BitLocker (WMI)", "הצפנת BitLocker (WMI)"),
        "THIRD_PARTY_FDE" => UpdateUiText.T("Third-party disk encryption software",
            "Стороннее шифрование — программы", "תוכנות הצפנת דיסק חיצוניות"),
        "DEVICE_GUARD_WMI" => "Device Guard / HVCI (WMI)",
        "DOMAIN_RWDC" => UpdateUiText.T("Domain controller", "Контроллер домена", "בקר תחום"),
        "TPM_LOCKOUT" => UpdateUiText.T("TPM lockout", "Блокировка TPM", "נעילת TPM"),
        "DPAPI_ATTESTATION" => "DPAPI / AIK",
        "SECURE_BOOT" => "Secure Boot / UEFI",
        "VIRTUAL_MACHINE" => UpdateUiText.T("Virtual machine", "Виртуальная машина", "מכונה וירטואלית"),
        _ => UpdateUiText.T("Not verified", "Не проверено", "לא נבדק")
    };

    private static ActivityStep ActivityFromDiagnosticSection(string section) => section switch
    {
        "WAM_ENTRA" => ActivityStep.WamEntra,
        "OFFICE_LICENSE" => ActivityStep.OfficeLicensing,
        "TPM_BITLOCKER" => ActivityStep.TpmBitLocker,
        "NETWORK_PREFLIGHT" => ActivityStep.NetworkPreflight,
        "TPM_WMI" => ActivityStep.TpmWmi,
        "BITLOCKER_WMI" => ActivityStep.BitLockerWmi,
        "BITLOCKER_CONVERSION" => ActivityStep.BitLockerConversion,
        "THIRD_PARTY_FDE" => ActivityStep.ThirdPartyFde,
        "DEVICE_GUARD_WMI" => ActivityStep.DeviceGuardWmi,
        "DOMAIN_RWDC" => ActivityStep.DomainDc,
        "TPM_LOCKOUT" => ActivityStep.TpmLockout,
        "DPAPI_ATTESTATION" => ActivityStep.DpapiAttestation,
        "SECURE_BOOT" => ActivityStep.SecureBoot,
        "VIRTUAL_MACHINE" => ActivityStep.VirtualMachine,
        _ => ActivityStep.ReadOnlyCheck
    };

    private void ShowDiagnosticProgress()
    {
        var seconds = Math.Max(0, (int)(DateTimeOffset.UtcNow - diagnosticStartedUtc).TotalSeconds);
        var last = diagnosticLastCompleted.Length == 0 ? "" :
            " · " + DiagnosticSectionLabel(diagnosticLastCompleted);
        ShowStatus(UpdateUiText.T(
            $"Read-only sign-in check: {diagnosticCompletedCount}/4 finished, {seconds}s{last}. Apps stay open.",
            $"Проверка без изменений: {diagnosticCompletedCount}/4 завершено, {seconds} с{last}. Приложения не закрываются.",
            $"בדיקה לקריאה בלבד: {diagnosticCompletedCount}/4 הושלמו, {seconds} שניות{last}. האפליקציות נשארות פתוחות."),
            UiGlyph.Working);
    }

    private async Task RunDiagnoseAsync()
    {
        if (busy) return;
        lastComparisonSnapshot = null;
        lastRawDiagnostic = null;
        lastWebView2 = null;
        lastOutlookProcesses = null;
        lastClassicOutlook = null;
        lastRecentHistory = null;
        lastDiagnosticComplete = false;
        lastOfficeLicense = null;
        lastOfficeActivation = null;
        lastSmartDecision = null;
        lastPreflight = null;
        lastDeviceProtection = null;
        deviceSecurityCard.ClearResult();
        activityLink.Visible = false;
        recommendedHelpKey = null;
        officeLicenseSummary.Visible = false;
        officeVolumeLink.Visible = false;
        smartPanel.Visible = activationDetail.Visible = verificationPanel.Visible = false;
        diagnosticsCollapsed = false;
        technicalWasOpen = false;
        detail.Visible = false;
        diagnosticToggle.Visible = false;
        diagnosticResult.ClearResult();
        repairDetailsAvailable = false;
        SetWamResultsVisible(false);
        statusBanner!.Visible = true;
        // The TPM/BitLocker area must not remain blank while other checks run.
        var liveDevice = TpmBitLockerSnapshot.Unknown;
        lastDeviceProtection = liveDevice;
        deviceSecurityCard.ShowResult(liveDevice, inProgress: true);
        activityLink.Visible = true;
        SetActivityVisible(true);

        // Bound the entire UI operation. The native Windows provider may hang;
        // a later diagnostic skips any still-running provider rather than
        // launching another query or reusing stale evidence.
        using var request = new CancellationTokenSource();
        diagnosticCancellation = request;
        activityJournal.Add(ActivityStep.ReadOnlyCheck, ActivityOutcome.Started);
        activityJournal.Add(ActivityStep.WamEntra, ActivityOutcome.Started);
        activityJournal.Add(ActivityStep.OfficeLicensing, ActivityOutcome.Started);
        activityJournal.Add(ActivityStep.TpmBitLocker, ActivityOutcome.Started);
        activityJournal.Add(ActivityStep.NetworkPreflight, ActivityOutcome.Started);
        diagnosticStartedUtc = DateTimeOffset.UtcNow;
        diagnosticCompletedCount = 0;
        diagnosticLastCompleted = string.Empty;
        SetBusy(true);
        ShowDiagnosticProgress();
        diagnosticTimer.Start();
        try
        {
            var ownAccount = !elevated || desktopUser.SameAsProcess;
            var recordedSections = new HashSet<ActivityStep>();
            // Progress<T> posts callbacks asynchronously to WinForms. Do
            // not let a queued partial update overwrite final results after
            // the await has returned.
            bool acceptingProgress = true;
            var deviceProgress = new Progress<DeviceProbeProgress>(update =>
            {
                if (!acceptingProgress ||
                    !ReferenceEquals(diagnosticCancellation, request) ||
                    request.IsCancellationRequested || IsDisposed || Disposing)
                    return;
                var section = ActivityFromDiagnosticSection(update.Part);
                if (section == ActivityStep.ReadOnlyCheck) return;
                if (update.State == "STARTED")
                {
                    activityJournal.Add(section, ActivityOutcome.Started);
                    return;
                }
                if (update.Snapshot is not null)
                {
                    liveDevice = TpmBitLockerProbe.MergePart(
                        liveDevice, update.Part, update.Snapshot);
                    lastDeviceProtection = liveDevice;
                    deviceSecurityCard.ShowResult(liveDevice, inProgress: true);
                }
                if (!recordedSections.Add(section)) return;
                var result = update.State switch
                {
                    "FINISHED" => ActivityOutcome.Finished,
                    "TIME_LIMIT" => ActivityOutcome.TimeLimit,
                    _ => ActivityOutcome.NotVerified
                };
                activityJournal.Add(section, result);
            });
            var sectionProgress = new Progress<DiagnosticSectionProgress>(update =>
            {
                if (!acceptingProgress ||
                    !ReferenceEquals(diagnosticCancellation, request) ||
                    request.IsCancellationRequested || IsDisposed || Disposing)
                    return;
                // Parallel providers can post their callbacks out of order.
                if (update.Completed > diagnosticCompletedCount)
                {
                    diagnosticCompletedCount = update.Completed;
                    diagnosticLastCompleted = update.LastCompleted;
                }
                var section = ActivityFromDiagnosticSection(update.LastCompleted);
                if (section != ActivityStep.ReadOnlyCheck &&
                    recordedSections.Add(section))
                    activityJournal.Add(section, update.Verified
                        ? ActivityOutcome.Finished : ActivityOutcome.NotVerified);
                ShowDiagnosticProgress();
            });
            var data = await ReadOnlyDiagnosticScan.RunAsync(
                ownAccount, sectionProgress, request.Token, deviceProgress,
                webView2Target: scope.SelectedIndex == 0 && !elevated && desktopUser.SameAsProcess ? desktopUser : null,
                reviewClassicOutlook: signInScenario.HasClassicOutlookScenario);
            acceptingProgress = false;
            if (IsDisposed || Disposing || request.IsCancellationRequested) return;

            // A Progress<T> callback may still be queued when the awaited scan
            // completes. Reconcile all stages from the final typed result,
            // rather than leaving any Activity entry stuck on "Started".
            var unverified = new HashSet<string>(data.UnverifiedSections,
                StringComparer.Ordinal);
            foreach (var part in TpmBitLockerProbe.PartNames)
            {
                var step = ActivityFromDiagnosticSection(part);
                if (recordedSections.Add(step))
                    activityJournal.Add(step, unverified.Contains(part) ||
                        unverified.Contains("TPM_BITLOCKER")
                            ? ActivityOutcome.NotVerified : ActivityOutcome.Finished);
            }
            foreach (var part in new[] {
                "WAM_ENTRA", "OFFICE_LICENSE", "TPM_BITLOCKER",
                "NETWORK_PREFLIGHT"
            })
            {
                var step = ActivityFromDiagnosticSection(part);
                if (!recordedSections.Add(step)) continue;
                bool incomplete = unverified.Contains(part) ||
                    (part == "TPM_BITLOCKER" &&
                     TpmBitLockerProbe.PartNames.Any(unverified.Contains));
                activityJournal.Add(step, incomplete ?
                    ActivityOutcome.NotVerified : ActivityOutcome.Finished);
            }

            lastRawDiagnostic = data.WamReport;
            lastWebView2 = data.WebView2;
            lastOutlookProcesses = data.OutlookProcesses;
            lastClassicOutlook = data.ClassicOutlook;
            lastRecentHistory = data.RecentHistory;
            lastDiagnosticComplete = data.UnverifiedSections.Length == 0 && !data.ReachedDeadline;
            lastOfficeLicense = data.OfficeLicense;
            lastOfficeActivation = data.OfficeActivation;
            lastPreflight = data.Preflight;
            lastDeviceProtection = data.DeviceProtection;
            if (!elevated && scope.SelectedIndex == 0 && ownAccount)
            {
                var captured = RepairComparisonSnapshot.Capture(data, DateTimeOffset.UtcNow);
                lastComparisonSnapshot = captured.Complete ? captured : null;
                if (lastComparison is not null)
                {
                    var observed = lastComparison.Observe(captured, diagnosticStartedUtc);
                    if (!ReferenceEquals(observed, lastComparison))
                    {
                        lastComparison = observed;
                        PersistComparison();
                    }
                }
            }
            UpdateComparisonLink();
            detail.Visible = false;
            DisplayDiagnosis(data.WamReport);

            // Never claim success when any section timed out or could not be
            // verified. Show partial evidence rather than an endless spinner.
            if (data.UnverifiedSections.Length > 0)
            {
                // A partial scan must not offer a one-click repair based on
                // WAM alone when device/Office evidence was not obtained.
                applyRecommendation.Visible = false;
                string missing = string.Join(", ",
                    data.UnverifiedSections.Select(DiagnosticSectionLabel));
                // Not-verified sections are real diagnostic outcomes. UI-only
                // statuses do not contain identifiers or provider output.
                foreach (var section in data.UnverifiedSections)
                {
                    var step = ActivityFromDiagnosticSection(section);
                    if (step != ActivityStep.ReadOnlyCheck &&
                        recordedSections.Add(step))
                        activityJournal.Add(step, ActivityOutcome.NotVerified);
                }
                activityJournal.Add(ActivityStep.ReadOnlyCheck,
                    data.ReachedDeadline ? ActivityOutcome.TimeLimit : ActivityOutcome.Partial);
                detail.Text += Environment.NewLine + Environment.NewLine +
                    UpdateUiText.T("Unverified sections: ", "Непроверенные разделы: ",
                        "מקטעים שלא אומתו: ") + missing;
                ShowStatus(UpdateUiText.T(
                    "Partial read-only results. Not verified: " + missing +
                    ". Unknown does not mean healthy or defective.",
                    "Частичный результат. Не проверено: " + missing +
                    ". Неизвестный статус не означает исправность или поломку.",
                    "תוצאה חלקית. לא אומת: " + missing +
                    ". סטטוס לא ידוע אינו הוכחה לתקינות או לתקלה."), UiGlyph.Info);
            }
            else if (data.ReachedDeadline)
            {
                applyRecommendation.Visible = false;
                activityJournal.Add(ActivityStep.ReadOnlyCheck, ActivityOutcome.TimeLimit);
                ShowStatus(UpdateUiText.T(
                    "Read-only check reached its time limit. Repeat Check before guided repair.",
                    "Истекло время проверки. Повторите Check перед рекомендуемым ремонтом.",
                    "תם הזמן שהוקצב לבדיקה. חזור על Check לפני תיקון מונחה."), UiGlyph.Info);
            }
            else
            {
                activityJournal.Add(ActivityStep.ReadOnlyCheck, ActivityOutcome.Finished);
            }
            activityJournal.SetCheckPerformance(data.Performance);
            // Make WAM/Office findings immediately discoverable after completion.
            // TPM/BitLocker remains directly below and retains its own details.
            scrollViewport?.ScrollControlIntoView(diagnosticResult);
        }
        catch (OperationCanceledException) when (request.IsCancellationRequested)
        {
            if (IsDisposed || Disposing) return;
            // Keep completed read-only evidence and mark unfinished values unknown.
            deviceSecurityCard.ShowResult(liveDevice);
            activityJournal.Add(ActivityStep.ReadOnlyCheck, ActivityOutcome.Cancelled);
            ShowStatus(UpdateUiText.T(
                "Read-only check cancelled. No Office or Windows security state was changed.",
                "Проверка отменена. Office и параметры безопасности Windows не изменены.",
                "הבדיקה בוטלה. Office והגדרות האבטחה לא שונו."), UiGlyph.Info);
        }
        catch (Exception ex)
        {
            if (IsDisposed || Disposing) return;
            deviceSecurityCard.ShowResult(liveDevice);
            activityJournal.Add(ActivityStep.ReadOnlyCheck, ActivityOutcome.Failed);
            lastRawDiagnostic = null;
            lastWebView2 = null;
            lastOutlookProcesses = null;
            lastClassicOutlook = null;
            lastRecentHistory = null;
            lastDiagnosticComplete = false;
            lastOfficeLicense = null;
            lastOfficeActivation = null;
            lastSmartDecision = null;
            recommendedHelpKey = null;
            officeLicenseSummary.Visible = false;
            officeVolumeLink.Visible = false;
            smartPanel.Visible = activationDetail.Visible = verificationPanel.Visible = false;
            diagnosticToggle.Visible = false;
            diagnosticResult.ClearResult();
            statusBanner!.Visible = true;
            ShowStatus(UpdateUiText.T(
                "Check could not complete", "Проверка не завершена", "הבדיקה לא הושלמה"), UiGlyph.Error);
            detail.Text = ex.GetType().Name;
            detail.Visible = false;
            technicalToggle.Visible = true;
            UpdateTechnicalLink();
        }
        finally
        {
            if (ReferenceEquals(diagnosticCancellation, request))
                diagnosticCancellation = null;
            diagnosticTimer.Stop();
            activityJournal.SetCancellationAvailable(false);
            if (!IsDisposed && !Disposing)
            {
                SetActivityVisible(false);
                SetBusy(false);
            }
        }
    }

    private async Task CheckForUpdatesAsync()
    {
        if (busy || checkingForUpdates || IsDisposed || Disposing) return;
        checkingForUpdates = true;
        try
        {
            // Stable by default; preview remains opt-in inside Update Center.
            availableUpdate = await UpdaterIntegration.FindAsync(
                withPreview: UpdaterIntegration.InstalledIsPreview);
            if (IsDisposed || Disposing) return;
            // Checking for releases must not rebuild the interface or
            // overwrite live repair/check progress after an await.
            UpdateUpdateLabels();
        }
        catch
        {
            // A transient GitHub failure must not block sign-in repair.
            // Retain a previously confirmed update, if any.
        }
        finally { checkingForUpdates = false; }
    }

}
