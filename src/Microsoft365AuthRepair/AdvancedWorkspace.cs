using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed partial class MainForm
{
    // Presentation only: keep the existing action controls, handlers, scopes
    // and consent checks. No extra execution path or duplicated buttons.
    private TableLayoutPanel? advancedActionsGrid;
    private TableLayoutPanel? advancedScopeCard;
    private TableLayoutPanel? advancedTaskOverview;
    private readonly Label advancedScopeTitle = SectionHeading();
    private readonly Label advancedCheckTitle = SectionHeading();
    private readonly Label advancedAppsTitle = SectionHeading();
    private readonly Label advancedResetTitle = SectionHeading();
    private readonly Label advancedSupportTitle = SectionHeading();
    private readonly Button dpapiTools = UiTheme.CreateActionButton(string.Empty);
    private readonly Label advancedAppsNote = UiTheme.Caption(string.Empty);
    private readonly Label advancedSupportNote = UiTheme.Caption(string.Empty);
    private TableLayoutPanel? advancedCheckCard, advancedAppsCard, advancedResetCard, advancedSupportCard;
    private bool advancedAllUsers;
    private bool advancedReflowing;
    private int advancedColumns;

    private static Label SectionHeading() => new()
    {
        AutoSize = true,
        Font = new Font("Segoe UI Semibold", 11f, FontStyle.Bold),
        ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : UiTheme.Navy,
        Margin = new Padding(0, 0, 0, 3),
        AccessibleRole = AccessibleRole.StaticText
    };

    private static TableLayoutPanel SectionCard(Label heading, Label note, FlowLayoutPanel controls,
        bool warning = false)
    {
        var card = new TableLayoutPanel
        {
            ColumnCount = 1, RowCount = 3, AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill, Margin = new Padding(0, 0, 8, 8),
            Padding = new Padding(12, 10, 12, 8),
            BackColor = SystemInformation.HighContrast ? SystemColors.Window :
                warning ? Color.FromArgb(255, 250, 249) : Color.White
        };
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int row = 0; row < 3; row++)
            card.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        note.Margin = new Padding(0, 2, 0, 5);
        heading.Anchor = note.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        card.Controls.Add(heading, 0, 0);
        card.Controls.Add(note, 0, 1);
        card.Controls.Add(controls, 0, 2);
        card.Paint += (_, e) =>
        {
            if (card.ClientSize.Width < 2 || card.ClientSize.Height < 2) return;
            ControlPaint.DrawBorder(e.Graphics, card.ClientRectangle,
                SystemInformation.HighContrast ? SystemColors.WindowText :
                warning ? Color.FromArgb(232, 205, 205) : UiTheme.Border,
                ButtonBorderStyle.Solid);
        };
        return card;
    }

    private static FlowLayoutPanel SectionActions(params Control[] controls)
    {
        var row = new FlowLayoutPanel
        {
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill, WrapContents = true,
            Margin = Padding.Empty, Padding = Padding.Empty
        };
        row.Controls.AddRange(controls);
        return row;
    }

    private Control BuildAdvancedScope()
    {
        var row = SectionActions(scopeLabel, scope);
        advancedScopeCard = SectionCard(advancedScopeTitle, privilege, row);
        // Put the selector first and keep the explanatory text below it.
        advancedScopeCard.SetRow(privilege, 2);
        advancedScopeCard.SetRow(row, 1);
        advancedScopeCard.Margin = new Padding(0, 0, 0, 10);
        return advancedScopeCard;
    }

    private Control BuildAdvancedActions()
    {
        var grid = new TableLayoutPanel
        {
            AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4,
            Margin = new Padding(0, 0, 0, 2), Padding = Padding.Empty
        };
        advancedActionsGrid = grid;
        advancedCheckCard = SectionCard(advancedCheckTitle, repairExplanation,
            SectionActions(diagnose, repair, signInErrors));
        advancedAppsCard = SectionCard(advancedAppsTitle, advancedAppsNote,
            SectionActions(outlookTools, oneDriveTools, teamsTools));
        advancedResetCard = SectionCard(advancedResetTitle, resetExplanation,
            SectionActions(reset, reinstallTokenBroker), warning: true);
        advancedSupportCard = SectionCard(advancedSupportTitle, advancedSupportNote,
            SectionActions(diagnostics, updates, dpapiTools));
        if (!visualFixture) dpapiTools.Click += (_, _) =>
        {
            if (!CanOpenDpapiTools()) return;
            using var viewer = new DpapiProbeForm(desktopUser.Sid, true);
            viewer.ShowDialog(this);
        };
        UiIcons.Assign(dpapiTools, UiGlyph.Search);

        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int row = 0; row < 4; row++)
            grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        grid.Controls.Add(advancedCheckCard, 0, 0);
        grid.Controls.Add(advancedAppsCard, 0, 1);
        grid.Controls.Add(advancedResetCard, 0, 2);
        grid.Controls.Add(advancedSupportCard, 0, 3);
        advancedColumns = 1;
        grid.SizeChanged += (_, _) => ReflowAdvancedActions();
        return grid;
    }

    private static int AdvancedColumnCount(int availablePixels, int dpi)
    {
        // The longer RU labels and existing 42-logical-pixel buttons need
        // generous space. At narrow work areas keep one scrollable column.
        return (long)availablePixels * 96 >= 1000L * Math.Max(96, dpi) ? 2 : 1;
    }

    private void ReflowAdvancedActions()
    {
        if (advancedReflowing || mainLayout is null || advancedActionsGrid is not { } grid ||
            advancedCheckCard is not { } check || advancedAppsCard is not { } apps ||
            advancedResetCard is not { } resetCard || advancedSupportCard is not { } support)
            return;
        int width = mainLayout.ClientSize.Width - mainLayout.Padding.Horizontal;
        if (width <= 0) return;
        advancedReflowing = true;
        try
        {
            int columns = AdvancedColumnCount(width, DeviceDpi);
            if (columns != advancedColumns)
            {
                grid.SuspendLayout();
                try
                {
                    // Remove/reinsert only the four layout containers. Their
                    // children, click handlers and current state are retained.
                    grid.Controls.Clear();
                    grid.ColumnStyles.Clear();
                    grid.RowStyles.Clear();
                    grid.ColumnCount = columns;
                    grid.RowCount = columns == 2 ? 2 : 4;
                    for (int i = 0; i < columns; i++)
                        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100f / columns));
                    for (int i = 0; i < grid.RowCount; i++)
                        grid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
                    grid.Controls.Add(check, 0, 0);
                    if (columns == 2)
                    {
                        grid.Controls.Add(apps, 1, 0);
                        grid.Controls.Add(resetCard, 0, 1);
                        grid.Controls.Add(support, 1, 1);
                    }
                    else
                    {
                        grid.Controls.Add(apps, 0, 1);
                        grid.Controls.Add(resetCard, 0, 2);
                        grid.Controls.Add(support, 0, 3);
                    }
                    advancedColumns = columns;
                }
                finally { grid.ResumeLayout(true); }
            }
            // In all-users mode the two current-user cards collapse.
            // Put Support alongside Check at wide sizes, without empty holes.
            if (advancedAllUsers && columns == 2)
            {
                grid.SetCellPosition(apps, new TableLayoutPanelCellPosition(1, 1));
                grid.SetCellPosition(support, new TableLayoutPanelCellPosition(1, 0));
            }
            else if (columns == 2)
            {
                grid.SetCellPosition(support, new TableLayoutPanelCellPosition(1, 1));
                grid.SetCellPosition(apps, new TableLayoutPanelCellPosition(1, 0));
            }
            apps.Visible = resetCard.Visible = !advancedAllUsers;

            int cellWidth = Math.Max(140, width / columns);
            foreach (var card in new[] { check, apps, resetCard, support })
            {
                int margin = card.Margin.Horizontal + card.Padding.Horizontal +
                    (int)Math.Ceiling(8d * Math.Max(96, DeviceDpi) / 96d);
                int textWidth = Math.Max(100, cellWidth - margin);
                foreach (Control control in card.Controls)
                    if (control is Label label && label.MaximumSize.Width != textWidth)
                        label.MaximumSize = new Size(textWidth, 0);
            }
            // All three application entry points use identical widths,
            // even when translated captions have different lengths.
            if (outlookTools.Parent is FlowLayoutPanel appButtons)
            {
                int available = Math.Max(100, cellWidth - apps.Margin.Horizontal -
                    apps.Padding.Horizontal - (int)Math.Ceiling(8d * Math.Max(96, DeviceDpi) / 96d));
                AppToolsLayout.FitButtons(appButtons, available, uniform: true);
            }
            if (advancedScopeCard is { } scopeCard)
            {
                int textWidth = Math.Max(100, width - scopeCard.Padding.Horizontal - 16);
                privilege.MaximumSize = new Size(textWidth, 0);
                account.MaximumSize = new Size(Math.Max(100, width - 12), 0);
                scope.Width = Math.Min(textWidth, (int)Math.Ceiling(420d * Math.Max(96, DeviceDpi) / 96d));
            }
        }
        finally { advancedReflowing = false; }
    }

    private void UpdateAdvancedScopeSections(bool everyone)
    {
        advancedAllUsers = everyone;
        if (advancedTaskOverview is { } tasks)
            tasks.Visible = everyone || (elevated && desktopUser.Verified);
        ReflowAdvancedActions();
    }

    private bool CanOpenDpapiTools() => !busy && !elevated && scope.SelectedIndex == 0 &&
        desktopUser.Verified && desktopUser.SameAsProcess;

    private void RefreshAdvancedSectionText()
    {
        dpapiTools.Text = DpapiProbeForm.ActionTitle;
        dpapiTools.AccessibleName = dpapiTools.Text;
        dpapiTools.Enabled = CanOpenDpapiTools();
        advancedScopeTitle.Text = UpdateUiText.T("Repair target", "Область восстановления", "יעד התיקון");
        advancedCheckTitle.Text = UpdateUiText.T("Check & targeted repair", "Диагностика и точечный ремонт", "אבחון ותיקון ממוקד");
        advancedAppsTitle.Text = UpdateUiText.T("Application tools", "Инструменты приложений", "כלי יישומים");
        advancedResetTitle.Text = UpdateUiText.T("Identity reset · last resort", "Сброс авторизации · крайняя мера", "איפוס זהות · מוצא אחרון");
        advancedSupportTitle.Text = UpdateUiText.T("Support & maintenance", "Поддержка и обслуживание", "תמיכה ותחזוקה");
        advancedAppsNote.Text = UpdateUiText.T("Review individual apps without a shared identity reset.",
            "Проверка отдельных приложений без общего сброса авторизации.", "בדיקת יישומים בנפרד ללא איפוס זהות משותף.");
        advancedSupportNote.Text = UpdateUiText.T("Reports, repair history, logs and application updates.",
            "Отчёты, история ремонта, журналы и обновления.", "דוחות, היסטוריית תיקונים, יומנים ועדכונים.");
        ReflowAdvancedActions();
    }

    // Presentation-only fixture. Never fake Identity.IsElevated(), user
    // SID, DesktopUser or execution eligibility. All live actions are
    // unwired in visualFixture mode; these extra controls remain disabled.
    internal bool ShowVisualFixtureAppTools(bool support)
    {
        if (!visualFixture || !advancedMode || StartupUpdateActionsEnabled ||
            scope.SelectedIndex != 0 || scrollViewport is null ||
            advancedAppsCard is null || advancedSupportCard is null) return false;
        outlookTools.Visible = oneDriveTools.Visible = teamsTools.Visible = dpapiTools.Visible = true;
        outlookTools.Enabled = oneDriveTools.Enabled = teamsTools.Enabled = dpapiTools.Enabled = false;
        advancedAppsNote.Text = UpdateUiText.T(
            "Layout fixture only: all application tools shown, actions disabled.",
            "Только проверка интерфейса: все инструменты показаны, действия отключены.",
            "בדיקת פריסה בלבד: כל כלי היישומים מוצגים, פעולות מושבתות.");
        advancedSupportNote.Text = UpdateUiText.T(
            "Layout fixture only: DPAPI entry shown, no test or repair can run.",
            "Только проверка интерфейса: DPAPI показан, тест и ремонт не выполняются.",
            "בדיקת פריסה בלבד: DPAPI מוצג; אין הפעלת בדיקה או תיקון.");
        ReflowAdvancedActions();
        advancedActionsGrid?.PerformLayout();
        mainLayout?.PerformLayout();
        scrollViewport.PerformLayout();
        scrollViewport.ScrollControlIntoView(support ? dpapiTools : advancedAppsCard);
        return true;
    }

    internal bool VisualFixtureAppToolsGeometryValid(bool support)
    {
        if (!visualFixture || scrollViewport is null) return false;
        var visible = support ? new[] { diagnostics, updates, dpapiTools }
            : new[] { outlookTools, oneDriveTools, teamsTools };
        Rectangle viewport = scrollViewport.RectangleToScreen(scrollViewport.ClientRectangle);
        return visible.All(button => button.Visible && button.Width > 0 &&
            button.Height > 0 && viewport.Contains(button.RectangleToScreen(button.ClientRectangle))) &&
            !outlookTools.Enabled && !oneDriveTools.Enabled && !teamsTools.Enabled && !dpapiTools.Enabled;
    }

    internal bool AdvancedWorkspaceSelfTest()
    {
        if (advancedActionsGrid is not { } grid ||
            advancedScopeCard is not { } targetCard ||
            advancedCheckCard is not { } check ||
            advancedAppsCard is not { } apps ||
            advancedResetCard is not { } resetCard ||
            advancedSupportCard is not { } support) return false;
        static bool Contains(Control group, Control child)
        {
            for (Control? parent = child.Parent; parent is not null; parent = parent.Parent)
                if (ReferenceEquals(parent, group)) return true;
            return false;
        }
        var now = DateTimeOffset.UtcNow;
        var scenario = SignInScenarioEvidence.Empty with
        { Teams = TeamsSymptom.SignInFails, TeamsWeb = SignInTrial.Works };
        var decision = new SmartRepairDecision(SmartRepairAction.ReviewTeams, "", "", "", false, false);
        return CanUseTeamsScenario(decision, scenario, true, false, now.AddMinutes(-1), now) &&
            !CanUseTeamsScenario(decision, scenario, true, false, now.AddMinutes(-16), now) &&
            !CanUseTeamsScenario(decision, scenario, false, false, now, now) &&
            !CanUseTeamsScenario(decision, scenario, true, true, now, now) &&
            !CanUseTeamsScenario(decision with { Action = SmartRepairAction.ReviewNetwork }, scenario, true, false, now, now) &&
            !CanUseTeamsScenario(decision, SignInScenarioEvidence.Empty, true, false, now, now) &&
            AdvancedColumnCount(999, 96) == 1 &&
            AdvancedColumnCount(1000, 96) == 2 &&
            AdvancedColumnCount(1920, 192) == 1 &&
            AdvancedColumnCount(2400, 192) == 2 &&
            grid.Controls.Count == 4 &&
            Contains(targetCard, scope) && Contains(targetCard, privilege) &&
            Contains(check, diagnose) && Contains(check, repair) && Contains(check, signInErrors) &&
            Contains(apps, outlookTools) && Contains(apps, oneDriveTools) && Contains(apps, teamsTools) &&
            outlookTools.Parent == oneDriveTools.Parent && outlookTools.Parent == teamsTools.Parent &&
            outlookTools.Text == AppToolsLayout.Title("Outlook") &&
            oneDriveTools.Text == AppToolsLayout.Title("OneDrive") &&
            teamsTools.Text == AppToolsLayout.Title("Teams") &&
            Contains(resetCard, reset) && Contains(resetCard, reinstallTokenBroker) &&
            Contains(support, diagnostics) && Contains(support, updates) && Contains(support, dpapiTools) &&
            reset is ModernButton { Role: ModernButton.Kind.Destructive } &&
            reinstallTokenBroker is ModernButton { Role: ModernButton.Kind.Destructive } &&
            !string.IsNullOrWhiteSpace(advancedResetTitle.Text) &&
            grid.AutoSize && !grid.AutoScroll &&
            UiTheme.VerifyButtons(grid, 10);
    }
}
