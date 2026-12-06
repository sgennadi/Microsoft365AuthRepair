using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// One presentation shell for app-specific tools. The caller owns all
// action handlers, evidence, confirmation, policy and operation guards.
internal static class AppToolsLayout
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static string Title(string app) => T(app + " Tools", "Инструменты " + app, "כלי " + app);
    internal static Button CheckButton() =>
        UiTheme.CreateActionButton(T("Check", "Проверить", "בדוק"), primary: true);
    internal static Button CopyButton() =>
        UiTheme.CreateActionButton(T("Copy details", "Копировать данные", "העתק פרטים"));
    internal static Button CloseButton() =>
        UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));

    internal static void Configure(Form form, string app, bool compact = false)
    {
        form.Text = "Microsoft 365 Auth Repair v" + Repair.Version + " - " + Title(app);
        form.Font = UiTheme.BodyFont();
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        form.StartPosition = FormStartPosition.CenterParent;
        form.MinimumSize = new Size(520, 420);
        // Short diagnostic dialogs need less initial empty evidence space.
        // Keep the common scrolling body, fixed footer and user resizing.
        if (compact)
        {
            form.Size = new Size(720, 460);
            ResponsiveLayout.FitInitialWindow(form, new Size(720, 460), new Size(800, 500),
                widthFraction: 0.50, heightFraction: 0.48);
        }
        else
        {
            form.Size = new Size(900, 650);
            ResponsiveLayout.FitInitialWindow(form, new Size(900, 650), new Size(1120, 820),
                widthFraction: 0.82, heightFraction: 0.78);
        }
    }

    internal static FlowLayoutPanel Actions(params Control[] controls)
    {
        var row = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true, Margin = Padding.Empty
        };
        row.Controls.AddRange(controls);
        return row;
    }

    // The actual preferred text/icon size is used rather than a hard-coded
    // pixel width. Constrain long translated actions to the available column;
    // full captions remain available to screen readers and through tooltips.
    internal static void FitButtons(FlowLayoutPanel row, int availableWidth, bool uniform = false)
    {
        var buttons = row.Controls.OfType<Button>().ToArray();
        if (buttons.Length == 0 || availableWidth <= 0) return;
        var sizes = buttons.Select(button => button.GetPreferredSize(Size.Empty)).ToArray();
        int common = sizes.Max(size => size.Width);
        for (int i = 0; i < buttons.Length; i++)
        {
            var button = buttons[i];
            int width = Math.Max(button.MinimumSize.Width,
                Math.Min(uniform ? common : sizes[i].Width,
                    availableWidth - button.Margin.Horizontal - row.Padding.Horizontal));
            var size = new Size(width, Math.Max(button.MinimumSize.Height, sizes[i].Height));
            if (button.AutoSize) button.AutoSize = false;
            if (button.Size != size) button.Size = size;
        }
    }

    internal static void Mount(Form form, string app, Label description, TextBox evidence,
        Label status, FlowLayoutPanel operations, Button check, Button copy, Button close,
        FlowLayoutPanel? links = null, Control? progress = null)
    {
        var root = new TableLayoutPanel
        {
            Name = "AppToolsWorkspace", Dock = DockStyle.Top, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 9, Margin = Padding.Empty
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < root.RowCount; i++)
            root.RowStyles.Add(new RowStyle(i == 4 ? SizeType.Percent : SizeType.AutoSize, i == 4 ? 100 : 0));
        var heading = UiTheme.Caption(Title(app), heading: true);
        heading.Margin = new Padding(0, 0, 0, 6);
        var evidenceTitle = UiTheme.Caption(T("Diagnostic details", "Результаты диагностики", "פרטי אבחון"));
        var actionsTitle = UiTheme.Caption(T("Application actions", "Действия приложения", "פעולות היישום"));
        foreach (var label in new[] { evidenceTitle, actionsTitle })
        {
            label.Font = new Font("Segoe UI Semibold", 10f, FontStyle.Bold);
            label.ForeColor = SystemInformation.HighContrast ? SystemColors.WindowText : UiTheme.Navy;
            label.Margin = new Padding(0, 5, 0, 3);
        }
        description.Font = UiTheme.BodyFont();
        status.Font = UiTheme.BodyFont();
        description.Margin = new Padding(0, 0, 0, 8);
        status.Margin = new Padding(0, 5, 0, 0);
        evidence.Dock = DockStyle.Fill;
        evidence.BackColor = SystemColors.Window;
        evidence.BorderStyle = BorderStyle.FixedSingle;
        evidence.WordWrap = true;
        evidence.ScrollBars = ScrollBars.Vertical;
        evidence.RightToLeft = RightToLeft.No;
        evidence.Margin = new Padding(0, 0, 0, 8);
        evidence.AccessibleName = T("Local diagnostic details", "Локальная диагностика", "פרטי אבחון מקומי");
        operations.Name = "AppSpecificActions";
        operations.Margin = new Padding(0, 3, 0, 3);
        var footer = Actions(check, copy, close);
        footer.Name = "CommonAppActions";
        footer.Margin = Padding.Empty;
        footer.Padding = new Padding(14, 5, 14, 5);
        footer.BackColor = SystemInformation.HighContrast ? SystemColors.Control : Color.White;
        footer.Paint += (_, e) =>
        {
            using var pen = new Pen(SystemInformation.HighContrast ? SystemColors.WindowText : UiTheme.Border);
            e.Graphics.DrawLine(pen, 0, 0, footer.ClientSize.Width, 0);
        };

        root.Controls.Add(heading, 0, 0);
        root.Controls.Add(description, 0, 1);
        if (progress is not null) root.Controls.Add(progress, 0, 2);
        root.Controls.Add(evidenceTitle, 0, 3);
        root.Controls.Add(evidence, 0, 4);
        if (operations.Controls.Count > 0)
        {
            root.Controls.Add(actionsTitle, 0, 5);
            root.Controls.Add(operations, 0, 6);
        }
        else
        {
            form.Disposed += (_, _) => { actionsTitle.Dispose(); operations.Dispose(); };
        }
        if (links is not null) root.Controls.Add(links, 0, 7);
        root.Controls.Add(status, 0, 8);

        // Only the body scrolls. Check, Copy details and Close stay in an
        // independent footer even when the repair-specific actions wrap.
        var viewport = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Margin = Padding.Empty };
        viewport.Controls.Add(root);
        var frame = new TableLayoutPanel
        {
            Name = "AppToolsFrame", Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 2,
            Margin = Padding.Empty, Padding = Padding.Empty
        };
        frame.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        frame.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        frame.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        frame.Controls.Add(viewport, 0, 0);
        frame.Controls.Add(footer, 0, 1);
        form.Controls.Add(ResponsiveLayout.Center(form, frame, 1100));
        var tips = new ToolTip { InitialDelay = 400, AutoPopDelay = 8000, ShowAlways = true };
        foreach (var button in operations.Controls.OfType<Button>().Concat(footer.Controls.OfType<Button>()))
        {
            // Preserve full captions for keyboard/screen-reader access even
            // when a narrow viewport requires visual ellipsis.
            if (string.IsNullOrWhiteSpace(button.AccessibleName))
                button.AccessibleName = button.Text;
            tips.SetToolTip(button, button.Text);
            string previousCaption = button.Text;
            button.TextChanged += (_, _) =>
            {
                if (string.IsNullOrWhiteSpace(button.AccessibleName) || button.AccessibleName == previousCaption)
                    button.AccessibleName = button.Text;
                previousCaption = button.Text;
                tips.SetToolTip(button, button.Text);
            };
        }
        form.Disposed += (_, _) => tips.Dispose();
        bool fitting = false;
        void Fit()
        {
            if (fitting || viewport.ClientSize.Width <= 0 || viewport.ClientSize.Height <= 0 ||
                form.IsDisposed || form.Disposing) return;
            fitting = true;
            try
            {
                int dpi = form.IsHandleCreated ? Math.Max(96, form.DeviceDpi) : 96;
                int Scale(int value) => (int)Math.Ceiling(value * dpi / 96d);
                // Reserve scrollbar space to avoid resize oscillation.
                int width = Math.Max(100, viewport.ClientSize.Width - Scale(24));
                int inner = Math.Max(80, width - root.Padding.Horizontal);
                foreach (var label in new[] { heading, description, evidenceTitle, actionsTitle, status })
                    if (label.MaximumSize.Width != inner)
                        label.MaximumSize = new Size(inner, 0);
                FitButtons(operations, inner);
                FitButtons(footer, frame.ClientSize.Width, uniform: true);
                int minimum = root.Padding.Vertical + Scale(150) + evidence.Margin.Vertical;
                foreach (Control control in root.Controls)
                {
                    if (ReferenceEquals(control, evidence)) continue;
                    // A hidden parent makes Control.Visible false during
                    // initial construction; recompute on Shown/Layout.
                    if (!control.Visible && (ReferenceEquals(control, progress) || form.Visible)) continue;
                    minimum += control.GetPreferredSize(new Size(inner, 0)).Height + control.Margin.Vertical;
                }
                int height = Math.Max(viewport.ClientSize.Height, minimum);
                if (root.Height != height) root.Height = height;
            }
            finally { fitting = false; }
        }
        viewport.SizeChanged += (_, _) => Fit();
        frame.SizeChanged += (_, _) => Fit();
        root.Layout += (_, _) => Fit();
        form.DpiChanged += (_, _) => Fit();
        form.Shown += (_, _) => Fit();
        Fit();

        UiIcons.SetWindowIcon(form);
        UiIcons.Assign(check, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
    }

    internal static bool SelfTest()
    {
        using var row = Actions(CheckButton(), CopyButton(), CloseButton());
        FitButtons(row, 800, uniform: true);
        var buttons = row.Controls.OfType<Button>().ToArray();
        if (buttons.Length != 3 || buttons.Any(button => button.AutoSize ||
            button.Width != buttons[0].Width || button.Height < button.MinimumSize.Height))
            return false;
        FitButtons(row, 180, uniform: true);
        return buttons.All(button => button.Width >= button.MinimumSize.Width &&
            button.Width + button.Margin.Horizontal <= 180);
    }

    internal static bool Verify(Form form, Button check, Button copy, Button close, TextBox evidence)
    {
        return check.Parent is FlowLayoutPanel { Name: "CommonAppActions", WrapContents: true } footer &&
            footer.Controls.Count == 3 && footer.Controls[0] == check &&
            footer.Controls[1] == copy && footer.Controls[2] == close &&
            footer.Parent is TableLayoutPanel { Name: "AppToolsFrame" } frame &&
            frame.GetRow(footer) == 1 &&
            evidence.Parent is TableLayoutPanel { Name: "AppToolsWorkspace" } root &&
            root.Parent is Panel { AutoScroll: true } viewport &&
            viewport.Parent == frame && frame.GetRow(viewport) == 0 &&
            root.GetRow(evidence) == 4 &&
            check is ModernButton { Role: ModernButton.Kind.Primary } &&
            copy is ModernButton { Role: ModernButton.Kind.Secondary } &&
            close is ModernButton { Role: ModernButton.Kind.Secondary } && evidence.ReadOnly;
    }
}
