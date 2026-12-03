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

    internal static void Configure(Form form, string app)
    {
        form.Text = "Microsoft 365 Auth Repair v" + Repair.Version + " - " + Title(app);
        form.Font = UiTheme.BodyFont();
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        form.StartPosition = FormStartPosition.CenterParent;
        form.MinimumSize = new Size(520, 420);
        form.Size = new Size(900, 650);
        ResponsiveLayout.FitInitialWindow(form, new Size(900, 650), new Size(1120, 820),
            widthFraction: 0.82, heightFraction: 0.78);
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

    internal static void Mount(Form form, string app, Label description, TextBox evidence,
        Label status, FlowLayoutPanel operations, Button check, Button copy, Button close,
        FlowLayoutPanel? links = null, Control? progress = null)
    {
        var root = new TableLayoutPanel
        {
            Name = "AppToolsWorkspace", Dock = DockStyle.Top, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 8, Margin = Padding.Empty
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < root.RowCount; i++)
            root.RowStyles.Add(new RowStyle(i == 3 ? SizeType.Percent : SizeType.AutoSize, i == 3 ? 100 : 0));
        var heading = UiTheme.Caption(Title(app), heading: true);
        heading.Margin = new Padding(0, 0, 0, 6);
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
        footer.Margin = new Padding(0, 6, 0, 0);

        root.Controls.Add(heading, 0, 0);
        root.Controls.Add(description, 0, 1);
        if (progress is not null) root.Controls.Add(progress, 0, 2);
        root.Controls.Add(evidence, 0, 3);
        root.Controls.Add(operations, 0, 4);
        if (links is not null) root.Controls.Add(links, 0, 5);
        root.Controls.Add(footer, 0, 6);
        root.Controls.Add(status, 0, 7);

        // The percent-height evidence row uses spare vertical space. When the
        // translated action rows grow on a small/high-DPI screen, the outer
        // viewport scrolls instead of hiding the common footer or evidence.
        var viewport = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Margin = Padding.Empty };
        viewport.Controls.Add(root);
        form.Controls.Add(ResponsiveLayout.Center(form, viewport, 1100));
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
                heading.MaximumSize = description.MaximumSize = status.MaximumSize = new Size(inner, 0);
                int minimum = root.Padding.Vertical + Scale(150);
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
        root.Layout += (_, _) => Fit();
        form.DpiChanged += (_, _) => Fit();
        form.Shown += (_, _) => Fit();
        Fit();

        UiIcons.SetWindowIcon(form);
        UiIcons.Assign(check, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
    }

    internal static bool Verify(Form form, Button check, Button copy, Button close, TextBox evidence)
    {
        return check.Parent is FlowLayoutPanel { Name: "CommonAppActions", WrapContents: true } footer &&
            footer.Controls.Count == 3 && footer.Controls[0] == check &&
            footer.Controls[1] == copy && footer.Controls[2] == close &&
            footer.Parent is TableLayoutPanel { Name: "AppToolsWorkspace" } root &&
            root.Parent is Panel { AutoScroll: true } &&
            root.GetRow(evidence) == 3 && root.GetRow(footer) == 6 &&
            check is ModernButton { Role: ModernButton.Kind.Primary } &&
            copy is ModernButton { Role: ModernButton.Kind.Secondary } &&
            close is ModernButton { Role: ModernButton.Kind.Secondary } && evidence.ReadOnly;
    }
}
