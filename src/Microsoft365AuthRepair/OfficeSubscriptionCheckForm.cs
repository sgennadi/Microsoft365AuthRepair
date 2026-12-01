using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Advanced only. Opening this window never runs PowerShell. The user
// explicitly starts the installed Office tool, and only the classified
// local result is displayed, never its raw license/account output.
internal sealed class OfficeSubscriptionCheckForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Button check = UiTheme.CreateActionButton(
        T("Check with Microsoft tool", "Проверить средством Microsoft", "בדוק בכלי Microsoft"), primary: true);
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
        ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
    };
    private readonly bool allowed;
    private bool working;

    internal OfficeSubscriptionCheckForm(bool uiSelfTest = false)
    {
        allowed = !uiSelfTest && !Identity.IsElevated();
        Text = T("Subscription check (PowerShell)", "Проверка подписки (PowerShell)", "בדיקת מנוי (PowerShell)");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        MinimumSize = new Size(440, 330);
        ResponsiveLayout.FitInitialWindow(this, new Size(650, 420), new Size(850, 560),
            widthFraction: 0.72, heightFraction: 0.55);
        var root = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, Padding = new Padding(16), ColumnCount = 1, RowCount = 3
        };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var caption = UiTheme.Caption(T(
            "Optional: run the installed Microsoft 365 subscription diagnostic in read-only list mode. PowerShell and its execution policy are required. Nothing is changed or uploaded; only the classified result is displayed.",
            "Дополнительно: запустить установленное средство проверки подписки Microsoft 365 в режиме чтения. Нужен разрешённый PowerShell. Ничего не меняется и не отправляется; отображается только классифицированный результат.",
            "אופציונלי: הפעל את כלי אבחון המנוי המותקן במצב קריאה בלבד. נדרש PowerShell בהתאם למדיניות. אין שינויים או העלאה; מוצגת רק תוצאה מסווגת."));
        caption.MaximumSize = new Size(580, 0);
        root.Controls.Add(caption, 0, 0);
        root.Controls.Add(output, 0, 1);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([check, close]);
        root.Controls.Add(actions, 0, 2);
        root.SizeChanged += (_, _) => caption.MaximumSize =
            new Size(Math.Max(160, root.ClientSize.Width - root.Padding.Horizontal - 8), 0);
        Controls.Add(ResponsiveLayout.Center(this, root, 850));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(check, UiGlyph.Search, primary: true);
        UiIcons.TrackDpi(this);
        check.Enabled = allowed;
        output.Text = allowed
            ? T("Not run. Press Check to start.", "Не запускалось. Нажмите Проверить.", "טרם הופעל. לחץ בדוק.")
            : T("Open as the affected user without elevation.", "Откройте от имени нужного пользователя без повышения прав.", "פתח בחשבון המשתמש ללא הרשאות מנהל.");
        check.Click += async (_, _) => await RunAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (working) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
    }

    private async Task RunAsync()
    {
        if (!allowed || working) return;
        working = true;
        check.Enabled = close.Enabled = false;
        output.Text = T("Running the optional Microsoft check...", "Выполняется дополнительная проверка Microsoft...", "בדיקת Microsoft מתבצעת...");
        try
        {
            var result = await Task.Run(OfficeActivationProbe.CaptureSubscriptionWithMicrosoftTool);
            if (!IsDisposed && !Disposing)
                output.Text = result.Summary + Environment.NewLine + Environment.NewLine + result.Evidence;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            if (!IsDisposed && !Disposing)
                output.Text = T("Check not verified: ", "Проверка не подтверждена: ", "הבדיקה לא אומתה: ") + ex.GetType().Name;
        }
        finally
        {
            working = false;
            if (!IsDisposed && !Disposing) { check.Enabled = allowed; close.Enabled = true; }
        }
    }

    internal static bool SelfTest()
    {
        using var form = new OfficeSubscriptionCheckForm(uiSelfTest: true);
        form.CreateControl();
        return !form.check.Enabled && form.close.Enabled && form.output.ReadOnly &&
            !form.working && form.output.Parent is not null &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 2);
    }
}
