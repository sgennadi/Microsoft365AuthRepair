using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Dedicated hosted Windows CI only: render actual WinForms controls, never
// the desktop or an existing user window. Fixture data only, no startup
// update check, receipt consumption, repair actions or account information.
internal static class UiVisualFixture
{
    internal static int Run(string language)
    {
        if (language is not ("en" or "ru" or "he") ||
            Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
            Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") != "sgennadi/Microsoft365AuthRepair" ||
            Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted") return 2;
        try
        {
            UiStrings.Language = language;
            CultureInfo.CurrentUICulture = CultureInfo.GetCultureInfo(language == "he" ? "he-IL" : language == "ru" ? "ru-RU" : "en-US");
            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            string root = Path.Combine(Path.GetTempPath(), "M365AuthRepair-UiVisual-" + language);
            if (Directory.Exists(root) || File.Exists(root)) return 3;
            Directory.CreateDirectory(root);
            var report = new List<string>();
            bool rtl = language == "he";
            bool Capture(Form form, string name)
            {
                form.PerformLayout();
                Application.DoEvents();
                form.Update();
                if (!form.Visible || !form.IsHandleCreated || form.ClientSize.Width < 1 ||
                    form.ClientSize.Height < 1 || form.Width > 8192 || form.Height > 8192 ||
                    form.RightToLeftLayout != rtl || (form.RightToLeft == RightToLeft.Yes) != rtl) return false;
                var work = Screen.FromControl(form).WorkingArea;
                using var bitmap = new Bitmap(form.Width, form.Height);
                form.DrawToBitmap(bitmap, new Rectangle(Point.Empty, bitmap.Size));
                using (var stream = new FileStream(Path.Combine(root, name + ".png"), FileMode.CreateNew))
                    bitmap.Save(stream, ImageFormat.Png);
                report.Add(name + ": DPI=" + form.DeviceDpi + "; width=" + form.Width +
                    "; height=" + form.Height + "; work=" + work.Width + "x" + work.Height +
                    "; RTL=" + rtl);
                return true;
            }
            using (var main = new MainForm(visualFixture: true) { ShowInTaskbar = false })
            {
                if (main.StartupUpdateActionsEnabled) return 4;
                main.Show();
                if (!Capture(main, "simple") || !main.VisualSimpleGeometryValid() ||
                    !main.SelectVisualFixtureMode(true) ||
                    !Capture(main, "advanced")) return 4;
                main.WindowState = FormWindowState.Maximized;
                if (!Capture(main, "advanced-maximized")) return 4;
                if (!main.ShowVisualFixtureAppTools(false) ||
                    !Capture(main, "advanced-apps-layout") || !main.VisualFixtureAppToolsGeometryValid(false) ||
                    !main.ShowVisualFixtureAppTools(true) ||
                    !Capture(main, "advanced-support-layout") || !main.VisualFixtureAppToolsGeometryValid(true))
                    return 4;
                main.Close();
            }
            using (var update = new UpdateCenter(visualFixture: true) { ShowInTaskbar = false })
            {
                update.Show();
                if (!Capture(update, "updates") || !update.ChangeListStartsUnselected) return 4;
                update.WindowState = FormWindowState.Maximized;
                if (!Capture(update, "updates-maximized") || !update.ChangeListStartsUnselected) return 4;
                update.Close();
            }
            // Synthetic UI only. Neither fixture can execute the active
            // probe: no test click, no actual target SID, no confirmation.
            foreach (bool allowed in new[] { true, false })
            {
                using var dpapi = new DpapiProbeForm("", allowed) { ShowInTaskbar = false };
                dpapi.Show();
                if (!Capture(dpapi, allowed ? "dpapi-ready" : "dpapi-blocked")) return 4;
                dpapi.Close();
            }
            File.WriteAllLines(Path.Combine(root, "geometry.txt"), report);
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Categorical only; no paths or user information.
            return 5;
        }
    }
}
