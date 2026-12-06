// CI-only synthetic window, not Outlook. Never shipped with the application.
using System;
using System.IO;
using System.Threading;
using System.Windows.Forms;
internal static class OutlookDesktopFixture {
    [STAThread]
    private static int Main(string[] args) {
        if (args.Length != 2 || (args[0] != "responsive" && args[0] != "headless" && args[0] != "hung")) return 2;
        string root = Path.GetDirectoryName(Application.ExecutablePath);
        string ready = Path.GetFullPath(args[1]);
        string allowed = Path.GetFullPath(Path.Combine(root, "..", "result"));
        if (!String.Equals(Path.GetDirectoryName(ready), allowed, StringComparison.OrdinalIgnoreCase)
            || !Path.GetFileName(ready).StartsWith("fixture-ready-", StringComparison.Ordinal)
            || File.Exists(ready)) return 3;
        if (args[0] == "headless") {
            File.WriteAllText(ready, "READY");
            Thread.Sleep(45000);
            return 0;
        }
        Application.EnableVisualStyles();
        using (Form form = new Form())
        using (System.Windows.Forms.Timer lifetime = new System.Windows.Forms.Timer()) {
            form.Text = "Synthetic Outlook process probe fixture - NOT Outlook";
            form.Width = 420; form.Height = 160; form.ShowInTaskbar = true;
            lifetime.Interval = 45000;
            lifetime.Tick += delegate { form.Close(); };
            form.Shown += delegate {
                form.BeginInvoke((Action)delegate {
                    File.WriteAllText(ready, "READY");
                    // Deliberately block only this synthetic UI thread.
                    // The parent owns the exact process and checks cleanup.
                    if (args[0] == "hung") Thread.Sleep(20000);
                    lifetime.Start();
                });
            };
            Application.Run(form);
        }
        return 0;
    }
}
