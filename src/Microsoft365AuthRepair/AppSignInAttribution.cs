using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal enum SignInApplication
{
    Unspecified, Word, Excel, PowerPoint, OtherOffice, ClassicOutlook, NewOutlook, Teams, OneDrive, Multiple
}

// Fixed categories only. No account address, token, free-text application
// identifier, or change to the anonymous reporting contract.
internal static class AppSignInAttribution
{
    internal static bool IsSpecific(SignInApplication app) => app is
        SignInApplication.Word or SignInApplication.Excel or SignInApplication.PowerPoint or
        SignInApplication.OtherOffice or SignInApplication.ClassicOutlook or
        SignInApplication.NewOutlook or SignInApplication.Teams or SignInApplication.OneDrive;

    internal static string Label(SignInApplication app) => app switch
    {
        SignInApplication.ClassicOutlook => "Classic Outlook",
        SignInApplication.NewOutlook => "New Outlook",
        SignInApplication.OtherOffice => UpdateUiText.T("Other Office app", "Другое приложение Office", "יישום Office אחר"),
        SignInApplication.Multiple => UpdateUiText.T("Multiple applications", "Несколько приложений", "מספר יישומים"),
        SignInApplication.Unspecified => UpdateUiText.T("Select application", "Выберите приложение", "בחר יישום"),
        _ => app.ToString()
    };

    private static SignInApplication[] Affected(SignInScenarioEvidence evidence)
    {
        var apps = new List<SignInApplication>();
        if (evidence.HasClassicOutlookScenario || evidence.ClassicOutlook == SignInTrial.Fails)
            apps.Add(SignInApplication.ClassicOutlook);
        if (evidence.HasNewOutlookScenario || evidence.NewOutlook == SignInTrial.Fails)
            apps.Add(SignInApplication.NewOutlook);
        if (evidence.HasTeamsScenario) apps.Add(SignInApplication.Teams);
        if (evidence.HasOneDriveScenario) apps.Add(SignInApplication.OneDrive);
        return apps.ToArray();
    }

    internal static SignInApplication Target(SignInScenarioEvidence evidence)
    {
        var apps = Affected(evidence);
        return apps.Length == 0 ? SignInApplication.Unspecified :
            apps.Length == 1 ? apps[0] : SignInApplication.Multiple;
    }

    internal static bool CanReport(SignInScenarioEvidence evidence, SignInApplication app,
        SignInApplication pendingTarget)
    {
        if (!IsSpecific(app) || !Enum.IsDefined(pendingTarget)) return false;
        var affected = Affected(evidence);
        if (affected.Length != 0 && !affected.Contains(app)) return false;
        return pendingTarget is SignInApplication.Unspecified or SignInApplication.Multiple ||
            pendingTarget == app;
    }

    internal static bool CanResolveCase(SignInScenarioEvidence evidence, SignInApplication app,
        SignInApplication pendingTarget) =>
        CanReport(evidence, app, pendingTarget) &&
        Target(evidence) != SignInApplication.Multiple &&
        pendingTarget != SignInApplication.Multiple &&
        evidence.Browser != SignInTrial.Fails &&
        (!evidence.HasTeamsScenario || evidence.TeamsWeb != SignInTrial.Fails) &&
        (!evidence.HasOneDriveScenario || evidence.OneDriveWeb != SignInTrial.Fails) &&
        evidence.OneDrive != OneDriveSymptom.SyncFails;

    internal static SignInScenarioEvidence RecordFailure(SignInScenarioEvidence evidence, SignInApplication app) =>
        app switch
        {
            SignInApplication.ClassicOutlook => evidence with { ClassicOutlook = SignInTrial.Fails },
            SignInApplication.NewOutlook => evidence with { NewOutlook = SignInTrial.Fails },
            SignInApplication.Teams when !evidence.HasTeamsScenario => evidence with { Teams = TeamsSymptom.SignInFails },
            SignInApplication.OneDrive when !evidence.HasOneDriveScenario => evidence with { OneDrive = OneDriveSymptom.SignInFails },
            _ => evidence
        };

    internal static bool SelfTest()
    {
        var empty = SignInScenarioEvidence.Empty;
        var teams = empty with { Teams = TeamsSymptom.Loading };
        var multi = teams with { NewOutlook = SignInTrial.Fails };
        var sync = empty with { OneDrive = OneDriveSymptom.SyncFails };
        var outlook = empty with { ClassicOutlook = SignInTrial.Fails };
        var loading = empty with { Outlook = OutlookSymptom.NewLoading };
        var loop = empty with { Outlook = OutlookSymptom.ClassicSignInLoop };
        return Target(loading) == SignInApplication.NewOutlook &&
            Target(loop) == SignInApplication.ClassicOutlook &&
            Target(loading with { ClassicOutlook = SignInTrial.Fails }) == SignInApplication.Multiple &&
            !CanReport(loading, SignInApplication.ClassicOutlook, SignInApplication.Unspecified) &&
            CanResolveCase(loading, SignInApplication.NewOutlook, SignInApplication.Unspecified) &&
            RecordFailure(loading, SignInApplication.NewOutlook).Outlook == OutlookSymptom.NewLoading &&
            Target(empty) == SignInApplication.Unspecified &&
            Target(teams) == SignInApplication.Teams && Target(multi) == SignInApplication.Multiple &&
            CanResolveCase(teams, SignInApplication.Teams, SignInApplication.Unspecified) &&
            CanResolveCase(teams with { TeamsWeb = SignInTrial.Works }, SignInApplication.Teams, SignInApplication.Unspecified) &&
            !CanResolveCase(teams with { TeamsWeb = SignInTrial.Fails }, SignInApplication.Teams, SignInApplication.Unspecified) &&
            CanReport(teams with { TeamsWeb = SignInTrial.Fails }, SignInApplication.Teams, SignInApplication.Unspecified) &&
            !CanResolveCase(empty with { OneDrive = OneDriveSymptom.SignInFails, OneDriveWeb = SignInTrial.Fails },
                SignInApplication.OneDrive, SignInApplication.Unspecified) &&
            CanResolveCase(empty with { OneDrive = OneDriveSymptom.SignInFails, OneDriveWeb = SignInTrial.Works },
                SignInApplication.OneDrive, SignInApplication.Unspecified) &&
            CanResolveCase(loading with { TeamsWeb = SignInTrial.Fails }, SignInApplication.NewOutlook, SignInApplication.Unspecified) &&
            !CanReport(teams, SignInApplication.NewOutlook, SignInApplication.Unspecified) &&
            !CanReport(empty, SignInApplication.Teams, SignInApplication.OneDrive) &&
            CanReport(multi, SignInApplication.Teams, SignInApplication.Unspecified) &&
            !CanResolveCase(multi, SignInApplication.Teams, SignInApplication.Unspecified) &&
            !CanResolveCase(empty, SignInApplication.Teams, SignInApplication.Multiple) &&
            !CanResolveCase(sync, SignInApplication.OneDrive, SignInApplication.Unspecified) &&
            !CanResolveCase(outlook with { Browser = SignInTrial.Fails }, SignInApplication.ClassicOutlook, SignInApplication.Unspecified) &&
            !CanReport(empty, SignInApplication.Unspecified, SignInApplication.Unspecified) &&
            RecordFailure(empty, SignInApplication.Teams).HasTeamsScenario &&
            RecordFailure(sync, SignInApplication.OneDrive).OneDrive == OneDriveSymptom.SyncFails &&
            RecordFailure(multi, SignInApplication.Teams).NewOutlook == SignInTrial.Fails;
    }
}

internal sealed class AppSignInResultForm : Form
{
    private readonly ComboBox apps = new() { Dock = DockStyle.Top, DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly Button confirm = UiTheme.CreateActionButton(
        UpdateUiText.T("Record result", "Записать результат", "שמור תוצאה"), primary: true);
    private readonly Button cancel = UiTheme.CreateActionButton(
        UpdateUiText.T("Cancel", "Отмена", "ביטול"));
    private readonly SignInApplication[] choices = Enum.GetValues<SignInApplication>()
        .Where(app => app == SignInApplication.Unspecified || AppSignInAttribution.IsSpecific(app)).ToArray();
    internal SignInApplication Application { get; private set; }

    internal AppSignInResultForm(SignInTrial trial, SignInApplication suggested)
    {
        Text = UpdateUiText.T("Confirm application sign-in", "Подтвердить вход в приложение", "אישור כניסה ליישום");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(420, 300);
        ResponsiveLayout.FitInitialWindow(this, new Size(590, 340), new Size(720, 480),
            widthFraction: 0.45, heightFraction: 0.45);
        var instruction = UiTheme.Caption(trial == SignInTrial.Works
            ? UpdateUiText.T("Which desktop application did you actually sign in to with the affected account? This confirms only that app's sign-in, not other apps or file sync.",
                "В какое приложение вы действительно вошли с проблемным аккаунтом? Подтверждается только вход в это приложение, не остальные приложения и не синхронизация.",
                "לאיזה יישום נכנסת בפועל עם החשבון המושפע? האישור מתייחס רק לכניסה ליישום זה, לא ליישומים אחרים או לסנכרון.")
            : UpdateUiText.T("Which desktop application still fails to sign in with the affected account?",
                "В каком приложении всё ещё не работает вход с проблемным аккаунтом?",
                "באיזה יישום הכניסה עם החשבון המושפע עדיין נכשלת?"));
        apps.Items.AddRange(choices.Select(app => AppSignInAttribution.Label(app)).Cast<object>().ToArray());
        // Keep selection explicit; the known target is suggested but the user
        // must still confirm an actual result. No default for an unknown case.
        apps.SelectedIndex = Math.Max(0, Array.IndexOf(choices, suggested));
        apps.AccessibleName = UpdateUiText.T("Tested application", "Проверенное приложение", "היישום שנבדק");
        var viewport = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(14) };
        var root = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 1, RowCount = 2 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(instruction, 0, 0);
        root.Controls.Add(apps, 0, 1);
        viewport.Controls.Add(root);
        var footer = AppToolsLayout.Actions(confirm, cancel);
        footer.Dock = DockStyle.Bottom;
        footer.Padding = new Padding(14, 5, 14, 8);
        Controls.Add(viewport);
        Controls.Add(footer);
        viewport.SizeChanged += (_, _) => instruction.MaximumSize =
            new Size(Math.Max(160, viewport.ClientSize.Width - viewport.Padding.Horizontal - 18), 0);
        void Update() => confirm.Enabled = apps.SelectedIndex > 0 && apps.SelectedIndex < choices.Length;
        apps.SelectedIndexChanged += (_, _) => Update();
        confirm.Click += (_, _) =>
        {
            if (!confirm.Enabled) return;
            Application = choices[apps.SelectedIndex];
            if (!AppSignInAttribution.IsSpecific(Application)) return;
            DialogResult = DialogResult.OK;
            Close();
        };
        cancel.DialogResult = DialogResult.Cancel;
        AcceptButton = confirm;
        CancelButton = cancel;
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(confirm, UiGlyph.Success, primary: true);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        Update();
    }
}
