using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Session-local typed evidence. No credentials, full error logs or uploads.
internal enum SignInTrial { Unknown, Works, Fails, NotAvailable, RedirectedToNew }
internal enum RepairAttempt { Unknown, NotTried, StillFails, CommandFailed, AwaitingSignIn, Queued }
internal enum GuidedRepairKind { Reregister, Reset, Deep }
// Explicitly selected OneDrive scenario; Outlook browser evidence is separate.
internal enum OneDriveSymptom { None, Loading, SignInFails, SyncFails }
internal enum TeamsSymptom { None, Loading, SignInFails }
internal enum OutlookSymptom { None, ClassicLoading, ClassicSignInLoop, NewLoading, NewSignInLoop }

internal sealed record SignInScenarioEvidence(
    SignInTrial Browser, SignInTrial ClassicOutlook, SignInTrial NewOutlook,
    string ErrorCode, RepairAttempt Reregister, RepairAttempt Reset, RepairAttempt Deep)
{
    internal OneDriveSymptom OneDrive { get; init; }
    internal SignInTrial OneDriveWeb { get; init; }
    internal TeamsSymptom Teams { get; init; }
    internal SignInTrial TeamsWeb { get; init; }
    internal OutlookSymptom Outlook { get; init; }
    internal bool HasClassicOutlookScenario => Outlook is OutlookSymptom.ClassicLoading or OutlookSymptom.ClassicSignInLoop;
    internal bool HasNewOutlookScenario => Outlook is OutlookSymptom.NewLoading or OutlookSymptom.NewSignInLoop;
    internal bool HasOutlookScenario => HasClassicOutlookScenario || HasNewOutlookScenario;
    internal bool HasTeamsScenario => Teams is TeamsSymptom.Loading or TeamsSymptom.SignInFails;
    internal bool HasOneDriveScenario => OneDrive is OneDriveSymptom.Loading or OneDriveSymptom.SignInFails or OneDriveSymptom.SyncFails;
    internal static SignInScenarioEvidence Empty => new(SignInTrial.Unknown,
        SignInTrial.Unknown, SignInTrial.Unknown, "", RepairAttempt.Unknown,
        RepairAttempt.Unknown, RepairAttempt.Unknown);

    internal static string NormalizeCode(string? input) =>
        input is { Length: <= 64 } ? SignInIssueAdvisor.ExtractCode(input) : "";

    internal bool HasPendingOrFailedCommand =>
        new[] { Reregister, Reset, Deep }.Any(x =>
            x is RepairAttempt.CommandFailed or RepairAttempt.AwaitingSignIn or RepairAttempt.Queued);

    internal RepairAttempt Outcome(GuidedRepairKind kind) => kind switch
    {
        GuidedRepairKind.Reregister => Reregister,
        GuidedRepairKind.Reset => Reset,
        GuidedRepairKind.Deep => Deep,
        _ => throw new ArgumentException("Invalid repair kind.")
    };
    internal SignInScenarioEvidence WithOutcome(GuidedRepairKind kind, RepairAttempt result) => kind switch
    {
        GuidedRepairKind.Reregister => this with { Reregister = result },
        GuidedRepairKind.Reset => this with { Reset = result },
        GuidedRepairKind.Deep => this with { Deep = result },
        _ => throw new ArgumentException("Invalid repair kind.")
    };
    internal SignInScenarioEvidence InvalidateTrialResults() => this with
    {
        Browser = SignInTrial.Unknown, ClassicOutlook = SignInTrial.Unknown,
        NewOutlook = SignInTrial.Unknown, ErrorCode = "",
        OneDrive = OneDriveSymptom.None, OneDriveWeb = SignInTrial.Unknown,
        Teams = TeamsSymptom.None, TeamsWeb = SignInTrial.Unknown, Outlook = OutlookSymptom.None
    };

    internal static bool SelfTest()
    {
        var e = Empty with { Browser = SignInTrial.Works, ErrorCode = "CAA20003", Outlook = OutlookSymptom.NewLoading };
        e = e.WithOutcome(GuidedRepairKind.Reset, RepairAttempt.AwaitingSignIn);
        var next = e.InvalidateTrialResults();
        return !next.HasOutlookScenario && next.Browser == SignInTrial.Unknown && next.ErrorCode.Length == 0 &&
            next.Reset == RepairAttempt.AwaitingSignIn && next.HasPendingOrFailedCommand &&
            !next.WithOutcome(GuidedRepairKind.Reset, RepairAttempt.StillFails).HasPendingOrFailedCommand &&
            next.WithOutcome(GuidedRepairKind.Deep, RepairAttempt.CommandFailed).HasPendingOrFailedCommand &&
            NormalizeCode("0xCAA20003") == "CAA20003" &&
            NormalizeCode("AADSTS70008") == "AADSTS70008" &&
            NormalizeCode("somebody@example.test") == "" &&
            NormalizeCode(new string('x', 100) + "AADSTS70008") == "";
    }
}

internal sealed class SignInSymptomsDialog : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly ComboBox browser = TrialChoice(), classic = ClassicTrialChoice(), modern = TrialChoice();
    private readonly ComboBox reregister = AttemptChoice(), reset = AttemptChoice(), deep = AttemptChoice();
    private readonly ComboBox oneDrive = Choice([
        T("Not selected / Office or Outlook", "Не выбрано / Office или Outlook", "לא נבחר / Office או Outlook"),
        T("OneDrive stays on Loading", "OneDrive зависает на Loading", "OneDrive נתקע בטעינה"),
        T("OneDrive sign-in fails", "Ошибка входа OneDrive", "כניסה ל-OneDrive נכשלת"),
        T("OneDrive sync fails", "Ошибка синхронизации OneDrive", "סנכרון OneDrive נכשל"),
        T("Teams stays on Loading", "Teams зависает на Loading", "Teams נתקע בטעינה"),
        T("Teams sign-in fails", "Ошибка входа Teams", "כניסה ל-Teams נכשלת"),
        T("Classic Outlook stays on Loading", "Classic Outlook зависает на Loading", "Classic Outlook נתקע בטעינה"),
        T("Classic Outlook repeated sign-in prompts", "Classic Outlook повторно запрашивает вход", "Classic Outlook מבקש כניסה שוב ושוב"),
        T("New Outlook stays on Loading", "New Outlook зависает на Loading", "New Outlook נתקע בטעינה"),
        T("New Outlook repeated sign-in prompts", "New Outlook повторно запрашивает вход", "New Outlook מבקש כניסה שוב ושוב")]);
    private readonly ComboBox oneDriveWeb = TrialChoice();
    private readonly TextBox code = new()
    {
        Dock = DockStyle.Fill, Multiline = true, Height = 62,
        ScrollBars = ScrollBars.Vertical,
        // One extra character is a sentinel: an oversized paste must fail
        // instead of being truncated to an apparently valid repair signal.
        MaxLength = SignInIssueAdvisor.MaxErrorTextLength + 1
    };
    private readonly Label explanation = UiTheme.Caption(string.Empty);
    private readonly Label error = UiTheme.Caption(string.Empty);
    private readonly Button apply = UiTheme.CreateActionButton(T("Update recommendation", "Обновить рекомендацию", "עדכן המלצה"), primary: true);
    private readonly Button cancel = UiTheme.CreateActionButton(T("Cancel", "Отмена", "ביטול"));
    internal SignInScenarioEvidence Evidence { get; private set; }

    private static ComboBox Choice(string[] options)
    {
        var combo = new ComboBox { Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList,
            IntegralHeight = false, DropDownHeight = 240, Margin = new Padding(0, 5, 0, 6) };
        combo.Items.AddRange(options);
        combo.SelectedIndex = 0;
        return combo;
    }
    private static ComboBox TrialChoice() => Choice([
        T("Not checked", "Не проверено", "לא נבדק"), T("Works", "Работает", "עובד"),
        T("Fails", "Не работает", "נכשל"), T("Not available", "Недоступно", "לא זמין")]);
    private static ComboBox ClassicTrialChoice()
    {
        var choice = TrialChoice();
        choice.Items.Add(T("Redirects to New Outlook", "Перенаправляет в New Outlook", "מעביר ל-New Outlook"));
        return choice;
    }

    private static ComboBox AttemptChoice() => Choice([
        T("Unknown", "Неизвестно", "לא ידוע"), T("Not tried", "Не выполнялось", "לא נוסה"),
        T("Completed; sign-in still fails", "Выполнено, вход всё ещё не работает", "הושלם אך הכניסה עדיין נכשלת"),
        T("Command failed", "Команда завершилась ошибкой", "הפקודה נכשלה"),
        T("Completed; sign-in not checked", "Выполнено, вход не проверен", "הושלם, כניסה לא נבדקה"),
        T("Task queued / not verified", "Задание назначено / не проверено", "משימה בתור / לא אומתה")]);

    internal SignInSymptomsDialog(SignInScenarioEvidence initial)
    {
        Evidence = initial;
        Text = T("Sign-in symptoms & attempts", "Симптомы и попытки входа", "תסמינים וניסיונות כניסה");
        AutoScaleMode = AutoScaleMode.Dpi;
        Font = UiTheme.BodyFont();
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(460, 360);
        ResponsiveLayout.FitInitialWindow(this, new Size(780, 610),
            new Size(1020, 760), widthFraction: 0.78, heightFraction: 0.78);
        explanation.Text = T(
            "Use the same affected account for all checks. Mark a repair completed but unsuccessful only after actual app sign-in was tested. Enter a code or paste an error message (up to 4096 characters). Do not paste passwords or tokens. Only the extracted code is kept in this session; no repair starts.",
            "Проверяйте одну проблемную учётную запись. Отмечайте неудачный результат завершённой операции только после проверки входа. Введите код или вставьте сообщение об ошибке (до 4096 символов). Не вставляйте пароли или токены. В сеансе сохраняется только извлечённый код; восстановление не запускается.",
            "בדוק אותו חשבון בכל היישומים. בחר כשל לאחר תיקון רק לאחר בדיקת כניסה בפועל. הזן קוד או הדבק הודעת שגיאה (עד 4096 תווים). אין להדביק סיסמאות או אסימונים. רק הקוד שחולץ נשמר בהפעלה זו; לא יופעל תיקון.");
        var viewport = new Panel { Dock = DockStyle.Fill, AutoScroll = true, Padding = new Padding(16) };
        var root = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 2, RowCount = 11 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 40));
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 60));
        for (int i = 0; i < 11; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(explanation, 0, 0);
        root.SetColumnSpan(explanation, 2);
        void Add(int row, string name, Control control)
        {
            var label = UiTheme.Caption(name);
            control.AccessibleName = name;
            root.Controls.Add(label, 0, row);
            root.Controls.Add(control, 1, row);
        }
        Add(1, T("Outlook on the web", "Outlook Online", "Outlook בדפדפן"), browser);
        Add(2, "Classic Outlook", classic);
        Add(3, "New Outlook", modern);
        Add(4, T("Application scenario", "Сценарий приложения", "תרחיש יישום"), oneDrive);
        Add(5, T("Selected app on the web", "Выбранное приложение в браузере", "היישום שנבחר בדפדפן"), oneDriveWeb);
        Add(6, T("Error code / message (optional)", "Код / сообщение ошибки (необязательно)", "קוד / הודעת שגיאה (לא חובה)"), code);
        Add(7, "Re-register WAM", reregister);
        Add(8, "Reset Office sign-in", reset);
        Add(9, "Deep WAM Repair", deep);
        root.Controls.Add(error, 0, 10);
        root.SetColumnSpan(error, 2);
        viewport.Controls.Add(root);
        var footer = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true,
            WrapContents = true, Padding = new Padding(16, 5, 16, 9) };
        footer.Controls.AddRange([apply, cancel]);
        Controls.Add(viewport);
        Controls.Add(footer);
        void Wrap()
        {
            int width = Math.Max(200, viewport.ClientSize.Width - viewport.Padding.Horizontal - 22);
            explanation.MaximumSize = error.MaximumSize = new Size(width, 0);
            foreach (Control child in root.Controls)
                if (child is Label label && child != explanation && child != error)
                    label.MaximumSize = new Size(Math.Max(100, width * 40 / 100 - 12), 0);
        }
        viewport.SizeChanged += (_, _) => Wrap();
        Wrap();
        static int TrialIndex(SignInTrial trial, ComboBox box) =>
            (int)trial >= 0 && (int)trial < box.Items.Count ? (int)trial : 0;
        browser.SelectedIndex = TrialIndex(initial.Browser, browser);
        classic.SelectedIndex = TrialIndex(initial.ClassicOutlook, classic);
        modern.SelectedIndex = TrialIndex(initial.NewOutlook, modern);
        // A single target selector prevents ambiguous simultaneous app scenarios.
        oneDrive.SelectedIndex = initial.HasOutlookScenario ? 5 + (int)initial.Outlook :
            initial.HasTeamsScenario ? 3 + (int)initial.Teams :
            initial.HasOneDriveScenario ? (int)initial.OneDrive : 0;
        oneDriveWeb.SelectedIndex = TrialIndex(initial.HasTeamsScenario ? initial.TeamsWeb :
            initial.HasOneDriveScenario ? initial.OneDriveWeb : SignInTrial.Unknown, oneDriveWeb);
        code.Text = SignInScenarioEvidence.NormalizeCode(initial.ErrorCode);
        // Outlook uses its existing same-account web/Classic/New trial fields.
        // Switching an explicit Outlook target invalidates those old trials;
        // never turn a reported loading/loop symptom into a verified failed trial.
        int previousTarget = oneDrive.SelectedIndex;
        oneDrive.SelectedIndexChanged += (_, _) =>
        {
            code.Clear();
            error.Text = "";
            oneDriveWeb.SelectedIndex = 0;
            if (previousTarget >= 6 || oneDrive.SelectedIndex >= 6)
                browser.SelectedIndex = classic.SelectedIndex = modern.SelectedIndex = 0;
            previousTarget = oneDrive.SelectedIndex;
            oneDriveWeb.Enabled = oneDrive.SelectedIndex is >= 1 and <= 5;
        };
        oneDriveWeb.Enabled = oneDrive.SelectedIndex is >= 1 and <= 5;
        reregister.SelectedIndex = (int)initial.Reregister;
        reset.SelectedIndex = (int)initial.Reset;
        deep.SelectedIndex = (int)initial.Deep;
        apply.Click += (_, _) =>
        {
            if (!TryCapture()) return;
            DialogResult = DialogResult.OK;
            Close();
        };
        cancel.DialogResult = DialogResult.Cancel;
        CancelButton = cancel;
        AcceptButton = apply;
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(apply, UiGlyph.Save, primary: true);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
    }

    private bool TryCapture()
    {
        var normalized = SignInIssueAdvisor.ExtractCode(code.Text);
        if (code.Text.Length > SignInIssueAdvisor.MaxErrorTextLength ||
            (code.Text.Trim().Length != 0 && normalized.Length == 0))
        {
            error.Text = T("No single error code recognized, or text exceeds 4096 characters. Enter one code or leave blank.",
                "Не найден однозначный код или текст длиннее 4096 символов. Введите один код или оставьте поле пустым.",
                "לא זוהה קוד שגיאה יחיד או שהטקסט ארוך מ-4096 תווים. הזן קוד אחד או השאר ריק.");
            return false;
        }
        Evidence = new((SignInTrial)browser.SelectedIndex, (SignInTrial)classic.SelectedIndex,
            (SignInTrial)modern.SelectedIndex, normalized, (RepairAttempt)reregister.SelectedIndex,
            (RepairAttempt)reset.SelectedIndex, (RepairAttempt)deep.SelectedIndex)
        {
            OneDrive = oneDrive.SelectedIndex is >= 1 and <= 3
                ? (OneDriveSymptom)oneDrive.SelectedIndex : OneDriveSymptom.None,
            OneDriveWeb = oneDrive.SelectedIndex is >= 1 and <= 3
                ? (SignInTrial)oneDriveWeb.SelectedIndex : SignInTrial.Unknown,
            Teams = oneDrive.SelectedIndex is 4 or 5
                ? (TeamsSymptom)(oneDrive.SelectedIndex - 3) : TeamsSymptom.None,
            TeamsWeb = oneDrive.SelectedIndex is 4 or 5
                ? (SignInTrial)oneDriveWeb.SelectedIndex : SignInTrial.Unknown,
            Outlook = oneDrive.SelectedIndex is >= 6 and <= 9
                ? (OutlookSymptom)(oneDrive.SelectedIndex - 5) : OutlookSymptom.None
        };
        code.Text = normalized; // discard the raw input once accepted
        error.Text = "";
        return true;
    }

    internal static bool SelfTest()
    {
        using var form = new SignInSymptomsDialog(SignInScenarioEvidence.Empty);
        form.CreateControl();
        form.code.Text = "somebody@example.test";
        if (form.TryCapture() || form.Evidence != SignInScenarioEvidence.Empty) return false;
        form.code.Text = "AADSTS70008 AADSTS53003";
        if (form.TryCapture() || form.Evidence != SignInScenarioEvidence.Empty) return false;
        form.code.Text = "AADSTS70008 " + new string('x', SignInIssueAdvisor.MaxErrorTextLength);
        if (form.TryCapture() || form.Evidence != SignInScenarioEvidence.Empty) return false;
        form.code.Text = "Code: -895352829\r\nAccount: somebody@example.test";
        form.browser.SelectedIndex = (int)SignInTrial.Works;
        form.classic.SelectedIndex = form.modern.SelectedIndex = (int)SignInTrial.Fails;
        form.reregister.SelectedIndex = form.reset.SelectedIndex = (int)RepairAttempt.StillFails;
        if (!form.TryCapture() || form.Evidence.ClassicOutlook != SignInTrial.Fails) return false;
        form.classic.SelectedIndex = (int)SignInTrial.RedirectedToNew;
        if (!form.TryCapture() || form.Evidence.ClassicOutlook != SignInTrial.RedirectedToNew ||
            form.Evidence.ErrorCode != "CAA20003") return false;
        form.oneDrive.SelectedIndex = (int)OneDriveSymptom.Loading;
        if (form.code.TextLength != 0 || !form.oneDriveWeb.Enabled) return false;
        form.oneDriveWeb.SelectedIndex = (int)SignInTrial.Works;
        form.code.Text = "0xCAA100D8";
        if (!form.TryCapture() || !form.Evidence.HasOneDriveScenario ||
            form.Evidence.OneDriveWeb != SignInTrial.Works || form.Evidence.ErrorCode != "CAA100D8") return false;
        form.oneDrive.SelectedIndex = 3 + (int)TeamsSymptom.Loading;
        if (form.code.TextLength != 0 || !form.oneDriveWeb.Enabled ||
            form.oneDriveWeb.SelectedIndex != 0) return false;
        form.oneDriveWeb.SelectedIndex = (int)SignInTrial.Fails;
        form.code.Text = "AADSTS53003";
        if (!form.TryCapture() || !form.Evidence.HasTeamsScenario ||
            form.Evidence.HasOneDriveScenario || form.Evidence.OneDriveWeb != SignInTrial.Unknown ||
            form.Evidence.TeamsWeb != SignInTrial.Fails || form.Evidence.ErrorCode != "AADSTS53003") return false;
        using (var reopened = new SignInSymptomsDialog(form.Evidence))
        {
            if (!reopened.TryCapture() || reopened.Evidence != form.Evidence) return false;
        }
        form.oneDrive.SelectedIndex = (int)OneDriveSymptom.None;
        if (form.code.TextLength != 0 || form.oneDriveWeb.Enabled) return false;
        form.code.Text = "CAA20003";
        bool legacy = form.TryCapture() && !form.Evidence.HasOneDriveScenario &&
            !form.Evidence.HasTeamsScenario && form.Evidence.TeamsWeb == SignInTrial.Unknown &&
            form.Evidence.OneDriveWeb == SignInTrial.Unknown && form.code.Text == "CAA20003" &&
            form.browser.Items.Count == 4 && form.modern.Items.Count == 4 && form.classic.Items.Count == 5 && form.Evidence.ErrorCode == "CAA20003" &&
            form.Evidence.Browser == SignInTrial.Works &&
            form.Evidence.ClassicOutlook == SignInTrial.RedirectedToNew &&
            form.Evidence.Reset == RepairAttempt.StillFails &&
            form.deep.SelectedIndex == (int)RepairAttempt.Unknown &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 2);
        if (!legacy) return false;
        foreach (var symptom in new[] { OutlookSymptom.ClassicLoading, OutlookSymptom.ClassicSignInLoop,
            OutlookSymptom.NewLoading, OutlookSymptom.NewSignInLoop })
        {
            form.oneDrive.SelectedIndex = 5 + (int)symptom;
            if (form.oneDriveWeb.Enabled || form.code.TextLength != 0 ||
                form.browser.SelectedIndex != 0 || form.classic.SelectedIndex != 0 ||
                form.modern.SelectedIndex != 0 || !form.TryCapture()) return false;
            if (form.Evidence.Outlook != symptom || !form.Evidence.HasOutlookScenario ||
                form.Evidence.HasTeamsScenario || form.Evidence.HasOneDriveScenario ||
                form.Evidence.ClassicOutlook != SignInTrial.Unknown ||
                form.Evidence.NewOutlook != SignInTrial.Unknown) return false;
            form.browser.SelectedIndex = (int)SignInTrial.Works;
            form.code.Text = "AADSTS70008";
            if (!form.TryCapture()) return false;
            using var reopen = new SignInSymptomsDialog(form.Evidence);
            if (reopen.oneDriveWeb.Enabled || !reopen.TryCapture() || reopen.Evidence != form.Evidence)
                return false;
        }
        form.oneDrive.SelectedIndex = 0;
        return form.TryCapture() && !form.Evidence.HasOutlookScenario &&
            form.Evidence.Browser == SignInTrial.Unknown && form.Evidence.ErrorCode == "";
    }
}
