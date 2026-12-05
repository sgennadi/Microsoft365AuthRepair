using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed record TeamsLocalSnapshot(NativeAppxEvidence Package, string RuntimeState, string RuntimeVersion);

internal static class TeamsToolsService
{
    // Open a fixed OS settings page, not an arbitrary URI from local evidence.
    internal const string SettingsUri = "ms-settings:appsfeatures";

    internal static bool ContextAllowed(bool elevated, bool sameAccount) => !elevated && sameAccount;

    private static void RequireTarget(string expectedSid)
    {
        Identity.RequireInteractiveUser();
        var desktop = UserScopeSupport.Resolve();
        if (string.IsNullOrEmpty(expectedSid) ||
            !string.Equals(expectedSid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase) ||
            !ContextAllowed(Identity.IsElevated(), desktop.SameAsProcess &&
                string.Equals(desktop.Sid, expectedSid, StringComparison.OrdinalIgnoreCase)))
            throw new UnauthorizedAccessException("Run Teams tools as the affected desktop user without elevation.");
    }

    internal static TeamsLocalSnapshot Capture(string expectedSid)
    {
        RequireTarget(expectedSid);
        var package = NativeAppxProbe.Capture("teams", 12);
        var runtime = NewOutlookProbe.ReadRuntime();
        RequireTarget(expectedSid);
        return new(package, runtime.State, runtime.Version);
    }

    internal static bool ScenarioFresh(DateTimeOffset? checkedUtc, DateTimeOffset now) =>
        checkedUtc is { } stamp && stamp != default && stamp <= now &&
        now - stamp <= TimeSpan.FromMinutes(15);

    internal static bool CanOpenSettings(TeamsLocalSnapshot? snapshot, SignInScenarioEvidence scenario,
        bool contextAllowed, DateTimeOffset? checkedUtc, DateTimeOffset now) =>
        contextAllowed && ScenarioFresh(checkedUtc, now) && scenario.HasTeamsScenario && !scenario.HasOneDriveScenario &&
        scenario.TeamsWeb == SignInTrial.Works && !scenario.HasPendingOrFailedCommand &&
        (scenario.ErrorCode.Length == 0 ||
            SignInIssueAdvisor.Explain(scenario.ErrorCode).Scope is not
                (SignInIssueScope.Administrator or SignInIssueScope.UserAction)) &&
        snapshot is { Package: { State: "PRESENT", Status: "OK" or "ATTENTION", HResult: 0 },
            RuntimeState: "PRESENT" };

    internal static TeamsLocalSnapshot RecheckForSettings(string expectedSid, SignInScenarioEvidence scenario,
        DateTimeOffset? checkedUtc)
    {
        if (!ScenarioFresh(checkedUtc, DateTimeOffset.UtcNow))
            throw new InvalidOperationException("Teams scenario expired; run Check & Diagnose again.");
        var snapshot = Capture(expectedSid);
        if (!CanOpenSettings(snapshot, scenario, true, checkedUtc, DateTimeOffset.UtcNow))
            throw new InvalidOperationException("Teams repair settings prerequisites are not verified.");
        return snapshot;
    }

    internal static AppOperationEntry? OpenSettings(string expectedSid, SignInScenarioEvidence scenario,
        TeamsLocalSnapshot snapshot, DateTimeOffset? checkedUtc)
    {
        RequireTarget(expectedSid);
        if (!CanOpenSettings(snapshot, scenario, true, checkedUtc, DateTimeOffset.UtcNow))
            throw new InvalidOperationException("Teams repair settings prerequisites are not verified.");
        var history = AppOperationHistory.TryStart(expectedSid, AppOperationKind.TeamsSettings,
            AppOperationEvidence.FromTeams(snapshot));
        try
        {
            RequireTarget(expectedSid);
            if (!CanOpenSettings(snapshot, scenario, true, checkedUtc, DateTimeOffset.UtcNow))
                throw new InvalidOperationException("Teams scenario expired; run Check & Diagnose again.");
            using var launched = Process.Start(new ProcessStartInfo(SettingsUri) { UseShellExecute = true });
            // Windows owns the settings UI. Opening it is not a repair receipt.
            return AppOperationHistory.TryFinish(expectedSid, history, AppOperationOutcome.SettingsRequested);
        }
        catch
        {
            AppOperationHistory.TryFinish(expectedSid, history, AppOperationOutcome.NotVerified);
            throw;
        }
    }

    internal static bool SelfTest()
    {
        var app = new NativeAppxEvidence("PRESENT", "26001.1.2.3", "OK", 0);
        var good = new TeamsLocalSnapshot(app, "PRESENT", "142.0.3595.1");
        var scenario = SignInScenarioEvidence.Empty with
        { Teams = TeamsSymptom.SignInFails, TeamsWeb = SignInTrial.Works };
        var now = DateTimeOffset.UtcNow;
        bool CanOpen(TeamsLocalSnapshot? snapshot, SignInScenarioEvidence symptoms, bool own) =>
            CanOpenSettings(snapshot, symptoms, own, now.AddMinutes(-1), now);
        return ScenarioFresh(now.AddMinutes(-15), now) &&
            !ScenarioFresh(now.AddMinutes(-15).AddTicks(-1), now) &&
            !ScenarioFresh(null, now) && !ScenarioFresh(default(DateTimeOffset), now) &&
            !ScenarioFresh(now.AddTicks(1), now) &&
            !CanOpenSettings(good, scenario, true, now.AddMinutes(-16), now) &&
            !CanOpenSettings(good, scenario, true, null, now) &&
            ContextAllowed(false, true) && !ContextAllowed(true, true) &&
            !ContextAllowed(false, false) &&
            CanOpen(good, scenario, true) &&
            CanOpen(good with { Package = app with { Status = "ATTENTION" } }, scenario, true) &&
            !CanOpen(null, scenario, true) &&
            !CanOpen(good, scenario, false) &&
            !CanOpen(good with { Package = app with { State = "UNKNOWN" } }, scenario, true) &&
            !CanOpen(good with { Package = app with { State = "NOT_REGISTERED" } }, scenario, true) &&
            !CanOpen(good with { Package = app with { Status = "UNKNOWN" } }, scenario, true) &&
            !CanOpen(good with { RuntimeState = "NOT_DETECTED" }, scenario, true) &&
            !CanOpen(good with { RuntimeState = "UNKNOWN" }, scenario, true) &&
            !CanOpen(good, scenario with { TeamsWeb = SignInTrial.Fails }, true) &&
            !CanOpen(good, scenario with { TeamsWeb = SignInTrial.Unknown }, true) &&
            !CanOpen(good, scenario with { ErrorCode = "AADSTS53003" }, true) &&
            !CanOpen(good, scenario with { Reset = RepairAttempt.Queued }, true) &&
            !CanOpen(good, scenario with { OneDrive = OneDriveSymptom.Loading }, true) &&
            !CanOpen(good, SignInScenarioEvidence.Empty, true);
    }
}

internal sealed class TeamsToolsForm : Form
{
    private readonly DesktopUser target;
    private readonly SignInScenarioEvidence scenario;
    private readonly DateTimeOffset? scenarioCheckedUtc;
    private readonly bool allowed;
    private TeamsLocalSnapshot? snapshot;
    private AppOperationEntry? pendingHistoryObservation;
    private bool working;
    internal bool LocalChangeAttempted { get; private set; }
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = true,
        ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
    };
    private readonly Button check = AppToolsLayout.CheckButton();
    private readonly Button settings = UiTheme.CreateActionButton(T("Windows app settings", "Настройки приложений Windows", "הגדרות יישומים ב-Windows"));
    private readonly Button reportSignIn = AppOperationSignInUi.CreateButton();
    private readonly Button copy = AppToolsLayout.CopyButton();
    private readonly Button close = AppToolsLayout.CloseButton();

    internal TeamsToolsForm(DesktopUser target, bool elevated, SignInScenarioEvidence scenario,
        DateTimeOffset? scenarioCheckedUtc = null)
    {
        this.target = target;
        this.scenario = scenario;
        this.scenarioCheckedUtc = scenarioCheckedUtc;
        allowed = TeamsToolsService.ContextAllowed(elevated, target.SameAsProcess);
        AppToolsLayout.Configure(this, "Teams");
        description.Text = allowed
            ? T("Read-only Teams and WebView2 evidence. If the same account works on the web and local prerequisites are verified, you can open Windows app settings. Select Microsoft Teams > Advanced options > Repair if offered. Do not select Reset. Verify actual sign-in separately.",
                "Проверка Teams и WebView2 без изменений. Если тот же аккаунт работает в браузере и локальные условия подтверждены, можно открыть настройки Windows. Выберите Microsoft Teams > Advanced options > Repair, если доступно. Не выбирайте Reset. Вход проверьте отдельно.",
                "בדיקת Teams ו-WebView2 לקריאה בלבד. אם אותו חשבון עובד בדפדפן והתנאים אומתו, ניתן לפתוח הגדרות Windows. בחר Microsoft Teams > Advanced options > Repair אם קיים. אין לבחור Reset. בדוק כניסה בנפרד.")
            : T("Open this tool as the affected desktop user without administrator elevation.",
                "Откройте инструмент от имени проблемного пользователя без повышения прав.",
                "פתח את הכלי כמשתמש המושפע ללא הרשאת מנהל.");
        if (allowed && !scenario.HasTeamsScenario)
            description.Text = T(
                "Read-only Teams and WebView2 check. To review app Repair, run Check & Diagnose in Advanced, select Teams under Sign-in symptoms & attempts, and record whether the same account works in Teams on the web. Reopen Teams tools from the recommendation.",
                "Проверка Teams и WebView2 без изменений. Для перехода к Repair выполните Check & Diagnose в Advanced, выберите Teams в разделе симптомов и укажите, работает ли этот аккаунт в браузере. Откройте Teams Tools из рекомендации.",
                "בדיקת Teams ו-WebView2 לקריאה בלבד. לתיקון, בצע Check & Diagnose במתקדם, בחר Teams בתסמיני הכניסה וציין אם אותו חשבון עובד בדפדפן. פתח כלי Teams מתוך ההמלצה.");
        AppToolsLayout.Mount(this, "Teams", description, output, status,
            AppToolsLayout.Actions(settings, reportSignIn), check, copy, close);
        UiIcons.Assign(reportSignIn, UiGlyph.Success);
        UiIcons.Assign(settings, UiGlyph.Repair);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        check.Click += async (_, _) => await RefreshAsync(false);
        settings.Click += async (_, _) => await RefreshAsync(true);
        reportSignIn.Click += async (_, _) => await ReportSignInAsync();
        copy.Click += (_, _) =>
        {
            try
            {
                if (!working && allowed && output.TextLength > 0)
                    Clipboard.SetText(output.Text + Environment.NewLine + status.Text);
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין.");
            }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (working) e.Cancel = true; };
        Shown += async (_, _) => await RefreshAsync(false);
        // A dialog can stay open for hours; the original scan is never
        // renewed just by refreshing local package state.
        var freshnessTimer = new System.Windows.Forms.Timer { Interval = 5000 };
        freshnessTimer.Tick += (_, _) =>
        {
            if (!working && settings.Enabled && !ScenarioIsFresh())
            {
                settings.Enabled = false;
                status.Text = ExpiredText();
            }
        };
        Shown += (_, _) => { if (ScenarioIsFresh()) freshnessTimer.Start(); };
        Disposed += (_, _) => freshnessTimer.Dispose();
        Activated += (_, _) => UpdateButtons();
        UpdateButtons();
    }

    private bool ScenarioIsFresh() => TeamsToolsService.ScenarioFresh(scenarioCheckedUtc, DateTimeOffset.UtcNow);

    private static string ExpiredText() => T(
        "Teams scenario expired. Reopen Check & Diagnose to review repair again. Local checks and reporting an existing operation remain available.",
        "Срок диагностики Teams истёк. Повторите Check & Diagnose для ремонта. Проверка и запись результата прежней операции доступны.",
        "תוקף תרחיש Teams פג. בצע Check & Diagnose מחדש לתיקון. בדיקה ודיווח על פעולה קיימת עדיין זמינים.");

    private bool CanRequestSettings() => pendingHistoryObservation?.AppSignIn != SignInTrial.Works &&
        TeamsToolsService.CanOpenSettings(snapshot, scenario, allowed, scenarioCheckedUtc, DateTimeOffset.UtcNow);

    private void UpdateButtons()
    {
        check.Enabled = !working && allowed;
        reportSignIn.Enabled = !working && allowed && pendingHistoryObservation?.CanReportSignIn == true;
        close.Enabled = !working;
        copy.Enabled = !working && allowed && output.TextLength > 0;
        settings.Enabled = !working && CanRequestSettings();
    }

    private async Task ReportSignInAsync()
    {
        if (working || !reportSignIn.Enabled || pendingHistoryObservation is not { } record) return;
        working = true;
        UpdateButtons();
        try
        {
            var updated = await AppOperationSignInUi.ReportAsync(this, target.Sid, record);
            if (updated is not null)
            {
                pendingHistoryObservation = updated;
                status.Text = AppOperationSignInUi.SavedText(updated);
            }
        }
        finally { working = false; UpdateButtons(); }
    }

    private async Task RefreshAsync(bool openSettings)
    {
        if (working || !allowed) return;
        if (openSettings && !CanRequestSettings())
        {
            if (!ScenarioIsFresh()) status.Text = ExpiredText();
            UpdateButtons();
            return;
        }
        working = true;
        if (openSettings) pendingHistoryObservation = null;
        snapshot = null;
        output.Clear();
        UpdateButtons();
        status.Text = T("Checking local state...", "Проверка локального состояния...", "בודק מצב מקומי...");
        try
        {
            snapshot = await Task.Run(() => openSettings
                ? TeamsToolsService.RecheckForSettings(target.Sid, scenario, scenarioCheckedUtc)
                : TeamsToolsService.Capture(target.Sid));
            output.Text = string.Join(Environment.NewLine, new[]
            {
                "New Teams: " + snapshot.Package.State,
                "Version: " + snapshot.Package.Version,
                "Package status: " + snapshot.Package.Status,
                "WebView2: " + snapshot.RuntimeState,
                "WebView2 version: " + snapshot.RuntimeVersion,
                T("Web sign-in (user-reported): ", "Вход в браузере (со слов пользователя): ", "כניסה בדפדפן (דיווח משתמש): ") + scenario.TeamsWeb
            });
            if (openSettings)
            {
                LocalChangeAttempted = true;
                pendingHistoryObservation = await Task.Run(() =>
                    TeamsToolsService.OpenSettings(target.Sid, scenario, snapshot, scenarioCheckedUtc));
                // External Settings can change package state. Require a new
                // local check before enabling another settings request.
                snapshot = null;
                status.Text = T("Settings requested. No repair or sign-in has been verified.",
                    "Запрошены настройки. Ремонт и вход не подтверждены.",
                    "נשלחה בקשה לפתיחת הגדרות. לא אומתו תיקון או כניסה.");
                if (pendingHistoryObservation is null)
                    status.Text += Environment.NewLine + T("History not recorded.", "История не записана.", "ההיסטוריה לא נשמרה.");
            }
            else
            {
                status.Text = scenario.HasTeamsScenario && !ScenarioIsFresh()
                    ? ExpiredText()
                    : CanRequestSettings()
                    ? T("Local checks complete. Review Windows app Repair if needed.",
                        "Локальная проверка завершена. При необходимости рассмотрите Repair Windows.",
                        "הבדיקה המקומית הסתיימה. בדוק תיקון Windows לפי הצורך.")
                    : T("Review package, WebView2 and browser results before local repair. No changes made.",
                        "До ремонта проверьте пакет, WebView2 и вход в браузере. Изменений нет.",
                        "בדוק חבילה, WebView2 וכניסה בדפדפן לפני תיקון. לא בוצעו שינויים.");
                if (pendingHistoryObservation is { After: null } previous)
                {
                    var evidence = AppOperationEvidence.FromTeams(snapshot);
                    var observed = await Task.Run(() => AppOperationHistory.TryObserve(target.Sid, previous, evidence));
                    if (observed is not null) pendingHistoryObservation = observed;
                    status.Text += Environment.NewLine + (observed is null
                        ? T("History: post-check not saved.", "История: повторная проверка не сохранена.", "היסטוריה: בדיקה חוזרת לא נשמרה.")
                        : T("History: local post-check saved; sign-in not verified.", "История: повторная проверка сохранена; вход не подтверждён.", "היסטוריה: הבדיקה נשמרה; הכניסה לא אומתה."));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            snapshot = null;
            status.Text = openSettings && !ScenarioIsFresh() ? ExpiredText() :
                T("Checks or settings unavailable. No repair performed.",
                "Проверка или настройки недоступны. Ремонт не выполнен.",
                "בדיקה או הגדרות אינן זמינות. לא בוצע תיקון.");
        }
        finally { working = false; UpdateButtons(); }
    }

    internal static bool SelfTest()
    {
        using var form = new TeamsToolsForm(new DesktopUser("UI self-test", "", false),
            true, SignInScenarioEvidence.Empty);
        form.CreateControl();
        return AppToolsLayout.Verify(form, form.check, form.copy, form.close, form.output) &&
            !form.LocalChangeAttempted && !form.check.Enabled && !form.settings.Enabled && !form.reportSignIn.Enabled && !form.copy.Enabled && form.close.Enabled &&
            form.output.ReadOnly && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 5);
    }
}
