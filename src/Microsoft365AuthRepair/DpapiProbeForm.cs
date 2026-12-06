using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed class DpapiProbeForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static string ActionTitle => T("DPAPI test", "Тест DPAPI", "בדיקת DPAPI");
    private readonly string sid;
    private readonly bool allowed;
    private readonly Button test = AppToolsLayout.CheckButton();
    private readonly Button copy = AppToolsLayout.CopyButton();
    private readonly Button close = AppToolsLayout.CloseButton();
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new() { Multiline = true, ReadOnly = true };
    private bool running;
    private const string NotRun = "NOT_RUN";

    internal DpapiProbeForm(string targetSid, bool allowedContext)
    {
        sid = targetSid;
        allowed = allowedContext;
        AppToolsLayout.Configure(this, "DPAPI", compact: true);
        test.Text = ActionTitle;
        var description = UiTheme.Caption(T(
            "Optional active current-user test: protect and unprotect 32 random bytes. Windows may create or back up a DPAPI master key during normal operation. No existing key files, credentials or Office caches are read by this tool. No automatic repair.",
            "Дополнительный активный тест текущего пользователя: шифрование и расшифровка 32 случайных байтов. Windows может создать или сохранить резервную копию мастер-ключа DPAPI. Инструмент не читает существующие файлы ключей, учётные данные или кеши Office. Автоматического ремонта нет.",
            "בדיקה פעילה אופציונלית של המשתמש הנוכחי: הצפנה ופענוח של 32 בתים אקראיים. Windows עשוי ליצור או לגבות מפתח DPAPI. הכלי אינו קורא קובצי מפתחות קיימים, אישורים או מטמוני Office. אין תיקון אוטומטי."));
        output.Text = NotRun;
        status.Text = allowed
            ? T("Not tested. Run only when needed.", "Не проверено. Запускайте при необходимости.", "טרם נבדק. הפעל לפי הצורך.")
            : T("Open as the affected ordinary Windows user.", "Откройте от имени нужного пользователя без повышения прав.", "פתח כמשתמש הרלוונטי ללא הרשאות מנהל.");
        AppToolsLayout.Mount(this, "DPAPI", description, output, status,
            AppToolsLayout.Actions(), test, copy, close);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        UiIcons.TrackDpi(this);
        test.Enabled = allowed;
        copy.Enabled = false;
        test.Click += async (_, _) => await TestAsync();
        copy.Click += (_, _) =>
        {
            if (!running && output.Text != NotRun)
            {
                try { Clipboard.SetText(output.Text); }
                catch (System.Runtime.InteropServices.ExternalException) { }
            }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (running) e.Cancel = true; };
    }

    private async Task TestAsync()
    {
        if (!allowed || running || !UserProfileHealth.IsLimitedCurrentUser() ||
            !string.Equals(sid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase)) return;
        if (MessageBox.Show(this, T(
            "Run the current-user DPAPI round trip? Windows may provision or back up a master key. No application data is supplied to DPAPI.",
            "Выполнить тест DPAPI текущего пользователя? Windows может создать или сохранить мастер-ключ. Данные приложений не передаются DPAPI.",
            "להפעיל בדיקת DPAPI למשתמש הנוכחי? Windows עשוי ליצור או לגבות מפתח. נתוני יישומים לא נמסרים ל-DPAPI."),
            Text, MessageBoxButtons.YesNo, MessageBoxIcon.Information, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        running = true;
        test.Enabled = copy.Enabled = close.Enabled = false;
        output.Text = NotRun;
        status.Text = T("Testing DPAPI...", "Проверяю DPAPI...", "בודק DPAPI...");
        try
        {
            var result = await Task.Run(() => DpapiProbe.Capture(sid));
            if (IsDisposed || Disposing) return;
            var detail = result.State switch
            {
                DpapiProbeState.Passed => T("Synthetic round trip passed. Existing protected data and cloud sign-in remain unverified.",
                    "Тестовое шифрование и расшифровка успешны. Существующие защищённые данные и вход в облако не проверены.",
                    "בדיקת הצפנה ופענוח הצליחה. נתונים קיימים וכניסה לענן לא אומתו."),
                DpapiProbeState.ProtectFailed => T("Protect failed. Review the current user profile and DPAPI prerequisites with IT.",
                    "Шифрование не выполнено. Проверьте профиль и условия работы DPAPI вместе с IT.",
                    "ההצפנה נכשלה. בדוק פרופיל ותנאי DPAPI עם IT."),
                DpapiProbeState.UnprotectFailed => T("Unprotect failed. Review DPAPI with IT; this is not proof of TPM failure.",
                    "Расшифровка не выполнена. Проверьте DPAPI с IT; это не доказательство неисправности TPM.",
                    "הפענוח נכשל. בדוק DPAPI עם IT; אין זו הוכחה לכשל TPM."),
                DpapiProbeState.DataMismatch => T("Recovered test data did not match. Investigate without deleting keys.",
                    "Тестовые данные не совпали. Требуется диагностика без удаления ключей.",
                    "נתוני הבדיקה אינם תואמים. בדוק ללא מחיקת מפתחות."),
                _ => T("Test not verified (context, timeout, provider or worker output).",
                    "Тест не подтверждён (контекст, тайм-аут, системный компонент или ответ процесса).",
                    "הבדיקה לא אומתה (הקשר, זמן קצוב, ספק או פלט התהליך).")
            };
            output.Text = "DPAPI: " + result.State + Environment.NewLine +
                "UTC: " + DateTimeOffset.UtcNow.ToString("O") + Environment.NewLine +
                (result.Error != 0 ? "Windows error: 0x" + result.Error.ToString("X8") + Environment.NewLine : "") +
                detail + Environment.NewLine +
                T("No automatic repair or cloud sign-in test was performed.", "Автоматический ремонт и проверка облачного входа не выполнялись.", "לא בוצע תיקון אוטומטי או אימות כניסה לענן.");
            status.Text = detail;
        }
        finally
        {
            running = false;
            if (!IsDisposed && !Disposing)
            {
                test.Enabled = allowed;
                close.Enabled = true;
                copy.Enabled = output.Text != NotRun;
            }
        }
    }

    internal static bool SelfTest()
    {
        using var form = new DpapiProbeForm("", false);
        form.CreateControl();
        return form.output.Text == NotRun && !form.test.Enabled && !form.copy.Enabled &&
            form.close.Enabled && AppToolsLayout.Verify(form, form.test, form.copy, form.close, form.output);
    }
}
