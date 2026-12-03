using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Same confirmation flow in both app tools and the saved history. Only a
// user-reported observation is written; no repair or account action is run.
internal static class AppOperationSignInUi
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static Button CreateButton() => UiTheme.CreateActionButton(
        T("Report sign-in", "Указать результат входа", "דווח תוצאת כניסה"));

    internal static string SavedText(AppOperationEntry entry) =>
        AppSignInAttribution.Label(entry.SignInTarget) + ": " +
        (entry.AppSignIn == SignInTrial.Works
            ? T("sign-in reported working", "вход работает (со слов пользователя)", "דווח שהכניסה פועלת")
            : T("sign-in reported failing", "вход не работает (со слов пользователя)", "דווח שהכניסה נכשלת")) +
        ". " + T("Saved locally. Repair completion and causation are not verified.",
            "Сохранено локально. Выполнение ремонта и его влияние не подтверждены.",
            "נשמר מקומית. השלמת התיקון והקשר הסיבתי לא אומתו.");

    internal static async Task<AppOperationEntry?> ReportAsync(Form owner, string sid, AppOperationEntry record)
    {
        if (!record.CanReportSignIn) return null;
        var app = AppSignInAttribution.Label(record.SignInTarget);
        var prompt = record.Label + Environment.NewLine +
            record.StartedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") +
            Environment.NewLine + Environment.NewLine +
            T("Did you actually test sign-in in this desktop application with the same affected account, and did it work?",
                "Вы действительно проверили вход в это настольное приложение с тем же проблемным аккаунтом? Вход работает?",
                "האם בדקת בפועל כניסה ליישום שולחן העבודה עם אותו חשבון מושפע, והכניסה הצליחה?") +
            Environment.NewLine + app + Environment.NewLine + Environment.NewLine +
            T("Yes = works; No = tested and still fails; Cancel = not tested. Only the user-reported result for this operation is saved. This does not prove the repair caused recovery.",
                "Да = работает; Нет = проверено, но не работает; Отмена = не проверено. Сохраняется только результат со слов пользователя для этой операции. Это не доказывает, что ремонт восстановил вход.",
                "כן = עובד; לא = נבדק ועדיין נכשל; ביטול = לא נבדק. נשמר רק דיווח המשתמש לפעולה זו. אין בכך הוכחה שהתיקון גרם לשחזור.");
        var answer = MessageBox.Show(owner, prompt,
            T("Report application sign-in", "Результат входа в приложение", "דיווח כניסה ליישום"),
            MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question, MessageBoxDefaultButton.Button3,
            UiStrings.Language == "he" ? MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign : 0);
        if (answer is not (DialogResult.Yes or DialogResult.No)) return null;
        var trial = answer == DialogResult.Yes ? SignInTrial.Works : SignInTrial.Fails;
        var updated = await Task.Run(() => AppOperationHistory.TryReportSignIn(sid, record, trial));
        if (updated is null)
            MessageBox.Show(owner, T("Result was not saved. Reopen or refresh Repair History; the record may have changed or be unavailable. No repair was started.",
                "Результат не сохранён. Обновите Repair History: запись могла измениться или стать недоступной. Ремонт не запускался.",
                "התוצאה לא נשמרה. רענן היסטוריית תיקונים; ייתכן שהרשומה השתנתה או אינה זמינה. לא הופעל תיקון."),
                owner.Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        return updated;
    }
}
