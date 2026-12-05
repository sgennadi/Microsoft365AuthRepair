using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Explicit user report for a previously saved, completed direct repair.
// Never starts an operation or writes a Microsoft account identifier.
internal static class WamHistorySignInUi
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    internal static string SavedText(RepairComparison entry) =>
        AppSignInAttribution.Label(entry.ReportedApplication) + ": " +
        (entry.AppSignIn == SignInTrial.Works
            ? T("sign-in reported working", "вход работает (со слов пользователя)", "דווח שהכניסה פועלת")
            : T("sign-in reported failing", "вход не работает (со слов пользователя)", "דווח שהכניסה נכשלת")) +
        ". " + T("Saved locally. The command result is unchanged; recovery causation is unknown.",
            "Сохранено локально. Результат команды не изменён; причина восстановления неизвестна.",
            "נשמר מקומית. תוצאת הפקודה לא שונתה; סיבת ההתאוששות אינה ידועה.");

    internal static async Task<RepairComparison?> ReportAsync(Form owner, RepairComparison record)
    {
        if (!record.CanReportSignIn || !UserProfileHealth.IsLimitedCurrentUser()) return null;
        var target = AppSignInAttribution.IsSpecific(record.ReportedApplication)
            ? record.ReportedApplication : record.TargetApplication;
        string prompt = LocalRepairHistory.ActionLabel(record.Kind) + Environment.NewLine +
            record.StartedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss") + Environment.NewLine +
            T("Local command: ", "Локальная команда: ", "פקודה מקומית: ") + LocalRepairHistory.CommandLabel(record) +
            Environment.NewLine + Environment.NewLine +
            (AppSignInAttribution.IsSpecific(target)
                ? AppSignInAttribution.Label(target) + Environment.NewLine : "") +
            T("Did you actually test desktop app sign-in with the same affected account for this repair record? Yes = works; No = tested and still fails; Cancel = not tested. This does not verify the command, other applications, sync or the cause of recovery.",
                "Вы действительно проверили вход в настольное приложение с тем же проблемным аккаунтом для этой записи? Да — работает; Нет — проверено, но не работает; Отмена — не проверено. Это не подтверждает команду, другие приложения, синхронизацию или причину восстановления.",
                "האם בדקת בפועל כניסה ליישום שולחן העבודה עם אותו חשבון עבור רשומה זו? כן = עובד; לא = נבדק ונכשל; ביטול = לא נבדק. אין בכך אימות של הפקודה, יישומים אחרים, סנכרון או סיבת ההתאוששות.");
        var answer = MessageBox.Show(owner, prompt, owner.Text, MessageBoxButtons.YesNoCancel,
            MessageBoxIcon.Question, MessageBoxDefaultButton.Button3,
            UiStrings.Language == "he" ? MessageBoxOptions.RtlReading | MessageBoxOptions.RightAlign : 0);
        if (answer is not (DialogResult.Yes or DialogResult.No)) return null;
        var trial = answer == DialogResult.Yes ? SignInTrial.Works : SignInTrial.Fails;
        if (!AppSignInAttribution.IsSpecific(target))
        {
            // Legacy/unspecified target requires explicit application selection.
            using var dialog = new AppSignInResultForm(trial, SignInApplication.Unspecified);
            if (dialog.ShowDialog(owner) != DialogResult.OK) return null;
            target = dialog.Application;
        }
        var updated = await Task.Run(() => LocalRepairHistory.TryReportSignIn(record, target, trial));
        if (updated is null)
            MessageBox.Show(owner, T(
                "Result was not saved. Refresh Repair History: the record may have changed, been removed or become unavailable. No repair was started.",
                "Результат не сохранён. Обновите Repair History: запись могла измениться, быть удалена или стать недоступной. Ремонт не запускался.",
                "התוצאה לא נשמרה. רענן את ההיסטוריה: הרשומה השתנתה, הוסרה או אינה זמינה. לא הופעל תיקון."),
                owner.Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
        return updated;
    }
}
