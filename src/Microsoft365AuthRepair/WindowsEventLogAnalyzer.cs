using System.Globalization;
using System.Drawing;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal sealed record AuthEvent(DateTimeOffset Utc, int EventId, int Level,
    string Scope, string Codes);
internal sealed record AuthEventChannel(string Name, string State,
    IReadOnlyList<AuthEvent> Events, int SkippedOtherUsers, bool Capped);

internal static class WindowsEventLogProbe
{
    private static readonly string[] Channels =
    [
        "Microsoft-Windows-AAD/Operational",
        "Microsoft-Windows-AppXDeploymentServer/Operational",
        "Microsoft-Windows-AppModel-Runtime/Admin",
        "Microsoft-Windows-User Device Registration/Admin"
    ];
    internal const int MaxEvents = 20;
    internal const int TimeoutSeconds = 15;
    private const string CodePattern =
        @"(?i)\b(?:AADSTS[0-9]{5,6}|0x(?:CAA[0-9A-F]{5}|8007[0-9A-F]{4}|8009[0-9A-F]{4}|801C[0-9A-F]{4}|8004[0-9A-F]{4}|80004005))\b";
    private static readonly Regex ExactCode = new(@"\A(?:" + CodePattern.Replace("(?i)","") + @")\z",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private static readonly string[] States =
        ["OK", "EMPTY", "DISABLED", "MISSING", "ACCESS_DENIED", "UNAVAILABLE"];

    private static AuthEventChannel Unavailable(string channel, string reason = "UNAVAILABLE") =>
        new(channel, reason, [], 0, false);

    // Only fixed channel names and a bounded time window can enter this
    // command. No external user text is interpolated, no logs are enabled
    // or cleared, and no raw event Message/XML/SID is emitted.
    internal static string BuildScript(string channel, int hours)
    {
        if (!Channels.Contains(channel, StringComparer.Ordinal) || hours is not (24 or 72))
            throw new ArgumentException("Invalid event log query.");
        return "$log='" + channel + "';$hours=" + hours.ToString(CultureInfo.InvariantCulture) + ";"
            + "$limit=" + MaxEvents.ToString(CultureInfo.InvariantCulture) + ";"
            + "$pattern='" + CodePattern + "';"
            + """
              $ErrorActionPreference='Stop'
              $ProgressPreference='SilentlyContinue'
              function FailState($r) {
                  $id=[string]$r.FullyQualifiedErrorId
                  if ($id -like 'NoMatchingLogsFound,*' -or $r.Exception -is [System.Diagnostics.Eventing.Reader.EventLogNotFoundException]) { return 'MISSING' }
                  if ($r.Exception -is [UnauthorizedAccessException] -or $r.Exception.HResult -eq -2147024891 -or $r.CategoryInfo.Category -eq 'PermissionDenied') { return 'ACCESS_DENIED' }
                  return 'UNAVAILABLE'
              }
              try {
                  $meta=Get-WinEvent -ListLog $log -ErrorAction Stop
                  if (-not $meta.IsEnabled) { 'STATUS|DISABLED|0|0'; return }
                  $own=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                  if ([string]::IsNullOrWhiteSpace($own)) { 'STATUS|UNAVAILABLE|0|0';return }
                  try {
                      $entries=@(Get-WinEvent -FilterHashtable @{LogName=$log;StartTime=(Get-Date).AddHours(-$hours);Level=@(1,2,3)} -MaxEvents $limit -ErrorAction Stop)
                  } catch {
                      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') { 'STATUS|EMPTY|0|0';return }
                      throw
                  }
                  $skipped=0
                  foreach($ev in $entries) {
                      try {
                          $scope='UNATTRIBUTED'
                          if ($null -ne $ev.UserId) {
                              $sid=$ev.UserId.Value
                              if ($sid -ceq $own) { $scope='PROCESS_USER' }
                              elseif ($sid -in @('S-1-5-18','S-1-5-19','S-1-5-20')) { $scope='SYSTEM' }
                              else { $skipped++;continue }
                          }
                          if ($null -eq $ev.TimeCreated -or $ev.Level -notin @(1,2,3)) { continue }
                          $codes='-'
                          try {
                              $message=[string]$ev.Message
                              if ($message.Length -gt 16384) { $message=$message.Substring(0,16384) }
                              $found=@([regex]::Matches($message,$pattern,[Text.RegularExpressions.RegexOptions]::CultureInvariant,[TimeSpan]::FromMilliseconds(100)) |
                                  ForEach-Object { $_.Value.ToUpperInvariant() } |
                                  Select-Object -Unique -First 3)
                              if ($found.Count -gt 0) { $codes=$found -join ',' }
                          } catch { }
                          $utc=([DateTimeOffset]$ev.TimeCreated).ToUniversalTime().ToString('O',[Globalization.CultureInfo]::InvariantCulture)
                          'EVENT|{0}|{1}|{2}|{3}|{4}' -f $utc,$ev.Id,$ev.Level,$scope,$codes
                      } finally { $ev.Dispose() }
                  }
                  $capped=if ($entries.Count -ge $limit) { 1 } else { 0 }
                  'STATUS|OK|{0}|{1}' -f $skipped,$capped
              } catch {
                  'STATUS|{0}|0|0' -f (FailState $_)
              }
              """;
    }

    // Strict typed protocol. Never show child stderr or unexpected output
    // in the GUI, even if the provider included paths, user names or tokens.
    internal static AuthEventChannel Parse(string channel, string output)
    {
        if (!Channels.Contains(channel, StringComparer.Ordinal))
            throw new ArgumentException("Invalid channel.");
        if (output.Length > 16000) return Unavailable(channel, "INVALID_OUTPUT");
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0 || lines.Length > MaxEvents + 1)
            return Unavailable(channel, "INVALID_OUTPUT");
        var rows = new List<AuthEvent>();
        string? state = null;
        int skipped = 0;
        bool capped = false;
        foreach (string line in lines)
        {
            if (line.Length > 220 || state is not null) return Unavailable(channel, "INVALID_OUTPUT");
            var p = line.Split('|');
            if (p.Length == 4 && p[0] == "STATUS")
            {
                if (!States.Contains(p[1], StringComparer.Ordinal) ||
                    !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out skipped) ||
                    skipped < 0 || skipped > MaxEvents || p[3] is not ("0" or "1"))
                    return Unavailable(channel, "INVALID_OUTPUT");
                state = p[1];
                capped = p[3] == "1";
                continue;
            }
            if (p.Length != 6 || p[0] != "EVENT" ||
                !DateTimeOffset.TryParseExact(p[1], "O", CultureInfo.InvariantCulture,
                    DateTimeStyles.None, out var utc) || utc.Offset != TimeSpan.Zero ||
                !int.TryParse(p[2], NumberStyles.None, CultureInfo.InvariantCulture, out var eventId) ||
                eventId is < 0 or > 65535 ||
                !int.TryParse(p[3], NumberStyles.None, CultureInfo.InvariantCulture, out var level) ||
                level is < 1 or > 3 ||
                p[4] is not ("PROCESS_USER" or "SYSTEM" or "UNATTRIBUTED"))
                return Unavailable(channel, "INVALID_OUTPUT");
            if (p[5] != "-")
            {
                var codes = p[5].Split(',');
                if (codes.Length > 3 || codes.Any(x => !ExactCode.IsMatch(x)))
                    return Unavailable(channel, "INVALID_OUTPUT");
            }
            rows.Add(new(utc, eventId, level, p[4], p[5]));
        }
        if (state is null || rows.Count + skipped > MaxEvents ||
            (state != "OK" && (rows.Count != 0 || skipped != 0 || capped)))
            return Unavailable(channel, "INVALID_OUTPUT");
        return new(channel, state, rows, skipped, capped);
    }

    private static AuthEventChannel ReadChannel(string channel, int hours)
    {
        try
        {
            var response = ExternalCommand.RunPowerShell(BuildScript(channel, hours), TimeoutSeconds);
            return response.ExitCode == 0 ? Parse(channel, response.StdOut) : Unavailable(channel);
        }
        catch (TimeoutException) { return Unavailable(channel, "TIMEOUT"); }
        catch (UnauthorizedAccessException) { return Unavailable(channel, "ACCESS_DENIED"); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Unavailable(channel); }
    }

    internal static async Task<AuthEventChannel[]> ScanAsync(int hours)
    {
        if (hours is not (24 or 72)) throw new ArgumentException("Invalid time window.");
        return await Task.WhenAll(Channels.Select(channel => Task.Run(() => ReadChannel(channel, hours))));
    }

    internal static string Format(IReadOnlyList<AuthEventChannel> channels)
    {
        var sb = new StringBuilder();
        foreach (var channel in channels)
        {
            sb.AppendLine(channel.Name);
            sb.AppendLine($"  {channel.State} | shown={channel.Events.Count}; other-user records skipped={channel.SkippedOtherUsers}; query cap reached={channel.Capped}");
            foreach (var e in channel.Events.OrderByDescending(x => x.Utc))
            {
                var level = e.Level switch { 1 => "CRITICAL", 2 => "ERROR", _ => "WARNING" };
                sb.AppendLine($"  {e.Utc:yyyy-MM-dd HH:mm:ss}Z | Event {e.EventId} | {level} | {e.Scope} | {e.Codes}");
            }
            sb.AppendLine();
        }
        return sb.ToString();
    }

    internal static bool SelfTest()
    {
        var log = Channels[0];
        const string evt = "EVENT|2026-12-01T14:35:09.0000000+00:00|1098|2|PROCESS_USER|AADSTS70008,0XCAA20003\n";
        var ok = Parse(log, evt + "STATUS|OK|1|0");
        var script = BuildScript(log, 24);
        bool rejected = false;
        try { _ = BuildScript("Application';invalid", 24); }
        catch (ArgumentException) { rejected = true; }
        return rejected && Channels.Length == 4 && MaxEvents == 20 && TimeoutSeconds == 15 &&
            ok.State == "OK" && ok.Events.Count == 1 && ok.SkippedOtherUsers == 1 &&
            Format([ok]).Contains("Event 1098", StringComparison.Ordinal) &&
            Parse(log, "STATUS|EMPTY|0|0").State == "EMPTY" &&
            Parse(log, "STATUS|ACCESS_DENIED|0|0").State == "ACCESS_DENIED" &&
            Parse(log, "STATUS|DISABLED|0|0").State == "DISABLED" &&
            Parse(log, evt.Replace("PROCESS_USER", "OTHER_USER") + "STATUS|OK|0|0").State == "INVALID_OUTPUT" &&
            Parse(log, evt.Replace("AADSTS70008,0XCAA20003", "person@example.test") + "STATUS|OK|0|0").State == "INVALID_OUTPUT" &&
            Parse(log, evt + "STATUS|EMPTY|0|0").State == "INVALID_OUTPUT" &&
            Parse(log, "STATUS|OK|21|1").State == "INVALID_OUTPUT" &&
            Parse(log, evt).State == "INVALID_OUTPUT" &&
            script.Contains("Get-WinEvent -FilterHashtable", StringComparison.Ordinal) &&
            script.Contains("-MaxEvents $limit", StringComparison.Ordinal) &&
            !script.Contains("Clear-WinEvent", StringComparison.OrdinalIgnoreCase) &&
            !script.Contains("wevtutil", StringComparison.OrdinalIgnoreCase) &&
            !script.Contains("Set-ItemProperty", StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class WindowsEventLogForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly ComboBox period = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 160 };
    private readonly Button refresh = UiTheme.CreateActionButton(T("Scan events", "Проверить события", "סרוק אירועים"), primary: true);
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy summary", "Копировать сводку", "העתק סיכום"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox results = new()
    {
        Dock = DockStyle.Fill, ReadOnly = true, Multiline = true,
        ScrollBars = ScrollBars.Both, WordWrap = false, BackColor = SystemColors.Window
    };
    private bool scanning;

    internal WindowsEventLogForm()
    {
        Text = T("Windows event logs", "Журналы событий Windows", "יומני אירועים של Windows");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(480, 350);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        ResponsiveLayout.FitInitialWindow(this, new Size(920, 640),
            new Size(1200, 850), widthFraction: 0.84, heightFraction: 0.78);
        description.Text = T(
            "Read-only scan of recent AAD, AppX and device registration errors. PROCESS_USER means the account running this program, not necessarily the desktop user. SYSTEM and UNATTRIBUTED events may relate to other apps or users. No raw messages, identities or tokens are shown or sent. Empty/disabled/inaccessible logs do not prove healthy sign-in.",
            "Проверка недавних ошибок AAD, AppX и регистрации устройства только для чтения. PROCESS_USER — аккаунт запуска программы, не обязательно пользователь рабочего стола. SYSTEM и UNATTRIBUTED могут относиться к другим приложениям или пользователям. Исходные сообщения, идентификаторы и токены не выводятся и не отправляются. Пустые или недоступные журналы не доказывают исправность входа.",
            "בדיקה לקריאה בלבד של שגיאות AAD, AppX ורישום מכשיר. PROCESS_USER הוא החשבון שמפעיל את הכלי, לא בהכרח משתמש שולחן העבודה. אירועי SYSTEM ו-UNATTRIBUTED עשויים להשתייך ליישומים או משתמשים אחרים. הודעות גולמיות, מזהים ואסימונים אינם מוצגים או נשלחים. יומנים ריקים או חסומים אינם מעידים על כניסה תקינה.");
        period.Items.AddRange([T("Last 24 hours", "Последние 24 часа", "24 שעות"), T("Last 72 hours", "Последние 72 часа", "72 שעות")]);
        period.SelectedIndex = 0;
        period.AccessibleName = T("Time window", "Период", "טווח זמן");
        copy.Enabled = false;
        status.Text = T("Ready. Up to 20 recent errors/warnings per channel, UTC timestamps.", "Готово. До 20 последних ошибок/предупреждений на журнал, время UTC.", "מוכן. עד 20 שגיאות ואזהרות אחרונות בכל יומן, בזמן UTC.");
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 4 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(description, 0, 0);
        root.Controls.Add(results, 0, 1);
        root.Controls.Add(status, 0, 2);
        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        buttons.Controls.AddRange([period, refresh, copy, close]);
        root.Controls.Add(buttons, 0, 3);
        root.SizeChanged += (_, _) =>
        {
            int width = Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 14);
            description.MaximumSize = status.MaximumSize = new Size(width, 0);
        };
        Controls.Add(ResponsiveLayout.Center(this, root, 1150));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(refresh, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
        UiIcons.TrackDpi(this);
        refresh.Click += async (_, _) => await RefreshAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        copy.Click += (_, _) =>
        {
            try { if (!string.IsNullOrEmpty(results.Text)) Clipboard.SetText(results.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        FormClosing += (_, e) => { if (scanning) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
    }

    private async Task RefreshAsync()
    {
        if (scanning) return;
        scanning = true;
        int hours = period.SelectedIndex == 1 ? 72 : 24;
        refresh.Enabled = period.Enabled = close.Enabled = copy.Enabled = false;
        results.Clear();
        status.Text = T("Reading Windows event channels...", "Чтение журналов Windows...", "קורא יומני Windows...");
        try
        {
            var data = await WindowsEventLogProbe.ScanAsync(hours);
            results.Text = $"Recent Windows event summary ({hours}h; UTC; max 20 queried per channel)" +
                Environment.NewLine + "Scope: process account or system/unattributed; no attribution of root cause." +
                Environment.NewLine + Environment.NewLine + WindowsEventLogProbe.Format(data);
            status.Text = data.All(x => x.State is "OK" or "EMPTY")
                ? T("Scan completed. Event presence is evidence, not proof of the sign-in cause.",
                    "Проверка завершена. События не доказывают причину ошибки входа.", "הסריקה הסתיימה; אירוע אינו הוכחה לסיבת הכשל.")
                : T("Some logs could not be verified. Review their individual states.",
                    "Часть журналов не проверена. Смотрите состояние каждого журнала.", "חלק מהיומנים לא אומתו. בדוק את מצבם.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            status.Text = T("Event scan unavailable.", "Проверка событий недоступна.", "סריקת אירועים אינה זמינה.");
        }
        finally
        {
            scanning = false;
            refresh.Enabled = period.Enabled = close.Enabled = true;
            copy.Enabled = results.TextLength > 0;
        }
    }

    internal static bool SelfTest()
    {
        using var form = new WindowsEventLogForm();
        form.CreateControl();
        return form.period.Items.Count == 2 && form.period.SelectedIndex == 0 &&
            form.results.ReadOnly && form.results.TextLength == 0 && !form.copy.Enabled &&
            form.refresh.Enabled && form.results.Parent is not null &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 3);
    }
}
