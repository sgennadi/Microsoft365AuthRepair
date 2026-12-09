using System.Diagnostics;
using System.Drawing;
using System.Text.RegularExpressions;
using System.Windows.Forms;
using UniversalUpdater;

namespace Microsoft365AuthRepair;

internal static class UpdaterIntegration
{
    internal const string Repository = "sgennadi/Microsoft365AuthRepair";
    internal static UpdateOptions Options(UpdateChannel channel) => new()
    {
        ProductId = "Microsoft365AuthRepair",
        Repository = Repository,
        InstalledVersion = Repair.Version,
        Architecture = UpdateOptions.CurrentWindowsArchitecture(),
        Channel = channel,
        Assets =
        [
            new UpdateAssetRule("win-x64", "Microsoft365AuthRepair-win-x64.zip", PackageKind.SingleExeZip, "Microsoft365AuthRepair.exe"),
            new UpdateAssetRule("win-arm64", "Microsoft365AuthRepair-win-arm64.zip", PackageKind.SingleExeZip, "Microsoft365AuthRepair.exe")
        ]
    };

    // Preview builds check Preview first and Stable second by default.
    // A user can still explicitly select Stable-only in Update Center.
    internal static bool InstalledIsPreview => SemanticVersion.Parse(Repair.Version).IsPrerelease;

    internal static UpdateChannel[] CheckOrder(bool withPreview, bool previewInstalled) =>
        !withPreview ? [UpdateChannel.Stable] :
        previewInstalled ? [UpdateChannel.Prerelease, UpdateChannel.Stable] :
                           [UpdateChannel.Stable, UpdateChannel.Prerelease];

    internal static async Task<UpdateRelease?> FindAsync(bool withPreview, CancellationToken token = default)
    {
        using var client = new GitHubReleaseClient();
        UpdateRelease? best = null;
        foreach (var channel in CheckOrder(withPreview, InstalledIsPreview))
        {
            var options = Options(channel);
            var candidate = await client.CheckAsync(options, token);
            if (candidate is not null) RequireReleaseMatches(candidate, options);
            // Never offer an older Stable just because it is a final release.
            // SemVer sorts 1.0.1 above 1.0.1-preview.10 automatically.
            if (candidate is not null && (best is null || candidate.Version > best.Version))
                best = candidate;
        }
        return best;
    }

    internal static UpdateChannel ChannelFor(UpdateRelease release) =>
        release.Version.IsPrerelease ? UpdateChannel.Prerelease : UpdateChannel.Stable;

    // The helper independently retrieves the HTTPS metadata and binds the
    // archive to its digest. A GitHub digest is not a publisher signature.
    internal static void RequireReleaseMatches(UpdateRelease release, UpdateOptions options)
    {
        var rule = options.Assets.Single(a => a.Architecture == options.Architecture);
        var tag = "v" + release.Version.ToString();
        string page = $"https://github.com/{Repository}/releases/tag/{tag}";
        string asset = $"https://github.com/{Repository}/releases/download/{tag}/{rule.AssetName}";
        if (!string.Equals(options.Repository, Repository, StringComparison.Ordinal) ||
            !string.Equals(release.Repository, Repository, StringComparison.Ordinal) ||
            release.Version <= SemanticVersion.Parse(options.InstalledVersion) ||
            release.Tag != tag || release.Rule != rule ||
            !GitHubReleaseClient.MatchesChannel(options.Channel, release.Version.IsPrerelease, release.Version) ||
            release.ReleaseUrl != page ||
            !string.Equals(release.AssetUrl.OriginalString, asset, StringComparison.Ordinal) ||
            release.SizeBytes < 1 || release.SizeBytes > options.MaxArchiveBytes ||
            release.Sha256 is not { Length: 64 } || !release.Sha256.All(Uri.IsHexDigit))
            throw new InvalidDataException("Release metadata does not match the configured Microsoft 365 Auth Repair update source.");
    }

    private static bool ReleaseSourceSelfTest()
    {
        var options = Options(UpdateChannel.Stable);
        var rule = options.Assets.Single(a => a.Architecture == options.Architecture);
        var version = SemanticVersion.Parse("999.0.0");
        const string tag = "v999.0.0";
        const string page = "https://github.com/" + Repository + "/releases/tag/" + tag;
        string url = "https://github.com/" + Repository + "/releases/download/" + tag + "/" + rule.AssetName;
        string hash = new string('a', 64);
        UpdateRelease Fixture(string? repository = null, string? candidateTag = null,
            string? candidatePage = null, string? candidateUrl = null, long size = 1024,
            string? digest = null, UpdateAssetRule? assetRule = null, string? candidateVersion = null) =>
            new(repository ?? Repository, candidateVersion is null ? version : SemanticVersion.Parse(candidateVersion),
                candidateTag ?? tag, candidatePage ?? page, "", null, assetRule ?? rule,
                new Uri(candidateUrl ?? url), size, digest ?? hash);

        bool Reject(UpdateRelease candidate)
        {
            try { RequireReleaseMatches(candidate, options); return false; }
            catch (InvalidDataException) { return true; }
        }

        RequireReleaseMatches(Fixture(), options);
        return Reject(Fixture(repository: "other/repo")) &&
            Reject(Fixture(candidateTag: "999.0.0")) &&
            Reject(Fixture(candidatePage: page + "?redirect=1")) &&
            Reject(Fixture(candidateUrl: url.Replace("https://", "http://"))) &&
            Reject(Fixture(candidateUrl: url.Replace("github.com", "github.com.example.com"))) &&
            Reject(Fixture(candidateUrl: url + "#fragment")) &&
            Reject(Fixture(size: 0)) && Reject(Fixture(size: long.MaxValue)) &&
            Reject(Fixture(digest: new string('z', 64))) &&
            Reject(Fixture(digest: "")) &&
            Reject(Fixture(assetRule: options.Assets.Single(a => a.Architecture != options.Architecture))) &&
            Reject(Fixture(candidateVersion: Repair.Version)) &&
            Reject(Fixture(candidateVersion: "999.0.0-preview.1",
                candidateTag: "v999.0.0-preview.1",
                candidatePage: page + "-preview.1",
                candidateUrl: url.Replace(tag, tag + "-preview.1")));
    }

    // Exact transition fixtures for the 1.0.14 -> 1.1.3 release lines.
    // Use production channel and source checks, without network or install.
    private static bool ReleaseTransitionSelfTest()
    {
        var template = Options(UpdateChannel.Stable);
        foreach (string architecture in new[] { "win-x64", "win-arm64" })
        {
            var rule = template.Assets.Single(a => a.Architecture == architecture);
            bool Accept(string installed, string candidate, UpdateChannel channel)
            {
                var options = new UpdateOptions
                {
                    ProductId = template.ProductId, Repository = Repository,
                    InstalledVersion = installed, Architecture = architecture,
                    Channel = channel, Assets = template.Assets
                };
                string tag = "v" + candidate;
                string page = $"https://github.com/{Repository}/releases/tag/{tag}";
                var release = new UpdateRelease(Repository, SemanticVersion.Parse(candidate),
                    tag, page, "", null, rule,
                    new Uri($"https://github.com/{Repository}/releases/download/{tag}/{rule.AssetName}"),
                    1024, new string('a', 64));
                try { RequireReleaseMatches(release, options); return true; }
                catch (InvalidDataException) { return false; }
            }
            if (Accept("1.0.14", "1.1.0-rc.1", UpdateChannel.Stable) ||
                !Accept("1.0.14", "1.1.0-rc.1", UpdateChannel.Prerelease) ||
                !Accept("1.1.0-preview.1", "1.1.0-rc.1", UpdateChannel.Prerelease) ||
                !Accept("1.0.14", "1.1.0", UpdateChannel.Stable) ||
                !Accept("1.1.0-rc.1", "1.1.0", UpdateChannel.Stable) ||
                Accept("1.1.0-rc.1", "1.0.14", UpdateChannel.Stable) ||
                Accept("1.1.0", "1.1.0-rc.1", UpdateChannel.Prerelease) ||
                Accept("1.1.0", "1.1.0", UpdateChannel.Stable) ||
                Accept("1.1.0", "1.1.1-preview.1", UpdateChannel.Stable) ||
                !Accept("1.1.0", "1.1.1-preview.1", UpdateChannel.Prerelease) ||
                !Accept("1.1.0", "1.1.1", UpdateChannel.Stable) ||
                !Accept("1.1.1-preview.1", "1.1.1", UpdateChannel.Stable) ||
                Accept("1.1.1", "1.1.1-preview.1", UpdateChannel.Prerelease) ||
                Accept("1.1.1", "1.1.0", UpdateChannel.Stable) ||
                Accept("1.1.1", "1.1.1", UpdateChannel.Stable) ||
                Accept("1.1.1", "1.1.2-preview.1", UpdateChannel.Stable) ||
                !Accept("1.1.1", "1.1.2-preview.1", UpdateChannel.Prerelease) ||
                !Accept("1.1.1", "1.1.2", UpdateChannel.Stable) ||
                !Accept("1.1.2-preview.1", "1.1.2", UpdateChannel.Stable) ||
                !Accept("1.1.2-preview.1", "1.1.2-rc.1", UpdateChannel.Prerelease) ||
                !Accept("1.1.2-rc.1", "1.1.2", UpdateChannel.Stable) ||
                Accept("1.1.2", "1.1.2-preview.1", UpdateChannel.Prerelease) ||
                Accept("1.1.2", "1.1.1", UpdateChannel.Stable) ||
                Accept("1.1.2", "1.1.2", UpdateChannel.Stable) ||
                Accept("1.1.2", "1.1.3-preview.1", UpdateChannel.Stable) ||
                !Accept("1.1.2", "1.1.3-preview.1", UpdateChannel.Prerelease) ||
                Accept("1.1.2", "1.1.3-rc.1", UpdateChannel.Stable) ||
                !Accept("1.1.2", "1.1.3-rc.1", UpdateChannel.Prerelease) ||
                !Accept("1.1.2", "1.1.3", UpdateChannel.Stable) ||
                !Accept("1.1.1", "1.1.3", UpdateChannel.Stable) ||
                !Accept("1.1.3-preview.1", "1.1.3-rc.1", UpdateChannel.Prerelease) ||
                !Accept("1.1.3-preview.1", "1.1.3", UpdateChannel.Stable) ||
                !Accept("1.1.3-rc.1", "1.1.3", UpdateChannel.Stable) ||
                Accept("1.1.3", "1.1.3-preview.1", UpdateChannel.Prerelease) ||
                Accept("1.1.3", "1.1.2", UpdateChannel.Stable) ||
                Accept("1.1.3", "1.1.3", UpdateChannel.Stable))
                return false;
        }
        return true;
    }

    internal static bool SelfTest()
    {
        var previewOrder = CheckOrder(withPreview: true, previewInstalled: true);
        var stableOrder = CheckOrder(withPreview: true, previewInstalled: false);
        var stableOnly = CheckOrder(withPreview: false, previewInstalled: true);
        return ReleaseSourceSelfTest() && ReleaseTransitionSelfTest() && previewOrder.SequenceEqual([UpdateChannel.Prerelease, UpdateChannel.Stable]) &&
            stableOrder.SequenceEqual([UpdateChannel.Stable, UpdateChannel.Prerelease]) &&
            stableOnly.SequenceEqual([UpdateChannel.Stable]) &&
            SemanticVersion.Parse("1.0.1") > SemanticVersion.Parse("1.0.1-preview.10") &&
            SemanticVersion.Parse("1.0.0") < SemanticVersion.Parse("1.0.1-preview.10") &&
            SemanticVersion.Parse("1.0.2-preview.1") > SemanticVersion.Parse("1.0.1") &&
            SemanticVersion.Parse("1.0.2-preview.20") > SemanticVersion.Parse("1.0.2-preview.19");
    }
}

internal static class UpdateUiText
{
    internal static string T(string en, string ru, string he) =>
        UiStrings.Language switch { "ru" => ru, "he" => he, _ => en };

    internal static string FormatWhatsNew(string notes)
    {
        if (string.IsNullOrWhiteSpace(notes)) return T("No change details supplied.",
            "Описание изменений отсутствует.", "לא סופקו פרטי שינויים.");
        var all = new List<string>();
        var selected = new List<string>();
        bool section = false, seen = false;
        foreach (var original in notes.Replace("\r", "").Split('\n'))
        {
            var line = original.Trim();
            if (Regex.IsMatch(line, @"^#{1,5}\s+(What's new|Changes|Изменения|Что нового|Changelog)\b",
                RegexOptions.IgnoreCase | RegexOptions.CultureInvariant))
            {
                section = seen = true;
                continue;
            }
            if (section && line.StartsWith('#')) break;
            var match = Regex.Match(line, @"^(?:\d{1,2}[.)]|[-*+])\s+(.+)$");
            if (!match.Success) continue;
            var item = Regex.Replace(match.Groups[1].Value, @"\[([^\]]+)\]\([^)]+\)", "$1");
            item = item.Replace("**", "").Replace("\u0060", "").Trim();
            if (item.Length == 0) continue;
            // Keep release notes concise by item count, not by chopping words.
            // Long items wrap and are scrollable in the adaptive What's new area.
            if (item.Length > 500) item = item[..497] + "...";
            if (section) selected.Add(item);
            else if (!seen) all.Add(item);
        }
        var list = selected.Count > 0 ? selected : all;
        return list.Count == 0 ? T("See release page for details.", "Подробности на странице релиза.", "פרטים בדף הגרסה.") :
            string.Join(Environment.NewLine, list.Take(12).Select((x, i) => $"{i + 1}. {x}"));
    }

    internal static string CurrentChangelog() => T(
        "1. Smart Repair 7.8: improved cause ranking, recovery advice and separate sign-in results.\n2. Outlook, Teams and OneDrive: refresh diagnostics after local recovery attempts.\n3. Network and WebView2: distinguish transport, Runtime and app observations.\n4. WAM and Entra: recent event evidence, error catalog and repeated-repair review.\n5. Windows profile, TPM and Windows Hello: separate observed blockers from unknown checks.\n6. Optional DPAPI test: current-user synthetic round trip, never part of automatic Check.\n7. Adaptive EN/RU/HE UI, native x64/ARM64 packages and Interactive Pilot. Field sign-in validation remains separate.",
        "1. Smart Repair 7.8: уточнённый анализ причин, рекомендации и отдельный результат входа.\n2. Outlook, Teams и OneDrive: повторная диагностика после попыток локального восстановления.\n3. Сеть и WebView2: отдельные результаты транспорта, Runtime и приложения.\n4. WAM и Entra: недавние события, справочник ошибок и анализ повторных ремонтов.\n5. Профиль Windows, TPM и Windows Hello: разделение обнаруженных препятствий и непроверенных параметров.\n6. Дополнительный тест DPAPI: тестовое шифрование текущего пользователя вне автоматического Check.\n7. Адаптивный интерфейс EN/RU/HE, пакеты x64/ARM64 и Interactive Pilot. Реальный вход проверяется отдельно.",
        "1. Smart Repair 7.8: ניתוח גורמים משופר, המלצות ותוצאת כניסה נפרדת.\n2. Outlook, Teams ו-OneDrive: רענון אבחון לאחר ניסיונות שחזור מקומיים.\n3. רשת ו-WebView2: הפרדה בין תעבורה, Runtime ותצפיות יישום.\n4. WAM ו-Entra: אירועים אחרונים, קטלוג שגיאות ובדיקת תיקונים חוזרים.\n5. פרופיל Windows, TPM ו-Windows Hello: הפרדה בין חסמים שנצפו לבדיקות שלא אומתו.\n6. בדיקת DPAPI אופציונלית: הצפנה ופענוח של נתוני בדיקה למשתמש הנוכחי, מחוץ ל-Check האוטומטי.\n7. ממשק מותאם EN/RU/HE, חבילות x64/ARM64 ו-Interactive Pilot. אימות כניסה בפועל נפרד.");

    internal static string ForMultilineBox(string text) => text.ReplaceLineEndings(Environment.NewLine);

    internal static bool SelfTest()
    {
        string savedLanguage = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                var items = ForMultilineBox(CurrentChangelog()).Split(
                    Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
                if (items.Length != 7 || !items[0].Contains("7.8", StringComparison.Ordinal) ||
                    !items[5].Contains("DPAPI", StringComparison.Ordinal) ||
                    !items[6].Contains("Interactive Pilot", StringComparison.Ordinal) || !items.Select((text, index) =>
                    text.StartsWith($"{index + 1}. ", StringComparison.Ordinal) &&
                    text.Length > 8).All(valid => valid)) return false;
            }
        }
        finally { UiStrings.Language = savedLanguage; }
        return FormatWhatsNew(
                "## What's new\n1. Alpha\n2. Beta\n## Limitations\n- Private") ==
            $"1. Alpha{Environment.NewLine}2. Beta" &&
            ForMultilineBox("1. Alpha\n2. Beta") ==
            $"1. Alpha{Environment.NewLine}2. Beta";
    }
}

internal sealed class UpdateCenter : Form
{
    private readonly ComboBox channel = new()
    {
        DropDownStyle = ComboBoxStyle.DropDownList,
        Width = 205,
        Margin = new Padding(6, 7, 0, 5)
    };
    // Automatic check on open or channel change. Manual refresh is a small link
    // separated from the channel selection and primary Update action.
    private readonly LinkLabel refresh = new()
    {
        AutoSize = true,
        TextAlign = ContentAlignment.MiddleRight,
        Margin = new Padding(10, 13, 3, 0),
        LinkBehavior = LinkBehavior.HoverUnderline,
        TabStop = true
    };
    private readonly Label installed = UiTheme.Caption(string.Empty);
    private readonly Label available = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly Label bytesText = UiTheme.Caption(string.Empty);
    private readonly TextBox changes = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true,
        WordWrap = true, ScrollBars = ScrollBars.Vertical,
        BorderStyle = BorderStyle.FixedSingle,
        MinimumSize = new Size(0, 245),
        Font = new Font("Segoe UI", 10f),
        Margin = new Padding(0, 6, 0, 0),
        BackColor = SystemColors.Window
    };
    private readonly ProgressBar progress = new()
    {
        Dock = DockStyle.Fill, Minimum = 0, Maximum = 100, Height = 20
    };
    private readonly Button download = UiTheme.CreateActionButton("Update", true);
    private readonly Button page = UiTheme.CreateActionButton("Release page");
    private readonly Button folder = UiTheme.CreateActionButton("Open folder");
    private readonly Button cancel = UiTheme.CreateActionButton("Cancel");
    internal bool IncludesPreviews => channel.SelectedIndex == 1;
    internal bool ChangeListStartsUnselected => changes.SelectionLength == 0;
    internal bool ChangeListHasSeparateLines => changes.Text.Contains(Environment.NewLine, StringComparison.Ordinal);
    private UpdateRelease? release;
    private StagedPackage? staged;
    private CancellationTokenSource? active;
    private bool busy;

    // A null preference uses the installed build's channel. Explicit
    // Stable-only is preserved during an elevated update handoff.
    internal UpdateCenter(bool autoUpdate = false, bool? includePreviews = null, bool visualFixture = false)
    {
        Text = $"Microsoft 365 Auth Repair v{Repair.Version} - " + UiStrings.T("updater");
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        MinimumSize = new Size(760, 520);
        Size = new Size(900, 610);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        StartPosition = FormStartPosition.CenterParent;
        ResponsiveLayout.FitInitialWindow(this, new Size(900, 610),
            new Size(1000, 660), widthFraction: 0.55, heightFraction: 0.60);
        var root = new TableLayoutPanel { Dock = DockStyle.Top,
            Padding = new Padding(18), ColumnCount = 1, RowCount = 8 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        for (int i = 0; i < 7; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        var headerRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true,
            ColumnCount = 2, Margin = new Padding(0, 0, 0, 8)
        };
        headerRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        headerRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var header = UiTheme.Caption("Microsoft 365 Auth Repair", true);
        header.Font = new Font("Segoe UI", 16f, FontStyle.Bold);
        headerRow.Controls.Add(header, 0, 0);
        refresh.Text = UpdateUiText.T("Refresh", "Обновить проверку", "רענון");
        refresh.AccessibleName = refresh.Text;
        headerRow.Controls.Add(refresh, 1, 0);
        root.Controls.Add(headerRow, 0, 0);

        var top = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, WrapContents = true,
            Margin = new Padding(0, 0, 0, 12)
        };
        top.Controls.Add(UiTheme.Caption(UpdateUiText.T("Channel:", "Канал:", "ערוץ:")));
        channel.Items.AddRange([
            UpdateUiText.T("Stable", "Стабильная", "יציבה"),
            UpdateUiText.T("Preview + Stable", "Предварительные + стабильные", "מקדימה + יציבה")
        ]);
        channel.SelectedIndex = (includePreviews ?? UpdaterIntegration.InstalledIsPreview) ? 1 : 0;
        top.Controls.Add(channel);
        root.Controls.Add(top, 0, 1);

        installed.Text = UpdateUiText.T(
            $"Installed: v{Repair.Version} / {UpdaterIntegration.Options(UpdateChannel.Stable).Architecture}",
            $"Установлено: v{Repair.Version} / {UpdaterIntegration.Options(UpdateChannel.Stable).Architecture}",
            $"מותקן: v{Repair.Version} / {UpdaterIntegration.Options(UpdateChannel.Stable).Architecture}");
        available.Text = UpdateUiText.T("Available: not checked", "Доступно: не проверено", "זמין: טרם נבדק");
        root.Controls.Add(installed, 0, 2);
        root.Controls.Add(available, 0, 3);

        var transfer = new TableLayoutPanel { AutoSize = true, Dock = DockStyle.Fill,
            ColumnCount = 1, RowCount = 3, Margin = new Padding(0, 8, 0, 8) };
        transfer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        transfer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        transfer.RowStyles.Add(new RowStyle(SizeType.Absolute, 20));
        transfer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        status.Text = UpdateUiText.T("Ready.", "Готово.", "מוכן.");
        transfer.Controls.Add(status, 0, 0);
        transfer.Controls.Add(progress, 0, 1);
        transfer.Controls.Add(bytesText, 0, 2);
        root.Controls.Add(transfer, 0, 4);

        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        download.Text = UpdateUiText.T("Update", "Обновить", "עדכן");
        page.Text = UpdateUiText.T("Release page", "Страница релиза", "דף גרסה");
        folder.Text = UpdateUiText.T("Open folder", "Открыть папку", "פתח תיקייה");
        cancel.Text = UpdateUiText.T("Cancel", "Отмена", "ביטול");
        actions.Controls.Add(download);
        actions.Controls.Add(page);
        actions.Controls.Add(folder);
        actions.Controls.Add(cancel);
        root.Controls.Add(actions, 0, 5);
        root.Controls.Add(UiTheme.Caption(UpdateUiText.T("What's new", "Что нового", "מה חדש")), 0, 6);
        changes.Text = UpdateUiText.ForMultilineBox(UpdateUiText.CurrentChangelog());
        root.Controls.Add(changes, 0, 7);
        // As in the other tool windows, the outer viewport owns scrolling.
        // A small work area or longer translation must not clip the notes.
        var viewport = new Panel { Dock = DockStyle.Fill, AutoScroll = true };
        viewport.Controls.Add(root);
        Controls.Add(ResponsiveLayout.Center(this, viewport, 1320));
        bool fitting = false;
        void Fit()
        {
            if (fitting || IsDisposed || Disposing || viewport.ClientSize.Width <= 0 ||
                viewport.ClientSize.Height <= 0) return;
            fitting = true;
            try
            {
                int dpi = IsHandleCreated ? Math.Max(96, DeviceDpi) : 96;
                int Scale(int value) => (int)Math.Ceiling(value * dpi / 96d);
                int inner = Math.Max(100, viewport.ClientSize.Width - root.Padding.Horizontal - Scale(24));
                foreach (var label in new[] { installed, available, status, bytesText })
                    if (label.MaximumSize.Width != inner) label.MaximumSize = new Size(inner, 0);
                AppToolsLayout.FitButtons(actions, inner);
                int minimum = root.Padding.Vertical + Math.Max(Scale(180), changes.MinimumSize.Height) +
                    changes.Margin.Vertical;
                foreach (Control control in root.Controls)
                    if (!ReferenceEquals(control, changes))
                        minimum += control.GetPreferredSize(new Size(inner, 0)).Height + control.Margin.Vertical;
                int height = Math.Max(viewport.ClientSize.Height, minimum);
                if (root.Height != height) root.Height = height;
            }
            finally { fitting = false; }
        }
        viewport.SizeChanged += (_, _) => Fit();
        root.Layout += (_, _) => Fit();
        DpiChanged += (_, _) => Fit();
        Shown += (_, _) =>
        {
            Fit();
            if (channel.Enabled) ActiveControl = channel;
            // WinForms selects a multiline edit's contents on initial focus.
            // Keep the notes readable; manual keyboard selection still works.
            BeginInvoke((MethodInvoker)(() =>
            {
                if (!IsDisposed && !Disposing)
                    changes.Select(0, 0);
            }));
        };
        Fit();
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(download, UiGlyph.Updates, primary: true);
        download.UseMnemonic = false;
        UiIcons.Assign(page, UiGlyph.Link);
        UiIcons.Assign(folder, UiGlyph.Folder);
        UiIcons.Assign(cancel, UiGlyph.Reset);
        UiIcons.TrackDpi(this);
        var tips = new ToolTip { AutoPopDelay = 12000, InitialDelay = 500, ReshowDelay = 200 };
        tips.SetToolTip(download, UpdateUiText.T(
            "Checks the GitHub release SHA-256 and architecture, then installs with rollback. Independent publisher signature is not verified.",
            "Проверяет SHA-256 релиза GitHub и архитектуру, затем устанавливает с возможностью отката. Независимая подпись издателя не проверяется.",
            "בודק SHA-256 של גרסת GitHub וארכיטקטורה, ואז מתקין עם אפשרות שחזור. חתימת המפרסם אינה מאומתת באופן עצמאי."));
        tips.SetToolTip(channel, UpdateUiText.T(
            "Preview installations check Preview then Stable; the highest newer version wins. Stable-only can be selected manually.",
            "Предварительная версия проверяет оба канала, выбирая наиболее новую версию. Можно выбрать только стабильный канал.",
            "גרסה מקדימה בודקת את שני הערוצים ובוחרת את החדשה ביותר. ניתן לבחור רק בערוץ היציב."));
        Disposed += (_, _) => tips.Dispose();
        download.Enabled = page.Enabled = folder.Enabled = cancel.Enabled = false;
        cancel.Visible = false;
        if (visualFixture) refresh.Enabled = channel.Enabled = false;
        refresh.LinkClicked += async (_, _) => { if (!visualFixture) await CheckAsync(); };
        download.Click += async (_, _) => await UpdateAsync();
        cancel.Click += (_, _) => active?.Cancel();
        channel.SelectedIndexChanged += async (_, _) =>
        {
            // Selecting Stable or Preview+Stable immediately performs a check.
            if (!busy && !visualFixture) await CheckAsync();
        };
        page.Click += (_, _) =>
        {
            if (release is not null)
                Process.Start(new ProcessStartInfo(release.ReleaseUrl) { UseShellExecute = true });
        };
        folder.Click += (_, _) =>
        {
            if (staged is not null && File.Exists(staged.ArchivePath))
                Process.Start(new ProcessStartInfo("explorer.exe",
                    $"/select,\"{staged.ArchivePath}\"") { UseShellExecute = true });
        };
        FormClosing += (_, _) => active?.Cancel();
        if (!visualFixture) Shown += async (_, _) =>
        {
            // Privileged replacement is disabled; elevated UI may check releases only.
            await CheckAsync();
            if (autoUpdate && release is not null && !busy && UpdateHandoff.AllowsAutomaticInstall(Identity.IsElevated()))
                await UpdateAsync();
        };
    }

    private void Clear()
    {
        release = null;
        staged = null;
        available.Text = UpdateUiText.T("Available: not checked", "Доступно: не проверено", "זמין: טרם נבדק");
        changes.Clear();
        progress.Value = 0;
        bytesText.Text = string.Empty;
        download.Enabled = page.Enabled = folder.Enabled = false;
    }

    private void Busy(bool value)
    {
        busy = value;
        refresh.Enabled = channel.Enabled = !value;
        cancel.Enabled = value;
        cancel.Visible = value;
        string? blocked = !value && release is not null ? UpdateHandoff.InstallBlockReason() : null;
        download.Enabled = !value && release is not null && staged is null && blocked is null;
        if (blocked is not null) bytesText.Text = blocked;
        page.Enabled = !value && release is not null;
        folder.Enabled = !value && staged is not null;
    }

    private async Task CheckAsync()
    {
        if (busy) return;
        Clear();
        Busy(true);
        status.Text = UpdateUiText.T("Checking GitHub Releases...", "Проверка GitHub Releases...", "בודק גרסאות...");
        progress.Style = ProgressBarStyle.Marquee;
        active = new CancellationTokenSource(TimeSpan.FromSeconds(45));
        try
        {
            release = await UpdaterIntegration.FindAsync(channel.SelectedIndex == 1, active.Token);
            if (release is null)
            {
                available.Text = UpdateUiText.T("Available: none", "Доступно: нет", "זמין: אין");
                status.Text = UpdateUiText.T("You're up to date.", "Установлена актуальная версия.", "הגרסה מעודכנת.");
                changes.Text = UpdateUiText.ForMultilineBox(UpdateUiText.CurrentChangelog());
            }
            else
            {
                var releaseChannel = release.Version.IsPrerelease
                    ? UpdateUiText.T("Preview", "Предварительная", "תצוגה מקדימה")
                    : UpdateUiText.T("Stable", "Стабильная", "יציבה");
                available.Text = UpdateUiText.T(
                    $"New: v{release.Version} ({releaseChannel}, {release.Rule.Architecture})",
                    $"Доступна: v{release.Version} ({releaseChannel}, {release.Rule.Architecture})",
                    $"זמין: v{release.Version} ({releaseChannel}, {release.Rule.Architecture})");
                changes.Text = UpdateUiText.ForMultilineBox(UpdateUiText.FormatWhatsNew(release.ReleaseNotes));
                download.Focus(); // Keyboard users can update directly after release discovery.
                status.Text = UpdateUiText.T("Update available.", "Есть обновление.", "עדכון זמין.");
                bytesText.Text = UpdateUiText.T("Update will verify, install and restart (same-user writable installs).",
                    "Update проверит файл, установит и перезапустит программу (без UAC).",
                    "העדכון ייבדק ויותקן ללא העלאת הרשאות.");
                if (!UpdateHandoff.AllowsAutomaticInstall(Identity.IsElevated()))
                    bytesText.Text = UpdateUiText.T(
                        "Automatic elevated installation is disabled. Open the release page for manual deployment.",
                        "Автоматическая установка с повышенными правами отключена. Откройте страницу релиза для ручной установки.",
                        "התקנה אוטומטית בהרשאות מנהל מושבתת. פתח את דף הגרסה להתקנה ידנית.");
            }
        }
        catch (OperationCanceledException) { status.Text = UpdateUiText.T("Cancelled.", "Отменено.", "בוטל."); }
        catch (Exception ex)
        {
            available.Text = UpdateUiText.T("Available: unknown", "Доступно: неизвестно", "זמין: לא ידוע");
            status.Text = UpdateUiText.T($"GitHub check failed ({ex.GetType().Name}).",
                $"Не удалось проверить GitHub ({ex.GetType().Name}).", $"בדיקת GitHub נכשלה ({ex.GetType().Name}).");
        }
        finally
        {
            progress.Style = ProgressBarStyle.Continuous;
            progress.Value = 0;
            active.Dispose();
            active = null;
            Busy(false);
        }
    }

    private async Task UpdateAsync()
    {
        if (busy || release is null) return;
        var blocked = UpdateHandoff.InstallBlockReason();
        if (blocked is not null)
        {
            bytesText.Text = blocked;
            download.Enabled = false;
            return;
        }
        var chosen = release;
        Busy(true);
        progress.Style = ProgressBarStyle.Continuous;
        progress.Value = 0;
        bytesText.Text = "0%";
        status.Text = UpdateUiText.T("Updating: downloading...", "Обновление: загрузка...", "מעדכן: מוריד...");
        active = new CancellationTokenSource(TimeSpan.FromMinutes(8));
        var receiver = new Progress<UpdateProgress>(p =>
        {
            if (IsDisposed || Disposing) return;
            if (p.Phase == UpdatePhase.Downloading && p.TotalBytes is > 0)
            {
                var percent = (int)Math.Clamp(p.ReceivedBytes * 100 / p.TotalBytes.Value, 0L, 100L);
                progress.Value = percent;
                bytesText.Text = $"{percent}% • {p.ReceivedBytes / 1048576d:F1} / {p.TotalBytes.Value / 1048576d:F1} MiB";
            }
            else if (p.Phase == UpdatePhase.Verified)
            {
                progress.Value = 100;
                bytesText.Text = UpdateUiText.T("100% • GitHub SHA-256 matched", "100% • SHA-256 GitHub совпадает", "100% • SHA-256 של GitHub תואם");
            }
        });
        try
        {
            var options = UpdaterIntegration.Options(UpdaterIntegration.ChannelFor(chosen));
            UpdaterIntegration.RequireReleaseMatches(chosen, options);
            using var downloader = new UpdateDownloader();
            staged = await downloader.StageAsync(options, chosen, receiver, active.Token);
            progress.Value = 100;
            bytesText.Text = UpdateUiText.T("100% - GitHub SHA-256 and architecture matched",
                "100% - SHA-256 GitHub и архитектура совпадают", "100% - SHA-256 של GitHub והארכיטקטורה תואמים");
            status.Text = UpdateUiText.T("Installing verified update...", "Установка проверенного обновления...", "מתקין עדכון מאומת...");
            // No UAC handoff from a user-writable portable update path.
            UpdateHandoff.Queue(staged);
            status.Text = UpdateUiText.T("Restarting to complete update...", "Перезапуск для завершения обновления...", "מפעיל מחדש לסיום העדכון...");
            Application.Exit();
        }
        catch (OperationCanceledException)
        {
            status.Text = UpdateUiText.T("Update cancelled.", "Обновление отменено.", "העדכון בוטל.");
            progress.Value = 0;
            bytesText.Text = string.Empty;
        }
        catch (UnauthorizedAccessException)
        {
            status.Text = UpdateUiText.T(
                "Automatic installation requires a writable folder without elevation. Use the release page for manual deployment.",
                "Для автоматической установки нужна доступная папка без повышения прав. Используйте страницу релиза для ручной установки.",
                "להתקנה אוטומטית נדרשת תיקייה ניתנת לכתיבה ללא הרשאות מנהל. פתח את דף הגרסה להתקנה ידנית.");
            progress.Value = 0;
            bytesText.Text = string.Empty;
        }
        catch (Exception ex)
        {
            status.Text = UpdateUiText.T(
                "Update not installed: " + ex.Message + " Use the release page or Open folder if a verified package exists.",
                "Обновление не установлено: " + ex.Message + " Проверенный ZIP доступен через «Открыть папку».",
                "העדכון לא הותקן: " + ex.GetType().Name + ". הקובץ המאומת זמין בתיקייה.");
            progress.Value = 0;
            bytesText.Text = string.Empty;
        }
        finally
        {
            active.Dispose();
            active = null;
            Busy(false);
        }
    }
}
