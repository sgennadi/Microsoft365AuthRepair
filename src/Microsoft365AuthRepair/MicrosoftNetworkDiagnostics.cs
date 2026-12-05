using System.Drawing;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Fixed, credential-free requests to a limited commercial-cloud sample.
// No redirects, no certificate-validation override, no direct proxy bypass.
internal sealed record NetworkEndpointResult(string Host, string DnsState,
    string Outcome, int? HttpStatus, bool? ClockAcceptable)
{
    internal bool Reachable => Outcome == "HTTPS_RESPONSE";
    internal string Summary() =>
        Host + " | DNS=" + DnsState + " | " + Outcome +
        (HttpStatus is int status ? " (HTTP " + status + ")" : "") +
        " | HTTPS date alignment=" + (ClockAcceptable switch
        { true => "WITHIN_5_MIN", false => "OVER_5_MIN", _ => "UNKNOWN" }) +
        " | Sign-in NOT tested";
}

internal sealed record NetworkLocalHints(string UserManualProxy, string UserPac,
    string EnvironmentProxy, string ProxyPolicy, string WindowsTimeQuery)
{
    internal string Format() =>
        "Local proxy configuration hints (not effective per-request routes)" + Environment.NewLine +
        "  HKCU manual proxy: " + UserManualProxy + Environment.NewLine +
        "  HKCU PAC URL configured: " + UserPac + Environment.NewLine +
        "  HTTP(S)/ALL_PROXY environment present: " + EnvironmentProxy + Environment.NewLine +
        "  Per-machine proxy policy: " + ProxyPolicy + Environment.NewLine +
        "Windows Time status query: " + WindowsTimeQuery + Environment.NewLine +
        "A successful query does not establish successful synchronization. No source hostname or proxy URL is shown.";
}

internal sealed record MicrosoftNetworkSnapshot(NetworkEndpointResult[] Endpoints, NetworkLocalHints Hints)
{
    internal string Format()
    {
        var sb = new StringBuilder();
        sb.AppendLine("Microsoft 365 commercial-cloud sample (read-only)");
        sb.AppendLine("HEAD via configured HTTP route; standard TLS validation; no explicit credentials or cookies.");
        sb.AppendLine("DNS is the local resolver result. A proxy can resolve a destination itself.");
        sb.AppendLine("HTTP 401/404/405 may still show transport reachability; 403/407/429/5xx require review.");
        sb.AppendLine("The HTTPS Date check is advisory, not NTP measurement.");
        sb.AppendLine();
        foreach (var endpoint in Endpoints)
        {
            if (NetworkAssessment.Valid(endpoint)) sb.AppendLine(endpoint.Summary());
            var advice = NetworkAssessment.Interpret(endpoint);
            sb.AppendLine("  " + advice.Heading);
            sb.AppendLine("  " + advice.Explanation);
            sb.AppendLine("  " + advice.NextStep);
            sb.AppendLine();
        }
        sb.AppendLine();
        sb.AppendLine(Hints.Format());
        sb.AppendLine();
        sb.AppendLine("This is not an exhaustive endpoint allowlist, service-health test, browser test or Microsoft 365 authentication test.");
        return sb.ToString();
    }
}

internal static class MicrosoftNetworkProbe
{
    internal static readonly string[] Hosts =
    [
        "login.microsoftonline.com", "device.login.microsoftonline.com",
        "enterpriseregistration.windows.net", "outlook.office.com"
    ];
    // Separate OneDrive commercial/personal transport sample. No tenant
    // hostnames or URLs from account configuration are used.
    internal static readonly string[] OneDriveHosts =
    [
        "onedrive.live.com", "storage.live.com", "admin.onedrive.com",
        "oneclient.sfx.ms"
    ];
    internal const int RequestSeconds = 8;
    internal const int DnsSeconds = 5;
    internal const int TimeQuerySeconds = 7;

    internal static bool IsKnownOutcome(string outcome) => outcome is
        "HTTPS_RESPONSE" or "HTTP_REVIEW" or "PROXY_AUTH_REQUIRED" or
        "DNS_ERROR" or "TLS_ERROR" or "PROXY_TUNNEL_ERROR" or
        "CONNECTION_ERROR" or "HTTP_PROTOCOL_ERROR" or "AUTH_TRANSPORT_ERROR" or
        "TIMEOUT" or "UNAVAILABLE";

    internal static string ClassifyStatus(int status) => status switch
    {
        407 => "PROXY_AUTH_REQUIRED",
        403 or 429 or >= 500 and <= 599 => "HTTP_REVIEW",
        >= 200 and <= 499 => "HTTPS_RESPONSE",
        _ => "HTTP_REVIEW"
    };

    internal static string ClassifyError(HttpRequestError error) => error switch
    {
        HttpRequestError.NameResolutionError => "DNS_ERROR",
        HttpRequestError.SecureConnectionError => "TLS_ERROR",
        HttpRequestError.ProxyTunnelError => "PROXY_TUNNEL_ERROR",
        HttpRequestError.ConnectionError => "CONNECTION_ERROR",
        HttpRequestError.UserAuthenticationError => "AUTH_TRANSPORT_ERROR",
        HttpRequestError.HttpProtocolError or HttpRequestError.InvalidResponse or
            HttpRequestError.VersionNegotiationError or HttpRequestError.ResponseEnded or
            HttpRequestError.ConfigurationLimitExceeded => "HTTP_PROTOCOL_ERROR",
        _ => "UNAVAILABLE"
    };

    internal static bool? CompareDate(DateTimeOffset? server, DateTimeOffset local, string outcome) =>
        outcome == "HTTPS_RESPONSE" && server is { } utc
            ? Math.Abs((utc - local).TotalMinutes) <= 5 : null;

    internal static Uri FixedUri(string host)
    {
        if (!Hosts.Contains(host, StringComparer.Ordinal) && !OneDriveHosts.Contains(host, StringComparer.Ordinal))
            throw new ArgumentException("Only fixed Microsoft 365 destinations are permitted.");
        return new Uri("https://" + host + "/", UriKind.Absolute);
    }

    private static async Task<string> DnsAsync(string host, CancellationToken token)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(token);
        timeout.CancelAfter(TimeSpan.FromSeconds(DnsSeconds));
        try
        {
            // Never persist or return any resolved addresses.
            var addresses = await Dns.GetHostAddressesAsync(host, timeout.Token).ConfigureAwait(false);
            return addresses.Length > 0 ? "RESOLVED" : "NO_ADDRESS";
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { return "TIMEOUT"; }
        catch (SocketException) { return "RESOLUTION_FAILED"; }
        catch (Exception ex) when (ex is not OutOfMemoryException && ex is not OperationCanceledException)
        { return "UNAVAILABLE"; }
    }

    private static HttpClient CreateClient() => new(new HttpClientHandler
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseDefaultCredentials = false,
        UseProxy = true,
        DefaultProxyCredentials = null,
        MaxResponseHeadersLength = 32
    }) { Timeout = TimeSpan.FromSeconds(RequestSeconds) };

    private static async Task<NetworkEndpointResult> CheckAsync(string host, CancellationToken token)
    {
        var uri = FixedUri(host);
        var dns = DnsAsync(host, token);
        string outcome;
        int? status = null;
        bool? clock = null;
        try
        {
            using var client = CreateClient();
            using var request = new HttpRequestMessage(HttpMethod.Head, uri);
            using var response = await client.SendAsync(request,
                HttpCompletionOption.ResponseHeadersRead, token).ConfigureAwait(false);
            status = (int)response.StatusCode;
            outcome = ClassifyStatus(status.Value);
            clock = CompareDate(response.Headers.Date, DateTimeOffset.UtcNow, outcome);
        }
        catch (OperationCanceledException) when (!token.IsCancellationRequested) { outcome = "TIMEOUT"; }
        catch (HttpRequestException ex) { outcome = ClassifyError(ex.HttpRequestError); }
        catch (AuthenticationException) { outcome = "TLS_ERROR"; }
        catch (Exception ex) when (ex is not OutOfMemoryException && ex is not OperationCanceledException)
        { outcome = "UNAVAILABLE"; }
        return new(host, await dns.ConfigureAwait(false), outcome, status, clock);
    }

    internal static Task<NetworkEndpointResult> CheckLoginAsync(CancellationToken cancellationToken = default) =>
        CheckAsync(Hosts[0], cancellationToken);

    internal static Task<NetworkEndpointResult[]> CheckOneDriveAsync(CancellationToken cancellationToken = default) =>
        Task.WhenAll(OneDriveHosts.Select(host => CheckAsync(host, cancellationToken)));

    private static string ProxyFlag(object? value) => value switch
    {
        0 => "NO", 1 => "YES", null => "NOT_SET", _ => "UNKNOWN"
    };

    private static string PacFlag(object? value) => value switch
    {
        string s when !string.IsNullOrWhiteSpace(s) => "YES",
        string => "NO", null => "NOT_SET", _ => "UNKNOWN"
    };

    private static string TimeQuery()
    {
        try
        {
            var exe = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "w32tm.exe");
            if (!File.Exists(exe)) return "UNAVAILABLE";
            // Output may contain a private time-source name. Do not display,
            // persist or parse localized prose; only use the exit result.
            var result = ExternalCommand.Run(exe, ["/query", "/status"], TimeQuerySeconds);
            return result.ExitCode == 0 ? "QUERY_SUCCEEDED" : "QUERY_FAILED_OR_RESTRICTED";
        }
        catch (TimeoutException) { return "TIMEOUT"; }
        catch (UnauthorizedAccessException) { return "ACCESS_DENIED"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNAVAILABLE"; }
    }

    private static NetworkLocalHints ReadHints()
    {
        string manual = "UNKNOWN", pac = "UNKNOWN", policy = "UNKNOWN", env = "UNKNOWN";
        try
        {
            using var settings = Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\CurrentVersion\Internet Settings", writable: false);
            if (settings is not null)
            {
                manual = ProxyFlag(settings.GetValue("ProxyEnable"));
                pac = PacFlag(settings.GetValue("AutoConfigURL", null, RegistryValueOptions.DoNotExpandEnvironmentNames));
            }
            else manual = pac = "NOT_SET";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(
                @"Software\Policies\Microsoft\Windows\CurrentVersion\Internet Settings", writable: false);
            policy = key?.GetValue("ProxySettingsPerUser") switch
            {
                0 => "PER_MACHINE", 1 => "PER_USER", null => "NOT_SET", _ => "UNKNOWN"
            };
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        try
        {
            env = new[] { "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY" }.Any(name =>
                !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(name))) ? "YES" : "NO";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { }
        return new(manual, pac, env, policy, TimeQuery());
    }

    private static readonly object Sync = new();
    private static Task<MicrosoftNetworkSnapshot>? active;
    private static async Task<MicrosoftNetworkSnapshot> CaptureCore()
    {
        // At most four fixed requests and four resolver checks concurrently.
        var endpoints = Task.WhenAll(Hosts.Select(host => CheckAsync(host, CancellationToken.None)));
        var hints = Task.Run(ReadHints);
        await Task.WhenAll(endpoints, hints).ConfigureAwait(false);
        return new(await endpoints.ConfigureAwait(false), await hints.ConfigureAwait(false));
    }

    internal static Task<MicrosoftNetworkSnapshot> CaptureAsync()
    {
        lock (Sync)
        {
            if (active is null || active.IsCompleted) active = CaptureCore();
            return active;
        }
    }

    internal static bool SelfTest()
    {
        bool rejected = false;
        try { _ = FixedUri("login.microsoftonline.com.evil.test"); }
        catch (ArgumentException) { rejected = true; }
        var now = DateTimeOffset.UtcNow;
        var snapshot = new MicrosoftNetworkSnapshot(
            [new(Hosts[0], "RESOLVED", "HTTPS_RESPONSE", 401, true)],
            new("NO", "YES", "NO", "NOT_SET", "QUERY_SUCCEEDED"));
        return rejected && Hosts.Length == 4 && Hosts.Distinct(StringComparer.Ordinal).Count() == Hosts.Length &&
            Hosts.All(host => FixedUri(host).Scheme == "https" && FixedUri(host).Host == host) &&
            OneDriveHosts.Length == 4 && OneDriveHosts.Distinct(StringComparer.Ordinal).Count() == 4 &&
            OneDriveHosts.All(host => FixedUri(host).Scheme == "https" && FixedUri(host).Host == host) &&
            ClassifyStatus(200) == "HTTPS_RESPONSE" && ClassifyStatus(302) == "HTTPS_RESPONSE" &&
            ClassifyStatus(401) == "HTTPS_RESPONSE" && ClassifyStatus(404) == "HTTPS_RESPONSE" &&
            ClassifyStatus(405) == "HTTPS_RESPONSE" && ClassifyStatus(403) == "HTTP_REVIEW" &&
            ClassifyStatus(407) == "PROXY_AUTH_REQUIRED" && ClassifyStatus(429) == "HTTP_REVIEW" &&
            ClassifyStatus(503) == "HTTP_REVIEW" &&
            ClassifyError(HttpRequestError.NameResolutionError) == "DNS_ERROR" &&
            ClassifyError(HttpRequestError.SecureConnectionError) == "TLS_ERROR" &&
            ClassifyError(HttpRequestError.ProxyTunnelError) == "PROXY_TUNNEL_ERROR" &&
            CompareDate(now.AddMinutes(5), now, "HTTPS_RESPONSE") == true &&
            CompareDate(now.AddMinutes(6), now, "HTTPS_RESPONSE") == false &&
            CompareDate(now, now, "PROXY_AUTH_REQUIRED") is null &&
            CompareDate(null, now, "HTTPS_RESPONSE") is null &&
            ProxyFlag(1) == "YES" && ProxyFlag("private-proxy") == "UNKNOWN" &&
            PacFlag("https://private.example.test/pac") == "YES" &&
            !snapshot.Format().Contains("private.example.test", StringComparison.Ordinal) &&
            snapshot.Format().Contains("Sign-in NOT tested", StringComparison.Ordinal) &&
            !IsKnownOutcome("arbitrary user data");
    }
}

internal sealed class MicrosoftNetworkForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox output = new()
    {
        Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, WordWrap = true,
        ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
    };
    private readonly Button scan = UiTheme.CreateActionButton(T("Check network", "Проверить сеть", "בדוק רשת"), primary: true);
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy summary", "Копировать сводку", "העתק סיכום"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private bool checking;

    internal MicrosoftNetworkForm()
    {
        Text = T("Network & time", "Сеть и время", "רשת וזמן");
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(460, 330);
        ResponsiveLayout.FitInitialWindow(this, new Size(940, 600), new Size(1160, 820),
            widthFraction: 0.82, heightFraction: 0.76);
        description.Text = T(
            "Check four fixed Microsoft 365 commercial-cloud endpoints, DNS, HTTPS/TLS, local proxy configuration hints and Windows Time status. Requests respect the configured route and normal TLS validation. No credentials or report payload are submitted. A reachable endpoint does not verify sign-in; results belong to this process and Windows account.",
            "Проверка четырёх фиксированных серверов коммерческого Microsoft 365, DNS, HTTPS/TLS, признаков настройки proxy и Windows Time. Используются текущий маршрут и штатная проверка TLS. Учётные данные и диагностический отчёт не отправляются. Доступность сервера не подтверждает вход; проверяется контекст текущего процесса.",
            "בדיקת ארבע נקודות קצה קבועות של Microsoft 365 המסחרי, DNS, HTTPS/TLS, הגדרות proxy ומצב Windows Time. נעשה שימוש בנתיב המוגדר ובאימות TLS רגיל. לא נשלחים אישורים או דוח. זמינות אינה מאמתת כניסה; הבדיקה מתייחסת לחשבון שמפעיל את הכלי.");
        status.Text = T("Ready", "Готово", "מוכן");
        copy.Enabled = false;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14),
            ColumnCount = 1, RowCount = 4 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(description, 0, 0);
        root.Controls.Add(output, 0, 1);
        root.Controls.Add(status, 0, 2);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([scan, copy, close]);
        root.Controls.Add(actions, 0, 3);
        root.SizeChanged += (_, _) =>
            description.MaximumSize = status.MaximumSize = new Size(Math.Max(180,
                root.ClientSize.Width - root.Padding.Horizontal - 14), 0);
        Controls.Add(ResponsiveLayout.Center(this, root, 1150));
        UiIcons.SetWindowIcon(this);
        UiIcons.Assign(scan, UiGlyph.Search, primary: true);
        UiIcons.Assign(copy, UiGlyph.Save);
        UiIcons.TrackDpi(this);
        scan.Click += async (_, _) => await ScanAsync();
        close.Click += (_, _) => Close();
        CancelButton = close;
        copy.Click += (_, _) =>
        {
            try { if (output.TextLength != 0) Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable", "Буфер обмена недоступен", "הלוח אינו זמין"); }
        };
        FormClosing += (_, e) => { if (checking) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        output.RightToLeft = RightToLeft.No;
    }

    private async Task ScanAsync()
    {
        if (checking) return;
        checking = true;
        scan.Enabled = copy.Enabled = close.Enabled = false;
        output.Clear();
        status.Text = T("Checking network and time...", "Проверка сети и времени...", "בודק רשת וזמן...");
        try
        {
            var data = await MicrosoftNetworkProbe.CaptureAsync();
            output.Text = data.Format();
            status.Text = data.Endpoints.Length == MicrosoftNetworkProbe.Hosts.Length &&
                data.Endpoints.All(x => NetworkAssessment.Interpret(x).Finding == NetworkFinding.HttpsResponse)
                ? T("HTTPS responses received. See clock and other hints; sign-in is not verified.",
                    "Получены ответы HTTPS. Проверьте время и другие признаки; вход не подтверждён.",
                    "התקבלו תשובות HTTPS. בדוק שעון וממצאים נוספים; הכניסה לא אומתה.")
                : T("Some endpoint checks require review. See the details.",
                    "Часть проверок требует внимания. Смотрите подробности.", "חלק מהבדיקות דורשות סקירה.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { status.Text = T("Network check unavailable", "Проверка сети недоступна", "בדיקת רשת אינה זמינה"); }
        finally
        {
            checking = false;
            scan.Enabled = close.Enabled = true;
            copy.Enabled = output.TextLength != 0;
        }
    }

    internal static bool SelfTest()
    {
        using var form = new MicrosoftNetworkForm();
        form.CreateControl();
        return form.output.ReadOnly && form.output.TextLength == 0 &&
            !form.copy.Enabled && form.scan.Enabled &&
            UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 3);
    }
}
