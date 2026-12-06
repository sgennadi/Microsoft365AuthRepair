using System.Drawing;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// A bounded, opt-in transport sample, not the Autodiscover protocol.
// https://learn.microsoft.com/en-us/exchange/architecture/client-access/autodiscover
// https://learn.microsoft.com/en-us/microsoft-365/enterprise/external-domain-name-system-records
internal static class OutlookAutodiscoverProbe
{
    internal const string CloudHost = "autodiscover.outlook.com";
    internal const string EndpointPath = "/autodiscover/autodiscover.xml";
    internal const int MaxDomain = 240;
    internal const int TimeoutSeconds = 10;

    internal sealed record Destination(string Label, string Host);
    internal sealed record Observation(string Label, string Dns, string Https, int? Status)
    {
        // Labels are fixed categories; do not expose the optional hostname,
        // addresses, Location header, exception text or response contents.
        internal string Format() => Label + " | DNS: " + Dns + " | HTTPS: " + Https +
            (Status is int code ? " (HTTP " + code.ToString(CultureInfo.InvariantCulture) + ")" : "");
    }

    internal static bool TryPlan(string? raw, out Destination[] plan)
    {
        plan = [];
        if (raw is null || raw.Length > MaxDomain) return false;
        var input = raw.Trim();
        if (input.Length == 0)
        {
            plan = [new("Microsoft commercial cloud", CloudHost)];
            return true;
        }

        // Accept only a DNS SMTP-domain name in ASCII/punycode form.
        // Never accept a mailbox, URL, IP address, port, path or query.
        string domain = input.ToLowerInvariant();
        if (domain.Length > MaxDomain || !domain.Contains('.') ||
            IPAddress.TryParse(domain, out _) || Uri.CheckHostName(domain) != UriHostNameType.Dns)
            return false;
        var labels = domain.Split('.');
        if (labels.Any(label => label.Length is < 1 or > 63 ||
            label[0] == '-' || label[^1] == '-' ||
            label.Any(c => !(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-'))) ||
            !labels[^1].Any(c => c is >= 'a' and <= 'z'))
            return false;

        plan =
        [
            new("Microsoft commercial cloud", CloudHost),
            new("SMTP domain root", domain),
            new("SMTP domain autodiscover host", "autodiscover." + domain)
        ];
        return true;
    }

    private static Uri Endpoint(Destination destination) =>
        new("https://" + destination.Host + EndpointPath, UriKind.Absolute);

    private static HttpClientHandler Handler() => new()
    {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseDefaultCredentials = false,
        Credentials = null,
        UseProxy = true,
        DefaultProxyCredentials = null,
        PreAuthenticate = false,
        ClientCertificateOptions = ClientCertificateOption.Manual,
        CheckCertificateRevocationList = true,
        MaxResponseHeadersLength = 32
    };

    private static HttpRequestMessage Request(Destination destination) =>
        new(HttpMethod.Head, Endpoint(destination));

    internal static string ClassifyStatus(int code) => code switch
    {
        407 => "PROXY_AUTH_REQUIRED",
        401 => "AUTH_REQUIRED",
        403 => "ACCESS_DENIED",
        >= 300 and < 400 => "REDIRECT_NOT_FOLLOWED",
        404 => "PATH_NOT_FOUND",
        405 => "METHOD_NOT_ALLOWED",
        429 => "THROTTLED",
        >= 500 and < 600 => "SERVER_ERROR",
        >= 200 and < 300 => "RESPONSE_RECEIVED",
        >= 400 and < 500 => "CLIENT_ERROR",
        _ => "HTTP_REVIEW"
    };

    private static async Task<string> ResolveAsync(string host)
    {
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        try
        {
            var addresses = await Dns.GetHostAddressesAsync(host, budget.Token).ConfigureAwait(false);
            return addresses.Length > 0 ? "RESOLVED" : "NO_ADDRESS";
        }
        catch (OperationCanceledException) { return "TIMEOUT"; }
        catch (SocketException) { return "RESOLUTION_FAILED"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNAVAILABLE"; }
    }

    private static async Task<Observation> CheckAsync(Destination destination, HttpClient client)
    {
        var dns = ResolveAsync(destination.Host);
        int? code = null;
        string outcome;
        using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(TimeoutSeconds));
        try
        {
            using var request = Request(destination);
            using var response = await client.SendAsync(request,
                HttpCompletionOption.ResponseHeadersRead, budget.Token).ConfigureAwait(false);
            code = (int)response.StatusCode;
            outcome = ClassifyStatus(code.Value);
        }
        catch (OperationCanceledException) { outcome = "TIMEOUT"; }
        catch (HttpRequestException ex) { outcome = MicrosoftNetworkProbe.ClassifyError(ex.HttpRequestError); }
        catch (AuthenticationException) { outcome = "TLS_ERROR"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { outcome = "UNAVAILABLE"; }
        return new(destination.Label, await dns.ConfigureAwait(false), outcome, code);
    }

    internal static async Task<Observation[]> CaptureAsync(string expectedSid, string domain)
    {
        OutlookToolsService.RequireTarget(expectedSid);
        if (!TryPlan(domain, out var plan))
            throw new ArgumentException("Invalid SMTP domain.");
        using var client = new HttpClient(Handler()) { Timeout = TimeSpan.FromSeconds(TimeoutSeconds) };
        // Do not repeat the same endpoint if the domain happens to equal
        // the cloud host; all other targets retain their fixed labels.
        var unique = plan.DistinctBy(d => d.Host, StringComparer.OrdinalIgnoreCase).ToArray();
        var result = await Task.WhenAll(unique.Select(destination => CheckAsync(destination, client))).ConfigureAwait(false);
        OutlookToolsService.RequireTarget(expectedSid);
        return result;
    }

    // Interpret only known categorical results of the explicitly approved
    // sample. HTTP challenges and redirects are not failed sign-in evidence.
    private static string Advice(Observation observation)
    {
        string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
        if (observation.Dns is not ("RESOLVED" or "NO_ADDRESS" or "TIMEOUT" or "RESOLUTION_FAILED" or "UNAVAILABLE") ||
            (observation.Status is int code
                ? code is < 100 or > 599 || observation.Https != ClassifyStatus(code)
                : !MicrosoftNetworkProbe.IsKnownOutcome(observation.Https) ||
                  observation.Https is "HTTPS_RESPONSE" or "HTTP_REVIEW" or "PROXY_AUTH_REQUIRED"))
            return T("Transport evidence unverified.", "Сетевые данные не подтверждены.", "נתוני תעבורה לא אומתו.");
        string finding = observation.Https switch
        {
            "PROXY_AUTH_REQUIRED" or "PROXY_TUNNEL_ERROR" => T(
                "Review the approved proxy route/authentication with IT; do not bypass it.",
                "Проверьте разрешённый маршрут и авторизацию proxy с IT; не обходите его.",
                "בדוק את נתיב ואימות ה-proxy המאושר עם IT; אין לעקוף אותו."),
            "TLS_ERROR" => T(
                "Review system time, certificate trust and TLS inspection; never disable validation.",
                "Проверьте время, доверие сертификатам и TLS-инспекцию; не отключайте проверку.",
                "בדוק שעון, אמון בתעודות ובדיקת TLS; אין לבטל אימות."),
            "DNS_ERROR" => T(
                "Review DNS/VPN and proxy name resolution.",
                "Проверьте DNS/VPN и разрешение имён proxy.",
                "בדוק DNS/VPN ופתרון שמות proxy."),
            "AUTH_REQUIRED" => T(
                "HTTP 401 may be expected for an unauthenticated request; it does not test credentials.",
                "HTTP 401 может быть ожидаемым без авторизации; учётные данные не проверялись.",
                "HTTP 401 עשוי להיות צפוי ללא אימות; פרטי כניסה לא נבדקו."),
            "REDIRECT_NOT_FOLLOWED" => T(
                "A redirect was received, not followed. Review the intended Exchange discovery route with IT.",
                "Получено перенаправление, переход не выполнялся. Сверьте маршрут Autodiscover с IT.",
                "התקבלה הפניה שלא בוצעה. בדוק את נתיב הגילוי מול IT."),
            "PATH_NOT_FOUND" or "METHOD_NOT_ALLOWED" => T(
                "This HEAD path or method was not accepted. Actual Autodiscover uses a different exchange; this is not proof of a broken service.",
                "Этот путь или метод HEAD не принят. Реальный Autodiscover использует другой обмен; это не доказывает неисправность сервиса.",
                "נתיב או שיטת HEAD לא התקבלו. גילוי בפועל משתמש בחילוף אחר; אין זו הוכחה לשירות פגום."),
            "THROTTLED" or "SERVER_ERROR" => T(
                "Review the service route with IT and retry later, without repeated identity resets.",
                "Проверьте маршрут сервиса с IT и повторите позже, без повторных сбросов авторизации.",
                "בדוק את נתיב השירות עם IT ונסה מאוחר יותר ללא איפוסי זהות חוזרים."),
            "ACCESS_DENIED" => T(
                "The route returned HTTP 403. Review access restrictions; no account sign-in was attempted.",
                "Маршрут вернул HTTP 403. Проверьте ограничения доступа; вход в аккаунт не выполнялся.",
                "הנתיב החזיר HTTP 403. בדוק הגבלות גישה; לא בוצעה כניסה לחשבון."),
            "RESPONSE_RECEIVED" => T(
                "HTTPS replied; the real discovery protocol and sign-in remain unverified.",
                "HTTPS ответил; фактический протокол Autodiscover и вход не подтверждены.",
                "HTTPS הגיב; פרוטוקול הגילוי והכניסה בפועל לא אומתו."),
            "TIMEOUT" or "CONNECTION_ERROR" => T(
                "Review connectivity and the configured proxy/VPN route; repeat the sample when stable.",
                "Проверьте соединение и маршрут proxy/VPN; повторите тест после стабилизации.",
                "בדוק קישוריות ונתיב proxy/VPN וחזור על הדגימה לאחר התייצבות."),
            _ => T("Review this transport result with IT; it is not an authentication diagnosis.",
                "Проверьте этот сетевой результат с IT; это не диагноз авторизации.",
                "בדוק תוצאת תעבורה זו עם IT; אין זו אבחנת אימות.")
        };
        return observation.Status.HasValue && observation.Dns != "RESOLVED"
            ? finding + " " + T("Local DNS is unverified; a proxy may resolve the destination independently.",
                "Локальный DNS не подтверждён; proxy может разрешать имя самостоятельно.",
                "DNS מקומי לא אומת; ייתכן שה-proxy פותר את היעד בעצמו.")
            : finding;
    }

    internal static string Format(Observation[] observations)
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine("Autodiscover transport sample (unauthenticated HTTPS HEAD)");
        sb.AppendLine();
        foreach (var observation in observations)
        {
            sb.AppendLine(observation.Format());
            sb.AppendLine(Advice(observation));
        }
        sb.AppendLine();
        sb.Append("DNS uses the local resolver; a configured HTTP proxy may resolve independently. HTTP responses indicate a response on this route, not successful discovery. " +
            "Redirects are not followed. No mailbox address, body, cookie or supplied credentials. Normal certificate validation; no proxy bypass. " +
            "SCP, SRV, effective policy, service identity beyond standard TLS, mailbox access and sign-in are NOT verified.");
        return sb.ToString();
    }

    internal static bool SelfTest()
    {
        if (!TryPlan("", out var cloud) || cloud.Length != 1 || cloud[0].Host != CloudHost ||
            !TryPlan("Example.COM", out var tenant) || tenant.Length != 3 ||
            tenant[1].Host != "example.com" || tenant[2].Host != "autodiscover.example.com" ||
            !TryPlan("xn--bcher-kva.example", out _)) return false;
        string[] bad = ["user@example.com", "https://example.com", "example.com:443", "example.com/path",
            "example.com?x=1", "example.com#fragment", "127.0.0.1", "[::1]", "localhost",
            "example..com", "-example.com", "example-.com", "example.com.", "a_b.com",
            "exa mple.com", "example.com\\path", "a.123", new string('a', 64) + ".com", new string('a', MaxDomain + 1)];
        if (bad.Any(input => TryPlan(input, out _))) return false;
        using var handler = Handler();
        using var request = Request(tenant[2]);
        var report = Format([new("SMTP domain autodiscover host", "RESOLVED", ClassifyStatus(302), 302)]);
        return request.Method == HttpMethod.Head && request.Content is null &&
            request.Headers.Authorization is null &&
            request.RequestUri?.AbsoluteUri == "https://autodiscover.example.com/autodiscover/autodiscover.xml" &&
            !handler.AllowAutoRedirect && !handler.UseCookies && !handler.UseDefaultCredentials &&
            handler.Credentials is null && handler.DefaultProxyCredentials is null &&
            handler.UseProxy && handler.ServerCertificateCustomValidationCallback is null &&
            handler.ClientCertificateOptions == ClientCertificateOption.Manual &&
            handler.ClientCertificates.Count == 0 &&
            ClassifyStatus(200) == "RESPONSE_RECEIVED" && ClassifyStatus(401) == "AUTH_REQUIRED" &&
            ClassifyStatus(403) == "ACCESS_DENIED" && ClassifyStatus(404) == "PATH_NOT_FOUND" &&
            ClassifyStatus(405) == "METHOD_NOT_ALLOWED" && ClassifyStatus(407) == "PROXY_AUTH_REQUIRED" &&
            ClassifyStatus(429) == "THROTTLED" && ClassifyStatus(503) == "SERVER_ERROR" &&
            Advice(new("Microsoft commercial cloud", "RESOLVED", "AUTH_REQUIRED", 401)) !=
                Advice(new("Microsoft commercial cloud", "RESOLVED", "PROXY_AUTH_REQUIRED", 407)) &&
            Advice(new("Microsoft commercial cloud", "TIMEOUT", "AUTH_REQUIRED", 401)).Length >
                Advice(new("Microsoft commercial cloud", "RESOLVED", "AUTH_REQUIRED", 401)).Length &&
            Advice(new("Microsoft commercial cloud", "RESOLVED", "AUTH_REQUIRED", 403)) ==
                Advice(new("Microsoft commercial cloud", "UNAVAILABLE", "UNAVAILABLE", 999)) &&
            report.Contains("REDIRECT_NOT_FOLLOWED", StringComparison.Ordinal) &&
            !report.Contains("example.com", StringComparison.OrdinalIgnoreCase);
    }
}

internal sealed class OutlookAutodiscoverForm : Form
{
    private readonly DesktopUser target;
    private readonly bool allowed;
    private bool working;
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label description = UiTheme.Caption(string.Empty);
    private readonly Label status = UiTheme.Caption(string.Empty);
    private readonly TextBox domain = new()
    {
        Dock = DockStyle.Top, MaxLength = OutlookAutodiscoverProbe.MaxDomain, RightToLeft = RightToLeft.No,
        PlaceholderText = "example.com", AccessibleName = T("Optional SMTP domain", "Почтовый домен (необязательно)", "תחום SMTP אופציונלי")
    };
    private readonly TextBox output = new()
    {
        Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
        ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window
    };
    private readonly Button check = AppToolsLayout.CheckButton();
    private readonly Button copy = AppToolsLayout.CopyButton();
    private readonly Button close = AppToolsLayout.CloseButton();

    internal OutlookAutodiscoverForm(DesktopUser target, bool elevated)
    {
        this.target = target;
        allowed = OutlookToolsService.ContextAllowed(elevated, target.Verified, target.SameAsProcess);
        AppToolsLayout.Configure(this, "Autodiscover");
        description.Text = allowed
            ? T("Optional SMTP domain only (not an email address). Leave blank for the Microsoft commercial-cloud sample. DNS and HTTPS requests require your explicit approval. The domain is not saved or exported by this tool.",
                "Необязательно: только почтовый домен (не адрес почты). Пустое поле — проверка Microsoft 365. DNS и HTTPS требуют отдельного согласия. Домен не сохраняется и не экспортируется программой.",
                "תחום SMTP בלבד (לא כתובת דוא\"ל), אופציונלי. שדה ריק יבדוק את ענן Microsoft. בקשות DNS ו-HTTPS מחייבות אישור מפורש. התחום לא נשמר ולא מיוצא.")
            : T("Open as the affected desktop user.", "Откройте от имени нужного пользователя.", "פתח כמשתמש שולחן העבודה המושפע.");
        var input = new TableLayoutPanel
        {
            Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 1, RowCount = 2, Margin = new Padding(0, 0, 0, 6)
        };
        input.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        input.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        input.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        input.Controls.Add(UiTheme.Caption(domain.AccessibleName!), 0, 0);
        input.Controls.Add(domain, 0, 1);
        AppToolsLayout.Mount(this, "Autodiscover", description, output, status,
            AppToolsLayout.Actions(), check, copy, close, progress: input);
        status.Text = T("Not checked. No network request sent.", "Не проверено. Сетевые запросы не отправлены.", "לא נבדק. לא נשלחה בקשת רשת.");
        domain.TextChanged += (_, _) =>
        {
            output.Clear();
            status.Text = T("Not checked. No request for this input.", "Не проверено. Запрос для этого значения не отправлен.", "לא נבדק. לא נשלחה בקשה עבור קלט זה.");
            UpdateButtons();
        };
        check.Click += async (_, _) => await CheckAsync();
        copy.Click += (_, _) =>
        {
            try { if (copy.Enabled && output.TextLength > 0) Clipboard.SetText(output.Text); }
            catch (System.Runtime.InteropServices.ExternalException)
            { status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (working) e.Cancel = true; };
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        domain.RightToLeft = RightToLeft.No;
        UiIcons.TrackDpi(this);
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        check.Enabled = allowed && !working && OutlookAutodiscoverProbe.TryPlan(domain.Text, out _);
        domain.Enabled = allowed && !working;
        copy.Enabled = allowed && !working && output.TextLength > 0;
        close.Enabled = !working;
    }

    private async Task CheckAsync()
    {
        if (working || !allowed || !OutlookAutodiscoverProbe.TryPlan(domain.Text, out var plan)) return;
        try { OutlookToolsService.RequireTarget(target.Sid); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            status.Text = T("User context unavailable. No requests sent.", "Контекст пользователя недоступен. Запросы не отправлены.", "הקשר המשתמש לא זמין. לא נשלחו בקשות.");
            return;
        }
        string selected = domain.Text;
        var prompt = T("Send DNS lookups and credential-free HTTPS HEAD requests to these hosts using the configured network route? DNS resolvers, proxies and servers may log the hostnames. No redirects will be followed. Only test domains you are authorized to check.",
            "Отправить DNS-запросы и HTTPS HEAD без учётных данных на указанные узлы по настроенному сетевому маршруту? DNS, прокси и серверы могут регистрировать имена узлов. Переход по перенаправлениям отключён. Проверяйте только разрешённые домены.",
            "לשלוח שאילתות DNS ובקשות HTTPS HEAD ללא פרטי כניסה ליעדים אלו במסלול הרשת המוגדר? שרתי DNS, פרוקסי ושרתים עשויים לתעד שמות מתחם. הפניות לא יבוצעו. בדוק רק תחומים מורשים.") +
            Environment.NewLine + Environment.NewLine +
            string.Join(Environment.NewLine, plan.Select(destination => destination.Host).Distinct(StringComparer.OrdinalIgnoreCase));
        if (MessageBox.Show(this, prompt, Text, MessageBoxButtons.YesNo,
            MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        working = true;
        output.Clear();
        UpdateButtons();
        status.Text = T("Checking DNS and HTTPS...", "Проверка DNS и HTTPS...", "בודק DNS ו-HTTPS...");
        try
        {
            var observations = await Task.Run(() => OutlookAutodiscoverProbe.CaptureAsync(target.Sid, selected));
            output.Text = OutlookAutodiscoverProbe.Format(observations);
            status.Text = T("Transport sample complete. Actual Outlook sign-in not tested.", "Сетевая проверка завершена. Вход в Outlook не проверен.", "בדיקת התעבורה הסתיימה. הכניסה ל-Outlook לא נבדקה.");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            status.Text = T("Network sample unavailable. No sign-in result.", "Сетевая проверка недоступна. Результата входа нет.", "בדיקת רשת לא זמינה. אין תוצאת כניסה.");
        }
        finally { working = false; UpdateButtons(); }
    }

    internal static bool SelfTest()
    {
        using var form = new OutlookAutodiscoverForm(new DesktopUser("UI self-test", "", false), true);
        form.CreateControl();
        return AppToolsLayout.Verify(form, form.check, form.copy, form.close, form.output) &&
            !form.check.Enabled && !form.copy.Enabled && !form.domain.Enabled && form.close.Enabled &&
            form.output.TextLength == 0 && UiIcons.Verify(form) && UiTheme.VerifyButtons(form, 3);
    }
}
