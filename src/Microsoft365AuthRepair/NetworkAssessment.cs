namespace Microsoft365AuthRepair;

// Local interpretation of the existing fixed-endpoint probe, not another
// network request. Never authorize repair from a transport finding.
internal enum NetworkFinding
{
    Unverified, HttpsResponse, LocalDnsUnverified, ClockReview, DnsFailure,
    TlsFailure, ProxyAuthentication, ProxyTunnel, ConnectionFailure,
    HttpAccessReview, HttpRateLimit, HttpServerReview, HttpOtherReview,
    ProtocolFailure, AuthenticationTransport, Timeout
}

internal sealed record NetworkAdvice(NetworkFinding Finding, string Heading, string Explanation, string NextStep);

internal static class NetworkAssessment
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);

    // Require a coherent, fixed-host observation. Arbitrary strings, private
    // URLs, raw exceptions and mismatched HTTP/outcome pairs are never echoed.
    internal static bool Valid(NetworkEndpointResult? e)
    {
        if (e is null ||
            !(MicrosoftNetworkProbe.Hosts.Contains(e.Host, StringComparer.Ordinal) ||
              MicrosoftNetworkProbe.OneDriveHosts.Contains(e.Host, StringComparer.Ordinal)) ||
            e.DnsState is not ("RESOLVED" or "NO_ADDRESS" or "TIMEOUT" or "RESOLUTION_FAILED" or "UNAVAILABLE") ||
            !MicrosoftNetworkProbe.IsKnownOutcome(e.Outcome)) return false;

        if (e.HttpStatus is int status)
            return status is >= 100 and <= 599 &&
                e.Outcome == MicrosoftNetworkProbe.ClassifyStatus(status) &&
                (e.Outcome == "HTTPS_RESPONSE" || e.ClockAcceptable is null);

        return e.ClockAcceptable is null &&
            e.Outcome is not ("HTTPS_RESPONSE" or "HTTP_REVIEW" or "PROXY_AUTH_REQUIRED");
    }

    internal static NetworkFinding Classify(NetworkEndpointResult? e)
    {
        if (!Valid(e) || e is null) return NetworkFinding.Unverified;
        return e.Outcome switch
        {
            "HTTPS_RESPONSE" when e.ClockAcceptable == false => NetworkFinding.ClockReview,
            "HTTPS_RESPONSE" when e.DnsState != "RESOLVED" => NetworkFinding.LocalDnsUnverified,
            "HTTPS_RESPONSE" => NetworkFinding.HttpsResponse,
            "PROXY_AUTH_REQUIRED" => NetworkFinding.ProxyAuthentication,
            "PROXY_TUNNEL_ERROR" => NetworkFinding.ProxyTunnel,
            "DNS_ERROR" => NetworkFinding.DnsFailure,
            "TLS_ERROR" => NetworkFinding.TlsFailure,
            "CONNECTION_ERROR" => NetworkFinding.ConnectionFailure,
            "HTTP_REVIEW" when e.HttpStatus == 403 => NetworkFinding.HttpAccessReview,
            "HTTP_REVIEW" when e.HttpStatus == 429 => NetworkFinding.HttpRateLimit,
            "HTTP_REVIEW" when e.HttpStatus is >= 500 and <= 599 => NetworkFinding.HttpServerReview,
            "HTTP_REVIEW" => NetworkFinding.HttpOtherReview,
            "HTTP_PROTOCOL_ERROR" => NetworkFinding.ProtocolFailure,
            "AUTH_TRANSPORT_ERROR" => NetworkFinding.AuthenticationTransport,
            "TIMEOUT" => NetworkFinding.Timeout,
            _ => NetworkFinding.Unverified
        };
    }

    // Only the login endpoint's coherent negative evidence may explain the
    // existing login-network gate. No borrowing evidence from Outlook/OneDrive
    // or treating a successful transport as a failed login.
    internal static NetworkAdvice ForLoginReview(NetworkEndpointResult? e) =>
        Interpret(e is { Reachable: false } && e.Host == MicrosoftNetworkProbe.Hosts[0] ? e : null);

    internal static NetworkAdvice Interpret(NetworkEndpointResult? e)
    {
        var finding = Classify(e);
        NetworkAdvice A(string title, string explanation, string next) =>
            new(finding, title, explanation, next);
        return finding switch
        {
            NetworkFinding.HttpsResponse => A(
                T("HTTPS response received", "Получен ответ HTTPS", "התקבלה תשובת HTTPS"),
                T("A response was received through the configured route. HTTP status alone does not verify authentication or service health.",
                    "Получен ответ по настроенному маршруту. HTTP-статус не подтверждает вход или исправность сервиса.",
                    "התקבלה תשובה בנתיב המוגדר. קוד HTTP אינו מאמת כניסה או תקינות שירות."),
                T("Check the actual affected app and the same account in the browser.",
                    "Проверьте проблемное приложение и тот же аккаунт в браузере.",
                    "בדוק את היישום המושפע ואת אותו חשבון בדפדפן.")),
            NetworkFinding.LocalDnsUnverified => A(
                T("HTTPS response; local DNS not verified", "HTTPS отвечает; локальный DNS не подтверждён", "התקבלה תשובת HTTPS; DNS מקומי לא אומת"),
                T("The HTTPS request received a response despite an unverified local resolver result. A proxy may resolve the destination itself.",
                    "Несмотря на неподтверждённый локальный DNS, получен ответ HTTPS. Proxy может разрешать имя самостоятельно.",
                    "התקבלה תשובת HTTPS למרות DNS מקומי לא מאומת. ייתכן שה-proxy פותר את השם."),
                T("Review DNS and the intended proxy/PAC route with IT. Do not assume direct access is required.",
                    "Проверьте DNS и предусмотренный маршрут proxy/PAC с IT. Не предполагайте, что нужен прямой доступ.",
                    "בדוק DNS ונתיב proxy/PAC עם IT. אין להניח שנדרש חיבור ישיר.")),
            NetworkFinding.ClockReview => A(
                T("HTTPS Date differs from Windows time", "Время HTTPS отличается от Windows", "שעת HTTPS שונה משעת Windows"),
                T("The response Date differs by more than five minutes. This is advisory, not an NTP measurement.",
                    "Время Date отличается более чем на пять минут. Это косвенный признак, не измерение NTP.",
                    "כותרת Date שונה ביותר מחמש דקות. זו אינדיקציה בלבד, לא מדידת NTP."),
                T("Review Windows Time synchronization before changing identity data.",
                    "Проверьте синхронизацию Windows Time до изменения данных авторизации.",
                    "בדוק סנכרון Windows Time לפני שינוי נתוני זהות.")),
            NetworkFinding.DnsFailure => A(
                T("Name resolution failed", "Ошибка разрешения имени DNS", "פתרון שם DNS נכשל"),
                T("The HTTP client reported a name-resolution error; the failing name may belong to the destination or configured proxy.",
                    "HTTP-клиент сообщил об ошибке разрешения имени сервера назначения или настроенного proxy.",
                    "לקוח HTTP דיווח על כשל בפתרון שם היעד או ה-proxy המוגדר."),
                T("Review DNS, VPN and proxy configuration; repeat Check after correction. Do not clear WAM caches.",
                    "Проверьте DNS, VPN и proxy; повторите Check после исправления. Не очищайте кеш WAM.",
                    "בדוק DNS, VPN ו-proxy וחזור על הבדיקה. אין לנקות מטמון WAM.")),
            NetworkFinding.TlsFailure => A(
                T("TLS connection failed", "Ошибка TLS-соединения", "חיבור TLS נכשל"),
                T("The client could not establish its normal secure connection. This does not identify the certificate, trust, protocol or network cause.",
                    "Клиент не установил штатное защищённое соединение. Конкретная причина — сертификат, доверие, протокол или сеть — не установлена.",
                    "לא נוצר חיבור מאובטח רגיל. לא זוהתה סיבת תעודה, אמון, פרוטוקול או רשת."),
                T("Ask IT to review time, certificate trust, TLS policy and inspection. Never disable certificate validation.",
                    "Проверьте с IT время, доверие сертификатам, TLS и инспекцию. Не отключайте проверку сертификатов.",
                    "בדוק עם IT שעון, אמון בתעודות, TLS ובדיקת תעבורה. אין לבטל אימות תעודות.")),
            NetworkFinding.ProxyAuthentication => A(
                T("Proxy authentication required (HTTP 407)", "Proxy требует авторизацию (HTTP 407)", "נדרש אימות proxy (HTTP 407)"),
                T("The configured route returned a proxy-authentication challenge. This is not a Microsoft 365 credential rejection.",
                    "Настроенный маршрут вернул запрос авторизации proxy. Это не отказ Microsoft 365 в авторизации.",
                    "הנתיב המוגדר החזיר דרישת אימות proxy. אין זו דחיית אישורי Microsoft 365."),
                T("Review the approved proxy authentication method with IT. Do not supply credentials to this probe or bypass the proxy.",
                    "Проверьте с IT разрешённый способ авторизации proxy. Не передавайте пароли тесту и не обходите proxy.",
                    "בדוק עם IT את שיטת אימות ה-proxy. אין למסור סיסמאות לבדיקה או לעקוף proxy.")),
            NetworkFinding.ProxyTunnel => A(
                T("Proxy tunnel failed", "Ошибка туннеля proxy", "מנהרת proxy נכשלה"),
                T("The HTTP client reported a proxy tunnel error; the intended route could not be established.",
                    "HTTP-клиент сообщил об ошибке туннеля proxy; предусмотренный маршрут не установлен.",
                    "לקוח HTTP דיווח על כשל במנהרת proxy; הנתיב המיועד לא נוצר."),
                T("Review proxy/PAC, allowed destinations and VPN with IT. Preserve existing security settings.",
                    "Проверьте с IT proxy/PAC, разрешённые адреса и VPN. Не меняйте настройки защиты автоматически.",
                    "בדוק proxy/PAC, יעדים מותרים ו-VPN עם IT. שמור על הגדרות האבטחה.")),
            NetworkFinding.ConnectionFailure => A(
                T("Connection could not be established", "Соединение не установлено", "לא ניתן ליצור חיבור"),
                T("A transport connection failed. The probe cannot distinguish a firewall, route, proxy or temporary network interruption.",
                    "Транспортное соединение не установлено. Тест не отличает firewall, маршрут, proxy и временный сбой.",
                    "חיבור תעבורה נכשל. הבדיקה אינה מבדילה בין חומת אש, נתיב, proxy ותקלה זמנית."),
                T("Review the work network and VPN; repeat Check before identity repair.",
                    "Проверьте рабочую сеть и VPN; повторите Check до ремонта авторизации.",
                    "בדוק רשת ארגונית ו-VPN; חזור על הבדיקה לפני תיקון זהות.")),
            NetworkFinding.HttpAccessReview => A(
                T("HTTP 403 — access requires review", "HTTP 403 — проверьте доступ", "HTTP 403 — בדוק גישה"),
                T("The route returned Forbidden. It may be an endpoint restriction, proxy or policy response; Conditional Access is not established.",
                    "Маршрут вернул Forbidden. Возможны ограничения адреса, proxy или политика; Conditional Access не подтверждён.",
                    "הנתיב החזיר Forbidden. ייתכן שזו הגבלת יעד, proxy או מדיניות; גישה מותנית לא אומתה."),
                T("Review the route and actual app error with IT. Do not bypass policy or reset tokens based on this response.",
                    "Проверьте маршрут и реальную ошибку приложения с IT. Не обходите политики и не сбрасывайте токены по этому ответу.",
                    "בדוק נתיב ושגיאת יישום עם IT. אין לעקוף מדיניות או לאפס אסימונים על סמך תשובה זו.")),
            NetworkFinding.HttpRateLimit => A(
                T("HTTP 429 — rate limit response", "HTTP 429 — ограничение частоты запросов", "HTTP 429 — הגבלת קצב"),
                T("A rate-limit response was observed; it does not identify which component imposed the limit.",
                    "Получен ответ об ограничении частоты; компонент, установивший ограничение, не определён.",
                    "התקבלה תשובת הגבלת קצב; הרכיב שהטיל אותה לא זוהה."),
                T("Avoid repeated automated requests or repair attempts. Review service/route status and retry manually later.",
                    "Избегайте повторных автоматических запросов и ремонтов. Проверьте сервис и маршрут; повторите вручную позднее.",
                    "הימנע מבקשות או תיקונים אוטומטיים חוזרים. בדוק שירות ונתיב ונסה ידנית מאוחר יותר.")),
            NetworkFinding.HttpServerReview => A(
                T("HTTP 5xx — server-side response", "HTTP 5xx — ошибка ответа сервера", "HTTP 5xx — תשובת שגיאת שרת"),
                T("A server or gateway returned a 5xx response. This does not prove a Microsoft service outage.",
                    "Сервер или шлюз вернул 5xx. Это не доказывает сбой сервиса Microsoft.",
                    "שרת או שער החזיר 5xx. אין זו הוכחה לתקלה בשירות Microsoft."),
                T("Review the intended network route and authorized service-health information. Do not repeat identity resets.",
                    "Проверьте сетевой маршрут и доступную информацию о состоянии сервисов. Не повторяйте сбросы авторизации.",
                    "בדוק נתיב רשת ומידע מורשה על מצב השירות. אין לחזור על איפוסי זהות.")),
            NetworkFinding.HttpOtherReview => A(
                T("HTTP response requires review", "Ответ HTTP требует проверки", "תשובת HTTP דורשת בדיקה"),
                T("An unexpected response was received. It is not evidence of local identity corruption.",
                    "Получен неожиданный ответ. Он не доказывает повреждение локальной авторизации.",
                    "התקבלה תשובה לא צפויה. אין זו הוכחה לנתוני זהות פגומים."),
                T("Review the response category and actual app behavior before repair.",
                    "Проверьте категорию ответа и поведение приложения до ремонта.",
                    "בדוק את סוג התשובה והתנהגות היישום לפני תיקון.")),
            NetworkFinding.ProtocolFailure => A(
                T("HTTP protocol error", "Ошибка протокола HTTP", "שגיאת פרוטוקול HTTP"),
                T("The HTTP client reported a protocol or response-processing failure.",
                    "HTTP-клиент сообщил об ошибке протокола или обработки ответа.",
                    "לקוח HTTP דיווח על כשל בפרוטוקול או בעיבוד תשובה."),
                T("Review the network route and proxy compatibility without changing TLS or identity settings.",
                    "Проверьте маршрут и совместимость proxy без изменения TLS или авторизации.",
                    "בדוק נתיב ותאימות proxy בלי לשנות TLS או הגדרות זהות.")),
            NetworkFinding.AuthenticationTransport => A(
                T("Transport authentication error", "Ошибка авторизации транспортного уровня", "שגיאת אימות תעבורה"),
                T("The HTTP client reported a transport authentication error, not a verified Microsoft account sign-in failure.",
                    "HTTP-клиент сообщил об ошибке авторизации транспорта, а не подтверждённой ошибке входа Microsoft.",
                    "לקוח HTTP דיווח על שגיאת אימות תעבורה, לא על כשל מאומת בכניסה ל-Microsoft."),
                T("Review the approved network authentication route with IT and compare the actual app error.",
                    "Проверьте с IT разрешённый маршрут сетевой авторизации и сравните с ошибкой приложения.",
                    "בדוק עם IT נתיב אימות רשת מאושר והשווה לשגיאת היישום.")),
            NetworkFinding.Timeout => A(
                T("Network check timed out", "Истекло время сетевой проверки", "תם זמן בדיקת הרשת"),
                T("The bounded request did not finish. No failing component has been established.",
                    "Ограниченный по времени запрос не завершился. Конкретный неисправный компонент не установлен.",
                    "הבקשה המוגבלת בזמן לא הושלמה. לא זוהה רכיב תקול."),
                T("Review connectivity and retry Check manually before cache reset.",
                    "Проверьте соединение и повторите Check вручную до сброса кеша.",
                    "בדוק קישוריות וחזור על הבדיקה ידנית לפני איפוס מטמון.")),
            _ => A(
                T("Microsoft network evidence unverified", "Сетевые данные Microsoft не подтверждены", "ממצאי רשת Microsoft לא אומתו"),
                T("The transport result is unavailable or inconsistent. No DNS, proxy, TLS, service or account cause is established.",
                    "Результат транспорта недоступен или противоречив. Причина DNS, proxy, TLS, сервиса или аккаунта не установлена.",
                    "תוצאת התעבורה חסרה או אינה עקבית. לא זוהתה סיבת DNS, proxy, TLS, שירות או חשבון."),
                T("Open Network & time for a fresh check. Do not reset identity caches based on missing evidence.",
                    "Откройте Network & time для свежей проверки. Не сбрасывайте кеш авторизации при отсутствии данных.",
                    "פתח רשת וזמן לבדיקה חדשה. אין לאפס מטמוני זהות ללא ממצאים."))
        };
    }

    internal static bool SelfTest()
    {
        string host = MicrosoftNetworkProbe.Hosts[0];
        NetworkEndpointResult E(string outcome, int? status = null, bool? clock = null, string dns = "RESOLVED") =>
            new(host, dns, outcome, status, clock);
        (NetworkEndpointResult Evidence, NetworkFinding Expected)[] cases =
        [
            (E("HTTPS_RESPONSE", 200, true), NetworkFinding.HttpsResponse),
            (E("HTTPS_RESPONSE", 401), NetworkFinding.HttpsResponse),
            (E("HTTPS_RESPONSE", 404), NetworkFinding.HttpsResponse),
            (E("HTTPS_RESPONSE", 405), NetworkFinding.HttpsResponse),
            (E("HTTPS_RESPONSE", 302), NetworkFinding.HttpsResponse),
            (E("HTTPS_RESPONSE", 200, true, "RESOLUTION_FAILED"), NetworkFinding.LocalDnsUnverified),
            (E("HTTPS_RESPONSE", 200, false, "TIMEOUT"), NetworkFinding.ClockReview),
            (E("DNS_ERROR", dns: "RESOLUTION_FAILED"), NetworkFinding.DnsFailure),
            (E("TLS_ERROR"), NetworkFinding.TlsFailure),
            (E("PROXY_AUTH_REQUIRED", 407), NetworkFinding.ProxyAuthentication),
            (E("PROXY_TUNNEL_ERROR"), NetworkFinding.ProxyTunnel),
            (E("CONNECTION_ERROR"), NetworkFinding.ConnectionFailure),
            (E("HTTP_REVIEW", 403), NetworkFinding.HttpAccessReview),
            (E("HTTP_REVIEW", 429), NetworkFinding.HttpRateLimit),
            (E("HTTP_REVIEW", 503), NetworkFinding.HttpServerReview),
            (E("HTTP_REVIEW", 101), NetworkFinding.HttpOtherReview),
            (E("HTTP_PROTOCOL_ERROR"), NetworkFinding.ProtocolFailure),
            (E("AUTH_TRANSPORT_ERROR"), NetworkFinding.AuthenticationTransport),
            (E("TIMEOUT"), NetworkFinding.Timeout),
            (E("UNAVAILABLE"), NetworkFinding.Unverified)
        ];
        NetworkEndpointResult[] malformed =
        [
            E("HTTPS_RESPONSE", 403),
            E("HTTP_REVIEW"),
            E("TLS_ERROR", 200),
            E("DNS_ERROR", clock: true),
            E("HTTPS_RESPONSE", 999),
            E("PROXY_AUTH_REQUIRED", 200),
            E("HTTPS_RESPONSE", 200) with { Host = "private.example.test" },
            E("HTTPS_RESPONSE", 200) with { DnsState = "private.example.test" },
            E("private.example.test")
        ];
        if (cases.Any(c => !Valid(c.Evidence) || Classify(c.Evidence) != c.Expected) ||
            malformed.Any(x => Valid(x) || Classify(x) != NetworkFinding.Unverified) ||
            Classify(null) != NetworkFinding.Unverified ||
            ForLoginReview(E("HTTPS_RESPONSE", 200)).Finding != NetworkFinding.Unverified ||
            ForLoginReview(E("TLS_ERROR") with { Host = MicrosoftNetworkProbe.Hosts[3] }).Finding != NetworkFinding.Unverified)
            return false;

        var wam = new WamHealthResult(WamHealthLevel.Healthy, "", "")
        { Signals = [new("BrokerPlugin", "", "", WamSignalState.Attention)] };
        var scenario = SignInScenarioEvidence.Empty with { Outlook = OutlookSymptom.NewLoading, Browser = SignInTrial.Works };
        var preflight = new RepairPreflight(true, false, null, false, "", null, "UNVERIFIED");
        string originalLanguage = UiStrings.Language;
        try
        {
            foreach (string language in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = language;
                foreach (var c in cases)
                {
                    var advice = Interpret(c.Evidence);
                    if (advice.Heading.Length == 0 || advice.Explanation.Length == 0 || advice.NextStep.Length == 0)
                        return false;
                    if (c.Evidence.Reachable) continue;
                    var pre = preflight with { LoginTransport = c.Evidence };
                    var decision = SmartRepairEngine.EvaluateScenario(wam, null, pre, true, null, scenario, true);
                    if (decision.Action != SmartRepairAction.ReviewNetwork || decision.SafeToOfferRepair ||
                        decision.Heading != advice.Heading) return false;
                    var assessment = RootCauseAnalyzer.Evaluate(wam, null, null, pre, null, scenario, true, true, false);
                    if (!assessment.Candidates.Any(x => x.Area == RootCauseArea.Network &&
                        x.Priority == RootCausePriority.ReviewFirst &&
                        x.Evidence.Any(y => y.Text.Contains(advice.Heading, StringComparison.Ordinal))))
                        return false;
                }
                foreach (var bad in malformed)
                {
                    var advice = Interpret(bad);
                    var snapshot = new MicrosoftNetworkSnapshot([bad],
                        new("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNAVAILABLE"));
                    if ((advice.Heading + advice.Explanation + advice.NextStep + snapshot.Format())
                        .Contains("private.example.test", StringComparison.Ordinal)) return false;
                }
            }
        }
        finally { UiStrings.Language = originalLanguage; }
        return true;
    }
}
