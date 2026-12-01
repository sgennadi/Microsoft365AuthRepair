# Network & time diagnostics

Check & Diagnose uses the shared login endpoint probe (login.microsoftonline.com). Diagnostics & reports > Network & time explicitly checks four commercial-cloud destinations: login.microsoftonline.com, device.login.microsoftonline.com, enterpriseregistration.windows.net, and outlook.office.com.

The local DNS check and an HTTPS HEAD request run concurrently. DNS results contain categories only, never addresses. HTTPS uses the configured HTTP route, standard TLS certificate validation, no automatic redirects, no cookies and no explicit credentials. Proxy resolution and the actual transport can differ from those used by WAM, Outlook or the browser. The program does not test a direct path around the configured proxy. Time budgets are 5 seconds for DNS, 8 for HTTPS, 7 for the read-only Windows Time command plus existing subprocess teardown bounds.

The result distinguishes DNS, TLS, proxy tunnel, HTTP protocol, connection, timeout and HTTP response categories. HTTP 403, 407, 429 and 5xx require review; 401/404/405 can be normal for unauthenticated HEAD requests. Even a successful HEAD is not an authentication or service-health test. Smart Repair uses the login endpoint outcome to pause guided repairs when transport requires review. The five-minute HTTPS Date comparison is only advisory; no NTP synchronization is performed.

The explicit network window also reports static HKCU manual/PAC proxy configuration hints, environment proxy presence, machine proxy-policy scope, and the exit result of w32tm /query /status. No URLs from private proxy settings, time-source hostnames, IP addresses, registry content, response headers, account identifiers or raw error messages are retained or uploaded. PAC discovery/effective routes and WinHTTP settings are not fully enumerated. Windows Time query success does not prove synchronization. No DNS changes, proxy bypass, time correction, credential authentication, registry writes or policy changes are performed. These tests are a limited sample, not a full Microsoft 365 endpoint allowlist or sovereign-cloud validation.

Before/After now includes LoginTransportOutcome (22 fields total). CI exercises only pure classification and GUI initialization; real endpoint/proxy/TLS results require a pilot workstation.

References:
- https://learn.microsoft.com/en-us/microsoft-365/enterprise/urls-and-ip-address-ranges
- https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httprequesterror?view=net-10.0
- https://learn.microsoft.com/en-us/windows-server/networking/windows-time-service/windows-time-service-tools-and-settings
