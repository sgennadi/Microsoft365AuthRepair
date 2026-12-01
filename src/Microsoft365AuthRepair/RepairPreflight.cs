using System.Diagnostics;
using System.Net.Http;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Informational read-only preflight. Never uploads user/device data and
// never treats a network probe as an authentication test.
internal sealed record RepairPreflight(
    bool CurrentUserContext, bool? MicrosoftLoginReachable,
    bool? ClockAcceptable, bool OfficeAppsRunning, string OfficeApps,
    bool? AppxDeploymentRestricted, string NetworkStatus)
{
    internal WamServiceSnapshot? Services { get; init; }
    internal UserProfileHealthSnapshot? ProfileHealth { get; init; }
    internal NetworkEndpointResult? LoginTransport { get; init; }
    internal bool BlocksFullReset =>
        !CurrentUserContext || ClockAcceptable == false || OfficeAppsRunning ||
        ProfileHealth is { ReadyForCleanup: false };
    internal bool NeedsNetworkReview => MicrosoftLoginReachable == false;
}

internal static class RepairPreflightProbe
{
    private static readonly string[] OfficeProcessNames =
        ["WINWORD", "EXCEL", "POWERPNT", "OUTLOOK", "ONENOTE", "MSACCESS",
         "MSPUB", "VISIO", "WINPROJ", "Teams", "ms-teams", "olk"];

    internal static (bool, string) DetectOfficeApps(int? sessionId = null)
    {
        var active = new List<string>();
        foreach (var processName in OfficeProcessNames)
        {
            try
            {
                var found = Process.GetProcessesByName(processName);
                try { if (found.Any(p => sessionId is null || p.SessionId == sessionId.Value)) active.Add(processName); }
                finally { foreach (var process in found) process.Dispose(); }
            }
            catch (Exception ex) when (sessionId is null &&
                ex is (InvalidOperationException or System.ComponentModel.Win32Exception)) { }
        }
        return (active.Count > 0, string.Join(", ", active.Distinct(StringComparer.OrdinalIgnoreCase)));
    }

    private static bool? ReadAppxRestriction()
    {
        try
        {
            // An explicit enterprise app deployment restriction is only a hint:
            // it is not proof that BrokerPlugin registration is blocked.
            using var policy = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Policies\Microsoft\Windows\Appx", writable: false);
            if (policy?.GetValue("BlockNonAdminUserInstall") is int i) return i == 1;
            return null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
            or System.Security.SecurityException or IOException) { return null; }
    }

    internal static async Task<RepairPreflight> CollectAsync(
        bool currentUserContext, CancellationToken cancellationToken = default)
    {
        var services = WamServiceProbe.CaptureAsync(cancellationToken);
        var profile = UserProfileHealth.CaptureAsync(currentUserContext, cancellationToken);
        var running = DetectOfficeApps();
        var restriction = ReadAppxRestriction();
        var transport = await MicrosoftNetworkProbe.CheckLoginAsync(cancellationToken)
            .ConfigureAwait(false);
        return new RepairPreflight(currentUserContext, transport.Reachable, transport.ClockAcceptable,
            running.Item1, running.Item2, restriction, transport.Summary())
        {
            Services = await services.ConfigureAwait(false),
            ProfileHealth = await profile.ConfigureAwait(false),
            LoginTransport = transport
        };
    }

    internal static bool SelfTest()
    {
        var ok = new RepairPreflight(true, true, true, false, "", null, "Reachable");
        var blocked = ok with { OfficeAppsRunning = true };
        var network = ok with { MicrosoftLoginReachable = false };
        return !ok.BlocksFullReset && !ok.NeedsNetworkReview &&
               blocked.BlocksFullReset && network.NeedsNetworkReview &&
               !(network with { MicrosoftLoginReachable = null }).NeedsNetworkReview &&
               (ok with { CurrentUserContext = false }).BlocksFullReset &&
               (ok with { ClockAcceptable = false }).BlocksFullReset &&
               (ok with { ProfileHealth = UserProfileHealthSnapshot.Unknown }).BlocksFullReset;
    }
}
