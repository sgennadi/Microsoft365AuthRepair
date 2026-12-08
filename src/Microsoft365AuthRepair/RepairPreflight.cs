using System.Diagnostics;
using System.Net.Http;

namespace Microsoft365AuthRepair;

// Informational read-only preflight. Never uploads user/device data and
// never treats a network probe as an authentication test.
internal sealed record RepairPreflight(
    bool CurrentUserContext, bool? MicrosoftLoginReachable,
    bool? ClockAcceptable, bool OfficeAppsRunning, string OfficeApps,
    bool? AppxDeploymentRestricted, string NetworkStatus)
{
    internal EnterprisePolicySnapshot? EnterprisePolicy { get; init; }
    internal bool NeedsPolicyReview => AppxDeploymentRestricted == true || EnterprisePolicy?.NeedsRepairReview == true;
    internal WamServiceSnapshot? Services { get; init; }
    internal UserProfileHealthSnapshot? ProfileHealth { get; init; }
    // Optional local GUI evidence; never participates in repair eligibility.
    internal DesktopEnvironmentSnapshot? DesktopEnvironment { get; init; }
    internal NetworkEndpointResult? LoginTransport { get; init; }
    internal RepairSessionObservation SessionObservation { get; init; }
    internal bool HasObservedSessionConflict => RepairSessionScope.Conflict(SessionObservation);
    internal bool BlocksFullReset =>
        !CurrentUserContext || HasObservedSessionConflict || ClockAcceptable == false || OfficeAppsRunning ||
        ProfileHealth is { ReadyForCleanup: false };
    internal bool NeedsNetworkReview => MicrosoftLoginReachable == false;
}

internal static class RepairPreflightProbe
{
    private static readonly string[] OfficeProcessNames =
        ["WINWORD", "EXCEL", "POWERPNT", "OUTLOOK", "ONENOTE", "MSACCESS",
         "MSPUB", "VISIO", "WINPROJ", "Teams", "ms-teams", "olk", "OneDrive"];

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

    internal static async Task<RepairPreflight> CollectAsync(
        bool currentUserContext, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var services = WamServiceProbe.CaptureAsync(cancellationToken);
        var profile = UserProfileHealth.CaptureAsync(currentUserContext, cancellationToken);
        // Start the approved HTTPS sample independently of local WTS/policy reads.
        // Both paths must leave the UI thread even when called directly by Repair.
        var transportTask = Task.Run(() => MicrosoftNetworkProbe.CheckLoginAsync(cancellationToken),
            cancellationToken);
        var local = Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var running = DetectOfficeApps();
            var session = currentUserContext ? RepairSessionScope.Capture() : RepairSessionObservation.Unverified;
            var policy = EnterprisePolicyProbe.Capture(currentUserContext);
            return (running, session, policy);
        }, cancellationToken);
        await Task.WhenAll(services, profile, transportTask, local).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        var (running, session, policy) = await local.ConfigureAwait(false);
        var transport = await transportTask.ConfigureAwait(false);
        return new RepairPreflight(currentUserContext, transport.Reachable, transport.ClockAcceptable,
            running.Item1, running.Item2, policy.AppxRestricted, transport.Summary())
        {
            EnterprisePolicy = policy,
            SessionObservation = session,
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
               (ok with { SessionObservation = RepairSessionObservation.SameUserOtherSession }).BlocksFullReset &&
               (ok with { SessionObservation = RepairSessionObservation.CurrentShellConflict }).BlocksFullReset &&
               (ok with { ProfileHealth = UserProfileHealthSnapshot.Unknown }).BlocksFullReset;
    }
}
