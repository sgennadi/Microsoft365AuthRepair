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

internal enum RepairPreflightState { Finished, Unavailable, TimeLimit }
internal sealed record RepairPreflightAttempt(RepairPreflightState State, RepairPreflight? Snapshot);

internal static class RepairPreflightProbe
{
    internal const int RepairWaitSeconds = 30;
    private static Task<RepairPreflight?>? active;

    // Shared by Check and Repair. The slot tracks the real read, not a
    // caller's deadline; a repeated request never joins a stale read.
    internal static Task<RepairPreflight?> StartFreshAsync(bool currentUserContext,
        CancellationToken cancellationToken = default, DiagnosticPerformanceTracker? performance = null) =>
        ReadOnlyDiagnosticScan.SingleFlightAsync(ref active, async () =>
            await CollectAsync(currentUserContext, cancellationToken, performance).ConfigureAwait(false));

    internal static Task<RepairPreflightAttempt> RunForRepairAsync(bool currentUserContext) =>
        ObserveRepairAsync(StartFreshAsync(currentUserContext), TimeSpan.FromSeconds(RepairWaitSeconds));

    private static async Task<RepairPreflightAttempt> ObserveRepairAsync(
        Task<RepairPreflight?> task, TimeSpan budget)
    {
        try
        {
            var result = await task.WaitAsync(budget).ConfigureAwait(false);
            return result is null ? new(RepairPreflightState.Unavailable, null) :
                new(RepairPreflightState.Finished, result);
        }
        catch (TimeoutException) { return new(RepairPreflightState.TimeLimit, null); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new(RepairPreflightState.Unavailable, null); }
    }

    private static bool RepeatAfterTimeoutSelfTest(RepairPreflight good)
    {
        Task<RepairPreflight?>? slot = null;
        var pending = new TaskCompletionSource<RepairPreflight?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var original = ReadOnlyDiagnosticScan.SingleFlightAsync(ref slot, () => pending.Task);
        try
        {
            var timedOut = ObserveRepairAsync(original, TimeSpan.Zero).GetAwaiter().GetResult();
            if (timedOut.State != RepairPreflightState.TimeLimit || timedOut.Snapshot is not null)
                return false;
            // A different requested user context cannot attach to the old
            // request, nor use its data to authorize an operation.
            int duplicateStarts = 0;
            var repeat = ReadOnlyDiagnosticScan.SingleFlightAsync(ref slot, () =>
            {
                duplicateStarts++;
                return Task.FromResult<RepairPreflight?>(good with { CurrentUserContext = false });
            });
            var refused = ObserveRepairAsync(repeat, TimeSpan.Zero).GetAwaiter().GetResult();
            if (refused.State != RepairPreflightState.Unavailable || refused.Snapshot is not null ||
                duplicateStarts != 0 || !ReferenceEquals(slot, original)) return false;
            pending.SetResult(good);
            if (original.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() != good)
                return false;
            var freshValue = good with { CurrentUserContext = false };
            var fresh = ReadOnlyDiagnosticScan.SingleFlightAsync(ref slot,
                () => Task.FromResult<RepairPreflight?>(freshValue));
            var accepted = ObserveRepairAsync(fresh, TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
            return accepted.State == RepairPreflightState.Finished &&
                accepted.Snapshot == freshValue && accepted.Snapshot.BlocksFullReset;
        }
        finally { pending.TrySetResult(null); }
    }

    private static bool BoundedWaitSelfTest(RepairPreflight good)
    {
        var pending = new TaskCompletionSource<RepairPreflight?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var timeout = ObserveRepairAsync(pending.Task, TimeSpan.Zero).GetAwaiter().GetResult();
        var unavailable = ObserveRepairAsync(Task.FromResult<RepairPreflight?>(null), TimeSpan.Zero).GetAwaiter().GetResult();
        var failed = ObserveRepairAsync(Task.FromException<RepairPreflight?>(new IOException()),
            TimeSpan.Zero).GetAwaiter().GetResult();
        var completed = ObserveRepairAsync(Task.FromResult<RepairPreflight?>(good),
            TimeSpan.Zero).GetAwaiter().GetResult();
        bool stillRunning = !pending.Task.IsCompleted;
        pending.TrySetResult(good);
        return stillRunning && timeout.State == RepairPreflightState.TimeLimit && timeout.Snapshot is null &&
            unavailable.State == RepairPreflightState.Unavailable && unavailable.Snapshot is null &&
            failed.State == RepairPreflightState.Unavailable && failed.Snapshot is null &&
            completed.State == RepairPreflightState.Finished && completed.Snapshot == good;
    }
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
        bool currentUserContext, CancellationToken cancellationToken = default,
        DiagnosticPerformanceTracker? performance = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var services = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.WamServices,
            WamServiceProbe.CaptureAsync(cancellationToken));
        var profile = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.UserProfile,
            UserProfileHealth.CaptureAsync(currentUserContext, cancellationToken));
        // Start the approved HTTPS sample independently of local WTS/policy reads.
        // Both paths must leave the UI thread even when called directly by Repair.
        var transportTask = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.LoginHttps,
            Task.Run(() => MicrosoftNetworkProbe.CheckLoginAsync(cancellationToken), cancellationToken));
        var local = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.LocalPreflight, Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            var running = DetectOfficeApps();
            var session = currentUserContext ? RepairSessionScope.Capture() : RepairSessionObservation.Unverified;
            var policy = EnterprisePolicyProbe.Capture(currentUserContext);
            return (running, session, policy);
        }, cancellationToken));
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
        return BoundedWaitSelfTest(ok) && RepeatAfterTimeoutSelfTest(ok) && !ok.BlocksFullReset && !ok.NeedsNetworkReview &&
               blocked.BlocksFullReset && network.NeedsNetworkReview &&
               !(network with { MicrosoftLoginReachable = null }).NeedsNetworkReview &&
               (ok with { CurrentUserContext = false }).BlocksFullReset &&
               (ok with { ClockAcceptable = false }).BlocksFullReset &&
               (ok with { SessionObservation = RepairSessionObservation.SameUserOtherSession }).BlocksFullReset &&
               (ok with { SessionObservation = RepairSessionObservation.CurrentShellConflict }).BlocksFullReset &&
               (ok with { ProfileHealth = UserProfileHealthSnapshot.Unknown }).BlocksFullReset;
    }
}
