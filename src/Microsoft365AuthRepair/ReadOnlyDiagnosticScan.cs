using System.Threading;

namespace Microsoft365AuthRepair;

// The four probes are READ ONLY. Windows WMI and PowerShell may hang outside
// our process. A bounded UI wait prevents one slow provider hiding every other
// finished result. On timeout pending reads may finish in the background;
// they never mutate Office, TPM, WAM or identity state.
internal sealed record ReadOnlyDiagnosticResult(
    string WamReport,
    OfficeLicenseSnapshot? OfficeLicense,
    OfficeActivationHealth? OfficeActivation,
    RepairPreflight? Preflight,
    TpmBitLockerSnapshot DeviceProtection,
    string[] UnverifiedSections,
    bool ReachedDeadline)
{
    // Optional current-user GUI evidence, not required for unrelated repair.
    internal WebView2RuntimeSnapshot? WebView2 { get; init; }
    internal RecentRepairSnapshot? RecentHistory { get; init; }
    internal OutlookProcessSnapshot? OutlookProcesses { get; init; }
    internal ClassicOutlookEvidence? ClassicOutlook { get; init; }
    internal DiagnosticPerformanceSnapshot? Performance { get; init; }
}

internal sealed record DiagnosticSectionProgress(int Completed, int Total, string LastCompleted, bool Verified);

internal static class ReadOnlyDiagnosticScan
{
    internal const int MaxWaitSeconds = 60;
    internal const int TotalSections = 4;

    private sealed record OfficeResult(OfficeLicenseSnapshot? License,
        OfficeActivationHealth? Activation)
    {
        internal bool Complete => License is not null && Activation is not null;
    }

    private static readonly TimeSpan OfficeInventoryBudget = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan OfficeActivationBudget = TimeSpan.FromSeconds(20);

    private static readonly object Sync = new();
    private static Task<string?>? wamInFlight;
    private static Task<OfficeLicenseSnapshot?>? officeInventoryInFlight;
    private static Task<OfficeActivationHealth?>? officeActivationInFlight;
    private static Task<WebView2RuntimeSnapshot?>? webView2InFlight;
    private static Task<RecentRepairSnapshot?>? historyInFlight;
    private static Task<OutlookProcessSnapshot?>? outlookInFlight;
    private static Task<ClassicOutlookEvidence?>? classicOutlookInFlight;
    private static Task<DesktopEnvironmentSnapshot?>? desktopEnvironmentInFlight;
    private static Task<DeviceProbeRun?>? deviceInFlight;

    // Drop UI references deterministically when the owning scan ends.
    private sealed class ProgressRelay<T>(IProgress<T>? sink) : IProgress<T>, IDisposable
    {
        private IProgress<T>? target = sink;
        public void Report(T value) => Volatile.Read(ref target)?.Report(value);
        public void Dispose() => Interlocked.Exchange(ref target, null);
    }

    private sealed class InlineProgress<T>(Action<T> report) : IProgress<T>
    {
        public void Report(T value) => report(value);
    }

    internal static Task<RecentRepairSnapshot?> StartHistory(DesktopUser target) =>
        SingleFlight(ref historyInFlight, () => RecentRepairAdvice.Capture(target));


    // A timed-out provider can remain blocked. Do not start unlimited
    // duplicates, and never publish a result from an earlier scan as fresh
    // evidence. Report this section unavailable until the previous read ends.
    internal static Task<T?> SingleFlight<T>(ref Task<T?>? slot, Func<T> read)
        where T : class =>
        SingleFlightAsync(ref slot, () => Task.FromResult<T?>(read()));

    internal static Task<T?> SingleFlightAsync<T>(ref Task<T?>? slot, Func<Task<T?>> read)
        where T : class
    {
        lock (Sync)
        {
            if (slot is not null && !slot.IsCompleted)
                return Task.FromResult<T?>(null);
            slot = Task.Run(async () =>
            {
                try { return await read().ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // Exceptions and raw diagnostic strings must not be
                    // forwarded to the UI or the anonymous report.
                    return null;
                }
            });
            return slot;
        }
    }

    private static Task<string?> StartWam(DiagnosticPerformanceTracker performance) =>
        SingleFlight(ref wamInFlight, () => Repair.DiagnoseReport(performance));

    private static async Task<T?> ObserveOfficeAsync<T>(Task<T?> task, TimeSpan budget,
        CancellationToken token) where T : class
    {
        try { return await task.WaitAsync(budget, token).ConfigureAwait(false); }
        catch (OperationCanceledException) when (token.IsCancellationRequested) { throw; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    private static async Task<OfficeResult> CompleteOfficeAsync(
        Task<OfficeLicenseSnapshot?> inventory, Func<OfficeLicenseSnapshot, Task<OfficeActivationHealth?>> activate,
        TimeSpan inventoryBudget, TimeSpan activationBudget, CancellationToken token,
        DiagnosticPerformanceTracker? performance = null)
    {
        var license = await DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.OfficeInventory,
            ObserveOfficeAsync(inventory, inventoryBudget, token)).ConfigureAwait(false);
        token.ThrowIfCancellationRequested();
        if (license is null) return new(null, null);
        var activation = await DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.OfficeActivation,
            ObserveOfficeAsync(activate(license), activationBudget, token)).ConfigureAwait(false);
        return new(license, activation);
    }

    private static Task<OfficeResult> StartOffice(bool currentUser, CancellationToken token,
        DiagnosticPerformanceTracker performance) =>
        CompleteOfficeAsync(
            SingleFlight(ref officeInventoryInFlight, () => OfficeLicenseDiagnostics.Capture(currentUser)),
            license => SingleFlight(ref officeActivationInFlight, () => OfficeActivationProbe.Capture(license, currentUser)),
            OfficeInventoryBudget, OfficeActivationBudget, token, performance);

    private static T? Successful<T>(Task<T?> task) where T : class =>
        task.IsCompletedSuccessfully ? task.Result : null;

    // Core evidence and its timing must agree at the observation boundary.
    // A provider which was pending when the snapshot froze cannot contribute
    // a newly completed result, even if its Task is now successful.
    private static T? ObservedCore<T>(Task<T?> task, DiagnosticPerformanceSnapshot timing,
        DiagnosticCoreStage stage) where T : class =>
        timing.Stages.Any(x => x.Stage == stage && x.State != DiagnosticTimingState.Pending) &&
        task.IsCompletedSuccessfully ? task.Result : null;

    private static async Task<(bool Deadline, DiagnosticPerformanceSnapshot Timing)> AwaitCoreAsync(
        Task completion, TimeSpan budget, CancellationToken token, DiagnosticPerformanceTracker performance)
    {
        bool deadline = false;
        try
        {
            token.ThrowIfCancellationRequested();
            try { await completion.WaitAsync(budget, token).ConfigureAwait(false); }
            catch (TimeoutException) { deadline = true; }
            token.ThrowIfCancellationRequested();
        }
        finally
        {
            // Freeze on cancellation/failure as well. A stuck provider may
            // outlive the caller; its later timing callbacks are ignored.
            performance.Freeze();
        }
        return (deadline, performance.Freeze());
    }

    private static Task Track<T>(Task<T> task, Action<bool> completed)
    {
        // Never confuse a completed but failed provider with verified data.
        // Result is only inspected on a successfully completed Task.
        return task.ContinueWith(t =>
            completed(t.IsCompletedSuccessfully && t.Result is not null),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
    }

    internal static async Task<ReadOnlyDiagnosticResult> RunAsync(
        bool currentDesktopUser,
        IProgress<DiagnosticSectionProgress>? progress,
        CancellationToken cancellationToken = default,
        IProgress<DeviceProbeProgress>? deviceProgress = null,
        TimeSpan? maxWait = null,
        DesktopUser? webView2Target = null, bool reviewClassicOutlook = false)
    {
        var wait = maxWait ?? TimeSpan.FromSeconds(MaxWaitSeconds);
        if (wait <= TimeSpan.Zero) throw new ArgumentOutOfRangeException(nameof(maxWait));

        cancellationToken.ThrowIfCancellationRequested();
        var completed = 0;
        var performance = new DiagnosticPerformanceTracker();
        using var sectionRelay = new ProgressRelay<DiagnosticSectionProgress>(progress);
        using var deviceRelay = new ProgressRelay<DeviceProbeProgress>(deviceProgress);
        void Finished(DiagnosticCoreStage stage, string section, bool verified)
        {
            performance.Finish(stage, verified);
            int n = Interlocked.Increment(ref completed);
            sectionRelay.Report(new(n, TotalSections, section, verified));
        }

        // Start independent components concurrently. TPM, BitLocker, Device
        // Guard and RWDC are isolated in individually timed subprocesses, so
        // one blocked WMI provider does not consume the global 60-second budget.
        var wam = StartWam(performance);
        var office = StartOffice(currentDesktopUser, cancellationToken, performance);
        // Parallel optional read; never launch an SDK worker or installer here.
        // Late evidence is discarded and cannot extend the four-section scan.
        var webView2 = currentDesktopUser && webView2Target is { } target
            ? SingleFlight(ref webView2InFlight, () => WebView2RuntimeProbe.Capture(target))
            : Task.FromResult<WebView2RuntimeSnapshot?>(null);
        var history = currentDesktopUser && webView2Target is { } historyTarget
            ? StartHistory(historyTarget) : Task.FromResult<RecentRepairSnapshot?>(null);
        // Optional GUI-only observation. Never wait for it beyond the
        // existing core check or reuse an older in-flight observation.
        var outlook = currentDesktopUser && webView2Target is { } outlookTarget
            ? SingleFlight(ref outlookInFlight, () => OutlookProcessHealth.Capture(outlookTarget.Sid))
            : Task.FromResult<OutlookProcessSnapshot?>(null);
        // Only when the selected GUI symptom concerns Classic Outlook.
        // Fixed HKCU keys, no network or new required scan section.
        var classic = currentDesktopUser && reviewClassicOutlook && webView2Target is { } classicTarget
            ? SingleFlight(ref classicOutlookInFlight, () => ClassicOutlookProfileProbe.CaptureReview(classicTarget))
            : Task.FromResult<ClassicOutlookEvidence?>(null);
        // Optional, single-flight evidence with no added required section
        // or wait. Never return a late observation from an earlier scan.
        var environment = currentDesktopUser && webView2Target is { } environmentTarget
            ? SingleFlight(ref desktopEnvironmentInFlight, () => DesktopEnvironmentProbe.Capture(environmentTarget))
            : Task.FromResult<DesktopEnvironmentSnapshot?>(null);
        // Native process launch, WTS and policy reads may outlive the UI budget.
        // Never start duplicates or reuse an older scan's result.
        var tpm = SingleFlightAsync(ref deviceInFlight, async () =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            return await IsolatedDeviceProbe.CaptureAsync(deviceRelay, cancellationToken)
                .ConfigureAwait(false);
        });
        var network = RepairPreflightProbe.StartFreshAsync(currentDesktopUser, cancellationToken, performance);
        var completion = Task.WhenAll(
            Track(wam, ok => Finished(DiagnosticCoreStage.WamEntra, "WAM_ENTRA",
                ok && WamHealthAnalysis.HasCompleteCoreEvidence(wam.Result!))),
            Track(office, ok => Finished(DiagnosticCoreStage.OfficeLicensing, "OFFICE_LICENSE", ok && office.Result.Complete)),
            Track(tpm, ok => Finished(DiagnosticCoreStage.TpmBitLocker, "TPM_BITLOCKER",
                ok && tpm.Result!.UnverifiedParts.Length == 0)),
            Track(network, ok => Finished(DiagnosticCoreStage.NetworkPreflight, "NETWORK_PREFLIGHT", ok)));

        var (deadlineReached, timing) = await AwaitCoreAsync(completion, wait, cancellationToken, performance)
            .ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        sectionRelay.Dispose();
        deviceRelay.Dispose();
        var wamReport = ObservedCore(wam, timing, DiagnosticCoreStage.WamEntra);
        var officeInfo = ObservedCore<OfficeResult>(office, timing, DiagnosticCoreStage.OfficeLicensing);
        var deviceInfo = ObservedCore(tpm, timing, DiagnosticCoreStage.TpmBitLocker);
        var networkInfo = ObservedCore(network, timing, DiagnosticCoreStage.NetworkPreflight);
        if (networkInfo is not null && currentDesktopUser && webView2Target is not null)
            networkInfo = networkInfo with { DesktopEnvironment = Successful(environment) ?? DesktopEnvironmentSnapshot.Unknown };
        var missing = new List<string>();
        if (wamReport is null || !WamHealthAnalysis.HasCompleteCoreEvidence(wamReport))
            missing.Add("WAM_ENTRA");
        if (officeInfo?.Complete != true) missing.Add("OFFICE_LICENSE");
        if (deviceInfo is null) missing.Add("TPM_BITLOCKER");
        else missing.AddRange(deviceInfo.UnverifiedParts);
        if (networkInfo is null) missing.Add("NETWORK_PREFLIGHT");

        // Never pretend that missing dsregcmd or a failed WMI query confirms
        // the device is healthy. The baseline intentionally has no Good flags.
        wamReport ??= "BrokerPlugin: UNKNOWN\nAzureAdJoined: UNKNOWN\n" +
            "DeviceAuthStatus: UNKNOWN\nAzureAdPrt: UNKNOWN\nWamDefaultSet: UNKNOWN";

        return new(wamReport, officeInfo?.License, officeInfo?.Activation,
            networkInfo, deviceInfo?.Snapshot ?? TpmBitLockerSnapshot.Unknown,
            missing.ToArray(), deadlineReached)
        {
            WebView2 = Successful(webView2), RecentHistory = Successful(history),
            OutlookProcesses = Successful(outlook), ClassicOutlook = Successful(classic),
            Performance = timing
        };
    }

    private static bool AsyncProviderSelfTest()
    {
        var gate = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<string?>? slot = null;
        int runs = 0;
        var first = SingleFlightAsync(ref slot, () =>
        {
            Interlocked.Increment(ref runs);
            return gate.Task;
        });
        try
        {
            var duplicate = SingleFlightAsync(ref slot, () =>
            {
                Interlocked.Increment(ref runs);
                return Task.FromResult<string?>("DUPLICATE");
            });
            if (!duplicate.IsCompletedSuccessfully || duplicate.Result is not null ||
                !ReferenceEquals(slot, first)) return false;
            gate.SetResult("OLD");
            if (first.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() != "OLD")
                return false;
            var next = SingleFlightAsync(ref slot, () =>
            {
                Interlocked.Increment(ref runs);
                return Task.FromResult<string?>("FRESH");
            });
            if (next.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() != "FRESH" ||
                runs != 2 || ReferenceEquals(first, next)) return false;
            var failed = SingleFlightAsync(ref slot, () =>
                Task.FromException<string?>(new InvalidOperationException()));
            if (failed.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() is not null)
                return false;
            var cancelled = SingleFlightAsync(ref slot, () =>
                Task.FromCanceled<string?>(new CancellationToken(true)));
            return cancelled.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() is null;
        }
        finally { gate.TrySetResult(null); }
    }

    private static bool OfficePartialSelfTest()
    {
        var license = new OfficeLicenseSnapshot(true, "Office volume / LTSC", "16.0.1.1",
            false, false, true, null, null, null, false);
        var activation = new OfficeActivationHealth("Volume", "Review", "Local", false, true);
        var pending = new TaskCompletionSource<OfficeActivationHealth?>(TaskCreationOptions.RunContinuationsAsynchronously);
        int started = 0;
        Task<OfficeActivationHealth?> Activate(OfficeLicenseSnapshot value)
        {
            if (value != license) throw new InvalidOperationException();
            started++;
            return pending.Task;
        }
        var partial = CompleteOfficeAsync(Task.FromResult<OfficeLicenseSnapshot?>(license), Activate,
            TimeSpan.Zero, TimeSpan.Zero, CancellationToken.None).GetAwaiter().GetResult();
        var missing = CompleteOfficeAsync(Task.FromResult<OfficeLicenseSnapshot?>(null), Activate,
            TimeSpan.Zero, TimeSpan.Zero, CancellationToken.None).GetAwaiter().GetResult();
        var failed = CompleteOfficeAsync(Task.FromResult<OfficeLicenseSnapshot?>(license),
            _ => Task.FromException<OfficeActivationHealth?>(new InvalidOperationException()),
            TimeSpan.Zero, TimeSpan.Zero, CancellationToken.None).GetAwaiter().GetResult();
        var complete = CompleteOfficeAsync(Task.FromResult<OfficeLicenseSnapshot?>(license),
            _ => Task.FromResult<OfficeActivationHealth?>(activation),
            TimeSpan.Zero, TimeSpan.Zero, CancellationToken.None).GetAwaiter().GetResult();
        pending.TrySetResult(activation);
        return started == 1 && partial.License == license && partial.Activation is null && !partial.Complete &&
            missing.License is null && !missing.Complete &&
            failed.License == license && failed.Activation is null && !failed.Complete &&
            complete.License == license && complete.Activation == activation && complete.Complete;
    }

    private static bool ScanBoundarySelfTest()
    {
        var tracker = new DiagnosticPerformanceTracker();
        var pending = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var completed = Task.FromResult<string?>("OBSERVED");
        tracker.Finish(DiagnosticCoreStage.WamEntra, true);
        var (deadline, frozen) = AwaitCoreAsync(pending.Task, TimeSpan.Zero, CancellationToken.None,
            tracker).GetAwaiter().GetResult();
        pending.SetResult("LATE");
        tracker.Finish(DiagnosticCoreStage.NetworkPreflight, true);
        if (!deadline || ObservedCore(completed, frozen, DiagnosticCoreStage.WamEntra) != "OBSERVED" ||
            ObservedCore(pending.Task, frozen, DiagnosticCoreStage.NetworkPreflight) is not null ||
            frozen.Stages.Single(x => x.Stage == DiagnosticCoreStage.NetworkPreflight).State != DiagnosticTimingState.Pending)
            return false;

        var cancelledTracker = new DiagnosticPerformanceTracker();
        using var cancel = new CancellationTokenSource();
        var blocked = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var waiting = AwaitCoreAsync(blocked.Task, TimeSpan.FromSeconds(3), cancel.Token, cancelledTracker);
        cancel.Cancel();
        try { waiting.GetAwaiter().GetResult(); return false; }
        catch (OperationCanceledException) { }
        blocked.SetResult("AFTER_CANCEL");
        cancelledTracker.Finish(DiagnosticCoreStage.WamEntra, true);
        var cancelled = cancelledTracker.Freeze();
        if (ObservedCore(blocked.Task, cancelled, DiagnosticCoreStage.WamEntra) is not null)
            return false;
        // A completed Task does not override an already requested cancel.
        try
        {
            AwaitCoreAsync(completed, TimeSpan.Zero, cancel.Token, new DiagnosticPerformanceTracker())
                .GetAwaiter().GetResult();
            return false;
        }
        catch (OperationCanceledException) { }

        var inventory = new TaskCompletionSource<OfficeLicenseSnapshot?>(TaskCreationOptions.RunContinuationsAsynchronously);
        int activationCalls = 0;
        using var officeCancel = new CancellationTokenSource();
        var office = CompleteOfficeAsync(inventory.Task, _ =>
        {
            activationCalls++;
            return Task.FromResult<OfficeActivationHealth?>(null);
        }, TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(3), officeCancel.Token);
        officeCancel.Cancel();
        try { office.GetAwaiter().GetResult(); return false; }
        catch (OperationCanceledException) { }
        inventory.SetResult(new OfficeLicenseSnapshot(true, "Office volume / LTSC", "16.0.1.1",
            false, false, true, null, null, null, false));
        return activationCalls == 0;
    }

    private static bool ProgressRelaySelfTest()
    {
        int value = 0;
        using var relay = new ProgressRelay<int>(new InlineProgress<int>(n => value = n));
        relay.Report(1);
        if (value != 1) return false;
        relay.Dispose();
        relay.Report(2);
        return value == 1;
    }

    internal static bool SelfTest()
    {
        var good = Task.FromResult<string?>("OK");
        var pending = new TaskCompletionSource<string?>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var source = new ReadOnlyDiagnosticResult("BrokerPlugin: UNKNOWN",
            null, null, null, TpmBitLockerSnapshot.Unknown,
            ["OFFICE_LICENSE"], true);
        var partialTpm = new DeviceProbeProgress("TPM_WMI", "FINISHED",
            TpmBitLockerSnapshot.Unknown with { TpmPresent = "YES" });
        var merged = TpmBitLockerProbe.MergePart(
            TpmBitLockerSnapshot.Unknown, partialTpm.Part, partialTpm.Snapshot!);
        Task<string?>? slot = pending.Task;
        int invocations = 0;
        var skipped = SingleFlight(ref slot, () => { invocations++; return "FRESH"; });
        if (!skipped.IsCompletedSuccessfully || skipped.Result is not null ||
            !ReferenceEquals(slot, pending.Task) || invocations != 0) return false;
        pending.SetResult("STALE");
        var fresh = SingleFlight(ref slot, () => { invocations++; return "FRESH"; });
        var freshValue = fresh.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult();
        return Successful(good) == "OK" && freshValue == "FRESH" &&
            invocations == 1 && !ReferenceEquals(fresh, pending.Task) &&
            partialTpm.State == "FINISHED" && merged.TpmPresent == "YES" &&
            merged.OsVolumeProtection == "UNKNOWN" &&
            AsyncProviderSelfTest() && OfficePartialSelfTest() && ScanBoundarySelfTest() && ProgressRelaySelfTest() &&
            IsolatedDeviceProbe.SelfTest() &&
            TotalSections == 4 && MaxWaitSeconds == 60 &&
            source.WebView2 is null && source.OutlookProcesses is null && source.ClassicOutlook is null &&
            source.ReachedDeadline && source.UnverifiedSections.Length == 1 &&
            source.WamReport.Contains("UNKNOWN", StringComparison.Ordinal);
    }
}
