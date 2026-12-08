using System.Diagnostics;

namespace Microsoft365AuthRepair;

// Local observation timing only. Fixed stages, no account or machine data.
internal enum DiagnosticCoreStage { WamEntra, OfficeLicensing, TpmBitLocker, NetworkPreflight }
internal enum DiagnosticTimingState { Finished, NotVerified, Pending }
// Component timings are observation intervals, not proof of health.
internal enum DiagnosticComponent
{
    BrokerPlugin, Dsregcmd, NewOutlook, Teams, WamEvents,
    OfficeInventory, OfficeActivation, WamServices, UserProfile, LoginHttps, LocalPreflight
}
internal enum DiagnosticComponentState { Returned, NoResult, Pending }
internal sealed record DiagnosticComponentTiming(DiagnosticComponent Component, long Milliseconds,
    DiagnosticComponentState State);
internal sealed record DiagnosticStageTiming(DiagnosticCoreStage Stage, long Milliseconds,
    DiagnosticTimingState State);
internal sealed record DiagnosticPerformanceSnapshot(long TotalMilliseconds,
    IReadOnlyList<DiagnosticStageTiming> Stages)
{
    internal IReadOnlyList<DiagnosticComponentTiming> Components { get; init; } = [];
}

internal sealed class DiagnosticPerformanceTracker
{
    private readonly object sync = new();
    private readonly Func<long> elapsed;
    private readonly Dictionary<DiagnosticCoreStage, DiagnosticStageTiming> completed = new();
    private readonly Dictionary<DiagnosticComponent, long> componentStarts = new();
    private readonly Dictionary<DiagnosticComponent, DiagnosticComponentTiming> componentResults = new();
    private DiagnosticPerformanceSnapshot? frozen;

    internal DiagnosticPerformanceTracker(Func<long>? elapsedMilliseconds = null)
    {
        if (elapsedMilliseconds is not null) elapsed = elapsedMilliseconds;
        else
        {
            var timer = Stopwatch.StartNew();
            elapsed = () => timer.ElapsedMilliseconds;
        }
    }

    internal void Finish(DiagnosticCoreStage stage, bool verified)
    {
        lock (sync)
        {
            if (frozen is not null || !Enum.IsDefined(stage) || completed.ContainsKey(stage)) return;
            completed.Add(stage, new(stage, Math.Max(0, elapsed()),
                verified ? DiagnosticTimingState.Finished : DiagnosticTimingState.NotVerified));
        }
    }

    private void StartComponent(DiagnosticComponent component)
    {
        lock (sync)
        {
            if (frozen is not null || !Enum.IsDefined(component)) return;
            componentStarts.TryAdd(component, Math.Max(0, elapsed()));
        }
    }

    private void FinishComponent(DiagnosticComponent component, bool returned)
    {
        lock (sync)
        {
            if (frozen is not null || !componentStarts.TryGetValue(component, out long start) ||
                componentResults.ContainsKey(component)) return;
            componentResults.Add(component, new(component, Math.Max(0, elapsed() - start),
                returned ? DiagnosticComponentState.Returned : DiagnosticComponentState.NoResult));
        }
    }

    // Measure the observation, including scheduling and timeout waits. A
    // returned categorical UNKNOWN is still a returned result, not healthy.
    internal static async Task<T> MeasureAsync<T>(DiagnosticPerformanceTracker? tracker,
        DiagnosticComponent component, Task<T> task)
    {
        tracker?.StartComponent(component);
        bool returned = false;
        try
        {
            var result = await task.ConfigureAwait(false);
            returned = result is not null;
            return result;
        }
        finally { tracker?.FinishComponent(component, returned); }
    }

    internal DiagnosticPerformanceSnapshot Freeze()
    {
        lock (sync)
        {
            if (frozen is not null) return frozen;
            long total = Math.Max(Math.Max(0, elapsed()),
                completed.Values.Select(x => x.Milliseconds).DefaultIfEmpty(0).Max());
            var stages = Enum.GetValues<DiagnosticCoreStage>().Select(stage =>
                completed.TryGetValue(stage, out var timing) ? timing :
                    new DiagnosticStageTiming(stage, total, DiagnosticTimingState.Pending)).ToArray();
            var components = componentStarts.OrderBy(x => x.Key).Select(x =>
                componentResults.TryGetValue(x.Key, out var timing) ? timing :
                    new DiagnosticComponentTiming(x.Key, Math.Max(0, total - x.Value),
                        DiagnosticComponentState.Pending)).ToArray();
            frozen = new(total, Array.AsReadOnly(stages))
            { Components = Array.AsReadOnly(components) };
            return frozen;
        }
    }

    internal static bool SelfTest()
    {
        long clock = 120;
        var tracker = new DiagnosticPerformanceTracker(() => clock);
        tracker.Finish(DiagnosticCoreStage.WamEntra, true);
        tracker.StartComponent(DiagnosticComponent.BrokerPlugin);
        clock = 250;
        tracker.FinishComponent(DiagnosticComponent.BrokerPlugin, true);
        tracker.StartComponent(DiagnosticComponent.Dsregcmd);
        tracker.StartComponent(DiagnosticComponent.OfficeInventory);
        tracker.FinishComponent(DiagnosticComponent.OfficeInventory, false);
        tracker.Finish(DiagnosticCoreStage.WamEntra, false); // duplicate ignored
        tracker.Finish(DiagnosticCoreStage.OfficeLicensing, false);
        clock = 500;
        var snapshot = tracker.Freeze();
        clock = 900;
        tracker.Finish(DiagnosticCoreStage.NetworkPreflight, true); // late ignored
        tracker.FinishComponent(DiagnosticComponent.Dsregcmd, true);
        tracker.StartComponent(DiagnosticComponent.OfficeActivation);
        return snapshot.Components.Count == 3 &&
            snapshot.Components.Contains(new DiagnosticComponentTiming(DiagnosticComponent.BrokerPlugin, 130, DiagnosticComponentState.Returned)) &&
            snapshot.Components.Contains(new DiagnosticComponentTiming(DiagnosticComponent.Dsregcmd, 250, DiagnosticComponentState.Pending)) &&
            snapshot.Components.Contains(new DiagnosticComponentTiming(DiagnosticComponent.OfficeInventory, 0, DiagnosticComponentState.NoResult)) &&
            snapshot.TotalMilliseconds == 500 && snapshot.Stages.Count == 4 &&
            snapshot.Stages[0] == new DiagnosticStageTiming(DiagnosticCoreStage.WamEntra, 120, DiagnosticTimingState.Finished) &&
            snapshot.Stages[1] == new DiagnosticStageTiming(DiagnosticCoreStage.OfficeLicensing, 250, DiagnosticTimingState.NotVerified) &&
            snapshot.Stages[2].State == DiagnosticTimingState.Pending && snapshot.Stages[2].Milliseconds == 500 &&
            snapshot.Stages[3].State == DiagnosticTimingState.Pending &&
            ReferenceEquals(snapshot, tracker.Freeze());
    }
}
