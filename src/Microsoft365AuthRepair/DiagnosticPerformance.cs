using System.Diagnostics;

namespace Microsoft365AuthRepair;

// Local observation timing only. Fixed stages, no account or machine data.
internal enum DiagnosticCoreStage { WamEntra, OfficeLicensing, TpmBitLocker, NetworkPreflight }
internal enum DiagnosticTimingState { Finished, NotVerified, Pending }
internal sealed record DiagnosticStageTiming(DiagnosticCoreStage Stage, long Milliseconds,
    DiagnosticTimingState State);
internal sealed record DiagnosticPerformanceSnapshot(long TotalMilliseconds,
    IReadOnlyList<DiagnosticStageTiming> Stages);

internal sealed class DiagnosticPerformanceTracker
{
    private readonly object sync = new();
    private readonly Func<long> elapsed;
    private readonly Dictionary<DiagnosticCoreStage, DiagnosticStageTiming> completed = new();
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
            frozen = new(total, Array.AsReadOnly(stages));
            return frozen;
        }
    }

    internal static bool SelfTest()
    {
        long clock = 120;
        var tracker = new DiagnosticPerformanceTracker(() => clock);
        tracker.Finish(DiagnosticCoreStage.WamEntra, true);
        clock = 250;
        tracker.Finish(DiagnosticCoreStage.WamEntra, false); // duplicate ignored
        tracker.Finish(DiagnosticCoreStage.OfficeLicensing, false);
        clock = 500;
        var snapshot = tracker.Freeze();
        clock = 900;
        tracker.Finish(DiagnosticCoreStage.NetworkPreflight, true); // late ignored
        return snapshot.TotalMilliseconds == 500 && snapshot.Stages.Count == 4 &&
            snapshot.Stages[0] == new DiagnosticStageTiming(DiagnosticCoreStage.WamEntra, 120, DiagnosticTimingState.Finished) &&
            snapshot.Stages[1] == new DiagnosticStageTiming(DiagnosticCoreStage.OfficeLicensing, 250, DiagnosticTimingState.NotVerified) &&
            snapshot.Stages[2].State == DiagnosticTimingState.Pending && snapshot.Stages[2].Milliseconds == 500 &&
            snapshot.Stages[3].State == DiagnosticTimingState.Pending &&
            ReferenceEquals(snapshot, tracker.Freeze());
    }
}
