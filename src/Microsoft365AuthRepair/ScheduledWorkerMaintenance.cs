namespace Microsoft365AuthRepair;

// Per-machine administration only. No portable EXE cleanup or user-cache
// operations are part of scheduled task inspection or cleanup.
// Never remove an outstanding logon task or its required ProgramData worker.
internal sealed record ScheduledWorkerSnapshot(
    int Total, int Pending, int Running, int Completed, int Expired, int Attention, int Foreign,
    bool PowerShellWorkerExists, bool ExeWorkerExists)
{
    internal int Removable => Completed + Expired;
    internal int Subfolders { get; init; }
    internal bool CanRemoveWorkers => Total == 0 && Subfolders == 0;
}

internal sealed record ScheduledTaskRuntime(string Name, string UserSid,
    string Kind, string Mode, string Action, int LastResult);

internal static class ScheduledWorkerMaintenance
{
    private static readonly string Root = Scheduling.ProtectedRoot;
    private static readonly string Ps1 = Path.Combine(Root, "WamReregisterWorker.ps1");
    private static readonly string Exe = Path.Combine(Root, "Microsoft365AuthRepair.exe");

    // Fixed, read-only native inventory. No scheduler mutation.
    internal static IReadOnlyList<ScheduledTaskRuntime> InspectTaskStates() =>
        NativeTaskScheduler.Inventory(false).Rows;

    private static bool ExistsSafe(string path)
    {
        // The parent is a fixed, administrator-owned ProgramData location.
        // Never follow a junction/symlink when deleting shared workers.
        if (Directory.Exists(Root) &&
            (File.GetAttributes(Root) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Protected worker folder is a reparse point. Cleanup denied.");
        if (!File.Exists(path)) return false;
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Worker path is a reparse point. Cleanup denied.");
        return true;
    }

    internal static ScheduledWorkerSnapshot Inspect()
    {
        var inventory = NativeTaskScheduler.Inventory(false);
        int Count(string kind) => inventory.Rows.Count(row => row.Kind == kind);
        return new ScheduledWorkerSnapshot(inventory.Total, Count("Pending"), Count("Running"),
            Count("Completed"), Count("Expired"), Count("Attention"), inventory.Foreign,
            ExistsSafe(Ps1), ExistsSafe(Exe)) { Subfolders = inventory.Subfolders };
    }

    internal static string Clean(bool removeStaleTasks, bool removeUnusedWorkers)
    {
        if (!Identity.IsElevated())
            throw new UnauthorizedAccessException("Administrator access required for worker cleanup.");
        int removed = 0, retained = 0;
        if (removeStaleTasks)
        {
            var result = NativeTaskScheduler.Inventory(true);
            removed = result.Removed;
            retained = result.Retained;
        }

        // Re-check the entire folder after task deletion, including foreign
        // entries. Never delete a worker while ANY registered task remains.
        var after = Inspect();
        int filesRemoved = 0;
        if (removeUnusedWorkers && after.CanRemoveWorkers)
        {
            foreach (var path in new[] { Ps1, Exe })
            {
                if (!ExistsSafe(path)) continue;
                if (Path.GetFullPath(Environment.ProcessPath ?? "").Equals(
                        Path.GetFullPath(path), StringComparison.OrdinalIgnoreCase))
                    continue; // Do not remove an executable that is running us.
                try
                {
                    File.Delete(path);
                    filesRemoved++;
                }
                catch (IOException) { /* An active process can hold the file open. */ }
                catch (UnauthorizedAccessException) { }
            }
        }
        return "Removed old tasks: " + removed + ". Removed unused workers: " + filesRemoved +
            ". Cleanup candidates retained: " + retained + ". Remaining tasks: " + after.Total + " (" + after.Pending +
            " pending, " + after.Running + " running, " + after.Attention +
            " attention, " + after.Foreign + " other; child folders: " + after.Subfolders + ").";
    }

    internal static bool SelfTest()
    {
        var safe = new ScheduledWorkerSnapshot(0, 0, 0, 0, 0, 0, 0, true, true);
        var waiting = safe with { Total = 1, Pending = 1 };
        var running = safe with { Total = 1, Running = 1 };
        return safe.CanRemoveWorkers && !waiting.CanRemoveWorkers &&
            !running.CanRemoveWorkers && waiting.Removable == 0 &&
            (safe with { Total = 1, Attention = 1 }).Removable == 0 &&
            (safe with { Total = 2, Completed = 1, Expired = 1 }).Removable == 2 &&
            Ps1.EndsWith(@"Microsoft365AuthRepair\WamReregisterWorker.ps1",
                StringComparison.OrdinalIgnoreCase) &&
            Exe.EndsWith(@"Microsoft365AuthRepair\Microsoft365AuthRepair.exe",
                StringComparison.OrdinalIgnoreCase) &&
            !(safe with { Subfolders = 1 }).CanRemoveWorkers &&
            !(safe with { Total = 1, Foreign = 1 }).CanRemoveWorkers &&
            NativeTaskScheduler.InventorySelfTest();
    }
}
