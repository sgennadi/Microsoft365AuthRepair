using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

namespace Microsoft365AuthRepair;

internal sealed record NativeTaskInventory(int Total, int Foreign, int Subfolders,
    IReadOnlyList<ScheduledTaskRuntime> Rows, int Removed = 0, int Retained = 0);

internal static partial class NativeTaskScheduler
{
    internal const int InventoryLimit = 512;
    private const int InventoryTimeout = 35;
    private static readonly Regex InventoryName = new(
        @"\AWAM_S_1_5_21_(?:[0-9]+_){3}[0-9]+_[a-f0-9]{8}\z",
        RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(100));
    private const string LegacySuffix = " -Action reregister";
    private sealed record OwnedTask(NativeTaskPlan Plan, ScheduledTaskRuntime Runtime);

    // Match only exact current and legacy worker definitions. No task
    // name, executable or arguments from inventory are executed.
    internal static NativeTaskPlan? MatchInventoryPlan(string name, string sid,
        int logonType, int runLevel, int actionCount, int actionType, string path, string args)
    {
        if (name.Length > 220 || sid.Length > 184 || args.Length > 2048 ||
            path.Length > 1024 || !InventoryName.IsMatch(name) ||
            logonType != 3 || runLevel != 0 || actionCount != 1 || actionType != 0)
            return null;
        try
        {
            if (path.Equals(Scheduling.ProtectedExe, StringComparison.OrdinalIgnoreCase))
            {
                var fields = args.Split(' ');
                if (fields.Length != 5 || fields[0] != "--worker" ||
                    fields[2] != sid || fields[3] != name) return null;
                var plan = NativeTaskPlan.Create(sid, fields[1], fields[4],
                    ScheduledWorkerMode.Exe, false);
                return plan.MatchesOwnExe(name, sid, logonType, runLevel,
                    actionCount, actionType, path, args) ? plan : null;
            }
            if (!path.Equals(ExternalCommand.PowerShellPath(), StringComparison.OrdinalIgnoreCase))
                return null;
            string prefix = "-NoLogo -NoProfile -NonInteractive -File \"" +
                Scheduling.ProtectedScript + "\" -RunId ";
            if (!args.StartsWith(prefix, StringComparison.Ordinal)) return null;
            var tail = args[prefix.Length..].Split(' ');
            // Legacy tasks omit Action and default to re-registration.
            if (tail.Length is not (5 or 7) || tail[1] != "-ExpectedSid" ||
                tail[2] != sid || tail[3] != "-TaskName" || tail[4] != name ||
                (tail.Length == 7 && tail[5] != "-Action")) return null;
            var legacy = NativeTaskPlan.Create(sid, tail[0], tail.Length == 7 ? tail[6] : "reregister",
                ScheduledWorkerMode.PowerShell, false);
            string expected = tail.Length == 5 ? legacy.Arguments[..^LegacySuffix.Length] : legacy.Arguments;
            return legacy.Name == name && args == expected ? legacy : null;
        }
        catch (ArgumentException) { return null; }
    }

    // Native TASK_STATE: queued and running override any previous result.
    // Unknown/disabled states and unverified triggers require review.
    internal static string InventoryKind(int state, bool hasRun, int result,
        bool triggerVerified, bool expired) => state switch
    {
        4 => "Running",
        2 => "Pending",
        3 when triggerVerified && hasRun && result == 0 => "Completed",
        3 when triggerVerified && hasRun => "Attention",
        3 when triggerVerified && expired => "Expired",
        3 when triggerVerified => "Pending",
        _ => "Attention"
    };

    private static bool Removable(ScheduledTaskRuntime row) =>
        row.Kind is "Completed" or "Expired";

    private static OwnedTask? InspectOwned(ComScope scope, object taskObject, DateTimeOffset now)
    {
        dynamic task = taskObject;
        string name = (string)task.Name;
        if (name.Length > 220 || !InventoryName.IsMatch(name)) return null;
        dynamic definition = scope.Own((object)task.Definition);
        dynamic principal = scope.Own((object)definition.Principal);
        dynamic actions = scope.Own((object)definition.Actions);
        int count = (int)actions.Count;
        if (count != 1) return null;
        dynamic action = scope.Own((object)actions.Item(1));
        if ((int)action.Type != 0) return null;
        var ownerSid = ResolveTaskAccountSid((string?)principal.UserId);
        if (ownerSid is null) return null;
        var plan = MatchInventoryPlan(name, ownerSid,
            (int)principal.LogonType, (int)principal.RunLevel, count, (int)action.Type,
            (string)action.Path, (string)action.Arguments);
        if (plan is null) return null;
        bool verified = false, expired = false;
        dynamic triggers = scope.Own((object)definition.Triggers);
        if ((int)triggers.Count == 1)
        {
            dynamic trigger = scope.Own((object)triggers.Item(1));
            if ((int)trigger.Type == 9 && (bool)trigger.Enabled &&
                string.Equals(ResolveTaskAccountSid((string?)trigger.UserId), plan.Sid, StringComparison.OrdinalIgnoreCase) &&
                DateTimeOffset.TryParse((string)trigger.EndBoundary, CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeLocal, out var end))
            {
                verified = true;
                expired = end < now;
            }
        }
        int state = (int)task.State;
        int result = (int)task.LastTaskResult;
        bool hasRun = ((DateTime)task.LastRunTime).Year > 2000;
        return new(plan, new ScheduledTaskRuntime(name, plan.Sid,
            InventoryKind(state, hasRun, result, verified, expired), plan.Engine, plan.Action, result));
    }

    private static NativeTaskInventory ReadInventoryNative(bool removeStale, ref string stage)
    {
        if (!Identity.IsElevated()) throw new UnauthorizedAccessException();
        stage = "CONNECT";
        using var scope = new ComScope();
        dynamic service = scope.Connect();
        stage = "FOLDER";
        dynamic folder;
        try { folder = scope.Own((object)service.GetFolder(FolderPath)); }
        catch (Exception ex) when (MissingFolder(ex)) { return new(0, 0, 0, []); }

        // Include hidden tasks. Child folders are separate cleanup blockers.
        stage = "COLLECTION";
        dynamic tasks = scope.Own((object)folder.GetTasks(1));
        dynamic folders = scope.Own((object)folder.GetFolders(0));
        int total = (int)tasks.Count, subfolders = (int)folders.Count;
        if (total < 0 || total > InventoryLimit || subfolders < 0 || subfolders > InventoryLimit)
            throw new IOException("Task inventory exceeds safety limit.");
        stage = "ENUMERATE";
        var owned = new List<OwnedTask>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int foreign = 0;
        var now = DateTimeOffset.Now;
        for (int i = 1; i <= total; i++)
        {
            // Collection failures abort the entire inventory; never
            // substitute an empty result for an inaccessible folder.
            using var itemScope = new ComScope();
            dynamic task = itemScope.Own((object)tasks.Item(i));
            string name = (string)task.Name;
            if (!seen.Add(name)) throw new IOException("Task collection changed.");
            try
            {
                var row = InspectOwned(itemScope, (object)task, now);
                if (row is null) foreign++;
                else owned.Add(row);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException) { foreign++; }
        }
        stage = "RECHECK";
        dynamic currentTasks = scope.Own((object)folder.GetTasks(1));
        dynamic currentFolders = scope.Own((object)folder.GetFolders(0));
        if ((int)currentTasks.Count != total || (int)currentFolders.Count != subfolders)
            throw new IOException("Task inventory changed during enumeration.");

        int removed = 0, retained = 0;
        if (removeStale)
        {
            stage = "CLEANUP";
            foreach (var prior in owned.Where(item => Removable(item.Runtime)))
            {
                try
                {
                    using var checkScope = new ComScope();
                    dynamic task = checkScope.Own((object)folder.GetTask(prior.Plan.Name));
                    var current = InspectOwned(checkScope, (object)task, DateTimeOffset.Now);
                    if (current is null || current != prior || !Removable(current.Runtime))
                    { retained++; continue; }
                    // Recheck instances and scheduler state just before
                    // deleting. COM provides no atomic compare-and-delete.
                    dynamic instances = checkScope.Own((object)task.GetInstances(0));
                    if ((int)instances.Count != 0 || (int)task.State != 3)
                    { retained++; continue; }
                    folder.DeleteTask(prior.Plan.Name, 0);
                    removed++;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException) { retained++; }
            }
        }
        return new(total, foreign, subfolders, owned.Select(x => x.Runtime).ToArray(), removed, retained);
    }

    private static string EncodeInventory(NativeTaskInventory inventory)
    {
        var output = new StringBuilder();
        foreach (var row in inventory.Rows)
            output.AppendLine(FormattableString.Invariant(
                $"TASK|{row.Name}|{row.UserSid}|{row.Kind}|{row.Mode}|{row.Action}|{row.LastResult}"));
        output.Append(FormattableString.Invariant(
            $"STATUS|{inventory.Total}|{inventory.Foreign}|{inventory.Subfolders}|{inventory.Removed}|{inventory.Retained}"));
        return output.ToString();
    }

    private static bool CountField(string text, out int value) =>
        int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) &&
        value >= 0 && value <= InventoryLimit;

    internal static NativeTaskInventory? ParseInventory(string output, bool removeStale)
    {
        if (output.Length > 262144) return null;
        var lines = output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length == 0 || lines.Length > InventoryLimit + 1) return null;
        var rows = new List<ScheduledTaskRuntime>();
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < lines.Length - 1; i++)
        {
            var p = lines[i].Split('|');
            if (p.Length != 7 || p[0] != "TASK" || p[1].Length > 220 ||
                p[2].Length > 184 || !InventoryName.IsMatch(p[1]) || !names.Add(p[1]) ||
                p[3] is not ("Pending" or "Running" or "Completed" or "Expired" or "Attention") ||
                p[4] is not ("EXE" or "PowerShell") ||
                !int.TryParse(p[6], NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out int code))
                return null;
            try
            {
                var plan = NativeTaskPlan.Create(p[2], p[1][^8..] + new string('0', 24), p[5],
                    p[4] == "EXE" ? ScheduledWorkerMode.Exe : ScheduledWorkerMode.PowerShell, false);
                if (plan.Name != p[1] || (p[3] == "Completed" && code != 0)) return null;
            }
            catch (ArgumentException) { return null; }
            rows.Add(new(p[1], p[2], p[3], p[4], p[5], code));
        }
        var status = lines[^1].Split('|');
        if (status.Length != 6 || status[0] != "STATUS" ||
            !CountField(status[1], out int total) || !CountField(status[2], out int foreign) ||
            !CountField(status[3], out int subfolders) || !CountField(status[4], out int removed) ||
            !CountField(status[5], out int retained) || total != rows.Count + foreign ||
            (!removeStale && (removed != 0 || retained != 0)) ||
            (removeStale && removed + retained != rows.Count(Removable)))
            return null;
        return new(total, foreign, subfolders, rows, removed, retained);
    }

    internal static int RunInventoryWorker(string operation)
    {
        if (operation is not ("inspect" or "cleanup") || !Identity.IsElevated()) return 2;
        string stage = "CONNECT";
        try
        {
            var snapshot = ReadInventoryNative(operation == "cleanup", ref stage);
            stage = "ENCODE";
            Write(EncodeInventory(snapshot));
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            try { Write("ERROR|" + stage + "|" + Hr(ex).ToString("X8", CultureInfo.InvariantCulture)); }
            catch { /* Never emit arbitrary exception text. */ }
            return 3;
        }
    }

    internal static string InventoryFailureDetail(string output)
    {
        if (output.Length > 80) return "Unclassified scheduler error.";
        var p = output.Trim().Split('|');
        if (p.Length != 3 || p[0] != "ERROR" ||
            p[1] is not ("CONNECT" or "FOLDER" or "COLLECTION" or "ENUMERATE" or "RECHECK" or "CLEANUP" or "ENCODE") ||
            p[2].Length != 8 ||
            !uint.TryParse(p[2], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint hr))
            return "Unclassified scheduler error.";
        return "Stage: " + p[1] + " | HRESULT=0x" + hr.ToString("X8", CultureInfo.InvariantCulture);
    }

    internal static NativeTaskInventory Inventory(bool removeStale)
    {
        if (!Identity.IsElevated()) throw new UnauthorizedAccessException();
        var response = ExternalCommand.Run(Environment.ProcessPath ?? throw new IOException("Missing EXE path."),
            ["--native-task-inventory", removeStale ? "cleanup" : "inspect"], InventoryTimeout);
        if (response.ExitCode != 0 || ParseInventory(response.StdOut, removeStale) is not { } inventory)
            throw new IOException("Native scheduler inventory not verified (exit " + response.ExitCode +
                "). " + InventoryFailureDetail(response.StdOut) +
                ". No worker file cleanup is authorized. Refresh before retrying.");
        return inventory;
    }

    internal static bool InventorySelfTest()
    {
        const string sid = "S-1-5-21-1-2-3-1001", run = "abcdef0123456789abcdef0123456789";
        var exe = NativeTaskPlan.Create(sid, run, "full", ScheduledWorkerMode.Exe, false);
        var ps = NativeTaskPlan.Create(sid, run, "reregister", ScheduledWorkerMode.PowerShell, false);
        NativeTaskPlan? Match(NativeTaskPlan p, string args, int level = 0, int count = 1) =>
            MatchInventoryPlan(p.Name, p.Sid, 3, level, count, 0, p.Target, args);
        var row = new ScheduledTaskRuntime(exe.Name, sid, "Completed", "EXE", "full", 0);
        var inventory = new NativeTaskInventory(2, 1, 1, [row]);
        string encoded = EncodeInventory(inventory);
        return Match(exe, exe.Arguments) == exe &&
            Match(ps, ps.Arguments) == ps &&
            Match(ps, ps.Arguments[..^LegacySuffix.Length]) == ps &&
            Match(ps, ps.Arguments.Replace(LegacySuffix, " -Action full", StringComparison.Ordinal)) is null &&
            Match(exe, exe.Arguments + " ") is null &&
            Match(exe, exe.Arguments, level: 1) is null &&
            Match(exe, exe.Arguments, count: 2) is null &&
            MatchInventoryPlan(exe.Name, sid, 3, 0, 1, 0, "foreign.exe", exe.Arguments) is null &&
            MatchInventoryPlan(exe.Name, sid + "1", 3, 0, 1, 0, exe.Target, exe.Arguments) is null &&
            InventoryKind(2, true, 0, true, true) == "Pending" &&
            InventoryKind(4, true, 0, true, true) == "Running" &&
            InventoryKind(1, true, 0, true, true) == "Attention" &&
            InventoryKind(0, false, 0, true, true) == "Attention" &&
            InventoryKind(3, true, 0, false, true) == "Attention" &&
            InventoryKind(3, true, 5, true, true) == "Attention" &&
            InventoryKind(3, true, 0, true, false) == "Completed" &&
            InventoryKind(3, false, 0, true, true) == "Expired" &&
            InventoryKind(3, false, 0, true, false) == "Pending" &&
            ParseInventory(encoded, false) is { Total: 2, Foreign: 1, Subfolders: 1, Removed: 0 } &&
            ParseInventory(EncodeInventory(inventory with { Removed = 1 }), true)?.Removed == 1 &&
            ParseInventory(EncodeInventory(inventory with { Removed = 1 }), false) is null &&
            ParseInventory(EncodeInventory(inventory with { Removed = 2 }), true) is null &&
            ParseInventory(EncodeInventory(inventory with { Total = 3 }), false) is null &&
            ParseInventory(EncodeInventory(inventory with { Rows = [row, row], Total = 3 }), false) is null &&
            ParseInventory("STATUS|513|513|0|0|0", false) is null &&
            ParseInventory("STATUS|0|0|0|0|0", false)?.Rows.Count == 0 &&
            ParseInventory(encoded.Replace(sid, "private@example.test", StringComparison.Ordinal), false) is null &&
            ParseInventory(encoded + "\nPRIVATE", false) is null &&
            MissingFolder(new FileNotFoundException()) &&
            MissingFolder(new DirectoryNotFoundException()) &&
            MissingFolder(new COMException("synthetic", unchecked((int)0x80070002u))) &&
            !MissingFolder(new UnauthorizedAccessException()) &&
            !MissingFolder(new COMException("synthetic", unchecked((int)0x800706BAu))) &&
            InventoryFailureDetail("ERROR|FOLDER|80070005") == "Stage: FOLDER | HRESULT=0x80070005" &&
            InventoryFailureDetail("ERROR|private@example.test|80070005") == "Unclassified scheduler error." &&
            ParseInventory("ERROR|FOLDER|80070005", false) is null &&
            RunInventoryWorker("INVALID") == 2;
    }
}
