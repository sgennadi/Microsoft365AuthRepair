using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Microsoft365AuthRepair;

internal enum ScheduledWorkerMode { Exe, PowerShell }
internal sealed record TaskQueueResult(string Details, bool RequiresAttention);

internal static class Scheduling
{
    private static readonly Regex SidPattern = new(@"^S-1-5-21-(?:\d+-){3}\d+$", RegexOptions.CultureInvariant);
    private const string FolderName = "Microsoft365AuthRepair";
    private static readonly string SharedRoot = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), FolderName);
    private static readonly string SharedExe = System.IO.Path.Combine(SharedRoot, "Microsoft365AuthRepair.exe");
    private static readonly string SharedScript = System.IO.Path.Combine(SharedRoot, "WamReregisterWorker.ps1");

    internal static string ProtectedRoot => SharedRoot;
    internal static string ProtectedExe => SharedExe;
    internal static string ProtectedScript => SharedScript;

    internal static void EnsureProtectedRoot()
    {
        if (!Identity.IsElevated())
            throw new UnauthorizedAccessException("Administrator rights required for protected updater staging.");
        CheckNotReparse(SharedRoot);
        Directory.CreateDirectory(SharedRoot);
        CheckNotReparse(SharedRoot);
        ProtectDirectory();
    }

    internal static void PrepareProtectedExe()
    {
        EnsureProtectedRoot();
        CheckNotReparse(SharedExe);
        var source = Environment.ProcessPath ?? throw new IOException("Cannot identify executing EXE path.");
        if (!System.IO.Path.GetFullPath(source).Equals(System.IO.Path.GetFullPath(SharedExe), StringComparison.OrdinalIgnoreCase))
        {
            if (File.Exists(SharedExe)) File.Delete(SharedExe);
            File.Copy(source, SharedExe);
        }
        ProtectDirectory();
        using var a = File.OpenRead(source);
        using var b = File.OpenRead(SharedExe);
        var hashA = SHA256.HashData(a);
        var hashB = SHA256.HashData(b);
        if (!CryptographicOperations.FixedTimeEquals(hashA, hashB))
            throw new IOException("Staged EXE hash differs from the executing EXE. Aborting.");
        Console.WriteLine("Verified protected worker EXE: " + SharedExe);
    }

    // Standalone PowerShell worker for WAM registration and Deep WAM Repair.
    // The embedded script is materialized under administrator-owned ProgramData.
    // It does NOT call the EXE, so it remains usable if someone deletes the
    // protected worker binary. Machine/group policy still governs PS execution.
    internal static void PrepareProtectedPowerShell()
    {
        EnsureProtectedRoot();
        const string embeddedName = "Microsoft365AuthRepair.WamReregisterWorker";
        using var source = typeof(Scheduling).Assembly.GetManifestResourceStream(embeddedName)
            ?? throw new IOException("Embedded WAM PowerShell worker was not found.");
        using var memory = new MemoryStream();
        source.CopyTo(memory);
        var expected = memory.ToArray();
        if (expected.Length < 1000 || expected.Length > 100_000)
            throw new InvalidDataException("Unexpected embedded worker size.");

        CheckNotReparse(SharedScript);
        if (File.Exists(SharedScript))
        {
            using var stream = File.OpenRead(SharedScript);
            if (CryptographicOperations.FixedTimeEquals(
                SHA256.HashData(stream), SHA256.HashData(expected)))
            {
                ProtectDirectory();
                return;
            }
        }

        var temporary = SharedScript + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                output.Write(expected);
            File.Move(temporary, SharedScript, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary)) File.Delete(temporary);
        }
        ProtectDirectory();
        CheckNotReparse(SharedScript);
        using var verify = File.OpenRead(SharedScript);
        if (!CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(verify), SHA256.HashData(expected)))
            throw new IOException("PowerShell worker did not pass SHA-256 verification.");
    }

    private static void CheckNotReparse(string path)
    {
        if ((File.Exists(path) || Directory.Exists(path)) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("Refusing reparse point in protected worker path: " + path);
    }

    private static void ProtectDirectory()
    {
        var icacls = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "icacls.exe");
        var result = ExternalCommand.Run(icacls,
            [SharedRoot, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)RX", "/T"], 60);
        if (result.ExitCode != 0) throw new IOException("Could not lock down worker folder ACL: " + result.StdErr.Trim() + " " + result.StdOut.Trim());
        // The worker EXE/PS1 needs Users:RX, but its separate per-user
        // status history contains identity metadata and remains admin-only.
        // ProtectDirectory uses /T: re-apply the history exception every time.
        TaskRunHistory.ProtectRootIfPresent();
    }

    internal static bool IsSupportedAction(string action, ScheduledWorkerMode mode) =>
        Enum.IsDefined(mode) && (action is "reregister" or "reinstall" ||
            mode == ScheduledWorkerMode.Exe && action == "full");

    internal static TaskQueueResult QueueForSid(WindowsProfile profile, bool userOnline, string repairAction,
        ScheduledWorkerMode mode = ScheduledWorkerMode.Exe, bool scheduleOnly = false)
    {
        if (!SidPattern.IsMatch(profile.Sid)) throw new ArgumentException("Invalid profile SID.");
        if (!IsSupportedAction(repairAction, mode))
            throw new NotSupportedException("Unsupported repair action or engine. Full Office sign-in reset requires EXE.");
        var runId = Guid.NewGuid().ToString("N");
        var taskName = "WAM_" + profile.Sid.Replace('-', '_') + "_" + runId[..8];
        var startImmediately = userOnline && !scheduleOnly;
        // The fixed native worker has a bounded wait. A lost response is
        // ambiguous: Task Scheduler could have registered the task already.
        // Include the exact local Run ID and task name for manual inspection;
        // never automatically repeat a timed-out registration.
        var plan = NativeTaskPlan.Create(profile.Sid, runId, repairAction, mode, startImmediately);
        NativeTaskRegistration response;
        try { response = NativeTaskScheduler.Register(plan); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            throw new IOException("Task registration not verified. Inspect Task status & user logs before retrying." +
                Environment.NewLine + "Task: " + taskName + " | Run ID: " + runId +
                Environment.NewLine + RepairLog.ExceptionDetail(ex), ex);
        }
        var registration = response.State;
        if (registration == "NOT_VERIFIED")
            throw new IOException("Task registration not verified. Inspect Task status & user logs before retrying." +
                Environment.NewLine + "Task: " + taskName + " | Run ID: " + runId +
                Environment.NewLine + response.Detail);
        var launchRequested = registration == "START_REQUESTED";
        var immediateRejected = registration == "START_REJECTED" ||
            (startImmediately && !launchRequested);
        var state = launchRequested ? "START REQUESTED" :
            immediateRejected ? "QUEUED (IMMEDIATE START NOT CONFIRMED)" : "QUEUED FOR NEXT SIGN-IN";
        var engine = mode == ScheduledWorkerMode.PowerShell ? "PowerShell" : "EXE";
        // Scheduler registration is not the same as repair completion.
        // A local, administrator-owned record survives one-shot task removal.
        string historyWarning = "";
        try
        {
            TaskRunHistory.Record(new TrackedTaskRun(taskName, profile.Sid, runId,
                engine, repairAction, DateTimeOffset.UtcNow, launchRequested)
                { ImmediateStartRejected = immediateRejected });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                   or ArgumentException or System.Text.Json.JsonException or System.Security.SecurityException)
        {
            // Registration succeeded. Do not cause an accidental duplicate retry.
            historyWarning = " [status history unavailable: " + RepairLog.ExceptionDetail(ex) + "]";
        }
        var details = $"{profile.Account}: {state} [{engine}] | {taskName}" +
            Environment.NewLine + "Run ID: " + runId + historyWarning;
        if (immediateRejected)
            details += Environment.NewLine + response.Detail;
        return new TaskQueueResult(details, immediateRejected || historyWarning.Length != 0);
    }

    internal static bool SelfTest()
    {
        // Ensures the independent PowerShell worker is truly embedded in
        // the single-file EXE rather than fetched from the original folder.
        using var stream = typeof(Scheduling).Assembly.GetManifestResourceStream(
            "Microsoft365AuthRepair.WamReregisterWorker");
        if (stream is null) return false;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var script = reader.ReadToEnd();
        return script.Length is > 1000 and < 100_000
            && script.Contains("Add-AppxPackage @arguments", StringComparison.Ordinal)
            && script.Contains("ExpectedSid", StringComparison.Ordinal)
            && script.Contains("[ValidateSet('reregister', 'reinstall')]", StringComparison.Ordinal)
            && script.Contains("ForceApplicationShutdown", StringComparison.Ordinal)
            && script.Contains("GetFolderPath", StringComparison.Ordinal)
            && IsSupportedAction("reinstall", ScheduledWorkerMode.PowerShell)
            && !IsSupportedAction("full", ScheduledWorkerMode.PowerShell)
            && !script.Contains("ExecutionPolicy Bypass", StringComparison.OrdinalIgnoreCase)
            && Enum.IsDefined(ScheduledWorkerMode.Exe)
            && Enum.IsDefined(ScheduledWorkerMode.PowerShell);
    }

    internal static int Worker(string runId, string expectedSid, string taskName, string repairAction)
    {
        Identity.RequireInteractiveUser();
        if (!Regex.IsMatch(runId, "^[a-f0-9]{32}$") || !SidPattern.IsMatch(expectedSid) || !IsSupportedAction(repairAction, ScheduledWorkerMode.Exe))
            throw new ArgumentException("Invalid worker arguments.");
        var expectedName = "WAM_" + expectedSid.Replace('-', '_') + "_" + runId[..8];
        if (!string.Equals(taskName, expectedName, StringComparison.Ordinal))
            throw new ArgumentException("Invalid worker task name.");
        if (!string.Equals(Identity.CurrentSid(), expectedSid, StringComparison.OrdinalIgnoreCase))
            throw new UnauthorizedAccessException("Worker token does not match the intended Windows profile SID.");

        var doneDir = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Microsoft365AuthRepair", "Completed");
        var attempted = System.IO.Path.Combine(doneDir, runId + ".attempted");
        var complete = System.IO.Path.Combine(doneDir, runId + ".ok");
        try
        {
            Directory.CreateDirectory(doneDir);
            using var onlyOnce = new FileStream(attempted, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            var bytes = Encoding.UTF8.GetBytes(DateTimeOffset.Now.ToString("O"));
            onlyOnce.Write(bytes);
        }
        catch (IOException) when (File.Exists(attempted))
        {
            // A second trigger must not repeat destructive work.
            // Do not delete a running first instance's task or replace its log.
            return File.Exists(complete) ? 0 : 2;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            RepairLog.TryRecordRunFailure(runId, "Worker receipt setup", ex);
            NativeTaskScheduler.TryDeleteOwnTask(expectedSid, runId, repairAction);
            return 2;
        }

        var exitCode = 2;
        var failed = System.IO.Path.Combine(doneDir, runId + ".failed");
        try
        {
            exitCode = repairAction switch
            {
                "reinstall" => Repair.ReinstallTokenBroker(quiet: true, runId: runId),
                "full" => Repair.Run(quiet: true, runId: runId),
                _ => Repair.ReRegister(quiet: true, runId: runId)
            };
            if (exitCode == 0)
                File.WriteAllText(complete, DateTimeOffset.UtcNow.ToString("O"));
            return exitCode;
        }
        catch (Exception ex)
        {
            RepairLog.TryRecordRunFailure(runId, "Worker exception", ex);
            // Preserve a failure receipt independently of the detailed log.
            exitCode = 2;
            return exitCode;
        }
        finally
        {
            if (exitCode != 0)
            {
                try { File.WriteAllText(failed, DateTimeOffset.UtcNow.ToString("O")); }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                { RepairLog.TryRecordRunFailure(runId, "Failure receipt could not be saved", ex); }
            }
            NativeTaskScheduler.TryDeleteOwnTask(expectedSid, runId, repairAction);
        }
    }

}
