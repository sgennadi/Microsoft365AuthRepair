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
        var targetExe = mode == ScheduledWorkerMode.PowerShell ? ExternalCommand.PowerShellPath() : SharedExe;
        var args = mode == ScheduledWorkerMode.PowerShell
            ? $"-NoLogo -NoProfile -NonInteractive -File \"{SharedScript}\" -RunId {runId} -ExpectedSid {profile.Sid} -TaskName {taskName} -Action {repairAction}"
            : $"--worker {runId} {profile.Sid} {taskName} {repairAction}";
        var startImmediately = userOnline && !scheduleOnly;
        static string Q(string value) => value.Replace("'", "''", StringComparison.Ordinal);

        // Register a fixed-action EXE or standalone PowerShell worker.
        var script = $$"""
            $ErrorActionPreference = 'Stop'
            $service = New-Object -ComObject Schedule.Service
            $service.Connect()
            try { $folder = $service.GetFolder('\Microsoft365AuthRepair') }
            catch { $folder = $service.GetFolder('\').CreateFolder('Microsoft365AuthRepair', $null) }
            $d = $service.NewTask(0)
            $d.RegistrationInfo.Description = '{{(mode == ScheduledWorkerMode.PowerShell ? "One-time WAM repair via protected PowerShell script" : "One-time WAM repair by protected Microsoft365AuthRepair.exe")}}'
            $d.Principal.UserId = '{{Q(profile.Sid)}}'
            $d.Principal.LogonType = 3
            $d.Principal.RunLevel = 0
            $d.Settings.Enabled = $true
            $d.Settings.AllowDemandStart = $true
            $d.Settings.StartWhenAvailable = $true
            $d.Settings.ExecutionTimeLimit = 'PT15M'
            $d.Settings.DeleteExpiredTaskAfter = 'PT15M'
            $d.Settings.MultipleInstances = 2
            $tr = $d.Triggers.Create(9)
            $tr.UserId = '{{Q(profile.Sid)}}'
            $tr.StartBoundary = (Get-Date).AddMinutes(-1).ToString('s')
            $tr.EndBoundary = (Get-Date).AddDays(90).ToString('s')
            $a = $d.Actions.Create(0)
            $a.Path = '{{Q(targetExe)}}'
            $a.Arguments = '{{Q(args)}}'
            $t = $folder.RegisterTaskDefinition('{{Q(taskName)}}', $d, 6, '{{Q(profile.Sid)}}', $null, 3, $null)
            $startState = 'QUEUED'
            if ({{(startImmediately ? "$true" : "$false")}}) {
                try { $null = $t.Run($null); $startState = 'START_REQUESTED' }
                catch {
                    $startState = 'START_REJECTED'
                    [Console]::Error.WriteLine(('Immediate start rejected (0x{0:X8}): {1}' -f $_.Exception.HResult, $_.Exception.Message))
                }
            }
            Write-Output ('TASK_REGISTERED:' + $startState)
            """;
        var response = ExternalCommand.RunPowerShell(script, 60);
        var registration = ParseRegistrationState(response.StdOut);
        if (response.ExitCode != 0 || registration is null)
            throw new IOException("Task Scheduler did not confirm registration for " + profile.Account +
                ". " + RegistrationFailureDetail(response.ExitCode, response.StdErr, response.StdOut));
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
            details += Environment.NewLine + RegistrationFailureDetail(response.ExitCode, response.StdErr, response.StdOut);
        return new TaskQueueResult(details, immediateRejected || historyWarning.Length != 0);
    }

    private static string? ParseRegistrationState(string stdout)
    {
        var markers = stdout.Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .Where(x => x.StartsWith("TASK_REGISTERED:", StringComparison.Ordinal)).ToArray();
        if (markers.Length != 1) return null;
        var state = markers[0]["TASK_REGISTERED:".Length..];
        return state is "QUEUED" or "START_REQUESTED" or "START_REJECTED" ? state : null;
    }

    // The caller displays this only in local technical details. Never add
    // command output, profile names or scheduler paths to anonymous reports.
    private static string RegistrationFailureDetail(int exitCode, string stderr, string stdout)
    {
        static string Bound(string value)
        {
            const int limit = 1500;
            value = value.Trim();
            if (value.Length == 0) return "(empty)";
            return value.Length <= limit ? value : value[..limit] + " [truncated]";
        }

        return $"PowerShell exit code: {exitCode} (0x{exitCode:X8})" +
            Environment.NewLine + "stderr: " + Bound(stderr) +
            Environment.NewLine + "stdout: " + Bound(stdout);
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
        var failureDetail = RegistrationFailureDetail(5, "Access is denied (0x80070005)", "");
        var boundedDetail = RegistrationFailureDetail(1, new string('x', 3000), new string('y', 3000));
        return ParseRegistrationState("TASK_REGISTERED:START_REJECTED\r\n") == "START_REJECTED"
            && ParseRegistrationState("TASK_REGISTERED:START_REQUESTED\nTASK_REGISTERED:QUEUED") is null
            && ParseRegistrationState("TASK_REGISTERED:UNKNOWN") is null
            && failureDetail.Contains("0x00000005", StringComparison.Ordinal)
            && failureDetail.Contains("Access is denied (0x80070005)", StringComparison.Ordinal)
            && failureDetail.Contains("stdout: (empty)", StringComparison.Ordinal)
            && boundedDetail.Contains("[truncated]", StringComparison.Ordinal)
            && boundedDetail.Length < 3200
            && script.Length is > 1000 and < 100_000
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
            TryDeleteOwnTask(taskName);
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
            TryDeleteOwnTask(taskName);
        }
    }

    private static void TryDeleteOwnTask(string taskName)
    {
        try
        {
            var script = "$s=New-Object -ComObject Schedule.Service; $s.Connect();" +
                "$s.GetFolder('\\Microsoft365AuthRepair').DeleteTask('" + taskName.Replace("'", "''", StringComparison.Ordinal) + "',0)";
            _ = ExternalCommand.RunPowerShell(script, 20);
        }
        catch { /* Limited users might not have rights: expiry + .attempted marker prevents replay. */ }
    }
}
