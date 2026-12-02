using System.Diagnostics;
using System.Text;

namespace Microsoft365AuthRepair;

// Interactive, same-user setup over an existing single per-user installation.
// No uninstall, reset, shared cache cleanup, elevation request or /allusers.
// The vendor installer is responsible for its own installation behavior.
internal static partial class OneDriveRepairService
{
    private const string SetupPendingName = "setup.pending";
    private static bool HasPendingSetup(string root) => SafePath(Path.Combine(root, SetupPendingName), false);
    private static string SetupDirectory(string root, Guid id) => Path.Combine(root, "setup-" + id.ToString("N"));

    private static void MarkSetupPending(string root, Guid id)
    {
        if (id == Guid.Empty || HasPendingSetup(root)) throw new IOException("Setup already pending.");
        string path = Path.Combine(root, SetupPendingName);
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None,
            4096, FileOptions.WriteThrough);
        if (!Native.IsExpectedLocalFile(file.SafeFileHandle, path)) throw new IOException("Unexpected marker.");
        file.Write(Encoding.ASCII.GetBytes(id.ToString("N")));
        file.Flush(flushToDisk: true);
    }

    private static Guid ReadSetupPending(string root)
    {
        string path = Path.Combine(root, SetupPendingName);
        if (!SafePath(path, false)) throw new IOException("No setup marker.");
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (!Native.IsExpectedLocalFile(file.SafeFileHandle, path) || file.Length != 32)
            throw new IOException("Setup marker not verified.");
        var bytes = new byte[32];
        file.ReadExactly(bytes);
        return Guid.TryParseExact(Encoding.ASCII.GetString(bytes), "N", out var id) && id != Guid.Empty
            ? id : throw new IOException("Setup marker invalid.");
    }

    // Conservative: known visible OneDrive setup/updater processes, including
    // other sessions, block repair or acknowledgment. This name sample cannot
    // prove that all delegated installation activity has ended. No process is killed.
    private static bool SetupProcessAbsent()
    {
        foreach (string name in new[] { "OneDriveSetup", "OneDriveStandaloneUpdater", "OneDriveUpdater" })
        {
            var processes = Process.GetProcessesByName(name);
            try { if (processes.Length != 0) return false; }
            finally { foreach (var process in processes) process.Dispose(); }
        }
        return true;
    }

    private static void ClearSetupPending(string root, Guid id, bool launchMayHaveOccurred = true)
    {
        if (ReadSetupPending(root) != id || (launchMayHaveOccurred && !SetupProcessAbsent()))
            throw new IOException("Setup completion not verified.");
        string folder = SetupDirectory(root, id);
        string file = Path.Combine(folder, "OneDriveSetup.exe");
        if (SafePath(folder, true))
        {
            if (SafePath(file, false)) File.Delete(file);
            // Retain any vendor-created or unrelated files. Their presence
            // is not evidence that Setup still runs. Never recursively delete.
            if (!Directory.EnumerateFileSystemEntries(folder).Any())
                Directory.Delete(folder, false);
        }
        File.Delete(Path.Combine(root, SetupPendingName));
        if (HasPendingSetup(root)) throw new IOException("Setup marker remains.");
    }

    private static void DiscardUnlaunchedSetup(string root, Guid id)
    {
        try { ClearSetupPending(root, id, launchMayHaveOccurred: false); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Any unverifiable cleanup keeps its marker for explicit review.
        }
    }

    internal static Guid? PendingSetupId()
    {
        try
        {
            RequireContext();
            string root = GuardRoot();
            if (!SafePath(root, true) || !SafePath(Path.Combine(root, LockName), false)) return null;
            using var lease = AcquireOperation(root, false);
            return PendingStateAt(root) == "SETUP_PENDING" ? ReadSetupPending(root) : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    internal static bool AcknowledgeSetup(Guid? expected)
    {
        try
        {
            RequireContext();
            if (expected is null || expected == Guid.Empty) return false;
            string root = GuardRoot();
            using var lease = AcquireOperation(root, true);
            if (HasPendingReset(root) || !HasPendingSetup(root) || !SetupProcessAbsent() ||
                ReadSetupPending(root) != expected.Value) return false;
            ClearSetupPending(root, expected.Value);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    // Only a previously unsuccessful local operation, working web sign-in,
    // verified single per-user installation and clear local checks qualify.
    // No automatic retries on a recovered, unknown or already repaired case.
    internal static bool CanRepairInstallation(OneDriveSnapshot? s,
        OneDriveRecoveryRead history, bool webWorks) =>
        webWorks && s is not null && s.Installation == "DETECTED" &&
        s.InstallScope == "CURRENT_USER" && CanAct(s.SyncBlocked, true) &&
        s.Broker == "OK" && s.Cloud == "OK" && s.Network == "HTTPS_RESPONSE" &&
        SetupEndpointsVerified(s.SyncEndpoints) &&
        !s.Account.Events.Limited && !s.Account.Events.NeedsReview &&
        history.Entry is { Report: OneDriveReportedResult.StillFails, FinishedUtc: not null,
            Action: OneDriveAction.Reset or OneDriveAction.RefreshSignIn };

    private static bool SetupEndpointsVerified(NetworkEndpointResult[] endpoints) =>
        endpoints.Length == MicrosoftNetworkProbe.OneDriveHosts.Length &&
        MicrosoftNetworkProbe.OneDriveHosts.All(host =>
            endpoints.Count(e => string.Equals(e.Host, host, StringComparison.Ordinal) && e.Reachable) == 1);

    private static string RequireSetupTarget()
    {
        RequireContext();
        string expected = Path.Combine(LocalRoot(), "Microsoft", "OneDrive", "OneDrive.exe");
        var candidates = Candidates();
        if (candidates.Length != 1 || !candidates[0].Equals(expected, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(RequireExecutable(), expected, StringComparison.OrdinalIgnoreCase) ||
            !SetupProcessAbsent())
            throw new IOException("Single current-user installation or idle setup not verified.");
        return expected;
    }

    internal static async Task<OneDriveOutcome> RepairInstallationAsync(string source,
        OneDriveRecoveryRead expected, bool webWorks, IProgress<OneDriveStage>? progress = null)
    {
        OneDriveRecoveryEntry? observation = null;
        WamTokenSample? before = null;
        DateTimeOffset? started = null;
        try
        {
            RequireContext();
            progress?.Report(OneDriveStage.Preflight);
            string root = GuardRoot();
            using var lease = AcquireOperation(root, true);
            if (HasPendingReset(root)) return new("RESET_PENDING", true);
            if (HasPendingSetup(root)) return new("SETUP_PENDING");
            var current = OneDriveRecoveryHistory.Read();
            if (RecoveryGate(current, expected) is { Length: > 0 } gate) return new(gate);
            if (!CanRepairInstallation(await CaptureAsync().ConfigureAwait(false), current, webWorks))
                return new("SETUP_PREREQUISITES");
            string target = RequireSetupTarget();
            if (!OneDriveInstallerTrust.LocalFile(source)) return new("SETUP_TRUST_FAILED");

            // Stage under the verified current-user repair directory. The
            // durable marker identifies only our own staging directory.
            var id = Guid.NewGuid();
            MarkSetupPending(root, id);
            bool launchMayHaveOccurred = false;
            try
            {
                string folder = SetupDirectory(root, id);
                if (SafePath(folder, true)) throw new IOException("Staging directory already exists.");
                Directory.CreateDirectory(folder);
                if (!SafePath(folder, true)) throw new IOException("Staging directory not verified.");
                string staged = Path.Combine(folder, "OneDriveSetup.exe");
                using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (!Native.IsExpectedLocalFile(input.SafeFileHandle, source) ||
                        input.Length < 1024 || input.Length > OneDriveInstallerTrust.MaxBytes)
                        throw new IOException("Installer source not verified.");
                    using var output = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                    if (!Native.IsExpectedLocalFile(output.SafeFileHandle, staged))
                        throw new IOException("Installer staging path not verified.");
                    await input.CopyToAsync(output).ConfigureAwait(false);
                    output.Flush(flushToDisk: true);
                }

                // Deny writes and deletion to the staged executable between the
                // isolated signature check and CreateProcess. Same-user boundary,
                // not a privilege boundary. Never launch the selected source.
                using (var pinned = new FileStream(staged, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    if (!Native.IsExpectedLocalFile(pinned.SafeFileHandle, staged) ||
                        await OneDriveInstallerTrust.CaptureAsync(staged).ConfigureAwait(false)
                            != OneDriveInstallerTrust.Result.Verified)
                        return new("SETUP_TRUST_FAILED");

                    before = await WamTokenSample.CaptureAsync().ConfigureAwait(false);
                    if (before.Limited || before.NeedsReview || !SetupProcessAbsent() ||
                        !string.Equals(RequireSetupTarget(), target, StringComparison.OrdinalIgnoreCase) ||
                        RecoveryGate(OneDriveRecoveryHistory.Read(), expected).Length != 0)
                        return new("SETUP_PREREQUISITES");
                    started = DateTimeOffset.UtcNow;
                    observation = OneDriveRecoveryEntry.Start(OneDriveAction.RepairInstallation, started.Value, before);
                    OneDriveRecoveryHistory.Write(observation);
                    // Interactive vendor setup, no shell, no elevation verb, no
                    // switches. Do not stop/kill the client ourselves.
                    progress?.Report(OneDriveStage.Starting);
                    launchMayHaveOccurred = true;
                    using var process = Process.Start(new ProcessStartInfo(staged)
                    {
                        UseShellExecute = false, WorkingDirectory = folder
                    });
                    if (process is null) throw new IOException("Setup process not obtained.");
                    // Hold the verified executable through launch, then release
                    // it so the installer can use its normal file handling.
                    pinned.Dispose();
                    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(10));
                    string result;
                    try
                    {
                        await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                        result = process.ExitCode == 0 ? "SETUP_EXITED" : "SETUP_EXIT_NONZERO";
                    }
                    catch (OperationCanceledException) { result = "SETUP_NOT_VERIFIED"; }
                    // Setup may delegate work to another process. Never assume
                    // its exit proves install completion, and never kill it.
                    OneDriveRecoveryHistory.Write(observation.Complete(result, DateTimeOffset.UtcNow));
                    return new(result) { BeforeTokens = before, StartedUtc = started };
                }
            }
            finally
            {
                // If trust or any prerequisite failed before launch was
                // attempted, release only our staging marker and fixed file.
                // Once CreateProcess is attempted, even an exception is
                // ambiguous: preserve the marker until explicit review.
                if (!launchMayHaveOccurred) DiscardUnlaunchedSetup(root, id);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Marker remains until the user verifies setup completion.
            return new("SETUP_NOT_VERIFIED") { BeforeTokens = before, StartedUtc = started };
        }
    }

    private static bool SetupStagingSelfTest()
    {
        string root = Path.Combine(Path.GetTempPath(), "m365-setup-guard-test-" + Guid.NewGuid().ToString("N"));
        var id = Guid.NewGuid();
        string folder = SetupDirectory(root, id);
        string file = Path.Combine(folder, "OneDriveSetup.exe");
        string retained = Path.Combine(folder, "retain.txt");
        try
        {
            using var lease = AcquireOperation(root, true);
            MarkSetupPending(root, id);
            Directory.CreateDirectory(folder);
            File.WriteAllText(file, "fixture only");
            File.WriteAllText(retained, "must be retained");
            DiscardUnlaunchedSetup(root, id);
            if (HasPendingSetup(root) || File.Exists(file) || !File.Exists(retained)) return false;
            MarkSetupPending(root, id);
            // A wrong operation ID must never remove the current marker.
            DiscardUnlaunchedSetup(root, Guid.NewGuid());
            if (ReadSetupPending(root) != id) return false;
            DiscardUnlaunchedSetup(root, id);
            return !HasPendingSetup(root) && File.Exists(retained);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
        finally
        {
            // Only our synthetic fixture files.
            foreach (string p in new[] { file, retained, Path.Combine(root, SetupPendingName), Path.Combine(root, LockName) })
                try { File.Delete(p); } catch (IOException) { }
            if (Directory.Exists(folder)) Directory.Delete(folder, false);
            if (Directory.Exists(root)) Directory.Delete(root, false);
        }
    }

    internal static bool SetupEligibilitySelfTest()
    {
        var now = DateTimeOffset.UtcNow;
        var events = new WamTokenSample("EMPTY", false, now, []);
        var s = new OneDriveSnapshot("DETECTED", "1.0", "STOPPED", "0", "0",
            "NOT_CONFIGURED", "NOT_CONFIGURED", "0", "NOT_BLOCKED", "PRESENT",
            "OK", "OK", "HTTPS_RESPONSE")
        {
            InstallScope = "CURRENT_USER", Account = WamAccountEvidence.Unknown with { Events = events },
            SyncEndpoints = MicrosoftNetworkProbe.OneDriveHosts.Select(host =>
                new NetworkEndpointResult(host, "RESOLVED", "HTTPS_RESPONSE", 401, true)).ToArray()
        };
        var entry = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, now, events)
            .Complete("RESET_CLIENT_RUNNING", now).WithReport(OneDriveReportedResult.StillFails, now);
        var h = new OneDriveRecoveryRead("PRESENT", entry);
        return CanRepairInstallation(s, h, true) &&
            !CanRepairInstallation(s, h, false) &&
            !CanRepairInstallation(s with { InstallScope = "MACHINE" }, h, true) &&
            !CanRepairInstallation(s with { Installation = "MULTIPLE_SUPPORTED_PATHS" }, h, true) &&
            !CanRepairInstallation(s with { SyncBlocked = "UNKNOWN" }, h, true) &&
            !CanRepairInstallation(s with { SyncEndpoints = [] }, h, true) &&
            !CanRepairInstallation(s with { SyncEndpoints = [s.SyncEndpoints[0]] }, h, true) &&
            !CanRepairInstallation(s with { SyncEndpoints = s.SyncEndpoints.Select(_ => s.SyncEndpoints[0]).ToArray() }, h, true) &&
            SetupStagingSelfTest() &&
            !CanRepairInstallation(s, OneDriveRecoveryRead.Missing, true) &&
            !CanRepairInstallation(s, new("PRESENT", entry with { Report = OneDriveReportedResult.Working }), true) &&
            !CanRepairInstallation(s, new("PRESENT", entry with { Action = OneDriveAction.RepairInstallation }), true);
    }
}
