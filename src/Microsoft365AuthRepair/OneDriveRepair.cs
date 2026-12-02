using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

internal enum OneDriveAction { Restart, Reset, RefreshSignIn, RepairInstallation }
internal enum OneDriveStage { Preflight, Stopping, BackingUp, Resetting, Starting, Observing, Rechecking }
internal sealed record OneDriveOutcome(string Code, bool ResetUncertain = false)
{
    internal WamTokenSample? BeforeTokens { get; init; }
    internal DateTimeOffset? StartedUtc { get; init; }
}

internal sealed record OneDriveSnapshot(string Installation, string Version, string Running,
    string SyncBlocked, string PersonalBlocked, string AllowedTenants, string BlockedTenants,
    string PreSignInNetwork, string AutoSignIn, string PreSignInConfig, string Broker, string Cloud, string Network)
{
    internal WamAccountEvidence Account { get; init; } = WamAccountEvidence.Unknown;
    internal string InstallScope { get; init; } = "UNKNOWN";
    internal string AccountHints { get; init; } = "UNVERIFIED";
    internal NetworkEndpointResult[] SyncEndpoints { get; init; } = [];
    internal bool InstallationVerified => Installation is "DETECTED" or "MULTIPLE_SUPPORTED_PATHS";
}

internal static partial class OneDriveRepairService
{
    internal const string ResetUrl = "https://support.microsoft.com/en-us/onedrive/reset-onedrive";
    internal const string CacheUrl = "https://support.microsoft.com/en-us/onedrive/clear-onedrive-cached-credentials";
    internal const string ErrorUrl = "https://learn.microsoft.com/en-us/troubleshoot/sharepoint/sync/sign-into-onedrive-error-0x8004dec5";
    internal const string ConfigName = "PreSignInSettingsConfig.json";
    internal const string ReinstallUrl = "https://support.microsoft.com/en-us/onedrive/reinstall-onedrive";
    private const string Policies = @"SOFTWARE\Policies\Microsoft\OneDrive";

    internal static bool ContextAllowed(bool elevated, string context) =>
        !elevated && context == "CURRENT_USER";

    private static void RequireContext()
    {
        if (!ContextAllowed(Identity.IsElevated(), UserProfileHealth.CurrentContext()))
            throw new UnauthorizedAccessException("Run as the affected Windows user without elevation.");
    }

    // No arbitrary path, no registry-supplied executable, no UNC/reparse target.
    // Same-user point-in-time checks, not an elevated security boundary.
    private static bool SafePath(string path, bool directory)
    {
        if (!Path.IsPathFullyQualified(path)) throw new IOException("Local absolute path required.");
        path = Path.GetFullPath(path);
        var root = Path.GetPathRoot(path);
        if (root is null || root.Length != 3 || root[1] != ':' ||
            path[root.Length..].Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
            throw new IOException("Local fixed drive required.");
        string current = root;
        var parts = path[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            current = Path.Combine(current, parts[i]);
            FileAttributes a;
            try { a = File.GetAttributes(current); }
            catch (FileNotFoundException) { return false; }
            catch (DirectoryNotFoundException) { return false; }
            if ((a & FileAttributes.ReparsePoint) != 0 ||
                ((a & FileAttributes.Directory) != 0) != (i < parts.Length - 1 || directory))
                throw new IOException("Redirected or unexpected file type.");
        }
        return true;
    }

    private static string LocalRoot()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!Path.IsPathFullyQualified(profile) || !Path.IsPathFullyQualified(local))
            throw new IOException("Profile folder unavailable.");
        profile = Path.GetFullPath(profile);
        local = Path.GetFullPath(local);
        if (!local.StartsWith(Path.TrimEndingDirectorySeparator(profile) + "\\", StringComparison.OrdinalIgnoreCase) ||
            !SafePath(profile, true) || !SafePath(local, true))
            throw new IOException("Current-user local profile path not verified.");
        return local;
    }

    // A durable, same-user operation guard; the file handle is the
    // cross-process lease. A missing directory is normal on first launch.
    private static string GuardRoot() => Path.Combine(LocalRoot(), "Microsoft365AuthRepair", "OneDriveRepair");
    private const string LockName = "operation.lock";
    private const string PendingName = "reset.pending";

    private static FileStream AcquireOperation(string root, bool create)
    {
        if (!SafePath(root, true))
        {
            if (!create) throw new DirectoryNotFoundException();
            Directory.CreateDirectory(root);
        }
        if (!SafePath(root, true)) throw new IOException("Operation directory not verified.");
        string path = Path.Combine(root, LockName);
        _ = SafePath(path, false);
        var stream = new FileStream(path, create ? FileMode.OpenOrCreate : FileMode.Open,
            create ? FileAccess.ReadWrite : FileAccess.Read, FileShare.None);
        try
        {
            if (!Native.IsExpectedLocalFile(stream.SafeFileHandle, path))
                throw new IOException("Operation lock path not verified.");
            return stream;
        }
        catch { stream.Dispose(); throw; }
    }

    private static bool HasPendingReset(string root) => SafePath(Path.Combine(root, PendingName), false);

    private static void MarkResetPending(string root)
    {
        string path = Path.Combine(root, PendingName);
        if (HasPendingReset(root)) throw new IOException("Previous reset requires review.");
        using var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write,
            FileShare.None, 4096, FileOptions.WriteThrough);
        if (!Native.IsExpectedLocalFile(file.SafeFileHandle, path))
            throw new IOException("Reset marker path not verified.");
        file.WriteByte(1);
        file.Flush(flushToDisk: true);
    }

    private static void ClearResetPending(string root)
    {
        if (HasPendingReset(root)) File.Delete(Path.Combine(root, PendingName));
        if (HasPendingReset(root)) throw new IOException("Reset marker not cleared.");
    }

    private static bool SharingViolation(IOException ex) => (ex.HResult & 0xffff) is 32 or 33;

    private static string PendingStateAt(string root)
    {
        bool reset = HasPendingReset(root), setup = HasPendingSetup(root);
        return reset && setup ? "UNVERIFIED" : reset ? "PENDING" : setup ? "SETUP_PENDING" : "READY";
    }

    private static string GuardStateAt(string root)
    {
        try
        {
            if (!SafePath(root, true)) return "READY";
            // Read-only Check never creates a directory, lock or marker.
            if (!SafePath(Path.Combine(root, LockName), false))
                return PendingStateAt(root);
            using var lease = AcquireOperation(root, false);
            return PendingStateAt(root);
        }
        catch (IOException ex) when (SharingViolation(ex)) { return "BUSY"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNVERIFIED"; }
    }

    internal static string GuardState()
    {
        try
        {
            RequireContext();
            string guard = GuardStateAt(GuardRoot());
            return guard == "READY" && !SetupProcessAbsent() ? "SETUP_RUNNING" : guard;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNVERIFIED"; }
    }

    // Reporting a result never clears the persistent reset marker. A stale
    // window cannot overwrite an observation made by another instance.
    internal static bool ReportRecovery(OneDriveRecoveryEntry expected, OneDriveReportedResult result)
    {
        if (result is not (OneDriveReportedResult.StillFails or OneDriveReportedResult.Working or OneDriveReportedResult.DelayedRecovery))
            return false;
        try
        {
            RequireContext();
            string root = GuardRoot();
            using var lease = AcquireOperation(root, true);
            if (HasPendingSetup(root) || !SetupProcessAbsent()) return false;
            var current = OneDriveRecoveryHistory.Read();
            if (current.Entry != expected) return false;
            OneDriveRecoveryHistory.Write(expected.WithReport(result, DateTimeOffset.UtcNow));
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    internal static bool AcknowledgeReset()
    {
        try
        {
            RequireContext();
            string root = GuardRoot();
            using var lease = AcquireOperation(root, true);
            if (HasPendingSetup(root) || !SetupProcessAbsent()) return false;
            ClearResetPending(root);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static bool GuardSelfTest()
    {
        string root = Path.Combine(Path.GetTempPath(), "AuthRepair-OneDriveGuard-" + Guid.NewGuid().ToString("N"));
        try
        {
            if (GuardStateAt(root) != "READY" || Directory.Exists(root)) return false;
            using (var lease = AcquireOperation(root, true))
            {
                if (GuardStateAt(root) != "BUSY" || HasPendingReset(root)) return false;
                MarkResetPending(root);
                if (!HasPendingReset(root)) return false;
                try { using var second = AcquireOperation(root, true); return false; }
                catch (IOException ex) when (SharingViolation(ex)) { }
            }
            if (GuardStateAt(root) != "PENDING") return false;
            using (var lease = AcquireOperation(root, true))
            {
                ClearResetPending(root);
                MarkSetupPending(root, Guid.Parse("00000000-0000-0000-0000-000000000001"));
            }
            if (GuardStateAt(root) != "SETUP_PENDING") return false;
            using (var lease = AcquireOperation(root, true))
            {
                if (ReadSetupPending(root) != Guid.Parse("00000000-0000-0000-0000-000000000001"))
                    return false;
                File.Delete(Path.Combine(root, SetupPendingName));
            }
            return GuardStateAt(root) == "READY";
        }
        finally
        {
            // Only fixed test files; no recursive deletion or live repair.
            if (SafePath(root, true))
            {
                foreach (string name in new[] { PendingName, SetupPendingName, LockName })
                {
                    string file = Path.Combine(root, name);
                    if (SafePath(file, false)) File.Delete(file);
                }
                Directory.Delete(root, false);
            }
        }
    }

    private static string ConfigPath() => Path.Combine(LocalRoot(), "Microsoft", "OneDrive", "settings", ConfigName);
    private static string[] Candidates() =>
        new[] {
            Path.Combine(LocalRoot(), "Microsoft", "OneDrive", "OneDrive.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Microsoft OneDrive", "OneDrive.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Microsoft OneDrive", "OneDrive.exe")
        }.Where(x => Path.IsPathFullyQualified(x)).Distinct(StringComparer.OrdinalIgnoreCase)
         .Where(x => SafePath(x, false)).ToArray();

    private static string[] ActivePaths()
    {
        var found = Process.GetProcessesByName("OneDrive");
        try
        {
            return found.Where(p => p.SessionId == Identity.SessionId())
                .Select(p =>
                {
                    // A same-session process can still belong to another
                    // run-as account. Refuse ambiguous or inaccessible owners.
                    if (!string.Equals(Native.ExplorerOwnerSid(p.Id), Identity.CurrentSid(),
                        StringComparison.OrdinalIgnoreCase))
                        throw new UnauthorizedAccessException("OneDrive process owner not verified.");
                    return p.MainModule?.FileName ?? throw new IOException("Running OneDrive path unverified.");
                })
                .Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        }
        finally { foreach (var p in found) p.Dispose(); }
    }

    private static string? SelectExecutable(string[] candidates, string[] active)
    {
        if (active.Length == 0)
        {
            if (candidates.Length > 1)
                throw new IOException("Multiple OneDrive installations; start the intended client from Start, then Check again.");
            return candidates.FirstOrDefault();
        }
        if (active.Length != 1 || !candidates.Contains(active[0], StringComparer.OrdinalIgnoreCase))
            throw new IOException("Running OneDrive installation is ambiguous or not at a supported path.");
        return candidates.First(x => x.Equals(active[0], StringComparison.OrdinalIgnoreCase));
    }

    private static string Policy(RegistryHive hive, string key, string name, bool bitmask = false)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var k = root.OpenSubKey(key, writable: false);
            var v = k?.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            return v is null ? "NOT_CONFIGURED" : v is int i && k!.GetValueKind(name) == RegistryValueKind.DWord
                ? PolicyValue(i, bitmask) : "UNKNOWN";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    internal static string PolicyValue(int value, bool bitmask = false) => value switch
    {
        0 => "0", 1 => "1", 2 when bitmask => "2", 3 when bitmask => "3", _ => "UNKNOWN"
    };

    internal static string AutoSignInLabel(string value) => value switch
    {
        "0" => "NOT_BLOCKED",
        "1" => "ENTRA_AUTO_SIGNIN_BLOCKED",
        "2" => "MSA_AUTO_SIGNIN_BLOCKED",
        "3" => "BOTH_AUTO_SIGNIN_BLOCKED",
        "NOT_CONFIGURED" => value,
        _ => "UNKNOWN"
    };

    internal static string NetworkState(string outcome) =>
        MicrosoftNetworkProbe.IsKnownOutcome(outcome) ? outcome : "UNKNOWN";

    private static string TenantList(string name)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var k = root.OpenSubKey(Policies + "\\" + name, writable: false);
            // Only presence/count category, never tenant IDs or raw policy values.
            return k is null ? "NOT_CONFIGURED" : k.ValueCount > 0 ? "CONFIGURED" : "EMPTY";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static string SyncBlocked() => Policy(RegistryHive.LocalMachine,
        @"SOFTWARE\Policies\Microsoft\Windows\OneDrive", "DisableFileSyncNGSC");

    // Keep non-mutating diagnostics available even when selecting an
    // executable is unsafe. RequireExecutable remains the mutation guard.
    internal static string InstallationState(string[] candidates, string[] active)
    {
        try
        {
            return SelectExecutable(candidates, active) is null ? "NOT_DETECTED" :
                candidates.Length > 1 ? "MULTIPLE_SUPPORTED_PATHS" : "DETECTED";
        }
        catch (IOException) { return "AMBIGUOUS"; }
    }

    private static (string State, string Version, string Running, string Scope) LocalInstallation()
    {
        try
        {
            var candidates = Candidates();
            var active = ActivePaths();
            var state = InstallationState(candidates, active);
            var running = active.Length == 0 ? "STOPPED" : "RUNNING";
            if (state is "AMBIGUOUS" or "NOT_DETECTED")
                return (state, "UNKNOWN", running, "UNKNOWN");
            var exe = SelectExecutable(candidates, active)!;
            var version = "UNKNOWN";
            try
            {
                var v = FileVersionInfo.GetVersionInfo(exe);
                version = new Version(v.FileMajorPart, v.FileMinorPart, v.FileBuildPart, v.FilePrivatePart).ToString();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException) { }
            var perUser = Path.Combine(LocalRoot(), "Microsoft", "OneDrive", "OneDrive.exe");
            return (state, version, running, exe.Equals(perUser, StringComparison.OrdinalIgnoreCase)
                ? "CURRENT_USER" : "MACHINE");
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return ("UNVERIFIED", "UNKNOWN", "UNKNOWN", "UNKNOWN"); }
    }

    private static string ConfigState()
    {
        try { return SafePath(ConfigPath(), false) ? "PRESENT" : "MISSING"; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNVERIFIED"; }
    }

    // Only fixed account-slot key names; never read a value, path, UPN,
    // email, tenant ID or token. Registry layout is an implementation hint,
    // not a supported proof that the client is signed in or configured.
    internal static string ClassifyAccountSlots(string[] names)
    {
        if (names.Length > 64) return "UNVERIFIED";
        bool personal = names.Contains("Personal", StringComparer.OrdinalIgnoreCase);
        bool business = names.Any(name =>
            name.StartsWith("Business", StringComparison.OrdinalIgnoreCase) &&
            name.Length is >= 9 and <= 11 &&
            name[8] is >= '1' and <= '9' && name[8..].All(char.IsAsciiDigit));
        return personal && business ? "BOTH" : personal ? "PERSONAL" :
            business ? "BUSINESS" : "NO_RECOGNIZED_SLOTS";
    }

    private static string ReadAccountSlots()
    {
        try
        {
            RequireContext();
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\OneDrive\Accounts", writable: false);
            if (key is null) return "NO_RECOGNIZED_SLOTS";
            if (key.SubKeyCount > 64) return "UNVERIFIED";
            return ClassifyAccountSlots(key.GetSubKeyNames());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNVERIFIED"; }
    }

    private static string PackageState(NativeAppxEvidence p) =>
        p.State == "PRESENT" ? p.Status : p.State;

    internal static async Task<OneDriveSnapshot> CaptureAsync()
    {
        RequireContext();
        var install = LocalInstallation();
        var broker = Task.Run(() => NativeAppxProbe.Capture("broker", 12));
        var cloud = Task.Run(() => NativeAppxProbe.Capture("cloud", 12));
        var transport = MicrosoftNetworkProbe.CheckLoginAsync(default);
        var accounts = WamAccountEvidence.CaptureAsync();
        var syncEndpoints = MicrosoftNetworkProbe.CheckOneDriveAsync();
        var accountHints = ReadAccountSlots();
        var config = ConfigState();
        var sync = SyncBlocked();
        var personal = Policy(RegistryHive.CurrentUser, Policies, "DisablePersonalSync");
        var allow = TenantList("AllowTenantList");
        var block = TenantList("BlockTenantList");
        var preNetwork = Policy(RegistryHive.LocalMachine, Policies, "PreventNetworkTrafficPreUserSignIn");
        var autoSignIn = AutoSignInLabel(Policy(RegistryHive.LocalMachine, Policies, "DisableAutoConfig", bitmask: true));
        var net = await transport.ConfigureAwait(false);
        return new(install.State, install.Version, install.Running, sync, personal, allow, block,
            preNetwork, autoSignIn, config, PackageState(await broker.ConfigureAwait(false)),
            PackageState(await cloud.ConfigureAwait(false)), NetworkState(net.Outcome))
        {
            Account = await accounts.ConfigureAwait(false),
            InstallScope = install.Scope,
            AccountHints = accountHints,
            SyncEndpoints = await syncEndpoints.ConfigureAwait(false)
        };
    }

    internal static bool CanAct(string syncBlocked, bool installed) =>
        installed && syncBlocked is ("0" or "NOT_CONFIGURED");

    private static string RequireExecutable()
    {
        RequireContext();
        var exe = SelectExecutable(Candidates(), ActivePaths());
        if (!CanAct(SyncBlocked(), exe is not null))
            throw new UnauthorizedAccessException("OneDrive missing, blocked by policy, or policy not verified.");
        return exe!;
    }

    private static string Argument(OneDriveAction action) => action switch
    {
        OneDriveAction.Restart or OneDriveAction.RefreshSignIn => "",
        OneDriveAction.Reset => "/reset",
        _ => throw new ArgumentOutOfRangeException(nameof(action))
    };

    private static Process Launch(string exe, string arg)
    {
        RequireContext();
        if (!Candidates().Contains(exe, StringComparer.OrdinalIgnoreCase) ||
            !CanAct(SyncBlocked(), true))
            throw new IOException("OneDrive installation or policy changed.");
        var info = new ProcessStartInfo(exe) { UseShellExecute = false,
            WorkingDirectory = Path.GetDirectoryName(exe)! };
        if (arg.Length != 0) info.ArgumentList.Add(arg);
        return Process.Start(info) ?? throw new IOException("OneDrive launch not confirmed.");
    }

    private static void Stop(string exe)
    {
        var active = ActivePaths();
        if (active.Length == 0) return;
        if (active.Length != 1 || !active[0].Equals(exe, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Running OneDrive changed.");
        // A graceful request, never taskkill, Kill or another user's process.
        using var shutdown = Launch(exe, "/shutdown");
        var until = Stopwatch.StartNew();
        while (until.Elapsed < TimeSpan.FromSeconds(15))
        {
            if (ActivePaths().Length == 0) return;
            Thread.Sleep(300);
        }
        throw new IOException("OneDrive did not exit. Quit OneDrive from its tray icon and try again.");
    }

    private static string BackupName(string path, Guid id) =>
        path + ".authrepair-" + id.ToString("N") + ".bak";

    // Exit of the /reset launcher is not a documented sync-completion
    // signal. Only an observed successful exit + quiet process window permits
    // a single best-effort start. Never kill or repeatedly start/reset.
    internal static string ResetDecision(bool exited, int? exitCode, bool running,
        bool quiet, bool deadline)
    {
        if (!exited) return deadline ? "RESET_UNVERIFIED" : "OBSERVE";
        if (exitCode != 0) return "RESET_UNVERIFIED";
        if (running) return "CLIENT_RUNNING";
        if (deadline) return "RESET_UNVERIFIED";
        return quiet ? "START_ONCE" : "OBSERVE";
    }

    private static bool ObserveClient(string exe, TimeSpan duration)
    {
        var until = Stopwatch.StartNew();
        int stableSamples = 0;
        while (until.Elapsed < duration)
        {
            var active = ActivePaths();
            if (active.Length > 1 || (active.Length == 1 &&
                !active[0].Equals(exe, StringComparison.OrdinalIgnoreCase)))
                throw new IOException("Running OneDrive changed.");
            if (active.Length == 1)
            {
                if (++stableSamples >= 3) return true;
            }
            else stableSamples = 0;
            Thread.Sleep(500);
        }
        return false;
    }

    private static OneDriveOutcome ObserveReset(string exe, Process reset, IProgress<OneDriveStage>? progress)
    {
        progress?.Report(OneDriveStage.Observing);
        var clock = Stopwatch.StartNew();
        TimeSpan? quietSince = null;
        while (true)
        {
            bool exited = reset.HasExited;
            int? code = exited ? reset.ExitCode : null;
            var active = ActivePaths();
            if (active.Length > 1 || (active.Length == 1 &&
                !active[0].Equals(exe, StringComparison.OrdinalIgnoreCase)))
                return new("RESET_UNVERIFIED", true);
            if (!exited || active.Length != 0) quietSince = null;
            else quietSince ??= clock.Elapsed;
            bool quiet = quietSince.HasValue && clock.Elapsed - quietSince.Value >= TimeSpan.FromSeconds(8);
            var decision = ResetDecision(exited, code, active.Length == 1, quiet,
                clock.Elapsed >= TimeSpan.FromSeconds(90));
            if (decision == "CLIENT_RUNNING")
                return ObserveClient(exe, TimeSpan.FromSeconds(15))
                    ? new("RESET_CLIENT_RUNNING") : new("RESET_START_UNVERIFIED", true);
            if (decision == "RESET_UNVERIFIED")
                return new(decision, true);
            if (decision == "START_ONCE")
            {
                // Recheck the same user's installation and policy immediately
                // before the one permitted start. A client may already appear.
                RequireContext();
                if (!CanAct(SyncBlocked(), true) || !Candidates().Contains(exe, StringComparer.OrdinalIgnoreCase))
                    return new("RESET_UNVERIFIED", true);
                if (ActivePaths().Length != 0)
                    return ObserveClient(exe, TimeSpan.FromSeconds(15))
                        ? new("RESET_CLIENT_RUNNING") : new("RESET_START_UNVERIFIED", true);
                progress?.Report(OneDriveStage.Starting);
                using var started = Launch(exe, "");
                return ObserveClient(exe, TimeSpan.FromSeconds(15))
                    ? new("RESET_CLIENT_RUNNING") : new("RESET_START_UNVERIFIED", true);
            }
            Thread.Sleep(500);
        }
    }

    // The confirmation applies to the exact observation displayed in the UI.
    // A concurrent instance can report a result or perform a repair while the
    // confirmation dialog is open. Recheck under the same operation lease.
    internal static string RecoveryGate(OneDriveRecoveryRead current, OneDriveRecoveryRead? expected) =>
        current.RequiresResult ? "PREVIOUS_RESULT_REQUIRED" :
        current != expected ? "RECOVERY_CHANGED" : "";

    internal static OneDriveOutcome Execute(OneDriveAction action, IProgress<OneDriveStage>? progress = null,
        OneDriveRecoveryRead? expectedRecovery = null)
    {
        _ = Argument(action); // Reject invalid modes before any mutation.
        RequireContext();
        using var log = new RepairLog(true, null);
        bool backedUp = false, resetRequested = false;
        WamTokenSample? before = null;
        DateTimeOffset? started = null;
        OneDriveRecoveryEntry? observation = null;
        try
        {
            progress?.Report(OneDriveStage.Preflight);
            string guard = GuardRoot();
            using var lease = AcquireOperation(guard, true);
            if (HasPendingReset(guard))
            {
                log.Info("Previous OneDrive reset requires confirmation; no repair started.");
                return new("RESET_PENDING", true);
            }
            if (HasPendingSetup(guard)) return new("SETUP_PENDING");
            if (!SetupProcessAbsent()) return new("SETUP_RUNNING");
            var recoveryGate = RecoveryGate(OneDriveRecoveryHistory.Read(), expectedRecovery);
            if (recoveryGate.Length != 0) return new(recoveryGate);
            var exe = RequireExecutable();
            if (action == OneDriveAction.RefreshSignIn && !SafePath(ConfigPath(), false))
            {
                log.Info("OneDrive pre-sign-in configuration absent; no mutation requested.");
                return new("CONFIG_ABSENT");
            }
            if (action == OneDriveAction.RefreshSignIn)
            {
                var p = UserProfileHealth.CaptureAsync(true).GetAwaiter().GetResult();
                if (p.Context != "CURRENT_USER" || p.ProfileType is not ("LOCAL" or "ROAMING") ||
                    p.Hive != "LOADED" || p.ProfileRoot != "ACCESSIBLE" || p.LocalAppData != "ACCESSIBLE")
                    throw new IOException("Current-user profile prerequisites not verified.");
            }
            // Capture baseline while holding the cross-process lease, just
            // before mutation. Do not rely solely on stale UI eligibility.
            before = WamTokenSample.CaptureAsync().GetAwaiter().GetResult();
            if (action != OneDriveAction.Restart && before.NeedsReview)
            {
                log.Info("Recent WAM account/token error requires review; OneDrive reset/refresh not performed.");
                return new("ACCOUNT_REVIEW_REQUIRED") { BeforeTokens = before };
            }
            if (!SetupProcessAbsent()) return new("SETUP_RUNNING");
            if (!string.Equals(RequireExecutable(), exe, StringComparison.OrdinalIgnoreCase))
                throw new IOException("OneDrive installation changed during preflight.");
            started = DateTimeOffset.UtcNow;
            // Persist before the first mutation. If interrupted, the next
            // launch must review the previous outcome rather than repeat it.
            observation = OneDriveRecoveryEntry.Start(action, started.Value, before);
            OneDriveRecoveryHistory.Write(observation);
            progress?.Report(OneDriveStage.Stopping);
            Stop(exe);
            if (action == OneDriveAction.RefreshSignIn)
            {
                RequireContext();
                if (!CanAct(SyncBlocked(), true) || ActivePaths().Length != 0)
                    throw new IOException("Policy or running OneDrive changed.");
                var path = ConfigPath();
                if (!SafePath(path, false))
                {
                    OneDriveRecoveryHistory.Write(observation.Complete("CONFIG_ABSENT", DateTimeOffset.UtcNow));
                    return new("CONFIG_ABSENT") { BeforeTokens = before, StartedUtc = started };
                }
                progress?.Report(OneDriveStage.BackingUp);
                var backup = BackupName(path, Guid.NewGuid());
                File.Move(path, backup, overwrite: false);
                backedUp = true;
                log.Ok("OneDrive pre-sign-in JSON renamed to adjacent .authrepair-*.bak; no credentials or shared Office caches touched.");
            }
            progress?.Report(action == OneDriveAction.Reset ? OneDriveStage.Resetting : OneDriveStage.Starting);
            // Mark even an ambiguous launch failure as uncertain for reset.
            resetRequested = action == OneDriveAction.Reset;
            if (resetRequested) MarkResetPending(guard);
            using var process = Launch(exe, Argument(action));
            OneDriveOutcome result;
            if (resetRequested)
            {
                result = ObserveReset(exe, process, progress);
                if (!result.ResetUncertain) ClearResetPending(guard);
            }
            else
            {
                progress?.Report(OneDriveStage.Observing);
                bool running = ObserveClient(exe, TimeSpan.FromSeconds(15));
                result = new(backedUp
                    ? (running ? "CONFIG_BACKED_UP_CLIENT_RUNNING" : "CONFIG_BACKED_UP_START_UNVERIFIED")
                    : (running ? "CLIENT_RUNNING" : "START_UNVERIFIED"));
            }
            // The command/process outcome is not the reported sign-in result.
            OneDriveRecoveryHistory.Write(observation.Complete(result.Code, DateTimeOffset.UtcNow));
            log.Info("OneDrive " + action + ": " + result.Code + "; sign-in, reset internals and sync not verified.");
            return result with { BeforeTokens = before, StartedUtc = started };
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            log.Error("OneDrive request not verified: " + RepairLog.ExceptionDetail(ex));
            var result = resetRequested ? new OneDriveOutcome("RESET_UNVERIFIED", true) :
                new OneDriveOutcome(backedUp ? "CONFIG_BACKED_UP_START_UNVERIFIED" : "NOT_VERIFIED");
            return result with { BeforeTokens = before, StartedUtc = started };
        }
    }

    private static bool RejectsAmbiguousInstall()
    {
        try { _ = SelectExecutable(["A", "B"], []); return false; }
        catch (IOException) { return true; }
    }

    internal static bool SelfTest()
    {
        var id = Guid.Parse("00000000-0000-0000-0000-000000000001");
        var now = DateTimeOffset.UtcNow;
        var pending = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, now, WamTokenSample.Unknown);
        var completed = new OneDriveRecoveryRead("PRESENT",
            pending.Complete("RESET_CLIENT_RUNNING", now).WithReport(OneDriveReportedResult.DelayedRecovery, now));
        return GuardSelfTest() && SetupEligibilitySelfTest() &&
            RecoveryGate(OneDriveRecoveryRead.Missing, OneDriveRecoveryRead.Missing) == "" &&
            RecoveryGate(OneDriveRecoveryRead.Unknown, OneDriveRecoveryRead.Unknown) == "" &&
            RecoveryGate(completed, completed with { }) == "" &&
            RecoveryGate(completed, OneDriveRecoveryRead.Missing) == "RECOVERY_CHANGED" &&
            RecoveryGate(OneDriveRecoveryRead.Missing, null) == "RECOVERY_CHANGED" &&
            RecoveryGate(new("PRESENT", pending), completed) == "PREVIOUS_RESULT_REQUIRED" &&
            ResetDecision(true, 0, false, true, true) == "RESET_UNVERIFIED" &&
            ResetDecision(false, null, false, false, false) == "OBSERVE" &&
            ResetDecision(false, null, true, false, true) == "RESET_UNVERIFIED" &&
            ResetDecision(true, 1, false, true, false) == "RESET_UNVERIFIED" &&
            ResetDecision(true, 0, true, false, false) == "CLIENT_RUNNING" &&
            ResetDecision(true, 0, false, false, false) == "OBSERVE" &&
            ResetDecision(true, 0, false, true, false) == "START_ONCE" &&
            ResetDecision(true, 0, false, false, true) == "RESET_UNVERIFIED" &&
            ContextAllowed(false, "CURRENT_USER") && !ContextAllowed(true, "CURRENT_USER") &&
            !ContextAllowed(false, "WRONG_USER") && !ContextAllowed(false, "UNVERIFIED") &&
            PolicyValue(2) == "UNKNOWN" && PolicyValue(2, true) == "2" &&
            PolicyValue(3, true) == "3" && PolicyValue(4, true) == "UNKNOWN" &&
            AutoSignInLabel("1") == "ENTRA_AUTO_SIGNIN_BLOCKED" &&
            AutoSignInLabel("2") == "MSA_AUTO_SIGNIN_BLOCKED" &&
            AutoSignInLabel("3") == "BOTH_AUTO_SIGNIN_BLOCKED" &&
            AutoSignInLabel("UNKNOWN") == "UNKNOWN" &&
            NetworkState("HTTPS_RESPONSE") == "HTTPS_RESPONSE" &&
            NetworkState("PROXY_AUTH_REQUIRED") == "PROXY_AUTH_REQUIRED" &&
            NetworkState("untrusted input") == "UNKNOWN" &&
            RejectsAmbiguousInstall() &&
            InstallationState(["A", "B"], []) == "AMBIGUOUS" &&
            InstallationState(["A", "B"], ["B"]) == "MULTIPLE_SUPPORTED_PATHS" &&
            InstallationState(["A"], ["foreign"]) == "AMBIGUOUS" &&
            InstallationState([], []) == "NOT_DETECTED" &&
            ClassifyAccountSlots(["Personal", "Business1", "Business99"]) == "BOTH" &&
            ClassifyAccountSlots(["Business0", "Business-1", "BusinessABC", "private@example.test"]) == "NO_RECOGNIZED_SLOTS" &&
            ClassifyAccountSlots(["Business1"]) == "BUSINESS" &&
            ClassifyAccountSlots(["personal"]) == "PERSONAL" &&
            ClassifyAccountSlots(new string[65]) == "UNVERIFIED" &&
            CanAct("0", true) && CanAct("NOT_CONFIGURED", true) &&
            !CanAct("1", true) && !CanAct("UNKNOWN", true) && !CanAct("0", false) &&
            Argument(OneDriveAction.Reset) == "/reset" && Argument(OneDriveAction.Restart) == "" &&
            Argument(OneDriveAction.RefreshSignIn) == "" &&
            BackupName(ConfigName, id) == ConfigName + ".authrepair-00000000000000000000000000000001.bak" &&
            SelectExecutable(["A", "B"], ["B"]) == "B" && SelectExecutable(["A"], []) == "A" &&
            SelectExecutable([], []) is null;
    }
}

internal sealed class OneDriveRepairForm : Form
{
    private static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    private readonly Label heading = UiTheme.Caption(T("OneDrive: sign-in and sync", "OneDrive: вход и синхронизация", "OneDrive: כניסה וסנכרון"), heading: true);
    private readonly TextBox output = new() { Multiline = true, ReadOnly = true, Dock = DockStyle.Fill,
        WordWrap = true, ScrollBars = ScrollBars.Vertical, BackColor = SystemColors.Window };
    private readonly Label status = new() { AutoSize = true, ForeColor = SystemColors.WindowText,
        Font = UiTheme.BodyFont(), Margin = new Padding(0, 5, 0, 5) };
    private readonly Label summary = UiTheme.Caption("", heading: true);
    private readonly ProgressBar progressBar = new() { Dock = DockStyle.Fill, Height = 12,
        Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 35, Visible = false };
    private readonly Button copy = UiTheme.CreateActionButton(T("Copy diagnostics", "Копировать диагностику", "העתק אבחון"));
    private readonly Button manageAccounts = UiTheme.CreateActionButton(T("Manage Windows Accounts", "Учётные записи Windows", "ניהול חשבונות Windows"));
    private WamTokenSample? beforeAccountReview;
    private DateTimeOffset? accountReviewStarted;
    private readonly Button acknowledge = UiTheme.CreateActionButton(T("Reset finished", "Сброс завершён", "האיפוס הסתיים"));
    private string lastOutcome = "";
    private OneDriveRecoveryRead recovery = OneDriveRecoveryRead.Missing;
    private readonly LinkLabel reportRecovery = new() { AutoSize = true, Visible = false };
    private readonly LinkLabel verifyInstaller = new() { AutoSize = true, Margin = new Padding(3, 6, 10, 3) };
    private readonly LinkLabel repairInstallation = new() { AutoSize = true, Margin = new Padding(3, 6, 10, 3), Visible = false };
    private string guardState = "UNVERIFIED";
    private bool resetUncertain => guardState == "PENDING";
    private bool setupUncertain => guardState == "SETUP_PENDING";
    private Guid? pendingSetupId;
    private bool GuardReady => guardState == "READY";
    private readonly Button check = UiTheme.CreateActionButton(T("Check", "Проверить", "בדוק"), primary: true);
    private readonly Button restart = UiTheme.CreateActionButton(T("Restart", "Перезапустить", "הפעל מחדש"));
    private readonly Button reset = UiTheme.CreateActionButton(T("Reset OneDrive", "Сбросить OneDrive", "אפס OneDrive"));
    private readonly Button refresh = UiTheme.CreateActionButton(T("Refresh sign-in", "Обновить данные входа", "רענן נתוני כניסה"));
    private readonly Button close = UiTheme.CreateActionButton(T("Close", "Закрыть", "סגור"));
    private bool busy;
    private OneDriveSnapshot? snapshot;

    private readonly SignInScenarioEvidence scenario;
    private bool WebReportedFailed => scenario.HasOneDriveScenario && scenario.OneDriveWeb == SignInTrial.Fails;

    internal OneDriveRepairForm(SignInScenarioEvidence? initial = null)
    {
        scenario = initial is { HasOneDriveScenario: true } ? initial : SignInScenarioEvidence.Empty;
        Text = "Microsoft 365 Auth Repair v" + Repair.Version + " - OneDrive Repair";
        Font = UiTheme.BodyFont();
        AutoScaleMode = AutoScaleMode.Dpi;
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(520, 420);
        Size = new Size(850, 600);
        ResponsiveLayout.FitInitialWindow(this, new Size(850, 600), new Size(1100, 780),
            widthFraction: 0.8, heightFraction: 0.78);
        BackColor = SystemInformation.HighContrast ? SystemColors.Window : UiTheme.Canvas;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(16),
            ColumnCount = 1, RowCount = 7 };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        for (int i = 0; i < 3; i++) root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        root.Controls.Add(heading, 0, 0);
        root.Controls.Add(summary, 0, 1);
        root.Controls.Add(progressBar, 0, 2);
        root.Controls.Add(output, 0, 3);
        var actions = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        actions.Controls.AddRange([check, restart, reset, refresh, manageAccounts, copy, acknowledge, close]);
        root.Controls.Add(actions, 0, 4);
        var links = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, WrapContents = true };
        void Link(string title, string url)
        {
            var link = new LinkLabel { Text = title, AutoSize = true, Margin = new Padding(3, 6, 10, 3) };
            link.LinkClicked += (_, _) =>
            {
                try { Process.Start(new ProcessStartInfo(url) { UseShellExecute = true }); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { status.Text = T("Cannot open browser.", "Не удалось открыть браузер.", "לא ניתן לפתוח דפדפן."); }
            };
            links.Controls.Add(link);
        }
        reportRecovery.Text = T("Report OneDrive result", "Указать результат OneDrive", "דווח תוצאת OneDrive");
        reportRecovery.AccessibleName = reportRecovery.Text;
        reportRecovery.Margin = new Padding(3, 6, 10, 3);
        links.Controls.Add(reportRecovery);
        reportRecovery.LinkClicked += (_, _) => ShowRecoveryChoices();
        Link("Microsoft: Reset", OneDriveRepairService.ResetUrl);
        Link("Microsoft: Cached credentials", OneDriveRepairService.CacheUrl);
        Link("Microsoft: 0x8004DEC5", OneDriveRepairService.ErrorUrl);
        Link(T("Microsoft: Reinstall", "Microsoft: переустановка", "Microsoft: התקנה מחדש"), OneDriveRepairService.ReinstallUrl);
        Link(T("Download OneDrive", "Скачать OneDrive", "הורד OneDrive"), OneDriveInstallerTrust.DownloadUrl);
        verifyInstaller.Text = T("Verify installer", "Проверить установщик", "אמת מתקין");
        verifyInstaller.AccessibleName = verifyInstaller.Text;
        links.Controls.Add(verifyInstaller);
        verifyInstaller.LinkClicked += async (_, _) => await VerifyInstallerAsync();
        repairInstallation.Text = T("Repair installation", "Восстановить установку", "תקן התקנה");
        repairInstallation.AccessibleName = repairInstallation.Text;
        links.Controls.Add(repairInstallation);
        repairInstallation.LinkClicked += async (_, _) => await RepairInstallationAsync();
        root.Controls.Add(links, 0, 5);
        root.Controls.Add(status, 0, 6);
        Controls.Add(ResponsiveLayout.Center(this, root, 1050));
        void FitLabels()
        {
            var width = Math.Max(180, root.ClientSize.Width - root.Padding.Horizontal - 8);
            status.MaximumSize = summary.MaximumSize = new Size(width, 0);
        }
        root.SizeChanged += (_, _) => FitLabels();
        DpiChanged += (_, _) => FitLabels();
        FitLabels();
        UiIcons.SetWindowIcon(this);
        UiIcons.TrackDpi(this);
        RightToLeft = UiStrings.Language == "he" ? RightToLeft.Yes : RightToLeft.No;
        RightToLeftLayout = UiStrings.Language == "he";
        check.Click += async (_, _) => await RefreshDiagnosticsAsync();
        restart.Click += async (_, _) => await Run(OneDriveAction.Restart);
        reset.Click += async (_, _) => await Run(OneDriveAction.Reset);
        refresh.Click += async (_, _) => await Run(OneDriveAction.RefreshSignIn);
        manageAccounts.Click += async (_, _) =>
        {
            if (busy || snapshot is null || !GuardReady) return;
            SetBusy(true);
            try
            {
                beforeAccountReview = await WamTokenSample.CaptureAsync();
                accountReviewStarted = DateTimeOffset.UtcNow;
                status.Text = WamAccountEvidence.OpenWindowsAccounts()
                    ? T("Review the intended account; try interactive sign-in, then Check.", "Проверьте нужный аккаунт, войдите интерактивно, затем Check.", "בדוק את החשבון, היכנס ובדוק שוב.")
                    : T("Could not open Windows Accounts.", "Не удалось открыть учётные записи Windows.", "לא ניתן לפתוח חשבונות Windows.");
            }
            finally { SetBusy(false); }
        };
        copy.Click += (_, _) =>
        {
            try
            {
                // Only the categorical screen report; no raw logs, account IDs
                // or config/backup contents and no upload.
                Clipboard.SetText(summary.Text + Environment.NewLine + output.Text +
                    Environment.NewLine + "Last operation: " + lastOutcome + Environment.NewLine + status.Text);
                status.Text = T("Diagnostics copied.", "Диагностика скопирована.", "האבחון הועתק.");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { status.Text = T("Clipboard unavailable.", "Буфер обмена недоступен.", "הלוח אינו זמין."); }
        };
        acknowledge.Click += async (_, _) =>
        {
            if (busy || (!resetUncertain && !setupUncertain)) return;
            bool setup = setupUncertain;
            Guid? expectedSetup = pendingSetupId;
            if (setup && expectedSetup is null) return;
            string question = setup
                ? T("Confirm that OneDrive Setup and any delegated installation/update have finished. Continue to Check?",
                    "Подтвердите, что установка OneDrive и все запущенные ею обновления завершены. Продолжить проверку?",
                    "אשר שמתקין OneDrive וכל עדכון שהפעיל הסתיימו. להמשיך לבדיקה?")
                : T("Confirm that OneDrive reset has finished and no reset is still running. Continue to Check?",
                    "Подтвердите, что сброс OneDrive завершился и больше не выполняется. Продолжить проверку?",
                    "אשר שהאיפוס הסתיים ואינו פועל עוד. להמשיך לבדיקה?");
            if (MessageBox.Show(this, question, Text, MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
            SetBusy(true);
            try
            {
                bool cleared = await Task.Run(() => setup
                    ? OneDriveRepairService.AcknowledgeSetup(expectedSetup) : OneDriveRepairService.AcknowledgeReset());
                await CaptureCoreAsync();
                if (!cleared)
                {
                    guardState = "UNVERIFIED";
                    status.Text = T("Operation guard not cleared. Check again.",
                        "Блокировка операции не снята. Повторите Check.", "נעילת הפעולה לא הוסרה; בדוק שוב.");
                }
            }
            finally { SetBusy(false); }
        };
        close.Click += (_, _) => Close();
        CancelButton = close;
        FormClosing += (_, e) => { if (busy) e.Cancel = true; };
        Shown += async (_, _) => await RefreshDiagnosticsAsync();
        SetBusy(false);
    }

    private async Task VerifyInstallerAsync()
    {
        if (busy || !WamTokenSample.CorrectContext()) return;
        using var picker = new OpenFileDialog
        {
            Title = T("Select the downloaded Microsoft OneDrive installer", "Выберите скачанный установщик OneDrive", "בחר מתקין OneDrive שהורד"),
            Filter = "OneDriveSetup.exe|OneDriveSetup.exe", CheckFileExists = true,
            CheckPathExists = true, Multiselect = false, RestoreDirectory = true,
            DereferenceLinks = false
        };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        SetBusy(true);
        try
        {
            status.Text = T("Verifying installer trust…", "Проверяется подпись установщика…", "בודק חתימת מתקין…");
            var result = await OneDriveInstallerTrust.CaptureAsync(picker.FileName);
            status.Text = result switch
            {
                OneDriveInstallerTrust.Result.Verified => T("Selected installer passed Windows Authenticode, publisher and product checks. No installation started.",
                    "Выбранный установщик прошёл проверки Authenticode, издателя и продукта. Установка не запускалась.",
                    "המתקין עבר בדיקת Authenticode, מפרסם ומוצר. לא הופעלה התקנה."),
                OneDriveInstallerTrust.Result.InvalidFile => T("Unsupported installer file or location.", "Неподдерживаемый файл или расположение установщика.", "קובץ או מיקום מתקין אינו נתמך."),
                OneDriveInstallerTrust.Result.TrustFailed => T("Windows signature trust check failed. Do not run this file.", "Проверка доверия Windows не прошла. Не запускайте этот файл.", "אימות האמון נכשל; אין להפעיל קובץ זה."),
                OneDriveInstallerTrust.Result.PublisherUnverified or OneDriveInstallerTrust.Result.ProductUnverified =>
                    T("Microsoft publisher or OneDrive installer identity not verified. Do not run this file.", "Издатель Microsoft или продукт OneDrive не подтверждены. Не запускайте этот файл.", "המפרסם או מוצר OneDrive לא אומתו; אין להפעיל."),
                _ => T("Verification incomplete. Download from Microsoft and check again.", "Проверка не завершена. Скачайте файл у Microsoft и проверьте ещё раз.", "האימות לא הושלם; הורד מ-Microsoft ובדוק שוב.")
            };
            if (result == OneDriveInstallerTrust.Result.Verified)
            {
                // The result applies only to the inspected bytes at that time.
                // No automatic or elevated installation from a selected path.
                string scope = snapshot?.InstallScope switch
                {
                    "MACHINE" => T("Machine-wide installation detected. Follow the organization's IT deployment procedure.", "Обнаружена установка на компьютер. Используйте принятую в организации процедуру IT.", "זוהתה התקנה לכל המחשב; פעל לפי נוהל IT."),
                    "CURRENT_USER" => T("Current-user installation detected. Follow Microsoft's reinstall instructions for this account.", "Обнаружена установка на пользователя. Следуйте инструкции Microsoft для этой учётной записи.", "זוהתה התקנה למשתמש הנוכחי; פעל לפי הוראות Microsoft."),
                    _ => T("Installation scope is not established. Review it before choosing an installation procedure.", "Тип установки не подтверждён. Уточните его перед выбором процедуры установки.", "היקף ההתקנה לא אומת; בדוק לפני בחירת נוהל התקנה.")
                };
                MessageBox.Show(this, status.Text + Environment.NewLine + Environment.NewLine + scope +
                    Environment.NewLine + Environment.NewLine +
                    T("Protect unsynced files. Review any pending repair first. This is a point-in-time result, not permission to execute changed bytes. After the manual reinstall, return to Check and test sign-in and sync.",
                      "Сохраните несинхронизированные файлы. Сначала разберите незавершённый ремонт. Результат относится только к проверенному файлу в момент проверки. После ручной переустановки вернитесь в Check и проверьте вход и синхронизацию.",
                      "שמור קבצים שלא סונכרנו ובדוק תיקון קודם. התוצאה מתייחסת לקובץ בזמן הבדיקה בלבד. לאחר התקנה ידנית חזור לבדיקה ובדוק כניסה וסנכרון."),
                    Text, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }
        finally { SetBusy(false); }
    }

    private bool WebReportedWorks => scenario.HasOneDriveScenario && scenario.OneDriveWeb == SignInTrial.Works;

    private async Task RepairInstallationAsync()
    {
        if (busy || !GuardReady || !OneDriveRepairService.CanRepairInstallation(snapshot, recovery, WebReportedWorks))
            return;
        var expected = recovery;
        using var picker = new OpenFileDialog
        {
            Title = T("Select a freshly downloaded Microsoft OneDrive installer", "Выберите свежий установщик OneDrive от Microsoft", "בחר מתקין OneDrive חדש מ-Microsoft"),
            Filter = "OneDriveSetup.exe|OneDriveSetup.exe", CheckFileExists = true,
            CheckPathExists = true, Multiselect = false, RestoreDirectory = true, DereferenceLinks = false
        };
        if (picker.ShowDialog(this) != DialogResult.OK) return;
        string question = T(
            "Run the verified Microsoft installer over the current-user installation? No uninstall or cache removal is requested. Save unsynced work first. Microsoft Setup may update files, restart OneDrive or require sign-in; a repair is not guaranteed. Confirm completion after Setup closes.",
            "Запустить проверенный установщик Microsoft поверх установки текущего пользователя? Удаление клиента или кэша не запрашивается. Сохраните несинхронизированные файлы. Setup может обновить файлы, перезапустить OneDrive или потребовать вход; восстановление не гарантировано. Подтвердите завершение Setup.",
            "להפעיל את מתקין Microsoft המאומת מעל ההתקנה של המשתמש הנוכחי? לא מתבקשת הסרה או מחיקת מטמון. שמור קבצים שלא סונכרנו. המתקין עשוי לעדכן קבצים, להפעיל מחדש את OneDrive או לדרוש כניסה. התיקון אינו מובטח. אשר סיום התקנה.");
        if (MessageBox.Show(this, question, Text, MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        SetBusy(true);
        lastOutcome = "";
        try
        {
            status.Text = T("Preparing and verifying OneDrive Setup…", "Подготовка и проверка OneDrive Setup…", "מכין ומאמת מתקין OneDrive…");
            var result = await Task.Run(() => OneDriveRepairService.RepairInstallationAsync(
                picker.FileName, expected, WebReportedWorks));
            beforeAccountReview = result.BeforeTokens;
            accountReviewStarted = result.StartedUtc;
            lastOutcome = result.Code;
            await CaptureCoreAsync();
            summary.Text = result.Code switch
            {
                "SETUP_EXITED" => T("Setup exited with code 0. Installation and sign-in are not yet verified.", "Setup завершился с кодом 0. Установка и вход ещё не подтверждены.", "המתקין הסתיים בקוד 0. ההתקנה והכניסה טרם אומתו."),
                "SETUP_EXIT_NONZERO" => T("Setup exited with an error. Review the vendor installer before further repair.", "Setup завершился с ошибкой. Проверьте установщик Microsoft перед новым ремонтом.", "המתקין הסתיים בשגיאה. בדוק לפני תיקון נוסף."),
                "SETUP_TRUST_FAILED" => T("Installer trust not verified; no setup launched.", "Подлинность установщика не подтверждена; Setup не запущен.", "המתקין לא אומת; לא הופעלה התקנה."),
                "SETUP_PREREQUISITES" or "RECOVERY_CHANGED" or "PREVIOUS_RESULT_REQUIRED" =>
                    T("Prerequisites changed; no setup launched. Review the updated check.", "Условия изменились; Setup не запущен. Проверьте результаты.", "התנאים השתנו; לא הופעלה התקנה."),
                _ => T("Setup result unverified. Check whether installation is still running.", "Результат Setup не подтверждён. Проверьте, не продолжается ли установка.", "תוצאת ההתקנה לא אומתה. בדוק אם היא עדיין פועלת.")
            };
            status.Text = !GuardReady ? GuardMessage() :
                snapshot is null ? T("Post-check incomplete.", "Повторная проверка не завершена.", "בדיקה חוזרת לא הושלמה.") :
                RecoveryRecommendation(snapshot);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            snapshot = null;
            guardState = "UNVERIFIED";
            lastOutcome = "SETUP_NOT_VERIFIED";
            status.Text = T("Setup state not verified. Run Check before any further repair.", "Состояние Setup не подтверждено. Выполните Check перед новым ремонтом.", "מצב ההתקנה לא אומת. בדוק לפני תיקון נוסף.");
        }
        finally { SetBusy(false); }
    }

    private void ShowRecoveryChoices()
    {
        if (busy || recovery.Entry is not { } entry || guardState is "BUSY" or "UNVERIFIED") return;
        var menu = new ContextMenuStrip();
        if (UiStrings.Language == "he") menu.RightToLeft = RightToLeft.Yes;
        void Add(string caption, OneDriveReportedResult result)
        {
            menu.Items.Add(caption, null, async (_, _) =>
            {
                if (busy || recovery.Entry != entry) return;
                if (MessageBox.Show(this, caption + Environment.NewLine + Environment.NewLine +
                    T("Report the actual result for the same affected OneDrive account and this operation. This does not confirm reset completion or prove what caused recovery. Continue?",
                      "Укажите фактический результат для того же аккаунта OneDrive и этой операции. Это не подтверждает завершение Reset или причину восстановления. Продолжить?",
                      "דווח תוצאה בפועל לאותו חשבון OneDrive ופעולה זו. אין בכך אישור לסיום האיפוס או לסיבת ההתאוששות. להמשיך?"),
                    Text, MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                SetBusy(true);
                try
                {
                    bool saved = await Task.Run(() => OneDriveRepairService.ReportRecovery(entry, result));
                    await CaptureCoreAsync();
                    if (!saved) status.Text = T("Result not saved; check the current observation again.",
                        "Результат не сохранён; повторите проверку.", "התוצאה לא נשמרה; בדוק שוב.");
                }
                finally { SetBusy(false); }
            });
        }
        Add(T("Still fails / Loading", "Ошибка сохраняется / Loading", "עדיין נכשל / טעינה"), OneDriveReportedResult.StillFails);
        Add(T("Sign-in works", "Вход работает", "הכניסה עובדת"), OneDriveReportedResult.Working);
        Add(T("Recovered after a delay", "Вход восстановился с задержкой", "הכניסה התאוששה לאחר עיכוב"), OneDriveReportedResult.DelayedRecovery);
        menu.Closed += (_, _) => menu.Dispose();
        menu.Show(reportRecovery, new Point(0, reportRecovery.Height));
    }

    private string RecoveryRecommendation(OneDriveSnapshot s)
    {
        // Preserve all installation, policy, account and network findings in
        // the detailed report. This recommendation only concerns repetition.
        if (recovery.RequiresResult)
            return T("Previous operation awaits a real OneDrive result. Test the same account; report the outcome before another repair.",
                "Предыдущая операция ожидает проверки входа. Проверьте тот же аккаунт и укажите результат до нового ремонта.",
                "הפעולה הקודמת ממתינה לתוצאה בפועל; בדוק אותו חשבון ודווח לפני תיקון נוסף.");
        if (recovery.Entry?.Recovered == true)
            return T("Previous sign-in recovery reported. No further repair for that incident; check current sign-in and sync separately before treating a new incident.",
                "По предыдущему случаю вход восстановлен. Повторный ремонт не нужен; проверьте текущий вход и синхронизацию отдельно перед новым случаем.",
                "דווח על התאוששות במקרה הקודם. אין צורך בתיקון נוסף לאותו מקרה; בדוק כניסה וסנכרון כעת לפני טיפול במקרה חדש.")
                + Environment.NewLine + Recommendation(s, WebReportedFailed);
        return Recommendation(s, WebReportedFailed);
    }

    private void SetBusy(bool value)
    {
        busy = value;
        UseWaitCursor = value;
        progressBar.Visible = value;
        check.Enabled = close.Enabled = !value;
        verifyInstaller.Enabled = !value;
        copy.Enabled = !value && output.TextLength > 0;
        acknowledge.Visible = resetUncertain || setupUncertain;
        acknowledge.Enabled = !value && (resetUncertain || (setupUncertain && pendingSetupId is not null));
        acknowledge.Text = setupUncertain ? T("Setup finished", "Установка завершена", "ההתקנה הסתיימה")
            : T("Reset finished", "Сброс завершён", "האיפוס הסתיים");
        repairInstallation.Visible = GuardReady && OneDriveRepairService.CanRepairInstallation(snapshot, recovery, WebReportedWorks);
        repairInstallation.Enabled = !value && repairInstallation.Visible;
        reportRecovery.Visible = recovery.Entry is not null;
        reportRecovery.Enabled = !value && recovery.Entry is not null && guardState is ("READY" or "PENDING");
        bool allowed = !value && GuardReady && !recovery.RequiresResult && snapshot is not null &&
            OneDriveRepairService.CanAct(snapshot.SyncBlocked, snapshot.InstallationVerified);
        restart.Enabled = allowed;
        reset.Enabled = allowed && !WebReportedFailed && snapshot?.Account.Events.NeedsReview != true;
        refresh.Enabled = reset.Enabled && snapshot?.PreSignInConfig == "PRESENT";
        manageAccounts.Enabled = !value && GuardReady && snapshot is not null;
    }

    private async Task RefreshDiagnosticsAsync()
    {
        if (busy) return;
        SetBusy(true);
        status.Text = T("Checking…", "Проверка…", "בודק…");
        try { await CaptureCoreAsync(); }
        finally { SetBusy(false); }
    }

    private static string Recommendation(OneDriveSnapshot s, bool webReportedFailed = false)
    {
        if (s.Installation == "NOT_DETECTED")
            return T("OneDrive not detected at supported paths. Review official installation guidance.",
                "OneDrive не найден по поддерживаемым путям. Проверьте официальную инструкцию установки.",
                "OneDrive לא נמצא בנתיבים הנתמכים. בדוק את מדריך ההתקנה.");
        if (!s.InstallationVerified)
            return T("Installation or process ownership is unverified. Select the intended client and Check; repair disabled.",
                "Установка или владелец процесса не подтверждены. Запустите нужный клиент и нажмите Check; ремонт отключён.",
                "ההתקנה או בעל התהליך לא אומתו. בחר לקוח ובדוק; התיקון מושבת.");
        if (!OneDriveRepairService.CanAct(s.SyncBlocked, true))
            return T("Policy blocks sync or is unverified. Review with IT.", "Синхронизация запрещена или политика не проверена. Проверьте с IT.", "סנכרון חסום או מדיניות לא אומתה.");
        if (webReportedFailed)
            return T("OneDrive web also failed (user report). Review account/service access before local reset.",
                "OneDrive Web тоже не работает (со слов пользователя). Проверьте аккаунт и доступ к сервису до сброса.",
                "גם OneDrive בדפדפן נכשל לפי דיווח. בדוק חשבון ושירות לפני איפוס.");
        if (s.Account.Events.MismatchCount > 0)
            return T("0xCAA100D8: review Windows/app accounts and try interactive sign-in. Do not repeat reset.",
                "0xCAA100D8: проверьте аккаунт Windows и приложения, выполните интерактивный вход. Не повторяйте Reset.",
                "0xCAA100D8: בדוק חשבון Windows והיישום; אין לחזור על איפוס.");
        if (s.Account.Events.NeedsReview)
            return T("0xCAA5011E: review the primary broker error before reset.",
                "0xCAA5011E: проверьте основной код брокера до сброса.", "0xCAA5011E: בדוק שגיאה ראשית לפני איפוס.");
        if (s.Broker != "OK" || s.Cloud != "OK")
            return T("Review the identity package evidence; do not reset shared identity blindly.", "Проверьте компоненты входа; не сбрасывайте общую авторизацию вслепую.", "בדוק רכיבי זהות; אין לאפס זהות ללא אבחון.");
        if (s.Network != "HTTPS_RESPONSE")
            return T("Review Microsoft login network connectivity.", "Проверьте доступ к серверу входа Microsoft.", "בדוק תקשורת לכניסה של Microsoft.");
        if (s.SyncEndpoints.Any(e => !e.Reachable))
            return T("OneDrive endpoint sample needs review. Check DNS, proxy and HTTPS results; tenant access is not verified.",
                "Проверьте сетевые соединения OneDrive: DNS, proxy и HTTPS. Доступ к tenant не подтверждён.",
                "בדוק DNS, Proxy ו-HTTPS ל-OneDrive. גישה לדייר לא אומתה.");
        if (s.Account.Events.State == "UNVERIFIED")
            return T("WAM token-event check incomplete. Test sign-in; review the event log before another reset.",
                "Проверка событий WAM неполная. Проверьте вход и журнал перед повторным Reset.",
                "בדיקת אירועי WAM חלקית. בדוק כניסה ויומן לפני איפוס נוסף.");
        if (s.Running == "STOPPED")
            return T("Local checks: no obvious blocker. OneDrive is stopped; try Restart.", "Явных локальных препятствий нет. OneDrive остановлен; попробуйте Restart.", "לא נמצא חסם מקומי ברור. OneDrive עצור; הפעל מחדש.");
        return T("Client running. Test OneDrive web and app sign-in/sync.", "Клиент запущен. Проверьте OneDrive Web, вход и синхронизацию.", "הלקוח פועל. בדוק כניסה וסנכרון.");
    }

    private async Task CaptureCoreAsync()
    {
        snapshot = null;
        recovery = OneDriveRecoveryRead.Unknown;
        pendingSetupId = null;
        guardState = await Task.Run(OneDriveRepairService.GuardState);
        try
        {
            var s = await Task.Run(OneDriveRepairService.CaptureAsync);
            guardState = await Task.Run(OneDriveRepairService.GuardState);
            if (setupUncertain) pendingSetupId = await Task.Run(OneDriveRepairService.PendingSetupId);
            snapshot = s;
            recovery = await Task.Run(OneDriveRecoveryHistory.Read);
            summary.Text = RecoveryRecommendation(s);
            output.Text = string.Join(Environment.NewLine, new[] {
                "Reported OneDrive symptom: " + scenario.OneDrive + "; web trial: " + scenario.OneDriveWeb,
                "OneDrive: " + s.Installation, "Version: " + s.Version, "Install scope: " + s.InstallScope,
                "Current session: " + s.Running, "Account-slot hints (not verified sign-in): " + s.AccountHints,
                "DisableFileSyncNGSC: " + s.SyncBlocked, "DisablePersonalSync: " + s.PersonalBlocked,
                "AllowTenantList: " + s.AllowedTenants, "BlockTenantList: " + s.BlockedTenants,
                "PreventNetworkTrafficPreUserSignIn: " + s.PreSignInNetwork,
                "DisableAutoConfig: " + s.AutoSignIn,
                "PreSignInSettingsConfig.json: " + s.PreSignInConfig,
                "AAD BrokerPlugin: " + s.Broker, "CloudExperienceHost: " + s.Cloud,
                "Microsoft login HTTPS: " + s.Network,
                "OneDrive HTTPS sample (no tenant-specific URL or credentials):",
                s.SyncEndpoints.Length == 0 ? "UNVERIFIED" :
                    string.Join(Environment.NewLine, s.SyncEndpoints.Select(e => e.Summary())),
                "OneDrive operation guard: " + guardState, "",
                "Local recovery observation: " + recovery.State,
                recovery.Entry?.Format(s.Account.Events) ?? "", "",
                "Current local recommendation: " + Recommendation(s, WebReportedFailed), "",
                s.Account.Format(), "",
                beforeAccountReview is not null && accountReviewStarted.HasValue
                    ? WamTokenSample.Compare(beforeAccountReview, s.Account.Events, accountReviewStarted.Value) : "",
                T("DisableAutoConfig concerns automatic sign-in, not all manual sign-ins. Personal/tenant restrictions may be intentional; consult IT.",
                  "DisableAutoConfig ограничивает автоматический, но не весь ручной вход. Ограничения организаций могут быть намеренными; согласуйте с IT.",
                  "DisableAutoConfig מגביל כניסה אוטומטית ולא כל כניסה ידנית. פנה ל-IT."),
                "",
                T("Loading / sign-in hangs: first check the same account in OneDrive web. Restart, then consider Reset or Refresh sign-in if needed.",
                  "Зависание Loading: сначала проверьте тот же аккаунт в OneDrive Web. Затем Restart; при необходимости Reset или обновление данных входа.",
                  "טעינה נתקעת: בדוק את אותו חשבון ב-OneDrive Web. הפעל מחדש ובמידת הצורך אפס או רענן נתוני כניסה."),
                "",
                T("0x8004DEC5: Microsoft documents shared Office identity cleanup. This tool does NOT perform it; review with IT if Office/Outlook already work.",
                  "0x8004DEC5: Microsoft описывает очистку общей авторизации Office. Здесь она НЕ выполняется; согласуйте с IT, если Outlook/Office уже работают.",
                  "0x8004DEC5: Microsoft מתארת ניקוי זהות Office משותפת. הכלי אינו מבצע זאת; פנה ל-IT אם Office עובד."),
                "",
                T("Selected local settings and HTTPS transport only; no tenant policy, cloud sign-in or actual sync test. No policy changes.",
                  "Только локальные параметры и HTTPS; вход, синхронизация и политики tenant не проверены. Политики не изменяются.",
                  "רק הגדרות מקומיות ו-HTTPS; אין אימות כניסה, סנכרון או מדיניות דייר.")
            });
            status.Text = GuardReady
                ? T("Check completed; actual sign-in not verified.", "Проверка завершена; вход не подтверждён.", "הבדיקה הושלמה; כניסה לא אומתה.")
                : GuardMessage();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            summary.Text = T("Check not verified", "Проверка не подтверждена", "הבדיקה לא אומתה");
            output.Text = T("Unable to verify OneDrive. Use the affected non-elevated user; check installation and local profile paths.",
                "OneDrive не проверен. Запустите от проблемного пользователя без прав администратора; проверьте установку и пути профиля.",
                "לא ניתן לאמת OneDrive. הפעל כמשתמש הרלוונטי ללא הרשאות מנהל.");
            status.Text = "NOT_VERIFIED (" + ex.GetType().Name + ")";
        }
    }

    private string GuardMessage() => guardState switch
    {
        "PENDING" => T("Previous reset requires confirmation before further repair.",
            "Подтвердите завершение предыдущего сброса перед новым ремонтом.", "אשר סיום איפוס קודם לפני תיקון נוסף."),
        "SETUP_RUNNING" => T("A OneDrive installer or updater is running. Repair is disabled; check again after it finishes.",
            "Обнаружен установщик или обновление OneDrive. Ремонт недоступен; повторите Check после завершения.",
            "מתקין או מעדכן OneDrive פועל; התיקון מושבת. בדוק שוב לאחר הסיום."),
        "SETUP_PENDING" => T("Confirm Setup has finished before another repair. Then Check and test actual sign-in and sync.",
            "Подтвердите завершение Setup перед новым ремонтом. Затем выполните Check и проверьте вход и синхронизацию.",
            "אשר סיום התקנה לפני תיקון נוסף. לאחר מכן בדוק כניסה וסנכרון."),
        "BUSY" => T("Another instance is repairing OneDrive. Check again after it finishes.",
            "Другой экземпляр восстанавливает OneDrive. Повторите Check после завершения.", "מופע אחר מתקן OneDrive; בדוק לאחר סיום."),
        _ => T("Operation guard not verified. Repair disabled.",
            "Блокировка операции не проверена. Восстановление недоступно.", "נעילת הפעולה לא אומתה; תיקון מושבת.")
    };

    internal static bool SelfTest()
    {
        using var form = new OneDriveRepairForm();
        if (!form.check.Enabled || form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled)
            return false;
        form.snapshot = new("DETECTED", "1.0.0.0", "STOPPED", "0", "0",
            "NOT_CONFIGURED", "NOT_CONFIGURED", "0", "NOT_BLOCKED", "PRESENT", "OK", "OK", "HTTPS_RESPONSE");
        if (Recommendation(form.snapshot) != T("WAM token-event check incomplete. Test sign-in; review the event log before another reset.",
                "Проверка событий WAM неполная. Проверьте вход и журнал перед повторным Reset.",
                "בדיקת אירועי WAM חלקית. בדוק כניסה ויומן לפני איפוס נוסף.")) return false;
        form.guardState = "READY";
        form.SetBusy(false);
        if (!form.restart.Enabled || !form.reset.Enabled || !form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { Installation = "AMBIGUOUS" };
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { Installation = "UNVERIFIED" };
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { Installation = "DETECTED", SyncBlocked = "1" };
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { SyncBlocked = "0", PreSignInConfig = "MISSING" };
        form.SetBusy(false);
        if (!form.restart.Enabled || !form.reset.Enabled || form.refresh.Enabled) return false;
        form.snapshot = form.snapshot with { Account = WamAccountEvidence.Unknown with
            { Events = new WamTokenSample("OK", false, DateTimeOffset.UtcNow,
                [new AuthEvent(DateTimeOffset.UtcNow, 1098, 2, "PROCESS_USER", "0XCAA100D8")]) } };
        form.SetBusy(false);
        if (!form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled || !form.manageAccounts.Enabled) return false;
        form.snapshot = form.snapshot with { Account = WamAccountEvidence.Unknown };
        form.guardState = "BUSY";
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled || form.acknowledge.Enabled) return false;
        form.guardState = "PENDING";
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled || !form.acknowledge.Enabled) return false;
        form.guardState = "SETUP_PENDING";
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled || form.acknowledge.Enabled || form.repairInstallation.Enabled) return false;
        form.pendingSetupId = Guid.NewGuid();
        form.SetBusy(false);
        if (!form.acknowledge.Enabled) return false;
        form.guardState = "SETUP_RUNNING";
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled ||
            form.acknowledge.Enabled || form.repairInstallation.Enabled || form.reportRecovery.Enabled) return false;
        using var webFailed = new OneDriveRepairForm(SignInScenarioEvidence.Empty with
            { OneDrive = OneDriveSymptom.Loading, OneDriveWeb = SignInTrial.Fails });
        webFailed.snapshot = form.snapshot with { Account = WamAccountEvidence.Unknown, PreSignInConfig = "PRESENT" };
        webFailed.guardState = "READY";
        webFailed.SetBusy(false);
        if (!webFailed.restart.Enabled || webFailed.reset.Enabled || webFailed.refresh.Enabled) return false;
        var now = DateTimeOffset.UtcNow;
        var previous = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, now, WamTokenSample.Unknown)
            .Complete("RESET_CLIENT_RUNNING", now);
        form.snapshot = webFailed.snapshot;
        form.guardState = "READY";
        form.recovery = new("PRESENT", previous);
        form.SetBusy(false);
        if (form.restart.Enabled || form.reset.Enabled || form.refresh.Enabled || !form.reportRecovery.Enabled) return false;
        form.recovery = new("PRESENT", previous.WithReport(OneDriveReportedResult.StillFails, now));
        form.SetBusy(false);
        if (!form.restart.Enabled || !form.reset.Enabled || !form.refresh.Enabled) return false;
        form.SetBusy(true);
        return !form.check.Enabled && !form.restart.Enabled && !form.reset.Enabled &&
            !form.refresh.Enabled && !form.close.Enabled && !form.verifyInstaller.Enabled;
    }

    private async Task Run(OneDriveAction action)
    {
        if (busy || !GuardReady || recovery.RequiresResult || snapshot is null ||
            !OneDriveRepairService.CanAct(snapshot.SyncBlocked, snapshot.InstallationVerified)) return;
        if (action != OneDriveAction.Restart && (WebReportedFailed || snapshot.Account.Events.NeedsReview)) return;
        string question = action switch
        {
            OneDriveAction.Reset => T("Reset disconnects all sync connections and triggers full resync. Save files, confirm pending uploads are safe and continue?",
                "Reset отключит все подключения синхронизации и запустит полную пересинхронизацию. Сохраните файлы и проверьте ожидающие загрузки. Продолжить?",
                "איפוס מנתק סנכרון ומבצע סנכרון מלא מחדש. שמור קבצים ובדוק העלאות ממתינות. להמשיך?"),
            OneDriveAction.RefreshSignIn => T("Quit OneDrive, rename only its pre-sign-in JSON to a local backup, and start OneDrive? Sign-in may be required again.",
                "Закрыть OneDrive, переименовать только его JSON входа в резервную копию и запустить? Может потребоваться повторный вход.",
                "לסגור OneDrive, לשנות שם של קובץ הכניסה לגיבוי מקומי ולהפעיל? ייתכן צורך בכניסה מחדש."),
            _ => T("Restart OneDrive in this session? Save your work and check pending uploads first.",
                "Перезапустить OneDrive в этом сеансе? Сохраните работу и проверьте ожидающие загрузки.",
                "להפעיל מחדש את OneDrive? שמור עבודה ובדוק העלאות ממתינות.")
        };
        // Preserve the recovered observation until the user confirms a new
        // incident. The operation lease verifies this exact history again.
        var expectedRecovery = recovery;
        if (expectedRecovery.Entry?.Recovered == true)
            question += Environment.NewLine + Environment.NewLine +
                T("The previous incident was reported recovered. Continue only if there is a new problem. This operation replaces the previous local observation.",
                  "Предыдущий случай отмечен как восстановленный. Продолжайте только при новой проблеме: операция заменит предыдущую локальную запись.",
                  "המקרה הקודם דווח כתקין. המשך רק אם יש תקלה חדשה; הפעולה תחליף את התצפית המקומית הקודמת.");
        else if (expectedRecovery.Entry is { Report: OneDriveReportedResult.StillFails } previous && previous.Action == action)
            question += Environment.NewLine + Environment.NewLine +
                T("The same operation was already reported unsuccessful. Review the diagnostics before repeating it; repetition may not help.",
                  "Эта же операция уже не помогла. Изучите диагностику перед повторением: повтор может не помочь.",
                  "אותה פעולה כבר דווחה כלא מוצלחת. בדוק את האבחון לפני חזרה עליה.");
        if (recovery.State == "UNVERIFIED")
            question += Environment.NewLine + Environment.NewLine +
                T("Previous recovery observation unavailable. A new operation requires writable local history.",
                  "Предыдущая запись недоступна. Для новой операции требуется возможность сохранить локальную историю.",
                  "התצפית הקודמת אינה זמינה. פעולה חדשה דורשת היסטוריה מקומית ניתנת לכתיבה.");
        if (action != OneDriveAction.Restart && snapshot.Account.Events.State == "UNVERIFIED")
            question += Environment.NewLine + Environment.NewLine +
                T("Recent WAM events could not be fully checked. This action may not fix account-related errors.",
                  "Недавние события WAM проверены не полностью. Эта операция может не исправить ошибки аккаунта.",
                  "אירועי WAM לא נבדקו במלואם. הפעולה עלולה לא לתקן שגיאות חשבון.");
        if (MessageBox.Show(this, question, Text, MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
        SetBusy(true);
        lastOutcome = "";
        var progress = new Progress<OneDriveStage>(stage =>
        {
            if (busy) status.Text = StageText(stage);
        });
        try
        {
            status.Text = StageText(OneDriveStage.Preflight);
            var result = await Task.Run(() => OneDriveRepairService.Execute(action, progress, expectedRecovery));
            beforeAccountReview = result.BeforeTokens;
            accountReviewStarted = result.StartedUtc;
            lastOutcome = result.Code;
            status.Text = StageText(OneDriveStage.Rechecking);
            await CaptureCoreAsync();
            if (result.ResetUncertain && GuardReady) guardState = "UNVERIFIED";
            string outcome = result.Code switch
            {
                "RECOVERY_CHANGED" => T("Another window changed the local recovery observation. No repair started. Review the refreshed result.",
                    "Другое окно изменило локальную запись восстановления. Ремонт не запускался. Проверьте обновлённый результат.",
                    "חלון אחר שינה את תצפית ההתאוששות. לא הופעל תיקון; בדוק את התוצאה המעודכנת."),
                "PREVIOUS_RESULT_REQUIRED" => T("Previous operation awaits a reported result. No repair started.",
                    "Укажите результат предыдущей операции. Новый ремонт не запускался.",
                    "יש לדווח על הפעולה הקודמת. לא הופעל תיקון."),
                "SETUP_RUNNING" or "SETUP_PENDING" => T("OneDrive installation/update needs review. No new repair started.",
                    "Требуется проверка установки или обновления OneDrive. Новый ремонт не запущен.",
                    "יש לבדוק התקנה או עדכון של OneDrive. לא הופעל תיקון נוסף."),
                "ACCOUNT_REVIEW_REQUIRED" => T("WAM account review required. No reset or refresh performed.",
                    "Требуется проверка аккаунта WAM. Reset и Refresh не выполнены.", "יש לבדוק את חשבון WAM. לא בוצע איפוס או רענון."),
                "RESET_CLIENT_RUNNING" => T("Reset command exited successfully; OneDrive observed running. Test sign-in and sync; reset internals are not verified.",
                    "Команда Reset завершилась; OneDrive запущен. Проверьте вход и синхронизацию; внутренний сброс не подтверждён.",
                    "פקודת האיפוס הסתיימה; OneDrive פועל. בדוק כניסה וסנכרון."),
                "RESET_UNVERIFIED" or "RESET_START_UNVERIFIED" or "RESET_PENDING" => T("Reset or start not verified. Do not repeat reset. Confirm completion before further repair.",
                    "Сброс или запуск не подтверждён. Не повторяйте Reset; подтвердите завершение перед ремонтом.",
                    "איפוס או הפעלה לא אומתו. אשר סיום לפני תיקון נוסף."),
                "CONFIG_BACKED_UP_CLIENT_RUNNING" => T("JSON backed up; OneDrive observed running. Test sign-in.", "JSON сохранён; OneDrive запущен. Проверьте вход.", "JSON גובה; OneDrive פועל. בדוק כניסה."),
                "CONFIG_BACKED_UP_START_UNVERIFIED" => T("JSON backup created, but start not verified. Open OneDrive from Start; review the local log.",
                    "Резервная копия JSON создана, но запуск не подтверждён. Откройте OneDrive через Start; проверьте журнал.",
                    "גיבוי JSON נוצר אך ההפעלה לא אומתה. הפעל OneDrive ובדוק יומן."),
                "CLIENT_RUNNING" => T("OneDrive observed running. Test sign-in and sync.", "OneDrive запущен. Проверьте вход и синхронизацию.", "OneDrive פועל. בדוק כניסה וסנכרון."),
                "START_UNVERIFIED" => T("Start not verified. Check OneDrive from Start.", "Запуск не подтверждён. Проверьте OneDrive через Start.", "ההפעלה לא אומתה. בדוק מתפריט התחל."),
                "CONFIG_ABSENT" => T("Configuration absent; no JSON backup created. If OneDrive was stopped, open it from Start and check sign-in.",
                    "JSON отсутствует, резервная копия не создана. Если OneDrive остановлен, откройте его через Start и проверьте вход.",
                    "קובץ JSON חסר; לא נוצר גיבוי. אם OneDrive נעצר, הפעל אותו מתפריט התחל ובדוק כניסה."),
                _ => T("Not verified. Review local repair logs; quit OneDrive manually if still running.",
                    "Не подтверждено. Проверьте локальный журнал; закройте OneDrive вручную, если он ещё запущен.",
                    "לא אומת. בדוק יומן מקומי וסגור OneDrive ידנית אם עדיין פועל.")
            };
            // Preserve the operation outcome and the automatic scan result.
            summary.Text = outcome;
            status.Text = !GuardReady ? GuardMessage() :
                snapshot is null ? T("Post-check incomplete.", "Повторная проверка не завершена.", "בדיקה חוזרת לא הושלמה.") :
                result.Code == "ACCOUNT_REVIEW_REQUIRED" && beforeAccountReview?.NeedsReview == true
                    ? T("Review Windows Accounts and retry actual sign-in.", "Проверьте учётные записи Windows и повторите вход.", "בדוק חשבונות Windows ונסה להתחבר.")
                    : RecoveryRecommendation(snapshot);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            snapshot = null;
            guardState = "UNVERIFIED";
            lastOutcome = "NOT_VERIFIED";
            summary.Text = "NOT_VERIFIED";
            status.Text = ex.GetType().Name;
        }
        finally { SetBusy(false); }
    }

    private static string StageText(OneDriveStage stage) => stage switch
    {
        OneDriveStage.Preflight => T("Checking prerequisites…", "Проверка условий…", "בודק תנאים…"),
        OneDriveStage.Stopping => T("Closing OneDrive…", "Закрытие OneDrive…", "סוגר OneDrive…"),
        OneDriveStage.BackingUp => T("Backing up sign-in settings…", "Резервное копирование настроек входа…", "מגבה הגדרות כניסה…"),
        OneDriveStage.Resetting => T("Requesting reset…", "Запуск сброса…", "מבקש איפוס…"),
        OneDriveStage.Starting => T("Starting OneDrive…", "Запуск OneDrive…", "מפעיל OneDrive…"),
        OneDriveStage.Observing => T("Observing OneDrive process…", "Проверка состояния процесса OneDrive…", "בודק תהליך OneDrive…"),
        _ => T("Checking again…", "Повторная диагностика…", "בודק שוב…")
    };
}
