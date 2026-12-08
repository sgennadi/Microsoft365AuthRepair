using System.Diagnostics;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

internal static class Repair
{
    internal const string Version = "1.1.2-preview.1";
    private static readonly string[] RegistryKeys =
    [
        @"Software\Microsoft\Office\16.0\Common\Identity",
        @"Software\Microsoft\IdentityCRL\TokenBroker\DefaultAccount"
    ];

    private static readonly string[] CacheRelativePaths =
    [
        @"Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy",
        @"Microsoft\IdentityCache",
        @"Microsoft\OneAuth",
        @"Microsoft\TokenBroker\Cache",
        @"Microsoft\TokenBroker\Accounts"
    ];

    internal static int Run(bool quiet, string? runId = null)
    {
        Identity.RequireInteractiveUser();
        var session = Identity.SessionId();
        RepairSessionScope.RequireNoObservedConflict();

        using var log = new RepairLog(quiet, runId);
        using var repairLease = TryAcquireWamLease(log);
        if (repairLease is null) return 2;
        log.Info($"Microsoft 365 Auth Repair {Version}, session={session}, account={Environment.UserDomainName}\\{Environment.UserName}");
        log.Warn("FULL RESET: Microsoft/Office sign-in caches will be deleted from this user only. Applications may require sign-in again.");

        var manifest = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SystemApps", "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy", "AppxManifest.xml");
        if (!File.Exists(manifest))
        {
            log.Error("AAD BrokerPlugin system manifest was not found. No cache was removed.");
            return 2;
        }

        // Same guard applies to the EXE worker, not only the GUI.
        try { UserProfileHealth.RequireSafeForCleanup(); }
        catch (Exception ex)
        {
            log.Error("Profile preflight failed; no identity cleanup started: " + RepairLog.ExceptionDetail(ex));
            return 2;
        }
        // Force the broker to release resources, as successfully tested in an interactive user session.
        try
        {
            RepairSessionScope.RequireNoObservedConflict();
            RegisterAppx(manifest);
            UserProfileHealth.RequireSafeForCleanup();
            RepairSessionScope.RequireNoObservedConflict();
            log.Info("Pre-reset WAM registration/shutdown and profile preflight complete.");
        }
        catch (Exception ex)
        {
            // Do not remove identity data after an unconfirmed preparation,
            // especially after a deployment request that may still be active.
            log.Error("WAM preparation not verified; no identity cleanup started: " + RepairLog.ExceptionDetail(ex));
            return 2;
        }

        try { log.Ok($"Office/Microsoft generic credentials removed: {Native.DeleteOfficeGenericCredentials()}"); }
        catch (Exception ex) { log.Error($"Credential Manager: {RepairLog.ExceptionDetail(ex)}"); }

        foreach (var key in RegistryKeys)
        {
            try { DeleteRegistryKey(key, log); }
            catch (Exception ex) { log.Error($"Registry {key}: {RepairLog.ExceptionDetail(ex)}"); }
        }

        var localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach (var relative in CacheRelativePaths)
        {
            try { DeleteCache(localAppData, relative, log); }
            catch (Exception ex) { log.Error($"Cache {relative}: {RepairLog.ExceptionDetail(ex)}"); }
        }

        try { RegisterAppx(manifest); log.Ok("AAD BrokerPlugin re-registered and verified for current user."); }
        catch (Exception ex) { log.Error($"Final WAM re-registration: {RepairLog.ExceptionDetail(ex)}"); }
        PrintJoinSummary(log);
        log.Info($"Completed. Errors={log.ErrorCount}; warnings={log.WarningCount}. Log={log.PathName}");
        return log.ErrorCount == 0 ? 0 : 2;
    }

    // Separate opt-in recovery: reproduce the cleanup-first sequence of the
    // successful user report, without blindly traversing every C:\Users folder.
    private static readonly string[] ReinstallCacheRelativePaths =
    [
        @"Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy",
        @"Microsoft\IdentityCache",
        @"Microsoft\OneAuth"
    ];

    internal static int ReinstallTokenBroker(bool quiet, string? runId = null)
    {
        Identity.RequireInteractiveUser();
        var session = Identity.SessionId();
        RepairSessionScope.RequireNoObservedConflict();
        using var log = new RepairLog(quiet, runId);
        using var repairLease = TryAcquireWamLease(log);
        if (repairLease is null) return 2;
        log.Info("Scope: current execution user only. All-profile scheduling requires administrator rights; the worker deliberately uses the target user's interactive token.");
        log.Warn("DEEP WAM REPAIR (TokenBroker): Microsoft generic credentials and three identity caches will be removed for this user; sign-in will be required again.");
        var manifest = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "SystemApps", "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy", "AppxManifest.xml");
        var localRoot = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        // Read-only prerequisites first. No registration before cleanup.
        try
        {
            if (!File.Exists(manifest))
                throw new FileNotFoundException("AAD BrokerPlugin system manifest was not found.");
            var running = RepairPreflightProbe.DetectOfficeApps(session);
            if (running.Item1)
                throw new InvalidOperationException("Close Office, Outlook, Teams and OneDrive first: " + running.Item2);
            foreach (var relative in ReinstallCacheRelativePaths)
            {
                var path = CheckedReinstallCachePath(localRoot, relative);
                if (SafeDirectoryExists(path)) VerifyNoReparsePoint(path);
            }
            NativeWamDeployment.CheckBeforeDeepRepair(manifest);
            UserProfileHealth.RequireSafeForCleanup();
            // A capability query can take time: recheck this session before
            // starting the cleanup-first sequence.
            if (RepairPreflightProbe.DetectOfficeApps(session).Item1)
                throw new InvalidOperationException("Close Office, Outlook, Teams and OneDrive before cleanup.");
            RepairSessionScope.RequireNoObservedConflict();
        }
        catch (Exception ex)
        {
            log.Error("Preflight failed; no identity cleanup was started: " + RepairLog.ExceptionDetail(ex));
            return 2;
        }

        try { log.Ok($"Microsoft generic credentials removed: {Native.DeleteOfficeGenericCredentials(microsoftOnly: true)}"); }
        catch (Exception ex) { log.Error("Credential Manager: " + RepairLog.ExceptionDetail(ex)); }
        foreach (var key in RegistryKeys)
        {
            try { DeleteRegistryKey(key, log); }
            catch (Exception ex) { log.Error($"Registry {key}: {RepairLog.ExceptionDetail(ex)}"); }
        }
        foreach (var relative in ReinstallCacheRelativePaths)
        {
            try
            {
                var path = CheckedReinstallCachePath(localRoot, relative);
                if (!UserProfileHealth.RequireLocalCacheDirectory(localRoot, relative))
                { log.Info("Cache not present: " + relative); continue; }
                VerifyNoReparsePoint(path);
                Directory.Delete(path, recursive: true);
                if (SafeDirectoryExists(path)) throw new IOException("Cache still exists or was recreated by Windows.");
                log.Ok("Deleted cache: " + relative);
            }
            catch (Exception ex) { log.Error($"Cache {relative}: {RepairLog.ExceptionDetail(ex)}"); }
        }
        // Recover even after a partial cleanup, but retain a failed result if
        // ANY stage failed. The system AppX package itself is not uninstalled.
        try
        {
            RegisterAppx(manifest, reinstall: true);
            log.Ok("AAD BrokerPlugin registration and package status verified.");
        }
        catch (Exception ex) { log.Error("Final TokenBroker registration: " + RepairLog.ExceptionDetail(ex)); }
        PrintJoinSummary(log);
        log.Info($"Completed. Errors={log.ErrorCount}; warnings={log.WarningCount}. Log={log.PathName}");
        log.Info("Open Word or the affected Outlook app and complete a fresh interactive sign-in. Registration is not proof of successful Microsoft 365 sign-in.");
        return log.ErrorCount == 0 ? 0 : 2;
    }

    private static bool SafeDirectoryExists(string path, bool mustExist = false)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.Directory) == 0 ||
                (attributes & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Refusing non-directory or redirected cache path: " + path);
            return true;
        }
        catch (FileNotFoundException) when (!mustExist) { return false; }
        catch (DirectoryNotFoundException) when (!mustExist) { return false; }
    }

    private static string CheckedReinstallCachePath(string localRoot, string relative)
    {
        if (!Path.IsPathFullyQualified(localRoot) ||
            !ReinstallCacheRelativePaths.Contains(relative, StringComparer.Ordinal))
            throw new IOException("Invalid LocalAppData root or cache path.");
        var root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(localRoot));
        var target = Path.GetFullPath(Path.Combine(root, relative));
        if (!target.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Unsafe cache path outside LocalAppData.");
        SafeDirectoryExists(root, mustExist: true);
        var cursor = root;
        // Refuse redirected ancestors (including Packages and Microsoft).
        foreach (var segment in relative.Split('\\'))
        {
            cursor = Path.Combine(cursor, segment);
            if (!SafeDirectoryExists(cursor)) break;
        }
        return target;
    }

    internal static bool TokenBrokerReinstallSelfTest()
    {
        return ReinstallCacheRelativePaths.SequenceEqual(CacheRelativePaths.Take(3)) &&
            RegistryKeys.Length == 2 &&
            NativeWamDeployment.SelfTest() &&
            Native.CredentialSelectionSelfTest() &&
            Scheduling.IsSupportedAction("reinstall", ScheduledWorkerMode.Exe) &&
            Scheduling.IsSupportedAction("reinstall", ScheduledWorkerMode.PowerShell) &&
            !Scheduling.IsSupportedAction("full", ScheduledWorkerMode.PowerShell);
    }

    internal static int ReRegister(bool quiet, string? runId = null)
    {
        Identity.RequireInteractiveUser();
        RepairSessionScope.RequireNoObservedConflict();
        using var log = new RepairLog(quiet, runId);
        using var repairLease = TryAcquireWamLease(log);
        if (repairLease is null) return 2;
        var manifest = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "SystemApps", "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy", "AppxManifest.xml");
        if (!File.Exists(manifest))
        {
            log.Error("Microsoft.AAD.BrokerPlugin system manifest was not found.");
            return 2;
        }
        try
        {
            RepairSessionScope.RequireNoObservedConflict();
            RegisterAppx(manifest);
            log.Ok("WAM/AAD BrokerPlugin registration VERIFIED for this user. No sign-out required unless problems persist.");
        }
        catch (Exception ex) { log.Error("WAM re-registration failed: " + RepairLog.ExceptionDetail(ex)); }
        return log.ErrorCount == 0 ? 0 : 2;
    }

    // Individual slots protect a later Check when a native command is still
    // blocked after the report deadline. No earlier result is reused.
    private static Task<NativeAppxEvidence?>? brokerDiagnostic;
    private static Task<string?>? joinDiagnostic;
    private static Task<string?>? outlookDiagnostic;
    private static Task<string?>? teamsDiagnostic;
    private static Task<WamTokenSample?>? eventDiagnostic;

    private static string ReadJoinDiagnostic()
    {
        try
        {
            var dsregPath = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "dsregcmd.exe");
            var dsreg = ExternalCommand.Run(dsregPath, ["/status"], 30);
            // Retain only allowlisted local state, never raw dsregcmd output.
            return dsreg.ExitCode == 0 ? WindowsJoinEvidence.FilterDsregStatus(dsreg.StdOut)
                : "Entra registration: check failed (HRESULT=0x" + dsreg.ExitCode.ToString("X8") + ")";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return "Entra registration: check failed (" + ex.GetType().Name + ")"; }
    }

    // Waits start independently rather than accumulating sequential timeouts.
    // A timed-out task remains in its original single-flight slot until it ends.
    private static async Task<T?> ObserveDiagnosticAsync<T>(Task<T?> task, TimeSpan budget)
        where T : class
    {
        try { return await task.WaitAsync(budget).ConfigureAwait(false); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    internal static string DiagnoseReport() => DiagnoseReport(null);

    internal static string DiagnoseReport(DiagnosticPerformanceTracker? performance)
    {
        var brokerRead = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.BrokerPlugin,
            ObserveDiagnosticAsync(ReadOnlyDiagnosticScan.SingleFlight(
                ref brokerDiagnostic, () => NativeAppxProbe.Capture("broker", 20)), TimeSpan.FromSeconds(25)));
        var joinRead = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.Dsregcmd,
            ObserveDiagnosticAsync(ReadOnlyDiagnosticScan.SingleFlight(
                ref joinDiagnostic, ReadJoinDiagnostic), TimeSpan.FromSeconds(35)));
        var outlookRead = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.NewOutlook,
            ObserveDiagnosticAsync(ReadOnlyDiagnosticScan.SingleFlight(
                ref outlookDiagnostic, NewOutlookProbe.Capture), TimeSpan.FromSeconds(18)));
        var teamsRead = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.Teams,
            ObserveDiagnosticAsync(ReadOnlyDiagnosticScan.SingleFlight(
                ref teamsDiagnostic, TeamsAppProbe.Capture), TimeSpan.FromSeconds(18)));
        var eventRead = DiagnosticPerformanceTracker.MeasureAsync(performance, DiagnosticComponent.WamEvents,
            ObserveDiagnosticAsync(ReadOnlyDiagnosticScan.SingleFlightAsync(
                ref eventDiagnostic, async () => await WamTokenSample.CaptureAsync().ConfigureAwait(false)),
                TimeSpan.FromSeconds(21)));

        // All observations are independently bounded; a slow optional app or
        // event read cannot extend the 35-second longest core observation.
        Task.WhenAll(brokerRead, joinRead, outlookRead, teamsRead, eventRead)
            .GetAwaiter().GetResult();

        var output = new System.Text.StringBuilder();
        output.AppendLine("Microsoft 365 Auth Repair - read-only diagnostics");
        output.AppendLine($"Account: {Environment.UserDomainName}\\{Environment.UserName}");
        output.AppendLine($"Elevated: {Identity.IsElevated()}, Session: {Identity.SessionId()}");
        var broker = brokerRead.Result;
        output.AppendLine("BrokerPlugin: " + (broker?.State switch
        {
            "PRESENT" => "PRESENT (" + broker.Version + ")",
            "NOT_REGISTERED" => "MISSING",
            _ => "UNKNOWN"
        }));
        output.AppendLine("BrokerPluginPackageStatus: " + (broker?.Status ?? "UNKNOWN"));
        if (broker is null || broker.State == "UNKNOWN")
            output.AppendLine("BrokerPluginQuery: " + (broker?.Detail ?? "UNAVAILABLE"));
        output.AppendLine(joinRead.Result ?? "Entra registration: check unavailable");
        output.AppendLine(outlookRead.Result ?? NewOutlookProbe.UnknownReport);
        output.AppendLine(teamsRead.Result ?? TeamsAppProbe.UnknownReport);
        if (eventRead.Result is { } events)
        {
            output.AppendLine("WamTokenEventState: " + events.State);
            output.AppendLine(events.Format());
        }
        else output.AppendLine("WamTokenEventState: UNVERIFIED");
        return output.ToString();
    }

    internal static bool DiagnosticDeadlineSelfTest()
    {
        var pending = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        Task<string?>? slot = null;
        var original = ReadOnlyDiagnosticScan.SingleFlightAsync(ref slot, () => pending.Task);
        try
        {
            var timedOut = ObserveDiagnosticAsync(original, TimeSpan.Zero).GetAwaiter().GetResult();
            if (timedOut is not null || original.IsCompleted) return false;
            var skipped = ReadOnlyDiagnosticScan.SingleFlight(ref slot, () => "DUPLICATE");
            if (skipped.GetAwaiter().GetResult() is not null || !ReferenceEquals(slot, original))
                return false;
            pending.SetResult("OLD");
            if (original.WaitAsync(TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() != "OLD")
                return false;
            var fresh = ReadOnlyDiagnosticScan.SingleFlight(ref slot, () => "FRESH");
            return ObserveDiagnosticAsync(fresh, TimeSpan.FromSeconds(3)).GetAwaiter().GetResult() == "FRESH" &&
                ObserveDiagnosticAsync(Task.FromException<string?>(new InvalidOperationException()),
                    TimeSpan.Zero).GetAwaiter().GetResult() is null &&
                ObserveDiagnosticAsync(Task.FromResult<string?>("COMPLETE"), TimeSpan.Zero)
                    .GetAwaiter().GetResult() == "COMPLETE";
        }
        finally { pending.TrySetResult(null); }
    }

    private static WamRepairLease? TryAcquireWamLease(RepairLog log)
    {
        // Keep the failed acquisition in this run's existing log, including
        // manual GUI calls without a scheduled run ID. No identity mutation
        // and no retry on failure. A scheduled caller records its failed receipt.
        try { return WamRepairLease.Enter(); }
        catch (InvalidOperationException ex)
        {
            log.Error("WAM concurrency guard: " + RepairLog.ExceptionDetail(ex));
            return null;
        }
    }

    private static void RegisterAppx(string manifest, bool reinstall = false) =>
        NativeWamDeployment.Register(manifest, reinstall);

    private static void DeleteRegistryKey(string path, RepairLog log)
    {
        var lastSlash = path.LastIndexOf('\\');
        if (lastSlash < 0) throw new ArgumentException("Invalid registry key path.");
        using var parent = Registry.CurrentUser.OpenSubKey(path[..lastSlash], writable: true);
        if (parent is null) return;
        using (var child = parent.OpenSubKey(path[(lastSlash + 1)..]))
            if (child is null) return;
        parent.DeleteSubKeyTree(path[(lastSlash + 1)..], throwOnMissingSubKey: false);
        log.Ok($"Deleted HKCU: {path}");
    }

    private static void DeleteCache(string localRoot, string relative, RepairLog log)
    {
        var root = System.IO.Path.GetFullPath(localRoot).TrimEnd('\\') + "\\";
        var target = System.IO.Path.GetFullPath(System.IO.Path.Combine(localRoot, relative));
        if (!target.StartsWith(root, StringComparison.OrdinalIgnoreCase))
            throw new IOException("Unsafe cache path outside LocalAppData.");
        // Check ancestors before following any cache path; missing paths
        // are normal, but inaccessible or redirected paths are not absent.
        if (!UserProfileHealth.RequireLocalCacheDirectory(root, relative)) return;
        VerifyNoReparsePoint(target);
        Directory.Delete(target, recursive: true);
        if (Directory.Exists(target)) throw new IOException("Folder still exists or was recreated by Windows.");
        log.Ok($"Deleted cache: {relative}");
    }

    private static void VerifyNoReparsePoint(string folder)
    {
        var stack = new Stack<string>();
        stack.Push(folder);
        while (stack.Count > 0)
        {
            var current = stack.Pop();
            if ((File.GetAttributes(current) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Cache contains symlink/junction: " + current);
            foreach (var item in Directory.EnumerateFileSystemEntries(current))
            {
                var attr = File.GetAttributes(item);
                if ((attr & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Cache contains symlink/junction: " + item);
                if ((attr & FileAttributes.Directory) != 0) stack.Push(item);
            }
        }
    }

    private static void PrintJoinSummary(RepairLog log)
    {
        try
        {
            var dsregPath = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "dsregcmd.exe");
            var result = ExternalCommand.Run(dsregPath, ["/status"], 30);
            foreach (var line in result.StdOut.Split('\n'))
            {
                if (new[] { "DomainJoined", "AzureAdJoined", "DeviceAuthStatus", "AzureAdPrt", "WamDefaultSet" }
                    .Any(k => line.TrimStart().StartsWith(k + " ", StringComparison.Ordinal))) log.Info(line.Trim());
            }
            if (result.StdOut.Contains("AADSTS50155", StringComparison.OrdinalIgnoreCase))
                log.Warn("AADSTS50155: device identity rejected by Entra ID; this application does not modify device registration.");
        }
        catch (Exception ex) { log.Warn("dsregcmd diagnostics failed: " + RepairLog.ExceptionDetail(ex)); }
    }
}


// Read-only New Outlook prerequisites for the current process user. These
// fixed category/version lines are local evidence, not sign-in proof and
// not part of the anonymous report's allowlisted signal contract.
// Local current-user package evidence only; not an authentication or cloud probe.
internal static class TeamsAppProbe
{
    internal const string UnknownReport = "NewTeams: UNKNOWN\nNewTeamsVersion: UNKNOWN\nNewTeamsPackageStatus: UNKNOWN";

    internal static string Capture()
    {
        try
        {
            var desktop = UserScopeSupport.Resolve();
            if (!desktop.SameAsProcess || (Identity.IsElevated() && !desktop.Verified))
                return UnknownReport;
            var package = NativeAppxProbe.Capture("teams", 12);
            return $"NewTeams: {package.State}\nNewTeamsVersion: {package.Version}\nNewTeamsPackageStatus: {package.Status}";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return UnknownReport;
        }
    }
}

internal static class NewOutlookProbe
{
    private const string RuntimeKey = @"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}";
    private static readonly Version Zero = new(0, 0, 0, 0);
    internal const string UnknownReport = "NewOutlook: UNKNOWN\nNewOutlookVersion: UNKNOWN\n" +
        "NewOutlookPackageStatus: UNKNOWN\nWebView2Runtime: UNKNOWN\nWebView2Version: UNKNOWN";

    private static bool ValidVersion(string? value, out Version? version)
    {
        return Version.TryParse(value, out version) && version > Zero;
    }

    internal static (string State, string Version) ReadRuntime()
    {
        Version? best = null;
        bool incomplete = false;
        // Microsoft documents the 32-bit HKLM EdgeUpdate view on 64-bit
        // Windows and the regular HKCU location for per-user installations.
        foreach (var (hive, view) in new[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry32),
            (RegistryHive.CurrentUser, RegistryView.Default)
        })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var key = root.OpenSubKey(RuntimeKey, writable: false);
                var value = key?.GetValue("pv") as string;
                if (ValidVersion(value, out var version) && (best is null || version > best))
                    best = version;
                else if (!string.IsNullOrWhiteSpace(value) && !Version.TryParse(value, out _))
                    incomplete = true;
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                incomplete = true;
            }
        }

        return best is not null ? ("PRESENT", best.ToString()) :
            (incomplete ? "UNKNOWN" : "NOT_DETECTED", "UNKNOWN");
    }

    internal static string Capture()
    {
        var package = NativeAppxProbe.Capture("outlook", 12);
        var runtime = ReadRuntime();
        return $"NewOutlook: {package.State}\nNewOutlookVersion: {package.Version}\nNewOutlookPackageStatus: {package.Status}\n" +
            $"WebView2Runtime: {runtime.State}\nWebView2Version: {runtime.Version}" +
            (package.State == "UNKNOWN" ? "\nNewOutlookQuery: " + package.Detail : "");
    }

    internal static bool SelfTest() =>
        NativeAppxProbe.SelfTest() &&
        !ValidVersion("0.0.0.0", out _) &&
        ValidVersion("142.0.3595.1", out _);
}
