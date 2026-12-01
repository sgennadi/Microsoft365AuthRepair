using System.Diagnostics;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

internal static class Repair
{
    internal const string Version = "1.0.4";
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
        var ownSid = Identity.CurrentSid();
        var session = Identity.SessionId();
        var shells = Native.FindExplorerSessions();
        if (shells.TryGetValue(session, out var owners) && owners.Count > 0 && !owners.Contains(ownSid))
            throw new InvalidOperationException("Process user differs from the desktop owner. Launch normally, not with Run as different user.");

        using var log = new RepairLog(quiet, runId);
        log.Info($"Microsoft 365 Auth Repair {Version}, session={session}, account={Environment.UserDomainName}\\{Environment.UserName}");
        log.Warn("FULL RESET: Microsoft/Office sign-in caches will be deleted from this user only. Applications may require sign-in again.");

        var manifest = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "SystemApps", "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy", "AppxManifest.xml");
        if (!File.Exists(manifest))
        {
            log.Error("AAD BrokerPlugin system manifest was not found. No cache was removed.");
            return 2;
        }

        // Force the broker to release resources, as successfully tested in an interactive user session.
        try { RegisterAppx(manifest); log.Info("Pre-reset WAM registration/shutdown complete."); }
        catch (Exception ex) { log.Warn($"Could not prepare WAM before reset: {RepairLog.ExceptionDetail(ex)}"); }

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
        var sid = Identity.CurrentSid();
        var session = Identity.SessionId();
        var shells = Native.FindExplorerSessions();
        if (shells.TryGetValue(session, out var owners) && owners.Count > 0 && !owners.Contains(sid))
            throw new InvalidOperationException("Process account differs from the desktop owner.");
        using var log = new RepairLog(quiet, runId);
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
                throw new InvalidOperationException("Close Office, Outlook and Teams first: " + running.Item2);
            foreach (var relative in ReinstallCacheRelativePaths)
            {
                var path = CheckedReinstallCachePath(localRoot, relative);
                if (SafeDirectoryExists(path)) VerifyNoReparsePoint(path);
            }
            var capability = ExternalCommand.RunPowerShell(
                "$ErrorActionPreference='Stop';$c=Get-Command Add-AppxPackage -ErrorAction Stop;" +
                "if(-not $c.Parameters.ContainsKey('ForceApplicationShutdown')){throw 'Required AppX shutdown parameter unavailable.'};" +
                "$null=Get-Command Get-AppxPackage -ErrorAction Stop;'REINSTALL_READY'", 20);
            if (capability.ExitCode != 0 || !capability.StdOut.Split('\n',
                StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries).Contains("REINSTALL_READY"))
                throw new IOException("AppX capability check failed: " + capability.StdErr.Trim());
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
                if (!SafeDirectoryExists(path)) { log.Info("Cache not present: " + relative); continue; }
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
        var script = AppxRegistrationScript("C:\\Windows\\SystemApps\\AppxManifest.xml", reinstall: true);
        return ReinstallCacheRelativePaths.SequenceEqual(CacheRelativePaths.Take(3)) &&
            RegistryKeys.Length == 2 &&
            script.Contains("$a.ForceApplicationShutdown=$true", StringComparison.Ordinal) &&
            !script.Contains("ForceTargetApplicationShutdown", StringComparison.Ordinal) &&
            script.Contains("Get-AppxPackage", StringComparison.Ordinal) &&
            script.Contains("$p.Status", StringComparison.Ordinal) &&
            Native.CredentialSelectionSelfTest() &&
            Scheduling.IsSupportedAction("reinstall", ScheduledWorkerMode.Exe) &&
            Scheduling.IsSupportedAction("reinstall", ScheduledWorkerMode.PowerShell) &&
            !Scheduling.IsSupportedAction("full", ScheduledWorkerMode.PowerShell);
    }

    internal static int ReRegister(bool quiet, string? runId = null)
    {
        Identity.RequireInteractiveUser();
        var sid = Identity.CurrentSid();
        var shells = Native.FindExplorerSessions();
        if (shells.TryGetValue(Identity.SessionId(), out var owners) && owners.Count > 0 && !owners.Contains(sid))
            throw new InvalidOperationException("Process account differs from the desktop owner. Run under the actual signed-in user.");
        using var log = new RepairLog(quiet, runId);
        var manifest = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "SystemApps", "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy", "AppxManifest.xml");
        if (!File.Exists(manifest))
        {
            log.Error("Microsoft.AAD.BrokerPlugin system manifest was not found.");
            return 2;
        }
        try
        {
            RegisterAppx(manifest);
            log.Ok("WAM/AAD BrokerPlugin registration VERIFIED for this user. No sign-out required unless problems persist.");
        }
        catch (Exception ex) { log.Error("WAM re-registration failed: " + RepairLog.ExceptionDetail(ex)); }
        return log.ErrorCount == 0 ? 0 : 2;
    }

    internal static string DiagnoseReport()
    {
        // Independent, bounded app probe: do not delay other diagnostic providers.
        var newOutlook = Task.Run(NewOutlookProbe.Capture);
        var output = new System.Text.StringBuilder();
        output.AppendLine("Microsoft 365 Auth Repair - read-only diagnostics");
        output.AppendLine($"Account: {Environment.UserDomainName}\\{Environment.UserName}");
        output.AppendLine($"Elevated: {Identity.IsElevated()}, Session: {Identity.SessionId()}");
        try
        {
            var result = ExternalCommand.RunPowerShell(
                "$p=Get-AppxPackage -Name Microsoft.AAD.BrokerPlugin -ErrorAction Stop; if($p){'BrokerPlugin: PRESENT ('+$p.Version+')'}else{'BrokerPlugin: MISSING'}", 40);
            output.AppendLine(result.ExitCode == 0 ? result.StdOut.Trim() : "BrokerPlugin: CHECK FAILED");
        }
        catch (Exception ex) { output.AppendLine("BrokerPlugin: check failed (" + ex.GetType().Name + ")"); }
        try
        {
            var dsregPath = System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "dsregcmd.exe");
            var dsreg = ExternalCommand.Run(dsregPath, ["/status"], 30);
            foreach (var line in dsreg.StdOut.Split('\n'))
            {
                if (new[] { "DomainJoined", "AzureAdJoined", "DeviceAuthStatus", "AzureAdPrt", "WamDefaultSet",
                    "TpmProtected", "KeySignTest", "AadRecoveryEnabled", "NgcSet" }
                    .Any(x => line.TrimStart().StartsWith(x + " ", StringComparison.Ordinal)))
                    output.AppendLine(line.Trim());
            }
            if (dsreg.StdOut.Contains("AADSTS50155", StringComparison.OrdinalIgnoreCase))
                output.AppendLine("WARNING: AADSTS50155 - Entra device authentication rejected. WAM reset cannot repair Entra device registration.");
        }
        catch (Exception ex) { output.AppendLine("Entra registration: check failed (" + ex.GetType().Name + ")"); }
        try
        {
            output.AppendLine(newOutlook.WaitAsync(TimeSpan.FromSeconds(18)).GetAwaiter().GetResult());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            output.AppendLine(NewOutlookProbe.UnknownReport);
        }
        return output.ToString();
    }

    private static string AppxRegistrationScript(string manifest, bool reinstall)
    {
        // Only AppX registration uses the Windows PowerShell AppX cmdlet. All cleanup logic is native .NET.
        var escaped = manifest.Replace("'", "''", StringComparison.Ordinal);
        var shutdown = reinstall
            ? "if($c.Parameters.ContainsKey('ForceApplicationShutdown')){$a.ForceApplicationShutdown=$true}else{throw 'Required AppX shutdown parameter unavailable.'};"
            : "if($c.Parameters.ContainsKey('ForceTargetApplicationShutdown')){$a.ForceTargetApplicationShutdown=$true}" +
                "elseif($c.Parameters.ContainsKey('ForceApplicationShutdown')){$a.ForceApplicationShutdown=$true};";
        return "$ErrorActionPreference='Stop';" +
            "$c=Get-Command Add-AppxPackage -ErrorAction Stop;" +
            "$a=@{ Path='" + escaped + "'; Register=$true; DisableDevelopmentMode=$true; ErrorAction='Stop' };" +
            shutdown + "Add-AppxPackage @a | Out-Null;" +
            "$p=Get-AppxPackage -Name Microsoft.AAD.BrokerPlugin -ErrorAction Stop;" +
            (reinstall ? "$p=$p | Sort-Object Version -Descending | Select-Object -First 1;" : "") +
            "if(-not $p){throw 'WAM registration could not be verified.'};" +
            (reinstall ? "if([string]$p.Status -ne 'Ok'){throw 'BrokerPlugin package status not verified as Ok.'};" : "");
    }

    private static void RegisterAppx(string manifest, bool reinstall = false)
    {
        var result = ExternalCommand.RunPowerShell(AppxRegistrationScript(manifest, reinstall), 180);
        if (result.ExitCode != 0)
            throw new IOException($"Add-AppxPackage failed (exit {result.ExitCode}, 0x{result.ExitCode:X8}): {result.StdErr.Trim()} {result.StdOut.Trim()}");
    }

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
        if (!Directory.Exists(target)) return;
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

    private static (string State, string Version, string Status) ParsePackage(ExternalCommand.Result result)
    {
        if (result.ExitCode != 0) return ("UNKNOWN", "UNKNOWN", "UNKNOWN");
        var lines = result.StdOut.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (lines.Length != 1) return ("UNKNOWN", "UNKNOWN", "UNKNOWN");
        if (lines[0] == "NOT_REGISTERED") return ("NOT_REGISTERED", "UNKNOWN", "UNKNOWN");
        var fields = lines[0].Split('|');
        if (fields.Length != 3 || fields[0] != "PRESENT") return ("UNKNOWN", "UNKNOWN", "UNKNOWN");
        return ("PRESENT", ValidVersion(fields[1], out var version) ? version!.ToString() : "UNKNOWN",
            fields[2] is "OK" or "ATTENTION" ? fields[2] : "UNKNOWN");
    }

    private static (string State, string Version) ReadRuntime()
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
        var (state, version, status) = ("UNKNOWN", "UNKNOWN", "UNKNOWN");
        try
        {
            const string script = "$ErrorActionPreference='Stop';" +
                "$p=Get-AppxPackage -Name Microsoft.OutlookForWindows -PackageTypeFilter Main -ErrorAction Stop | " +
                "Sort-Object Version -Descending | Select-Object -First 1;" +
                "if(-not $p){'NOT_REGISTERED'}else{" +
                "$s=if($null -eq $p.Status){'UNKNOWN'}elseif([string]$p.Status -eq 'Ok'){'OK'}else{'ATTENTION'};" +
                "'PRESENT|'+[string]$p.Version+'|'+$s}";
            (state, version, status) = ParsePackage(ExternalCommand.RunPowerShell(script, 12));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { }

        var runtime = ReadRuntime();
        return $"NewOutlook: {state}\nNewOutlookVersion: {version}\nNewOutlookPackageStatus: {status}\n" +
            $"WebView2Runtime: {runtime.State}\nWebView2Version: {runtime.Version}";
    }

    internal static bool SelfTest() =>
        ParsePackage(new ExternalCommand.Result(0, "PRESENT|1.2026.101.100|OK\r\n", "")) ==
            ("PRESENT", "1.2026.101.100", "OK") &&
        ParsePackage(new ExternalCommand.Result(0, "NOT_REGISTERED\r\n", "")).State == "NOT_REGISTERED" &&
        ParsePackage(new ExternalCommand.Result(1, "NOT_REGISTERED", "denied")).State == "UNKNOWN" &&
        ParsePackage(new ExternalCommand.Result(0, "PRESENT|not-a-version|ATTENTION", "")).Version == "UNKNOWN" &&
        ParsePackage(new ExternalCommand.Result(0, "PRESENT|1.0.0.0|OK\nunexpected", "")).State == "UNKNOWN" &&
        !ValidVersion("0.0.0.0", out _) &&
        ValidVersion("142.0.3595.1", out _);
}
