using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Initial opt-in deployment only. Microsoft documents that a per-user
// deployment can become machine-wide when machine EdgeUpdate is installed.
// https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution
// Never repair/reinstall shared Runtime, change GPO, request UAC, stop apps,
// bypass Windows trust, or retry an ambiguous vendor setup automatically.
internal static class WebView2SetupService
{
    private const string PendingKey = @"Software\Microsoft365AuthRepair\WebView2SetupV1";
    private const string PendingName = "Pending";
    private const string ScratchPrefix = "M365AuthRepair-WebView2Setup-";
    private static readonly TimeSpan Freshness = TimeSpan.FromMinutes(5);

    internal static bool StandaloneForOs(string? name, Architecture os) =>
        os is Architecture.X86 or Architecture.X64 or Architecture.Arm64 &&
        string.Equals(name, "MicrosoftEdgeWebView2RuntimeInstaller" + os + ".exe",
            StringComparison.OrdinalIgnoreCase);

    private static bool PolicyClear(WebView2PolicyEvidence p) =>
        p.Install == "NOT_SET" && p.Update == "NOT_SET";

    internal static bool Eligible(WebView2RuntimeSnapshot? s, DateTimeOffset? missingUtc, DateTimeOffset now) =>
        s is not null && s.Machine.State == "NOT_REGISTERED" && s.User.State == "NOT_REGISTERED" &&
        PolicyClear(s.Policy64) && PolicyClear(s.Policy32) &&
        missingUtc is { } stamp && stamp != default && stamp <= now && now - stamp <= Freshness;

    internal static string FormatEligibility(WebView2RuntimeSnapshot? s, DateTimeOffset? stamp, DateTimeOffset now) =>
        Eligible(s, stamp, now)
            ? "Missing Runtime candidate. Additional management, process and installer trust checks are required before launch."
            : "Automatic installation not eligible: requires both registrations absent, no listed policy and a fresh SDK RuntimeNotFound result. For an existing/shared Runtime, use Windows Settings or IT.";

    // Registry evidence is not controller initialization or sign-in.
    internal static string RegistrationChange(WebView2RuntimeSnapshot? before, WebView2RuntimeSnapshot? after)
    {
        static bool Known(WebView2RuntimeSnapshot? snapshot) => snapshot is not null &&
            (snapshot.Machine.State is "PRESENT" or "NOT_REGISTERED") &&
            (snapshot.User.State is "PRESENT" or "NOT_REGISTERED");
        if (!Known(after)) return "REGISTRATION_UNVERIFIED";
        if (after!.Machine.State == "NOT_REGISTERED" && after.User.State == "NOT_REGISTERED")
            return "REGISTRATION_ABSENT";
        if (!Known(before)) return "REGISTRATION_PRESENT_BASELINE_UNAVAILABLE";
        return before!.Machine != after.Machine || before.User != after.User
            ? "REGISTRATION_VERSION_OR_SCOPE_CHANGED" : "REGISTRATION_UNCHANGED";
    }

    internal static string NextAction(WebView2RuntimeSnapshot? after, string pendingState)
    {
        if (pendingState == "PENDING") return "REVIEW_PENDING_SETUP";
        if (pendingState != "CLEAR") return "CHECK_SETUP_STATE_OR_CONTACT_IT";
        if (after is null || after.Machine.State is not ("PRESENT" or "NOT_REGISTERED") ||
            after.User.State is not ("PRESENT" or "NOT_REGISTERED"))
            return "RECHECK_LOCAL_REGISTRATION";
        return after.Machine.State == "PRESENT" || after.User.State == "PRESENT"
            ? "TEST_ISOLATED_INITIALIZATION" : "RECHECK_MISSING_RUNTIME_NO_AUTOMATIC_RETRY";
    }

    internal static string FormatFollowUp(WebView2RuntimeSnapshot? before, WebView2RuntimeSnapshot? after,
        string pendingState) =>
        "Registration outcome: " + RegistrationChange(before, after) + Environment.NewLine +
        "Next action: " + NextAction(after, pendingState) + Environment.NewLine +
        "Registration changes do not prove Runtime initialization, installation completion or app sign-in. No automatic setup retry.";

    private static bool LocalManagementHintsAbsent()
    {
        try
        {
            // The absence of these local hints does not prove an unmanaged
            // device. Refuse any known machine updater or EdgeUpdate policy.
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            foreach (var view in new[] { RegistryView.Registry32, RegistryView.Registry64 })
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var policy = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\EdgeUpdate", false);
                if (policy is not null && (policy.ValueCount != 0 || policy.SubKeyCount != 0)) return false;
                if (hive == RegistryHive.LocalMachine)
                {
                    foreach (var path in new[]
                    {
                        @"SOFTWARE\Microsoft\EdgeUpdate",
                        @"SYSTEM\CurrentControlSet\Services\edgeupdate",
                        @"SYSTEM\CurrentControlSet\Services\edgeupdatem",
                        @"SOFTWARE\Microsoft\Provisioning\OMADM\Accounts"
                    })
                    {
                        using var key = root.OpenSubKey(path, false);
                        if (key is not null && (path.EndsWith(@"\Accounts", StringComparison.Ordinal)
                            ? key.SubKeyCount != 0 || key.ValueCount != 0 : true)) return false;
                    }
                }
            }

            string tool = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                "System32", "dsregcmd.exe");
            var result = ExternalCommand.Run(tool, ["/status"], 12);
            return result.ExitCode == 0 &&
                WindowsJoinEvidence.FromReport(result.StdOut, true).Kind == WindowsJoinKind.Workgroup;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static bool ProcessesAbsent(bool includeApps)
    {
        try
        {
            string[] names = includeApps
                ? ["msedgewebview2", "msedge", "MicrosoftEdgeUpdate", "MicrosoftEdgeUpdateCore", "MicrosoftEdgeUpdateBroker",
                    "MicrosoftEdgeWebview2Setup", "MicrosoftEdgeWebView2RuntimeInstallerX64", "MicrosoftEdgeWebView2RuntimeInstallerX86",
                    "MicrosoftEdgeWebView2RuntimeInstallerARM64", "setup", "ms-teams", "Teams", "OUTLOOK", "olk",
                    "WINWORD", "EXCEL", "POWERPNT", "OneDrive"]
                : ["MicrosoftEdgeUpdate", "MicrosoftEdgeUpdateCore", "MicrosoftEdgeUpdateBroker",
                    "MicrosoftEdgeWebview2Setup", "MicrosoftEdgeWebView2RuntimeInstallerX64", "MicrosoftEdgeWebView2RuntimeInstallerX86",
                    "MicrosoftEdgeWebView2RuntimeInstallerARM64", "setup"];
            foreach (string name in names)
            {
                var processes = Process.GetProcessesByName(name);
                try { if (processes.Length > 0) return false; }
                finally { foreach (var process in processes) process.Dispose(); }
            }
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static string? ReadPending()
    {
        using var key = Registry.CurrentUser.OpenSubKey(PendingKey, false);
        var value = key?.GetValue(PendingName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is null) return null;
        if (key!.GetValueKind(PendingName) != RegistryValueKind.String || value is not string text ||
            !Guid.TryParseExact(text, "N", out var id) || id == Guid.Empty || id.ToString("N") != text)
            throw new IOException("Pending marker invalid.");
        return text;
    }

    internal static string PendingState(DesktopUser target)
    {
        try
        {
            WebView2RuntimeProbe.RequireContext(target);
            return ReadPending() is null ? "CLEAR" : "PENDING";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
    }

    private static T UnderLease<T>(DesktopUser target, T blocked, Func<T> action)
    {
        try
        {
            WebView2RuntimeProbe.RequireContext(target);
            string hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Identity.CurrentSid().ToUpperInvariant())));
            // Synchronous execution on one worker thread; Mutex ownership
            // must not cross an await. A same-account coordination mechanism.
            using var lease = new Mutex(false, @"Global\Microsoft365AuthRepair.WebView2Setup." + hash);
            bool held = false;
            try
            {
                try { held = lease.WaitOne(TimeSpan.FromSeconds(2)); }
                catch (AbandonedMutexException) { held = true; }
                if (!held) return blocked;
                WebView2RuntimeProbe.RequireContext(target);
                return action();
            }
            finally { if (held) lease.ReleaseMutex(); }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return blocked; }
    }

    private static void MarkPending(string id)
    {
        if (ReadPending() is not null) throw new IOException("Prior installation pending.");
        using var key = Registry.CurrentUser.CreateSubKey(PendingKey, true);
        key.SetValue(PendingName, id, RegistryValueKind.String);
        key.Flush();
        if (ReadPending() != id) throw new IOException("Pending marker not verified.");
    }

    internal static bool Acknowledge(DesktopUser target) => UnderLease(target, false, () =>
    {
        // User confirmation is required by the caller. This process-name
        // sample cannot prove that every delegated vendor task has stopped.
        // Do not remove the staged file, execute it, or claim success.
        if (ReadPending() is not { } id || !ProcessesAbsent(false)) return false;
        _ = WebView2RuntimeProbe.Capture(target);
        if (ReadPending() != id || !ProcessesAbsent(false)) return false;
        using var key = Registry.CurrentUser.OpenSubKey(PendingKey, true);
        if (key is null) return false;
        key.DeleteValue(PendingName, false);
        key.Flush();
        return ReadPending() is null;
    });

    private static bool Prerequisites(DesktopUser target, DateTimeOffset? stamp)
    {
        WebView2RuntimeProbe.RequireContext(target);
        return ReadPending() is null &&
            Eligible(WebView2RuntimeProbe.Capture(target), stamp, DateTimeOffset.UtcNow) &&
            WebView2InitializationProbe.OverridesAbsent() &&
            LocalManagementHintsAbsent() && ProcessesAbsent(true) &&
            Eligible(WebView2RuntimeProbe.Capture(target), stamp, DateTimeOffset.UtcNow);
    }

    internal static string Install(DesktopUser target, string source, DateTimeOffset? stamp) =>
        UnderLease(target, "SETUP_STATE_UNVERIFIED", () => InstallUnderLease(target, source, stamp));

    private static string InstallUnderLease(DesktopUser target, string source, DateTimeOffset? stamp)
    {
        if (ReadPending() is not null) return "PREVIOUS_SETUP_PENDING";
        if (!StandaloneForOs(Path.GetFileName(source), RuntimeInformation.OSArchitecture) ||
            !OneDriveInstallerTrust.LocalWebViewFile(source)) return "INSTALLER_REJECTED";
        if (!Prerequisites(target, stamp)) return "PREREQUISITES_BLOCKED";
        string temp = Path.GetTempPath();
        if (!WebView2InitializationProbe.SafeDirectory(temp)) return "STAGING_UNAVAILABLE";
        string folder = Directory.CreateTempSubdirectory(ScratchPrefix).FullName;
        string staged = Path.Combine(folder, Path.GetFileName(source));
        bool retain = false;
        try
        {
            if (!WebView2InitializationProbe.SafeDirectory(folder)) return "STAGING_UNAVAILABLE";
            using (var input = new FileStream(source, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (!Native.IsExpectedLocalFile(input.SafeFileHandle, source) ||
                    input.Length < 1024 || input.Length > OneDriveInstallerTrust.MaxBytes)
                    return "INSTALLER_REJECTED";
                using var output = new FileStream(staged, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                if (!Native.IsExpectedLocalFile(output.SafeFileHandle, staged)) return "STAGING_UNAVAILABLE";
                input.CopyTo(output);
                output.Flush(flushToDisk: true);
            }

            using var pinned = new FileStream(staged, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!Native.IsExpectedLocalFile(pinned.SafeFileHandle, staged) ||
                OneDriveInstallerTrust.CaptureAsync(staged, webView: true).GetAwaiter().GetResult()
                    != OneDriveInstallerTrust.Result.Verified)
                return "INSTALLER_TRUST_UNVERIFIED";
            if (!Prerequisites(target, stamp) || !WebView2InitializationProbe.SafeDirectory(folder) ||
                !Native.IsExpectedLocalFile(pinned.SafeFileHandle, staged))
                return "PREREQUISITES_CHANGED";

            // Durable marker before attempting CreateProcess; an exception
            // may leave the vendor's delegated operation in progress.
            retain = true;
            MarkPending(Guid.NewGuid().ToString("N"));
            WebView2RuntimeProbe.RequireContext(target);
            if (!ProcessesAbsent(true) || !WebView2InitializationProbe.OverridesAbsent() ||
                !Eligible(WebView2RuntimeProbe.Capture(target), stamp, DateTimeOffset.UtcNow))
                return "PREREQUISITES_CHANGED_REVIEW_PENDING";
            // Interactive vendor installer, no shell, no arguments or runas.
            // A vendor-instigated UAC prompt or scope choice is not controlled
            // by this program. Do not approve any unexpected escalation.
            using var process = Process.Start(new ProcessStartInfo(staged)
            {
                UseShellExecute = false, WorkingDirectory = folder
            });
            if (process is null) return "SETUP_LAUNCH_UNVERIFIED";
            pinned.Dispose();
            // Never terminate or retry a vendor installer that may delegate.
            if (!process.WaitForExit(180000)) return "SETUP_PENDING_TIMEOUT";
            return process.ExitCode == 0 ? "SETUP_EXITED_ZERO_REVIEW_REQUIRED" : "SETUP_EXITED_NONZERO_REVIEW_REQUIRED";
        }
        finally
        {
            if (!retain)
            {
                // Only our known file in a verified non-reparse directory,
                // never a recursive deletion or cleanup of installed Runtime.
                try
                {
                    if (WebView2InitializationProbe.SafeDirectory(folder))
                    {
                        if (File.Exists(staged) && (File.GetAttributes(staged) & FileAttributes.ReparsePoint) == 0)
                            File.Delete(staged);
                        if (!Directory.EnumerateFileSystemEntries(folder).Any())
                            Directory.Delete(folder, false);
                    }
                }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
            }
        }
    }

    internal static bool SelfTest()
    {
        var now = DateTimeOffset.UtcNow;
        var missing = new WebView2Registration("NOT_REGISTERED", "UNKNOWN");
        var file = new WebView2FileEvidence("NOT_CHECKED", "UNKNOWN");
        var policy = new WebView2PolicyEvidence("NOT_SET", "NOT_SET");
        var snapshot = new WebView2RuntimeSnapshot(missing, missing, file, file, policy, policy, "X64");
        return StandaloneForOs("MicrosoftEdgeWebView2RuntimeInstallerX64.exe", Architecture.X64) &&
            StandaloneForOs("MicrosoftEdgeWebView2RuntimeInstallerARM64.exe", Architecture.Arm64) &&
            StandaloneForOs("MicrosoftEdgeWebView2RuntimeInstallerX86.exe", Architecture.X86) &&
            !StandaloneForOs("MicrosoftEdgeWebView2Setup.exe", Architecture.X64) &&
            !StandaloneForOs("MicrosoftEdgeWebView2RuntimeInstallerX64.exe", Architecture.Arm64) &&
            !StandaloneForOs(@"C:\Temp\MicrosoftEdgeWebView2RuntimeInstallerX64.exe", Architecture.X64) &&
            Eligible(snapshot, now, now) && Eligible(snapshot, now.AddMinutes(-5), now) &&
            !Eligible(snapshot, now.AddMinutes(-5).AddTicks(-1), now) &&
            !Eligible(snapshot, now.AddTicks(1), now) && !Eligible(snapshot, null, now) &&
            !Eligible(null, now, now) &&
            !Eligible(snapshot with { Machine = missing with { State = "UNKNOWN" } }, now, now) &&
            !Eligible(snapshot with { User = new("PRESENT", "142.0.1.2") }, now, now) &&
            !Eligible(snapshot with { Policy32 = policy with { Install = "DISABLED" } }, now, now) &&
            !Eligible(snapshot with { Policy64 = policy with { Update = "UNKNOWN" } }, now, now) &&
            RegistrationChange(snapshot, snapshot) == "REGISTRATION_ABSENT" &&
            RegistrationChange(snapshot, snapshot with { User = new("PRESENT", "142.0.1.2") }) == "REGISTRATION_VERSION_OR_SCOPE_CHANGED" &&
            RegistrationChange(null, snapshot with { User = new("PRESENT", "142.0.1.2") }) == "REGISTRATION_PRESENT_BASELINE_UNAVAILABLE" &&
            RegistrationChange(snapshot, snapshot with { Machine = missing with { State = "UNKNOWN" } }) == "REGISTRATION_UNVERIFIED" &&
            RegistrationChange(null, null) == "REGISTRATION_UNVERIFIED" &&
            RegistrationChange(snapshot with { User = new("PRESENT", "142.0.1.2") },
                snapshot with { User = new("PRESENT", "142.0.1.2") }) == "REGISTRATION_UNCHANGED" &&
            NextAction(snapshot, "PENDING") == "REVIEW_PENDING_SETUP" &&
            NextAction(snapshot, "UNKNOWN") == "CHECK_SETUP_STATE_OR_CONTACT_IT" &&
            NextAction(null, "CLEAR") == "RECHECK_LOCAL_REGISTRATION" &&
            NextAction(snapshot, "CLEAR") == "RECHECK_MISSING_RUNTIME_NO_AUTOMATIC_RETRY" &&
            NextAction(snapshot with { User = new("PRESENT", "142.0.1.2") }, "CLEAR") == "TEST_ISOLATED_INITIALIZATION" &&
            NextAction(snapshot with { Machine = missing with { State = "UNKNOWN" }, User = new("PRESENT", "142.0.1.2") }, "CLEAR")
                == "RECHECK_LOCAL_REGISTRATION" &&
            FormatFollowUp(snapshot, snapshot, "PENDING").Contains("No automatic setup retry", StringComparison.Ordinal);
    }
}
