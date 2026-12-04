using System.Collections;
using System.Diagnostics;
using Microsoft.Web.WebView2.Core;
using Microsoft.Win32;
using System.Windows.Forms;

namespace Microsoft365AuthRepair;

// Explicitly approved initialization, not a read-only registry check.
// No arbitrary URL, profile, Runtime folder or switches accepted from caller.
internal static class WebView2InitializationProbe
{
    internal enum Result
    {
        Initialized = 0, RuntimeNotFound = 10, ContextOrOverrideBlocked = 11,
        LoaderUnavailable = 12, EnvironmentFailed = 13, ControllerFailed = 14,
        InitializedCleanupPending = 15, TimedOut = 16, Unverified = 17,
        ProfileMismatch = 18, ElevatedContext = 19, NonInteractiveContext = 20,
        UserContextUnverified = 21, EnvironmentOverride = 22, RegistryOverride = 23,
        OverrideCheckUnavailable = 24, ScratchFolderUnavailable = 25
    }

    private const string ScratchPrefix = "M365AuthRepair-WebView2-";
    private const string LoaderPolicy = @"SOFTWARE\Policies\Microsoft\Edge\WebView2";
    private static readonly string[] OverrideKeys =
    [
        "BrowserExecutableFolder", "UserDataFolder", "AdditionalBrowserArguments",
        "ReleaseChannelPreference", "ChannelSearchKind", "ReleaseChannels"
    ];

    internal static bool IsOverrideName(string name) =>
        name.StartsWith("WEBVIEW2_", StringComparison.OrdinalIgnoreCase) ||
        name.StartsWith("COREWEBVIEW2_", StringComparison.OrdinalIgnoreCase);

    // Conservative: any matching loader override key (even one for a different
    // application) blocks this sample. No values are disclosed or modified.
    internal static bool OverridesAbsent() => OverrideBlock() is null;

    private static Result? OverrideBlock()
    {
        try
        {
            if (Environment.GetEnvironmentVariables().Keys.Cast<string>().Any(IsOverrideName))
                return Result.EnvironmentOverride;
            foreach (var hive in new[] { RegistryHive.LocalMachine, RegistryHive.CurrentUser })
            foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                foreach (string name in OverrideKeys)
                {
                    using var key = root.OpenSubKey(LoaderPolicy + "\\" + name, false);
                    if (key is not null) return Result.RegistryOverride;
                }
                using var legacy = root.OpenSubKey(@"SOFTWARE\Policies\Microsoft\EmbeddedBrowserWebView\LoaderOverride", false);
                if (legacy is not null) return Result.RegistryOverride;
            }
            return null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Result.OverrideCheckUnavailable; }
    }

    internal static Result? ContextBlock(bool system, int session, bool elevated, string profileContext) =>
        system || session == 0 ? Result.NonInteractiveContext :
        elevated ? Result.ElevatedContext :
        profileContext != "CURRENT_USER" ? Result.UserContextUnverified : null;

    private static Result? ContextBlock()
    {
        try
        {
            using var identity = Identity.Current();
            int session = Identity.SessionId();
            bool elevated = Identity.IsElevated();
            // Preserve the original current-user/non-elevated requirement.
            return ContextBlock(identity.IsSystem, session, elevated,
                identity.IsSystem || session == 0 || elevated ? "UNVERIFIED" : UserProfileHealth.CurrentContext());
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Result.UserContextUnverified; }
    }

    private static Result? InitializationBlock() => ContextBlock() ?? OverrideBlock();

    private static CoreWebView2EnvironmentOptions Options() => new()
    {
        ReleaseChannels = CoreWebView2ReleaseChannels.Stable,
        AllowSingleSignOnUsingOSPrimaryAccount = false,
        ExclusiveUserDataFolderAccess = true
    };

    private static bool SamePath(string a, string b)
    {
        try
        {
            return Path.IsPathFullyQualified(a) && Path.IsPathFullyQualified(b) &&
                string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(a)),
                    Path.TrimEndingDirectorySeparator(Path.GetFullPath(b)), StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    internal static bool SafeDirectory(string path)
    {
        try
        {
            if (!Path.IsPathFullyQualified(path)) return false;
            string full = Path.GetFullPath(path);
            string? root = Path.GetPathRoot(full);
            if (root is null || root.Length != 3 || root[1] != ':' ||
                full[root.Length..].Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
                return false;
            string current = root;
            foreach (string part in full[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                current = Path.Combine(current, part);
                var attributes = File.GetAttributes(current);
                if ((attributes & FileAttributes.Directory) == 0 ||
                    (attributes & FileAttributes.ReparsePoint) != 0) return false;
            }
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static bool ScratchPath(string path, string temp) =>
        string.Equals(Path.GetFileName(path)[..Math.Min(ScratchPrefix.Length, Path.GetFileName(path).Length)],
            ScratchPrefix, StringComparison.Ordinal) &&
        SamePath(Path.GetDirectoryName(path) ?? "", temp) && SafeDirectory(path);

    // Never use recursive Delete, follow links, clean another run, change
    // attributes or remove an uncertain/locked profile. Bounded enumeration
    // occurs only after the SDK signals browser-process resources released.
    private static bool TryClean(string scratch, string temp)
    {
        try
        {
            if (!ScratchPath(scratch, temp)) return false;
            var entries = new List<(string Path, bool Directory)>();
            bool Collect(string folder, int depth)
            {
                if (depth > 20 || !SafeDirectory(folder)) return false;
                foreach (string item in Directory.EnumerateFileSystemEntries(folder))
                {
                    if (entries.Count >= 4096) return false;
                    var attributes = File.GetAttributes(item);
                    if ((attributes & FileAttributes.ReparsePoint) != 0) return false;
                    bool isDirectory = (attributes & FileAttributes.Directory) != 0;
                    entries.Add((item, isDirectory));
                    if (isDirectory && !Collect(item, depth + 1)) return false;
                }
                return true;
            }
            if (!Collect(scratch, 0)) return false;
            for (int i = entries.Count - 1; i >= 0; i--)
            {
                var item = entries[i];
                if (!SafeDirectory(Path.GetDirectoryName(item.Path) ?? "") ||
                    (File.GetAttributes(item.Path) & FileAttributes.ReparsePoint) != 0)
                    return false;
                if (item.Directory) Directory.Delete(item.Path, false);
                else File.Delete(item.Path);
            }
            if (!ScratchPath(scratch, temp)) return false;
            Directory.Delete(scratch, false);
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static Result Classify(Exception ex, Result fallback) => ex switch
    {
        WebView2RuntimeNotFoundException => Result.RuntimeNotFound,
        DllNotFoundException or BadImageFormatException or EntryPointNotFoundException or
            FileNotFoundException => Result.LoaderUnavailable,
        _ => fallback
    };

    // Packaging smoke test: invoke the loader, without starting a WebView or
    // using any profile. A documented Runtime-not-found result proves the
    // loader was callable, not that the Runtime can initialize.
    internal static int LoaderSmokeTest()
    {
        if (!OverridesAbsent()) return (int)Result.ContextOrOverrideBlocked;
        try
        {
            string version = CoreWebView2Environment.GetAvailableBrowserVersionString(null, Options());
            return string.IsNullOrWhiteSpace(version) ? (int)Result.Unverified : 0;
        }
        catch (WebView2RuntimeNotFoundException) { return 0; }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return (int)Classify(ex, Result.Unverified); }
    }

    private static async Task<Result> InitializeAsync(nint hwnd)
    {
        if (InitializationBlock() is { } blocked) return blocked;
        string temp;
        string scratch;
        try
        {
            temp = Path.GetTempPath();
            if (!SafeDirectory(temp)) return Result.ScratchFolderUnavailable;
            scratch = Directory.CreateTempSubdirectory(ScratchPrefix).FullName;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Result.ScratchFolderUnavailable; }
        if (!ScratchPath(scratch, temp)) return Result.ScratchFolderUnavailable;
        if (InitializationBlock() is { } beforeEnvironment) return beforeEnvironment;

        CoreWebView2Environment env;
        try { env = await CoreWebView2Environment.CreateAsync(null, scratch, Options()); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Classify(ex, Result.EnvironmentFailed); }
        // Do not create a controller if the effective path or current
        // configuration changed. Never clean a substituted profile.
        if (!SamePath(env.UserDataFolder, scratch) || !ScratchPath(scratch, temp))
            return Result.ProfileMismatch;
        if (InitializationBlock() is { } beforeController) return beforeController;

        var exited = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        env.BrowserProcessExited += (_, _) => exited.TrySetResult(true);
        CoreWebView2Controller? controller = null;
        bool closed = false;
        try
        {
            controller = await env.CreateCoreWebView2ControllerAsync(hwnd);
            if (controller.CoreWebView2 is null) return Result.ControllerFailed;
            controller.IsVisible = false;
            controller.CoreWebView2.NavigationStarting += (_, e) => e.Cancel = true;
            // No navigation, script, credentials, debugging switches or
            // interaction with Teams/Outlook's existing user-data folders.
            controller.Close();
            closed = true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Classify(ex, Result.ControllerFailed); }
        finally
        {
            if (!closed && controller is not null)
                try { controller.Close(); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
        }

        if (await Task.WhenAny(exited.Task, Task.Delay(TimeSpan.FromSeconds(5))) != exited.Task ||
            !SamePath(env.UserDataFolder, scratch) || !TryClean(scratch, temp))
            return Result.InitializedCleanupPending;
        return Result.Initialized;
    }

    internal static int RunWorker()
    {
        try
        {
            if (InitializationBlock() is { } blocked) return (int)blocked;
            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
            using var host = new Form { ShowInTaskbar = false };
            nint hwnd = host.Handle;
            using var context = new ApplicationContext();
            Result result = Result.Unverified;
            EventHandler? idle = null;
            idle = async (_, _) =>
            {
                Application.Idle -= idle;
                try { result = await InitializeAsync(hwnd); }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                { result = Classify(ex, Result.Unverified); }
                finally { context.ExitThread(); }
            };
            Application.Idle += idle;
            try { Application.Run(context); }
            finally { Application.Idle -= idle; }
            return (int)result;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return (int)Classify(ex, Result.Unverified); }
    }

    internal static Result Decode(int code) =>
        Enum.IsDefined(typeof(Result), code) ? (Result)code : Result.Unverified;

    internal static async Task<Result> CaptureAsync(DesktopUser target)
    {
        try
        {
            if (!target.SameAsProcess) return Result.UserContextUnverified;
            if (InitializationBlock() is { } blocked) return blocked;
            WebView2RuntimeProbe.RequireContext(target);
            if (Environment.ProcessPath is not { } exe) return Result.Unverified;
            var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
            info.ArgumentList.Add("--webview2-init-probe");
            using var process = Process.Start(info);
            if (process is null) return Result.Unverified;
            using var budget = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            try { await process.WaitForExitAsync(budget.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                // Only our worker. Never kill shared Edge/WebView2 processes;
                // the scratch profile remains if cleanup is uncertain.
                try { if (!process.HasExited) process.Kill(); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
                return Result.TimedOut;
            }
            if (!target.SameAsProcess) return Result.UserContextUnverified;
            if (InitializationBlock() is { } afterWorker) return afterWorker;
            WebView2RuntimeProbe.RequireContext(target);
            return Decode(process.ExitCode);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Result.Unverified; }
    }

    internal static string Format(Result result) =>
        "WebView2 isolated initialization: " + result +
        Environment.NewLine + (result switch
        {
            Result.Initialized => "Controller created and closed; temporary profile removed.",
            Result.InitializedCleanupPending => "Controller created and closed; temporary profile cleanup not verified.",
            Result.ContextOrOverrideBlocked => "User context, local temporary folder or loader overrides prevented the test. No policy changed.",
            Result.ElevatedContext => "Elevated token: run as the affected user without administrator elevation.",
            Result.NonInteractiveContext => "SYSTEM or session 0 is not an affected interactive user context.",
            Result.UserContextUnverified => "Current affected Windows user could not be verified.",
            Result.EnvironmentOverride => "A WebView2 loader environment override is present. No environment value changed.",
            Result.RegistryOverride => "A WebView2 loader policy override is present. Review with IT; no policy changed.",
            Result.OverrideCheckUnavailable => "Loader override check unavailable; no override is assumed absent.",
            Result.ScratchFolderUnavailable => "A safe isolated local temporary profile could not be allocated.",
            Result.RuntimeNotFound => "The SDK did not locate the requested Runtime.",
            Result.LoaderUnavailable => "SDK/native loader dependency unavailable; not proof of missing Runtime.",
            Result.EnvironmentFailed => "Environment creation failed; cause not established.",
            Result.ControllerFailed => "Controller creation or closure failed; cause not established.",
            Result.ProfileMismatch => "Effective data folder did not match the isolated profile. Controller not created.",
            Result.TimedOut => "Worker deadline exceeded; Runtime shutdown not verified.",
            _ => "No verified initialization result."
        }) + Environment.NewLine +
        "No external page or sign-in requested. Runtime background network activity is possible." + Environment.NewLine +
        "An unsuccessful or interrupted test may leave a temporary directory named " + ScratchPrefix +
        "* for manual review after Runtime shutdown. No existing application profile is intentionally changed. Actual Outlook/Teams launch and authentication remain NOT TESTED.";

    internal static bool SelfTest() =>
        IsOverrideName("WEBVIEW2_USER_DATA_FOLDER") &&
        IsOverrideName("webview2_additional_browser_arguments") &&
        IsOverrideName("COREWEBVIEW2_MAX_INSTANCES") &&
        !IsOverrideName("WEBVIEW2") && !IsOverrideName("PATH") &&
        SamePath(@"C:\Temp\Probe", @"c:\temp\probe\") &&
        !SamePath(@"C:\Temp\Probe", @"C:\Temp\Other") &&
        !SamePath("relative", "relative") &&
        ContextBlock(false, 1, false, "CURRENT_USER") is null &&
        ContextBlock(false, 2, true, "CURRENT_USER") == Result.ElevatedContext &&
        ContextBlock(false, 0, false, "CURRENT_USER") == Result.NonInteractiveContext &&
        ContextBlock(true, 2, true, "CURRENT_USER") == Result.NonInteractiveContext &&
        ContextBlock(false, 2, false, "WRONG_USER") == Result.UserContextUnverified &&
        ContextBlock(false, 2, false, "UNVERIFIED") == Result.UserContextUnverified &&
        Decode(19) == Result.ElevatedContext && Decode(22) == Result.EnvironmentOverride &&
        Decode(23) == Result.RegistryOverride && Decode(24) == Result.OverrideCheckUnavailable &&
        Decode(25) == Result.ScratchFolderUnavailable &&
        Decode(0) == Result.Initialized && Decode(15) == Result.InitializedCleanupPending &&
        Decode(-1) == Result.Unverified && Decode(999) == Result.Unverified &&
        Classify(new DllNotFoundException(), Result.EnvironmentFailed) == Result.LoaderUnavailable &&
        Classify(new InvalidOperationException(), Result.ControllerFailed) == Result.ControllerFailed &&
        Format(Result.Initialized).Contains("NOT TESTED", StringComparison.Ordinal) &&
        Format(Result.TimedOut).Contains("shutdown not verified", StringComparison.Ordinal);
}
