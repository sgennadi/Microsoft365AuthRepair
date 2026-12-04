using System.Globalization;
using System.Runtime.InteropServices;
using System.Text;
using Windows.Foundation.Metadata;
using Windows.Management.Deployment;

namespace Microsoft365AuthRepair;

// A fixed Microsoft system package; no caller-selected executable, URI,
// package family or target user. The EXE's ordinary repair paths use this
// native worker. The independently selected PowerShell task remains separate.
internal sealed record NativeWamResult(string State, string Stage, uint HResult)
{
    internal string Detail => "Windows Deployment API | " + Stage +
        " | HRESULT=0x" + HResult.ToString("X8", CultureInfo.InvariantCulture);
}

internal static class NativeWamDeployment
{
    private const string ManagerType = "Windows.Management.Deployment.PackageManager";
    private const string OptionsType = "Windows.Management.Deployment.DeploymentOptions";
    private const int CapabilityTimeout = 20;
    private const int RegistrationTimeout = 180;
    // Keep this read-only observation inside the existing 180-second parent
    // deadline (RegisterPackageAsync has a separate 150-second budget).
    private const int VerificationAttempts = 7;
    private const int VerificationDelayMilliseconds = 2000;
    private const uint InvalidData = 0x8007000Du;
    private const uint NotSupported = 0x80070032u;
    private const uint TimedOut = 0x800705B4u;

    private static string WindowsRoot =>
        Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.Windows));

    internal static string SystemManifest =>
        Path.Combine(WindowsRoot, "SystemApps", NativeAppxProbe.BrokerFamily, "AppxManifest.xml");

    internal static string CloudManifest =>
        Path.Combine(WindowsRoot, "SystemApps", NativeAppxProbe.CloudFamily, "AppxManifest.xml");

    private static bool IsCloud(string mode) => mode is "cloud-check" or "cloud-register";
    private static bool IsCheck(string mode) => mode is "check" or "cloud-check";
    private static string Manifest(string mode) => IsCloud(mode) ? CloudManifest : SystemManifest;
    private static string Family(string mode) => IsCloud(mode) ? NativeAppxProbe.CloudFamily : NativeAppxProbe.BrokerFamily;
    private static NativeAppxEvidence Query(string mode) =>
        IsCloud(mode) ? NativeAppxProbe.QueryCloud() : NativeAppxProbe.QueryBroker();

    private static bool IsSystemManifest(string candidate, string mode = "register")
    {
        return Path.IsPathFullyQualified(candidate) &&
            string.Equals(Path.GetFullPath(candidate), Manifest(mode), StringComparison.OrdinalIgnoreCase);
    }

    private static void RequireManifest(string candidate, string mode)
    {
        if (!IsSystemManifest(candidate, mode)) throw new UnauthorizedAccessException("Unexpected WAM manifest path.");
        var windows = WindowsRoot;
        foreach (var directory in new[] { windows, Path.Combine(windows, "SystemApps"),
            Path.Combine(windows, "SystemApps", Family(mode)) })
        {
            var attributes = File.GetAttributes(directory);
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                (attributes & FileAttributes.Directory) == 0)
                throw new IOException("Redirected or non-directory system package path.");
        }
        var file = File.GetAttributes(Manifest(mode));
        if ((file & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
            throw new IOException("Redirected or non-file system package manifest.");
    }

    private static bool ValidMode(string mode) =>
        mode is "probe" or "check" or "register" or "deep" or "cloud-check" or "cloud-register";

    private static bool IsMutation(string mode) => mode is "register" or "deep" or "cloud-register";

    // Same user/session rule as the existing repair engine, tightened for
    // an elevated process without a verifiable interactive desktop owner.
    private static bool ContextMatches(string expectedSid) =>
        expectedSid.Length is >= 8 and <= 184 &&
        string.Equals(expectedSid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase);

    private static void RequireContext(string expectedSid)
    {
        Identity.RequireInteractiveUser();
        if (!ContextMatches(expectedSid)) throw new UnauthorizedAccessException("Unexpected repair account.");
        var shells = Native.FindExplorerSessions();
        if (shells.TryGetValue(Identity.SessionId(), out var owners) && owners.Count > 0)
        {
            if (owners.Count != 1 || !owners.Contains(expectedSid))
                throw new UnauthorizedAccessException("Process account differs from the desktop owner.");
        }
        else if (Identity.IsElevated())
            throw new UnauthorizedAccessException("Elevated process has no verified desktop owner.");
    }

    // No elevated or cross-user Live ID registration, cleanup, scheduling
    // or policy bypass. Repeat checks inside the child immediately before use.
    private static void RequireCloudContext()
    {
        if (Identity.IsElevated() || UserProfileHealth.CurrentContext() != "CURRENT_USER")
            throw new UnauthorizedAccessException("Use the affected non-elevated Windows account.");
        if (RepairPreflightProbe.DetectOfficeApps(Identity.SessionId()).Item1)
            throw new InvalidOperationException("Close Office, Outlook, Teams and OneDrive first.");
        var policy = EnterprisePolicyProbe.Capture(true);
        if (policy.NeedsRepairReview || !policy.FullyReadForScope(true))
            throw new UnauthorizedAccessException("Enterprise settings require review.");
    }

    internal static DeploymentOptions Options(bool deep, bool targetShutdownSupported) =>
        deep || !targetShutdownSupported
            ? DeploymentOptions.ForceApplicationShutdown
            : DeploymentOptions.ForceTargetApplicationShutdown;
    // No DevelopmentMode flag: register the installed system manifest,
    // rather than staging a development package or installing from a URL.

    private static bool TargetShutdownAvailable() => ApiInformation.IsEnumNamedValuePresent(
        OptionsType, "ForceTargetApplicationShutdown");

    private static void RequireCapability()
    {
        if (!ApiInformation.IsMethodPresent(ManagerType, "RegisterPackageAsync", 3) ||
            !ApiInformation.IsEnumNamedValuePresent(OptionsType, "ForceApplicationShutdown"))
            throw new NotSupportedException("Required native Windows Deployment API unavailable.");
        _ = new PackageManager();
    }

    private static NativeWamResult Unverified(string stage, uint code) =>
        new("NOT_VERIFIED", stage, code == 0 ? InvalidData : code);

    // A deployment completion is not necessarily immediate query visibility.
    // The Outlook lab proved this for Reset-AppxPackage; it is not evidence
    // that WAM has the same timing. Allow bounded observation here as well.
    // Only confirmed transient-looking states are sampled again. An unknown
    // query or provider failure stops immediately with its original HRESULT.
    // This helper has no mutation callback and cannot register a second time.
    private static NativeWamResult ObserveRegistration(Func<NativeAppxEvidence> query, Action wait)
    {
        for (int attempt = 0; attempt < VerificationAttempts; attempt++)
        {
            var post = query();
            if (post is { State: "PRESENT", Status: "OK", HResult: 0 })
                return new("VERIFIED", "VERIFY", 0);
            if (post.HResult != 0 || post.State != "NOT_REGISTERED" &&
                post is not { State: "PRESENT", Status: "ATTENTION" })
                return Unverified("VERIFY", post.HResult);
            if (attempt + 1 < VerificationAttempts) wait();
        }
        return Unverified("VERIFY", TimedOut);
    }

    private static NativeWamResult RunNative(string mode, string sid)
    {
        string stage = "CONTEXT";
        try
        {
            // Probe is intentionally safe even on a non-interactive CI
            // runner: only verify the caller SID and API availability.
            if (!ContextMatches(sid)) return Unverified(stage, 0x80070005u);
            if (mode != "probe")
            {
                RequireContext(sid);
                if (IsCloud(mode)) RequireCloudContext();
                stage = "MANIFEST";
                RequireManifest(Manifest(mode), mode);
            }
            stage = "CAPABILITY";
            RequireCapability();
            if (mode == "probe") return new("READY", stage, 0);

            if (IsCheck(mode))
            {
                stage = "QUERY";
                var evidence = Query(mode);
                if (evidence.State == "UNKNOWN") return Unverified(stage, evidence.HResult);
                // A missing or unhealthy registration is a legitimate
                // repair target. This check cannot guarantee a later
                // registration will be allowed by Windows deployment policy.
                return new("READY", stage, 0);
            }

            // Do not run WinRT asynchronous continuations on the STA GUI
            // thread. The parent also has a hard child-process timeout.
            stage = "REGISTER";
            var result = Task.Run(async () =>
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(150));
                var manager = new PackageManager();
                var options = Options(mode is "deep" or "cloud-register", TargetShutdownAvailable());
                var operation = manager.RegisterPackageAsync(new Uri(Manifest(mode), UriKind.Absolute),
                    null, options);
                return await operation.AsTask(timeout.Token).ConfigureAwait(false);
            }).GetAwaiter().GetResult();
            uint extended = unchecked((uint)(result.ExtendedErrorCode?.HResult ?? 0));
            if (extended != 0 || !result.IsRegistered)
                return Unverified(stage, extended);

            stage = "VERIFY";
            var observed = ObserveRegistration(() => Query(mode),
                () => Thread.Sleep(VerificationDelayMilliseconds));
            if (observed.State == "VERIFIED") RequireContext(sid);
            return observed;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return Unverified(stage, ex is OperationCanceledException or TimeoutException ? TimedOut :
                ex is NotSupportedException ? NotSupported : unchecked((uint)ex.HResult));
        }
    }

    private static string Encode(NativeWamResult result) =>
        "WAM|" + result.State + "|" + result.Stage + "|" +
        result.HResult.ToString("X8", CultureInfo.InvariantCulture);

    internal static NativeWamResult? Parse(string mode, string output)
    {
        if (!ValidMode(mode) || output.Length > 128) return null;
        var p = output.Trim().Split('|');
        if (p.Length != 4 || p[0] != "WAM" || p[3].Length != 8 ||
            !uint.TryParse(p[3], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint hr))
            return null;
        bool valid = p[1] switch
        {
            "READY" => hr == 0 && (mode == "probe" && p[2] == "CAPABILITY" ||
                IsCheck(mode) && p[2] == "QUERY"),
            "VERIFIED" => hr == 0 && IsMutation(mode) && p[2] == "VERIFY",
            "NOT_VERIFIED" => hr != 0 &&
                (p[2] is "CONTEXT" or "CAPABILITY" ||
                 mode != "probe" && p[2] == "MANIFEST" ||
                 IsCheck(mode) && p[2] == "QUERY" ||
                 IsMutation(mode) && p[2] is "REGISTER" or "VERIFY"),
            _ => false
        };
        return valid ? new(p[1], p[2], hr) : null;
    }

    internal static int RunWorker(string mode, string sid)
    {
        if (!ValidMode(mode) || !ContextMatches(sid)) return 2;
        try
        {
            var result = RunNative(mode, sid);
            using var writer = new StreamWriter(Console.OpenStandardOutput(),
                new UTF8Encoding(false), 1024, leaveOpen: true);
            writer.WriteLine(Encode(result));
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    private static void Execute(string mode, string manifest)
    {
        RequireManifest(manifest, mode);
        string sid = Identity.CurrentSid();
        RequireContext(sid);
        if (IsCloud(mode)) RequireCloudContext();
        NativeWamResult result;
        try
        {
            var response = ExternalCommand.Run(Environment.ProcessPath ?? throw new IOException("Missing EXE path."),
                ["--native-wam-deployment", mode, sid],
                IsMutation(mode) ? RegistrationTimeout : CapabilityTimeout);
            result = response.ExitCode == 0 && Parse(mode, response.StdOut) is { } typed
                ? typed : Unverified("RESPONSE", InvalidData);
        }
        catch (TimeoutException)
        {
            result = Unverified("TIMEOUT", TimedOut);
        }
        string required = IsMutation(mode) ? "VERIFIED" : "READY";
        if (result.State != required)
            throw new COMException(result.Detail +
                (IsMutation(mode) ? ". Registration not verified; check AppX state and logs before another repair. Windows may still be processing the request." :
                ". Native capability or prerequisites not verified; no identity cleanup is authorized."),
                unchecked((int)result.HResult));
    }

    internal static void RegisterCloud()
    {
        Execute("cloud-check", CloudManifest);
        Execute("cloud-register", CloudManifest);
    }

    internal static void CheckBeforeDeepRepair(string manifest) => Execute("check", manifest);
    internal static void Register(string manifest, bool deep) => Execute(deep ? "deep" : "register", manifest);

    private static bool ObservationSelfTest()
    {
        var healthy = new NativeAppxEvidence("PRESENT", "1.2.3.4", "OK", 0);
        var missing = new NativeAppxEvidence("NOT_REGISTERED", "UNKNOWN", "UNKNOWN", 0);
        var attention = healthy with { Status = "ATTENTION" };
        var denied = new NativeAppxEvidence("UNKNOWN", "UNKNOWN", "UNKNOWN", 0x80070005u);
        bool Test(NativeAppxEvidence[] samples, string state, uint hr, int expectedQueries, int expectedWaits)
        {
            int queries = 0, waits = 0;
            var observed = ObserveRegistration(() => samples[Math.Min(queries++, samples.Length - 1)],
                () => waits++);
            return observed.State == state && observed.Stage == "VERIFY" &&
                observed.HResult == hr && queries == expectedQueries && waits == expectedWaits;
        }
        return Test([healthy], "VERIFIED", 0, 1, 0) &&
            Test([missing, attention, healthy], "VERIFIED", 0, 3, 2) &&
            Test([missing], "NOT_VERIFIED", TimedOut, VerificationAttempts, VerificationAttempts - 1) &&
            Test([attention], "NOT_VERIFIED", TimedOut, VerificationAttempts, VerificationAttempts - 1) &&
            Test([denied, healthy], "NOT_VERIFIED", denied.HResult, 1, 0) &&
            Test([missing, denied, healthy], "NOT_VERIFIED", denied.HResult, 2, 1);
    }

    internal static bool SelfTest()
    {
        var ready = new NativeWamResult("READY", "QUERY", 0);
        var verified = new NativeWamResult("VERIFIED", "VERIFY", 0);
        var denied = Unverified("REGISTER", 0x80070005u);
        return ObservationSelfTest() && Options(true, true) == DeploymentOptions.ForceApplicationShutdown &&
            Options(true, false) == DeploymentOptions.ForceApplicationShutdown &&
            Options(false, true) == DeploymentOptions.ForceTargetApplicationShutdown &&
            Options(false, false) == DeploymentOptions.ForceApplicationShutdown &&
            (Options(true, true) & DeploymentOptions.DevelopmentMode) == 0 &&
            IsSystemManifest(SystemManifest) &&
            IsSystemManifest(CloudManifest, "cloud-register") &&
            !IsSystemManifest(CloudManifest) &&
            !IsSystemManifest(SystemManifest, "cloud-register") &&
            !IsMutation("cloud-check") && IsMutation("cloud-register") &&
            RunWorker("cloud-register", "INVALID") == 2 &&
            Parse("cloud-check", Encode(ready)) == ready &&
            Parse("cloud-register", Encode(verified)) == verified &&
            Parse("cloud-check", Encode(verified)) is null &&
            Parse("cloud-register", Encode(ready)) is null &&
            !IsSystemManifest(Path.Combine(WindowsRoot, "SystemApps", "other", "AppxManifest.xml")) &&
            !IsSystemManifest("AppxManifest.xml") &&
            !IsMutation("check") && !IsMutation("probe") &&
            RunWorker("INVALID", "INVALID") == 2 && RunWorker("register", "INVALID") == 2 &&
            RunWorker("deep", "INVALID") == 2 &&
            Parse("check", Encode(ready)) == ready &&
            Parse("probe", "WAM|READY|CAPABILITY|00000000")?.State == "READY" &&
            Parse("register", Encode(verified)) == verified &&
            Parse("deep", Encode(denied)) == denied &&
            Parse("check", Encode(verified)) is null &&
            Parse("register", Encode(ready)) is null &&
            Parse("probe", Encode(denied)) is null &&
            Parse("register", "WAM|VERIFIED|VERIFY|80070005") is null &&
            Parse("check", "WAM|NOT_VERIFIED|QUERY|00000000") is null &&
            Parse("deep", "WAM|NOT_VERIFIED|private@example.test|80070005") is null &&
            Parse("register", Encode(verified) + "\nPRIVATE") is null;
    }
}
