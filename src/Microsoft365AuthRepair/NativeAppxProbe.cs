using System.Globalization;
using System.Text;
using Windows.Management.Deployment;

namespace Microsoft365AuthRepair;

// Current process user, read-only, fixed package families. Never enumerate
// another SID, pass arbitrary names or output installation paths/identifiers.
internal sealed record NativeAppxEvidence(string State, string Version, string Status, uint HResult)
{
    internal string Detail => "Windows Deployment API; HRESULT=0x" +
        HResult.ToString("X8", CultureInfo.InvariantCulture);
}

internal static class NativeAppxProbe
{
    internal const string BrokerFamily = "Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy";
    internal const string CloudFamily = "Microsoft.Windows.CloudExperienceHost_cw5n1h2txyewy";
    internal const string OutlookFamily = "Microsoft.OutlookForWindows_8wekyb3d8bbwe";
    internal const string TeamsFamily = "MSTeams_8wekyb3d8bbwe";
    private const int MaxPackages = 32;

    private static string? Family(string kind) => kind switch
    {
        "broker" => BrokerFamily,
        "cloud" => CloudFamily,
        "outlook" => OutlookFamily,
        "teams" => TeamsFamily,
        _ => null
    };

    private static NativeAppxEvidence Unknown(uint hr) => new("UNKNOWN", "UNKNOWN", "UNKNOWN", hr);
    private static bool ValidVersion(string text, out Version? version) =>
        Version.TryParse(text, out version) &&
        version.Major is >= 0 and <= ushort.MaxValue &&
        version.Minor is >= 0 and <= ushort.MaxValue &&
        version.Build is >= 0 and <= ushort.MaxValue &&
        version.Revision is >= 0 and <= ushort.MaxValue &&
        version != new Version(0, 0, 0, 0) &&
        version.ToString() == text;

    internal static NativeAppxEvidence QueryBroker() => Query(BrokerFamily);
    internal static NativeAppxEvidence QueryCloud() => Query(CloudFamily);

    private static NativeAppxEvidence Query(string family)
    {
        try
        {
            var manager = new PackageManager();
            Version? newest = null;
            bool healthy = true;
            int count = 0;
            foreach (var package in manager.FindPackagesForUserWithPackageTypes(
                string.Empty, family, PackageTypes.Main))
            {
                if (++count > MaxPackages || !string.Equals(package.Id.FamilyName,
                    family, StringComparison.OrdinalIgnoreCase))
                    return Unknown(0x8007000Du);
                var v = package.Id.Version;
                var version = new Version(v.Major, v.Minor, v.Build, v.Revision);
                if (version == new Version(0, 0, 0, 0)) return Unknown(0x8007000Du);
                if (newest is null || version > newest) newest = version;
                // All returned main packages must be healthy before a
                // positive aggregate. No arbitrary best-status selection.
                healthy &= package.Status.VerifyIsOK();
            }
            return newest is null
                ? new("NOT_REGISTERED", "UNKNOWN", "UNKNOWN", 0)
                : new("PRESENT", newest.ToString(), healthy ? "OK" : "ATTENTION", 0);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Unknown(unchecked((uint)ex.HResult)); }
    }

    private static string Encode(NativeAppxEvidence result) =>
        "PACKAGE|" + result.State + "|" + result.Version + "|" + result.Status +
        "|" + result.HResult.ToString("X8", CultureInfo.InvariantCulture);

    internal static NativeAppxEvidence? Parse(string output)
    {
        if (output.Length > 128) return null;
        var p = output.Trim().Split('|');
        if (p.Length != 5 || p[0] != "PACKAGE" || p[4].Length != 8 ||
            !uint.TryParse(p[4], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var hr))
            return null;
        bool valid = p[1] switch
        {
            "PRESENT" => hr == 0 && ValidVersion(p[2], out _) && p[3] is "OK" or "ATTENTION",
            "NOT_REGISTERED" => hr == 0 && p[2] == "UNKNOWN" && p[3] == "UNKNOWN",
            "UNKNOWN" => hr != 0 && p[2] == "UNKNOWN" && p[3] == "UNKNOWN",
            _ => false
        };
        return valid ? new(p[1], p[2], p[3], hr) : null;
    }

    internal static int RunWorker(string kind)
    {
        if (Family(kind) is not { } family) return 2;
        try
        {
            using var writer = new StreamWriter(Console.OpenStandardOutput(),
                new UTF8Encoding(false), 1024, leaveOpen: true);
            writer.WriteLine(Encode(Query(family)));
            writer.Flush();
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    internal static NativeAppxEvidence Capture(string kind, int timeoutSeconds)
    {
        if (Family(kind) is null || timeoutSeconds is < 1 or > 40)
            throw new ArgumentException("Invalid fixed AppX query.");
        try
        {
            var result = ExternalCommand.Run(Environment.ProcessPath ?? throw new IOException("Missing EXE path."),
                ["--read-only-appx", kind], timeoutSeconds);
            return result.ExitCode == 0 && Parse(result.StdOut) is { } evidence
                ? evidence : Unknown(0x8007000Du);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return Unknown(ex is TimeoutException ? 0x800705B4u : unchecked((uint)ex.HResult)); }
    }

    internal static bool SelfTest()
    {
        var healthy = new NativeAppxEvidence("PRESENT", "1.2026.101.100", "OK", 0);
        var attention = healthy with { Status = "ATTENTION" };
        var missing = new NativeAppxEvidence("NOT_REGISTERED", "UNKNOWN", "UNKNOWN", 0);
        var denied = Unknown(0x80070005u);
        const string raw = "BrokerPlugin: PRESENT (1.0.0.0)\nAzureAdJoined: YES\nDomainJoined: YES\n" +
            "DeviceAuthStatus: SUCCESS\nAzureAdPrt: YES\nWamDefaultSet: YES\n";
        var verified = WamHealthAnalysis.Evaluate(raw + "BrokerPluginPackageStatus: OK", true);
        var notReady = WamHealthAnalysis.Evaluate(raw + "BrokerPluginPackageStatus: ATTENTION", true);
        var notVerified = WamHealthAnalysis.Evaluate(raw + "BrokerPluginPackageStatus: UNKNOWN", true);
        return Family("broker") == BrokerFamily && Family("outlook") == OutlookFamily &&
            Family("cloud") == CloudFamily && Family(CloudFamily) is null &&
            Family("teams") == TeamsFamily && Family(TeamsFamily) is null &&
            Family("Microsoft.AAD.BrokerPlugin") is null && RunWorker("INVALID") == 2 &&
            Parse(Encode(healthy) + "\r\n") == healthy &&
            Parse(Encode(attention)) == attention &&
            Parse(Encode(missing)) == missing &&
            Parse(Encode(denied)) == denied &&
            Parse("PACKAGE|PRESENT|0.0.0.0|OK|00000000") is null &&
            Parse("PACKAGE|PRESENT|1.2.3.65536|OK|00000000") is null &&
            Parse("PACKAGE|PRESENT|1.2|OK|00000000") is null &&
            Parse("PACKAGE|PRESENT|private@example.test|OK|00000000") is null &&
            Parse("PACKAGE|PRESENT|1.2.3.4|OK|80070005") is null &&
            Parse("PACKAGE|UNKNOWN|UNKNOWN|UNKNOWN|00000000") is null &&
            Parse("PACKAGE|NOT_REGISTERED|UNKNOWN|OK|00000000") is null &&
            Parse(Encode(healthy) + "\nPRIVATE") is null &&
            verified.Level == WamHealthLevel.Healthy &&
            notReady.Level != WamHealthLevel.Healthy &&
            notVerified.Level != WamHealthLevel.Healthy &&
            notReady.Signals.First(x => x.Key == "BrokerPlugin").State == WamSignalState.Unknown;
    }
}
