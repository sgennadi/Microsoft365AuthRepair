using System.Text;

namespace Microsoft365AuthRepair;

internal enum WindowsJoinKind
{
    Unknown, Workgroup, ActiveDirectory, EntraJoined, HybridJoined,
    EntraRegistered, ActiveDirectoryAndEntraRegistered, OnPremisesDrs
}

// Machine join and per-user workplace registration are separate. A
// default consumer WAM account does not establish the absence of work
// accounts. Missing or contradictory values never prove a local PC.
internal sealed record WindowsJoinEvidence(WindowsJoinKind Kind, string AzureAdJoined,
    string DomainJoined, string EnterpriseJoined, string WorkplaceJoined, string WamAuthority)
{
    internal bool NoEntraDeviceJoin => Kind is WindowsJoinKind.Workgroup or WindowsJoinKind.ActiveDirectory
        or WindowsJoinKind.EntraRegistered or WindowsJoinKind.ActiveDirectoryAndEntraRegistered
        or WindowsJoinKind.OnPremisesDrs;

    internal string DisplayName => Kind switch
    {
        WindowsJoinKind.Workgroup => "Local / Workgroup",
        WindowsJoinKind.ActiveDirectory => "Active Directory (no Entra registration observed)",
        WindowsJoinKind.EntraJoined => "Microsoft Entra joined",
        WindowsJoinKind.HybridJoined => "Microsoft Entra hybrid joined",
        WindowsJoinKind.EntraRegistered => "Microsoft Entra registered (current user)",
        WindowsJoinKind.ActiveDirectoryAndEntraRegistered => "Active Directory + Entra registered (current user)",
        WindowsJoinKind.OnPremisesDrs => "On-premises DRS joined",
        _ => "UNKNOWN"
    };

    // Line-by-line exact keys. Duplicate fields with different values
    // are ambiguous. No regex whitespace can cross into another field.
    internal static string ReadField(string report, string key)
    {
        string? result = null;
        foreach (var line in report.Split('\n'))
        {
            int colon = line.IndexOf(':');
            if (colon < 0 || !line[..colon].Trim().Equals(key, StringComparison.OrdinalIgnoreCase)) continue;
            var value = line[(colon + 1)..].Trim();
            if (value.Length == 0 || value.Length > 128) return "UNKNOWN";
            value = value.ToUpperInvariant();
            if (result is not null && result != value) return "UNKNOWN";
            result = value;
        }
        return result ?? "UNKNOWN";
    }

    private static string Flag(string value) => value is "YES" or "NO" ? value : "UNKNOWN";
    private static string Authority(string value) => value is "ORGANIZATIONS" or "CONSUMERS" ? value : "UNKNOWN";

    internal static WindowsJoinEvidence FromReport(string report, bool currentDesktopUser)
    {
        string azure = Flag(ReadField(report, "AzureAdJoined"));
        string domain = Flag(ReadField(report, "DomainJoined"));
        string enterprise = Flag(ReadField(report, "EnterpriseJoined"));
        string workplace = currentDesktopUser ? Flag(ReadField(report, "WorkplaceJoined")) : "UNKNOWN";
        string authority = currentDesktopUser ? Authority(ReadField(report, "WamDefaultAuthority")) : "UNKNOWN";
        var kind = (azure, enterprise, domain, workplace) switch
        {
            ("YES", "NO", "NO", _) => WindowsJoinKind.EntraJoined,
            ("YES", "NO", "YES", _) => WindowsJoinKind.HybridJoined,
            ("NO", "YES", "YES", _) => WindowsJoinKind.OnPremisesDrs,
            ("NO", "NO", "NO", "YES") => WindowsJoinKind.EntraRegistered,
            ("NO", "NO", "YES", "YES") => WindowsJoinKind.ActiveDirectoryAndEntraRegistered,
            ("NO", "NO", "NO", "NO") => WindowsJoinKind.Workgroup,
            ("NO", "NO", "YES", "NO") => WindowsJoinKind.ActiveDirectory,
            _ => WindowsJoinKind.Unknown
        };
        return new(kind, azure, domain, enterprise, workplace, authority);
    }

    // Never copy full dsreg output, names, tenant/authority URLs, certificate
    // details or server error text. Categorical fields only.
    internal static string FilterDsregStatus(string raw)
    {
        var text = new StringBuilder();
        foreach (var key in new[] { "AzureAdJoined", "DomainJoined", "EnterpriseJoined",
            "WorkplaceJoined", "AzureAdPrt", "WamDefaultSet", "TpmProtected",
            "AadRecoveryEnabled", "NgcSet" })
            text.AppendLine(key + ": " + Flag(ReadField(raw, key)));
        text.AppendLine("WamDefaultAuthority: " + Authority(ReadField(raw, "WamDefaultAuthority")));
        var auth = ReadField(raw, "DeviceAuthStatus");
        // FAILED. ERROR means the network/system-context test could not
        // run, not a disabled/deleted Entra device. Classify only the
        // documented affirmative results and exact legacy FAILED state.
        text.AppendLine("DeviceAuthStatus: " + (auth == "SUCCESS" ? "SUCCESS" :
            auth == "FAILED" ||
            auth.StartsWith("FAILED. DEVICE IS EITHER DISABLED OR DELETED", StringComparison.Ordinal)
                ? "FAILED" : "UNKNOWN"));
        var keySign = ReadField(raw, "KeySignTest");
        text.AppendLine("KeySignTest: " + (keySign is "PASSED" or "FAILED" ? keySign : "UNKNOWN"));
        // Prior PRT attempts on a shared PC can belong to another user.
        // Preserve only an advisory category; do not promote it to a
        // current-device trust failure or an affected-user error code.
        if (raw.Contains("AADSTS50155", StringComparison.OrdinalIgnoreCase))
            text.AppendLine("PrtHistory: DEVICE_AUTH_REJECTION_UNSCOPED");
        return text.ToString();
    }

    internal static bool SelfTest()
    {
        const string baseReport = "BrokerPlugin: PRESENT (1.0.0.0)\nBrokerPluginPackageStatus: OK\n" +
            "AzureAdJoined: NO\nEnterpriseJoined: NO\nDomainJoined: NO\nWorkplaceJoined: NO\n" +
            "AzureAdPrt: NO\nWamDefaultSet: YES\nWamDefaultAuthority: consumers\n";
        string hybrid = baseReport.Replace("AzureAdJoined: NO", "AzureAdJoined: YES").Replace("DomainJoined: NO", "DomainJoined: YES");
        string registered = baseReport.Replace("WorkplaceJoined: NO", "WorkplaceJoined: YES");
        string ad = baseReport.Replace("DomainJoined: NO", "DomainJoined: YES");
        string missing = baseReport.Replace("WorkplaceJoined: NO\n", "");
        string conflicting = baseReport + "WorkplaceJoined: YES\n";
        string filtered = FilterDsregStatus(baseReport + "TenantId: PRIVATE\n" +
            "AzureAdPrtAuthority: https://login.example.test/private\nDeviceAuthStatus: FAILED. Device is either disabled or deleted private\n");
        WamSignalState Prt(string report, bool own = true) =>
            WamHealthAnalysis.Evaluate(report, own).Signals.Single(s => s.Key == "AzureAdPrt").State;
        return FromReport(baseReport, true).Kind == WindowsJoinKind.Workgroup &&
            FromReport(ad, true).Kind == WindowsJoinKind.ActiveDirectory &&
            FromReport(hybrid, true).Kind == WindowsJoinKind.HybridJoined &&
            FromReport(hybrid.Replace("DomainJoined: YES", "DomainJoined: NO"), true).Kind == WindowsJoinKind.EntraJoined &&
            FromReport(registered, true).Kind == WindowsJoinKind.EntraRegistered &&
            FromReport(registered.Replace("DomainJoined: NO", "DomainJoined: YES"), true).Kind == WindowsJoinKind.ActiveDirectoryAndEntraRegistered &&
            FromReport(ad.Replace("EnterpriseJoined: NO", "EnterpriseJoined: YES"), true).Kind == WindowsJoinKind.OnPremisesDrs &&
            FromReport(missing, true).Kind == WindowsJoinKind.Unknown &&
            FromReport(conflicting, true).Kind == WindowsJoinKind.Unknown &&
            FromReport(hybrid.Replace("EnterpriseJoined: NO", "EnterpriseJoined: YES"), true).Kind == WindowsJoinKind.Unknown &&
            FromReport(baseReport, false).Kind == WindowsJoinKind.Unknown &&
            FromReport(baseReport, false).WamAuthority == "UNKNOWN" &&
            Prt(baseReport) == WamSignalState.Neutral && Prt(ad) == WamSignalState.Neutral &&
            Prt(registered) == WamSignalState.Neutral && Prt(hybrid) == WamSignalState.Attention &&
            Prt(missing) == WamSignalState.Attention && Prt(baseReport, false) == WamSignalState.Attention &&
            WamHealthAnalysis.Evaluate(baseReport, true).Level == WamHealthLevel.Healthy &&
            WamHealthAnalysis.Evaluate(baseReport + "AADSTS50155\n", true).Level == WamHealthLevel.AttentionRequired &&
            WamHealthAnalysis.HasCompleteCoreEvidence(baseReport) &&
            !WamHealthAnalysis.HasCompleteCoreEvidence(missing) &&
            !WamHealthAnalysis.HasCompleteCoreEvidence(baseReport.Replace("BrokerPluginPackageStatus: OK", "BrokerPluginPackageStatus: UNKNOWN")) &&
            !WamHealthAnalysis.HasCompleteCoreEvidence(hybrid) &&
            WamHealthAnalysis.HasCompleteCoreEvidence(hybrid + "DeviceAuthStatus: FAILED\n") &&
            ReadField("AzureAdPrt:\nWamDefaultSet: YES", "AzureAdPrt") == "UNKNOWN" &&
            ReadField("AzureAdPrt: NO\nAzureAdPrt: YES", "AzureAdPrt") == "UNKNOWN" &&
            filtered.Contains("DeviceAuthStatus: FAILED", StringComparison.Ordinal) &&
            FilterDsregStatus("DeviceAuthStatus: FAILED. ERROR\n").Contains("DeviceAuthStatus: UNKNOWN", StringComparison.Ordinal) &&
            FilterDsregStatus("DeviceAuthStatus: FAILED. arbitrary text\n").Contains("DeviceAuthStatus: UNKNOWN", StringComparison.Ordinal) &&
            FilterDsregStatus("Server Error Description: AADSTS50155\n").Contains("PrtHistory: DEVICE_AUTH_REJECTION_UNSCOPED", StringComparison.Ordinal) &&
            !FilterDsregStatus("Server Error Description: AADSTS50155\n").Contains("AADSTS50155", StringComparison.Ordinal) &&
            !filtered.Contains("PRIVATE", StringComparison.OrdinalIgnoreCase) &&
            !filtered.Contains("example.test", StringComparison.OrdinalIgnoreCase);
    }
}
