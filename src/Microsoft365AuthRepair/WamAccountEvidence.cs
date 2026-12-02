namespace Microsoft365AuthRepair;

// Categorical, bounded, current-user event evidence. No account names,
// account enumeration, raw messages or cloud authentication.
internal sealed record WamTokenSample(string LogState, bool Capped,
    DateTimeOffset CapturedUtc, IReadOnlyList<AuthEvent> Rows)
{
    internal const string AadChannel = "Microsoft-Windows-AAD/Operational";
    internal static WamTokenSample Unknown { get; } = new("UNVERIFIED", false, DateTimeOffset.MinValue, []);
    private static bool HasCode(AuthEvent e, string code) =>
        e.Codes.Split(',').Contains(code, StringComparer.OrdinalIgnoreCase);
    private static bool Mismatch(AuthEvent e) => HasCode(e, "0XCAA100D8");
    private static bool Wrapper(AuthEvent e) => HasCode(e, "0XCAA5011E");
    internal int MismatchCount => Rows.Count(Mismatch);
    internal int WrapperOnlyCount => Rows.Count(e => Wrapper(e) && !Mismatch(e));
    internal int PairCount => Rows.Count(e => Mismatch(e) && Wrapper(e));
    internal int Unclassified => Rows.Count(e => e.Codes == "-");
    internal int Skipped { get; init; }
    internal bool Readable => LogState is "OK" or "EMPTY";
    internal bool Limited => !Readable || Capped || Skipped > 0 || Unclassified > 0;
    internal string State => MismatchCount > 0 ? "ACCOUNT_MISMATCH_OBSERVED" :
        WrapperOnlyCount > 0 ? "TOKEN_TASK_EXCEPTION_OBSERVED" :
        !Limited ? "NO_MATCH_OBSERVED" : "UNVERIFIED";
    internal bool NeedsReview => State is "ACCOUNT_MISMATCH_OBSERVED" or "TOKEN_TASK_EXCEPTION_OBSERVED";

    internal static WamTokenSample FromChannel(AuthEventChannel channel, DateTimeOffset now)
    {
        if (channel.Name != AadChannel) return Unknown;
        if (channel.State is not ("OK" or "EMPTY"))
            return Unknown with { LogState = channel.State };
        var rows = channel.Events.Where(e => e.EventId == 1098 && e.Scope == "PROCESS_USER" &&
            e.Utc <= now && e.Utc >= now.AddMinutes(-15)).ToArray();
        return new(channel.State, channel.Capped, now, rows)
        { Skipped = channel.SkippedOtherUsers + channel.Events.Count - rows.Length };
    }

    internal static bool CorrectContext() =>
        !Identity.IsElevated() && UserProfileHealth.CurrentContext() == "CURRENT_USER";

    internal static async Task<WamTokenSample> CaptureAsync()
    {
        try
        {
            if (!CorrectContext()) return Unknown;
            var channel = await WindowsEventLogProbe.ScanRecentWamAsync().ConfigureAwait(false);
            return CorrectContext() ? FromChannel(channel, DateTimeOffset.UtcNow) : Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Unknown; }
    }

    internal string Format() =>
        "WAM token events (AAD 1098, explicit current-user SID, 15 min): " + State + Environment.NewLine +
        "AAD log: " + LogState + "; capped=" + (Capped ? "YES" : "NO") +
        "; excluded=" + Skipped + "; unclassified=" + Unclassified + Environment.NewLine +
        (Limited ? "Coverage: LIMITED_OR_UNVERIFIED (counts are observed records only)" : "Coverage: BOUNDED_SAMPLE") +
        Environment.NewLine + "Observed 0xCAA100D8: " + MismatchCount + "; paired 0xCAA5011E: " + PairCount +
        "; 0xCAA5011E without mismatch: " + WrapperOnlyCount + Environment.NewLine +
        "Only explicitly user-attributed events are sampled; system/unattributed events are not assessed.";

    internal static string Compare(WamTokenSample before, WamTokenSample after, DateTimeOffset started)
    {
        var newer = after.Rows.Where(e => e.Utc >= started).ToArray();
        var coverage = before.Limited || after.Limited ||
            started < after.CapturedUtc.AddMinutes(-15) || started > after.CapturedUtc
            ? "LIMITED_OR_UNVERIFIED" : "BOUNDED_SAMPLE";
        return "Before action (recent sample): CAA100D8=" + before.MismatchCount +
            "; CAA5011E alone=" + before.WrapperOnlyCount + "; " + before.LogState +
            Environment.NewLine + "Observed since action started: CAA100D8=" + newer.Count(Mismatch) +
            "; CAA5011E alone=" + newer.Count(e => Wrapper(e) && !Mismatch(e)) +
            "; " + coverage + Environment.NewLine +
            "No matching event does not verify sign-in. Events may belong to another app of this user.";
    }

    internal static bool SelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 2, 12, 55, 10, TimeSpan.Zero);
        var m = new AuthEvent(now.AddSeconds(-2), 1098, 2, "PROCESS_USER", "0XCAA100D8,0XCAA5011E");
        var w = m with { Utc = now.AddSeconds(-1), Codes = "0XCAA5011E" };
        var sample = FromChannel(new(AadChannel, "OK", [m, w,
            m with { Scope = "SYSTEM" }, m with { Scope = "UNATTRIBUTED" },
            m with { Scope = "OTHER_USER" }, m with { EventId = 100 },
            m with { Utc = now.AddMinutes(-16) }, m with { Utc = now.AddSeconds(1) }], 0, true), now);
        var wrapper = FromChannel(new(AadChannel, "OK", [w], 0, false), now);
        var empty = FromChannel(new(AadChannel, "EMPTY", [], 0, false), now);
        var unreadable = FromChannel(new(AadChannel, "ACCESS_DENIED", [], 0, false), now);
        const string standalone = "AzureAdJoined: NO\nEnterpriseJoined: NO\nDomainJoined: NO\nWorkplaceJoined: NO\nWamDefaultSet: YES\nWamDefaultAuthority: consumers\nAzureAdPrt: NO";
        return sample.MismatchCount == 1 && sample.PairCount == 1 && sample.WrapperOnlyCount == 1 &&
            sample.State == "ACCOUNT_MISMATCH_OBSERVED" && wrapper.State == "TOKEN_TASK_EXCEPTION_OBSERVED" &&
            empty.State == "NO_MATCH_OBSERVED" && !empty.NeedsReview &&
            unreadable.Format().Contains("Coverage: LIMITED_OR_UNVERIFIED", StringComparison.Ordinal) &&
            (empty with { Skipped = 3 }).State == "UNVERIFIED" &&
            (empty with { Capped = true }).State == "UNVERIFIED" &&
            FromChannel(new(AadChannel, "OK", [m with { Codes = "-" }], 0, false), now).State == "UNVERIFIED" &&
            sample.Skipped == 6 &&
            unreadable.State == "UNVERIFIED" && !unreadable.Readable &&
            Compare(empty, sample, now.AddMilliseconds(-1500)).Contains(
                "Observed since action started: CAA100D8=0; CAA5011E alone=1", StringComparison.Ordinal) &&
            Compare(empty, sample, now.AddSeconds(-3)).Contains("LIMITED_OR_UNVERIFIED", StringComparison.Ordinal) &&
            Compare(empty, empty, now.AddMinutes(-16)).Contains("LIMITED_OR_UNVERIFIED", StringComparison.Ordinal) &&
            WamAccountEvidence.FromReport(standalone, empty).Join == "Local / Workgroup" &&
            WamAccountEvidence.FromReport(standalone, empty).Authority == "CONSUMERS" &&
            !WamAccountEvidence.FromReport(standalone, empty).Events.NeedsReview;
    }
}

internal sealed record WamAccountEvidence(string Join, string Authority, string DefaultAccount,
    string Prt, WamTokenSample Events)
{
    internal static WamAccountEvidence Unknown { get; } =
        new("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", WamTokenSample.Unknown);
    private static string Flag(string s) => s is "YES" or "NO" ? s : "UNKNOWN";

    internal static WamAccountEvidence FromReport(string report, WamTokenSample events)
    {
        var join = WindowsJoinEvidence.FromReport(report, true);
        return new(join.DisplayName, join.WamAuthority,
            Flag(WindowsJoinEvidence.ReadField(report, "WamDefaultSet")),
            Flag(WindowsJoinEvidence.ReadField(report, "AzureAdPrt")), events);
    }

    private static string ReadJoin()
    {
        try
        {
            var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "dsregcmd.exe");
            var result = ExternalCommand.Run(path, ["/status"], 12);
            return result.ExitCode == 0 ? WindowsJoinEvidence.FilterDsregStatus(result.StdOut) : "";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return ""; }
    }

    internal static async Task<WamAccountEvidence> CaptureAsync()
    {
        try
        {
            if (!WamTokenSample.CorrectContext()) return Unknown;
            var join = Task.Run(ReadJoin);
            var events = WamTokenSample.CaptureAsync();
            await Task.WhenAll(join, events).ConfigureAwait(false);
            return WamTokenSample.CorrectContext() ? FromReport(join.Result, events.Result) : Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Unknown; }
    }

    internal string Format() => "Windows join: " + Join + Environment.NewLine +
        "WAM default authority: " + Authority + Environment.NewLine +
        "WAM default account set: " + DefaultAccount + Environment.NewLine +
        "AzureAdPrt: " + Prt + Environment.NewLine + Events.Format() + Environment.NewLine +
        "Default authority is not an account list. Package registration does not verify token acquisition.";

    internal static bool OpenWindowsAccounts()
    {
        try
        {
            if (!WamTokenSample.CorrectContext()) return false;
            using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                "ms-settings:emailandaccounts") { UseShellExecute = true });
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }
}
