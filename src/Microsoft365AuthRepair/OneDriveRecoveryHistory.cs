using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// A single bounded, per-profile observation, not an authentication or audit
// record. No identity, path, account data, raw log or credentials are stored.
// Writers must hold OneDriveRepairService's operation lease.
internal enum OneDriveReportedResult { Awaiting, StillFails, Working, DelayedRecovery }

internal sealed record OneDriveRecoveryEntry(
    Guid Id, OneDriveAction Action, DateTimeOffset StartedUtc, DateTimeOffset? FinishedUtc,
    string CommandOutcome, string BeforeTokenState, int BeforeMismatch, int BeforeWrapper,
    OneDriveReportedResult Report, DateTimeOffset? ReportedUtc)
{
    internal static OneDriveRecoveryEntry Start(OneDriveAction action, DateTimeOffset now, WamTokenSample sample) =>
        new(Guid.NewGuid(), action, now, null, "STARTED_UNVERIFIED", sample.State,
            sample.MismatchCount, sample.WrapperOnlyCount, OneDriveReportedResult.Awaiting, null);

    internal bool Awaiting => Report == OneDriveReportedResult.Awaiting;
    internal bool Recovered => Report is OneDriveReportedResult.Working or OneDriveReportedResult.DelayedRecovery;
    internal OneDriveRecoveryEntry Complete(string outcome, DateTimeOffset now) =>
        this with { CommandOutcome = outcome, FinishedUtc = now < StartedUtc ? StartedUtc : now };
    internal OneDriveRecoveryEntry WithReport(OneDriveReportedResult result, DateTimeOffset now) =>
        this with { Report = result, ReportedUtc = now };

    internal string Format(WamTokenSample current)
    {
        bool fullInterval = current.Readable && !current.Limited &&
            StartedUtc >= current.CapturedUtc.AddMinutes(-15) && StartedUtc <= current.CapturedUtc;
        return "Last local OneDrive operation: " + Action + " | " + CommandOutcome +
            Environment.NewLine + "Started UTC: " + StartedUtc.ToString("u") +
            "; finished UTC: " + (FinishedUtc?.ToString("u") ?? "UNVERIFIED") +
            Environment.NewLine + "App result (user report): " + Report +
            "; report UTC: " + (ReportedUtc?.ToString("u") ?? "NOT_REPORTED") +
            Environment.NewLine + "Before action sample: " + BeforeTokenState +
            "; CAA100D8=" + BeforeMismatch + "; CAA5011E alone=" + BeforeWrapper +
            Environment.NewLine + "Current 15-min sample: " + current.State +
            "; CAA100D8=" + current.MismatchCount + "; CAA5011E alone=" + current.WrapperOnlyCount +
            Environment.NewLine + "Current sample covers action start: " + (fullInterval ? "BOUNDED" : "LIMITED_OR_UNVERIFIED") +
            Environment.NewLine + "Separate rolling samples; do not subtract counts. User-reported recovery does not establish causation, exact recovery time or sync.";
    }
}

internal sealed record OneDriveRecoveryRead(string State, OneDriveRecoveryEntry? Entry)
{
    internal static OneDriveRecoveryRead Missing { get; } = new("NONE", null);
    internal static OneDriveRecoveryRead Unknown { get; } = new("UNVERIFIED", null);
    internal bool RequiresResult => Entry?.Awaiting == true;
}

internal static class OneDriveRecoveryHistory
{
    private const string KeyPath = @"Software\Microsoft365AuthRepair\OneDriveRecoveryV1";
    private const string ValueName = "LastOperation";
    private const int MaxChars = 4096;
    private static readonly JsonSerializerOptions Options = new()
    {
        MaxDepth = 4, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    internal static bool Valid(OneDriveRecoveryEntry? entry)
    {
        if (entry is null || entry.Id == Guid.Empty || !Enum.IsDefined(entry.Action) ||
            !Enum.IsDefined(entry.Report) || entry.StartedUtc == default ||
            entry.StartedUtc.Offset != TimeSpan.Zero ||
            entry.BeforeMismatch is < 0 or > 20 || entry.BeforeWrapper is < 0 or > 20 ||
            entry.BeforeMismatch + entry.BeforeWrapper > 20 ||
            entry.BeforeTokenState is not ("UNVERIFIED" or "NO_MATCH_OBSERVED" or
                "ACCOUNT_MISMATCH_OBSERVED" or "TOKEN_TASK_EXCEPTION_OBSERVED")) return false;
        if (entry.FinishedUtc is null)
        {
            if (entry.CommandOutcome != "STARTED_UNVERIFIED") return false;
        }
        else if (entry.FinishedUtc.Value.Offset != TimeSpan.Zero || entry.FinishedUtc < entry.StartedUtc ||
            entry.CommandOutcome is not ("RESET_CLIENT_RUNNING" or "RESET_UNVERIFIED" or "RESET_START_UNVERIFIED" or
                "CONFIG_BACKED_UP_CLIENT_RUNNING" or "CONFIG_BACKED_UP_START_UNVERIFIED" or
                "CLIENT_RUNNING" or "START_UNVERIFIED" or "NOT_VERIFIED" or "CONFIG_ABSENT" or
                "SETUP_EXITED" or "SETUP_EXIT_NONZERO" or "SETUP_NOT_VERIFIED"))
            return false;
        if (entry.Awaiting) return entry.ReportedUtc is null;
        return entry.ReportedUtc is { } reported && reported.Offset == TimeSpan.Zero &&
            reported >= (entry.FinishedUtc ?? entry.StartedUtc);
    }

    internal static string Encode(OneDriveRecoveryEntry entry)
    {
        if (!Valid(entry)) throw new ArgumentException("Invalid recovery observation.");
        var text = JsonSerializer.Serialize(entry, Options);
        if (text.Length > MaxChars) throw new ArgumentException("Recovery observation too large.");
        return text;
    }

    internal static OneDriveRecoveryEntry? Decode(string? text)
    {
        if (text is null || text.Length is < 2 or > MaxChars) return null;
        try
        {
            var entry = JsonSerializer.Deserialize<OneDriveRecoveryEntry>(text, Options);
            return Valid(entry) ? entry : null;
        }
        catch (JsonException) { return null; }
        catch (NotSupportedException) { return null; }
    }

    internal static OneDriveRecoveryRead Read()
    {
        try
        {
            if (!WamTokenSample.CorrectContext()) return OneDriveRecoveryRead.Unknown;
            using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: false);
            var value = key?.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (value is null) return OneDriveRecoveryRead.Missing;
            if (value is not string text || key!.GetValueKind(ValueName) != RegistryValueKind.String ||
                Decode(text) is not { } entry || entry.StartedUtc > DateTimeOffset.UtcNow ||
                entry.FinishedUtc > DateTimeOffset.UtcNow || entry.ReportedUtc > DateTimeOffset.UtcNow)
                return OneDriveRecoveryRead.Unknown;
            return new("PRESENT", entry);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return OneDriveRecoveryRead.Unknown; }
    }

    // Called only under the service's exclusive same-user operation lease.
    internal static void Write(OneDriveRecoveryEntry entry)
    {
        if (!WamTokenSample.CorrectContext()) throw new UnauthorizedAccessException();
        var text = Encode(entry);
        using var key = Registry.CurrentUser.CreateSubKey(KeyPath, writable: true)
            ?? throw new IOException("Local recovery history unavailable.");
        key.SetValue(ValueName, text, RegistryValueKind.String);
        key.Flush();
    }

    internal static bool SelfTest()
    {
        var now = new DateTimeOffset(2026, 12, 2, 12, 55, 0, TimeSpan.Zero);
        var sample = new WamTokenSample("OK", false, now,
            [new AuthEvent(now, 1098, 2, "PROCESS_USER", "0XCAA100D8")]);
        var start = OneDriveRecoveryEntry.Start(OneDriveAction.Reset, now, sample);
        var completed = start.Complete("RESET_CLIENT_RUNNING", now.AddMinutes(1));
        var delayed = completed.WithReport(OneDriveReportedResult.DelayedRecovery, now.AddHours(2));
        var failed = completed.WithReport(OneDriveReportedResult.StillFails, now.AddMinutes(2));
        var recent = new WamTokenSample("EMPTY", false, now.AddHours(2), []);
        return Decode(Encode(start)) == start && Decode(Encode(completed)) == completed &&
            Decode(Encode(delayed)) == delayed && delayed.Recovered && !delayed.Awaiting &&
            new OneDriveRecoveryRead("PRESENT", completed).RequiresResult &&
            !new OneDriveRecoveryRead("PRESENT", failed).RequiresResult &&
            !OneDriveRecoveryRead.Missing.RequiresResult &&
            !Valid(start with { Id = Guid.Empty }) && !Valid(start with { BeforeMismatch = 21 }) &&
            !Valid(start with { BeforeTokenState = "private@example.test" }) &&
            !Valid(completed with { CommandOutcome = "arbitrary" }) &&
            Decode(Encode(OneDriveRecoveryEntry.Start(OneDriveAction.RepairInstallation, now, sample)
                .Complete("SETUP_EXITED", now)))?.Action == OneDriveAction.RepairInstallation &&
            !Valid(delayed with { ReportedUtc = now.AddSeconds(-1) }) &&
            Decode("{\"Unknown\":true}") is null && Decode(new string('x', MaxChars + 1)) is null &&
            delayed.Format(recent).Contains("LIMITED_OR_UNVERIFIED", StringComparison.Ordinal) &&
            delayed.Format(recent).Contains("does not establish causation", StringComparison.Ordinal);
    }
}
