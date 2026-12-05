using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Microsoft365AuthRepair;

// The public receiver already supports component/error_type/code metadata.
// Preserve the existing 29-signal payload and fingerprint contract. Do not
// add an extension, case history, run ID, arbitrary text or a tenant field.
internal sealed record DiagnosticCaseMetadata(string Component, string ErrorType, string Code)
{
    private const string Broker = "EntraWAMBroker";
    private const string Reregister = "EntraWAMRepairReregister";
    private const string Reset = "EntraWAMRepairOfficeReset";
    private const string Deep = "EntraWAMRepairDeep";
    private const string Generic = "WAM_REVIEW";
    private const string Other = "OTHER_SIGNIN_CODE";

    internal static DiagnosticCaseMetadata Default => new(Broker, "USER_REPORT", Generic);
    internal bool IsDefault => this == Default;

    private static bool AllowedCode(string code) =>
        code is Generic or Other || SignInIssueAdvisor.IsKnownReportCode(code);

    internal bool IsAllowed => AllowedCode(Code) &&
        (Component == Broker && ErrorType == "USER_REPORT" ||
         Component is (Reregister or Reset or Deep) &&
         ErrorType is (
            "DIRECT_REPAIR_NOT_VERIFIED" or
            "DIRECT_REPAIR_COMPLETED_SIGNIN_UNCHECKED" or
            "DIRECT_REPAIR_COMPLETED_SIGNIN_WORKS" or
            "DIRECT_REPAIR_COMPLETED_SIGNIN_FAILS" or
            "DIRECT_REPAIR_FAILED_SIGNIN_UNCHECKED" or
            "DIRECT_REPAIR_FAILED_SIGNIN_WORKS" or
            "DIRECT_REPAIR_FAILED_SIGNIN_FAILS"));

    // Input is an already-normalized scenario code, not a raw event/message.
    // Unknown numeric errors are grouped; never send arbitrary numeric IDs.
    internal static string SafeCode(string? normalized)
    {
        if (string.IsNullOrEmpty(normalized) || normalized == Generic) return Generic;
        if (normalized == Other || SignInIssueAdvisor.IsKnownReportCode(normalized)) return normalized;
        return Other;
    }

    internal static DiagnosticCaseMetadata FromCase(string? normalized, RepairComparison? comparison)
    {
        string code = SafeCode(normalized);
        if (comparison is null)
            return new(Broker, "USER_REPORT", code);
        // Called only for the actual, non-elevated, direct GUI operation.
        // A task submitted by an administrator is not a direct result.
        var component = comparison.Kind switch
        {
            GuidedRepairKind.Reregister => Reregister,
            GuidedRepairKind.Reset => Reset,
            GuidedRepairKind.Deep => Deep,
            _ => Broker
        };
        if (component == Broker) return new(Broker, "USER_REPORT", code);
        string type = (comparison.Result, comparison.AppSignIn) switch
        {
            (RepairComparisonResult.Completed, SignInTrial.Works) => "DIRECT_REPAIR_COMPLETED_SIGNIN_WORKS",
            (RepairComparisonResult.Completed, SignInTrial.Fails) => "DIRECT_REPAIR_COMPLETED_SIGNIN_FAILS",
            (RepairComparisonResult.Completed, _) => "DIRECT_REPAIR_COMPLETED_SIGNIN_UNCHECKED",
            (RepairComparisonResult.Failed, SignInTrial.Works) => "DIRECT_REPAIR_FAILED_SIGNIN_WORKS",
            (RepairComparisonResult.Failed, SignInTrial.Fails) => "DIRECT_REPAIR_FAILED_SIGNIN_FAILS",
            (RepairComparisonResult.Failed, _) => "DIRECT_REPAIR_FAILED_SIGNIN_UNCHECKED",
            _ => "DIRECT_REPAIR_NOT_VERIFIED"
        };
        return new(component, type, code);
    }

    // Offline end-to-end client preparation test: synthetic queue record,
    // original fingerprint, sanitized event and exact existing signal count.
    private static string LocalPayload(DiagnosticCaseMetadata metadata, string? originalComponent = null)
    {
        string component = originalComponent ?? metadata.Component;
        string fingerprint = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(
            string.Join("|", new[] { M365DiagnosticPayload.Project, component, metadata.ErrorType, metadata.Code }
                .Select(value => value.ToLowerInvariant())))));
        return JsonSerializer.Serialize(new { @event = new
        {
            schema = "universal-diagnostics/v1",
            id = "00000000-0000-4000-8000-000000000001",
            timestamp_utc = DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ",
                System.Globalization.CultureInfo.InvariantCulture),
            project = M365DiagnosticPayload.Project, component,
            error_type = metadata.ErrorType, code = metadata.Code, level = "info",
            version = "1.0.6", platform = "Windows", architecture = "AMD64", fingerprint,
            summary = "BrokerPlugin: PRESENT; private@example.test; RunId: abcdef0123456789abcdef0123456789"
        } });
    }

    private static bool Rejected(DiagnosticCaseMetadata metadata)
    {
        try { _ = M365DiagnosticPayload.Prepare(LocalPayload(metadata)); return false; }
        catch (InvalidDataException) { return true; }
    }

    internal static bool SelfTest()
    {
        var sample = RepairComparison.Sample();
        var completed = FromCase("CAA20003", sample with
        { Kind = GuidedRepairKind.Deep, AppSignIn = SignInTrial.Works });
        var failed = FromCase("AADSTS70008", sample with
        { Kind = GuidedRepairKind.Reset, Result = RepairComparisonResult.Failed, AppSignIn = SignInTrial.Fails });
        var unverified = FromCase("", sample with
        { Result = RepairComparisonResult.Running, AppSignIn = SignInTrial.Works });
        var prepared = M365DiagnosticPayload.Prepare(LocalPayload(completed)).Json;
        using var doc = JsonDocument.Parse(prepared);
        var ev = doc.RootElement.GetProperty("event");
        var old = M365DiagnosticPayload.Prepare(LocalPayload(Default, "Entra WAM / AAD BrokerPlugin"));
        using var oldDoc = JsonDocument.Parse(old.Json);
        return Default.IsAllowed && Default.IsDefault && FromCase("", null).IsDefault &&
            FromCase("AADSTS70008", null).IsAllowed &&
            FromCase("AADSTS123456", null).Code == Other &&
            SafeCode("private@example.test") == Other && SafeCode("123456") == Other &&
            SafeCode("CAA20003") == "CAA20003" &&
            SafeCode("AADSTS530035") == Other &&
            SafeCode("AADSTS50053") == Other &&
            !new DiagnosticCaseMetadata(Broker, "USER_REPORT", "AADSTS50053").IsAllowed &&
            completed.IsAllowed && completed.Component == Deep &&
            completed.ErrorType == "DIRECT_REPAIR_COMPLETED_SIGNIN_WORKS" &&
            failed.IsAllowed && failed.Component == Reset &&
            failed.ErrorType == "DIRECT_REPAIR_FAILED_SIGNIN_FAILS" &&
            unverified.IsAllowed && unverified.ErrorType == "DIRECT_REPAIR_NOT_VERIFIED" &&
            FromCase("", sample).ErrorType == "DIRECT_REPAIR_COMPLETED_SIGNIN_UNCHECKED" &&
            ev.GetProperty("component").GetString() == Deep &&
            ev.GetProperty("error_type").GetString() == completed.ErrorType &&
            ev.GetProperty("code").GetString() == "CAA20003" &&
            ev.EnumerateObject().Count() == 13 &&
            ev.GetProperty("signals").EnumerateObject().Count() == 29 &&
            oldDoc.RootElement.GetProperty("event").GetProperty("component").GetString() == Broker &&
            !prepared.Contains("private@example.test", StringComparison.Ordinal) &&
            !prepared.Contains(sample.RunId, StringComparison.Ordinal) &&
            Rejected(Default with { Component = "PRIVATE_USER_NAME" }) &&
            Rejected(Default with { ErrorType = "PRIVATE_USER_NAME" }) &&
            Rejected(Default with { Code = "PRIVATE_USER_NAME" }) &&
            Rejected(Default with { Code = "AADSTS123456" }) &&
            Rejected(completed with { ErrorType = "USER_REPORT" });
    }
}
