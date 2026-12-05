using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Append new values; existing numeric JSON values must remain unchanged.
internal enum AppOperationKind { TeamsSettings, OutlookSettings, OutlookClassic, OutlookNew, OutlookStopMigration, OutlookResetNew, WebView2Initialize, WebView2Setup, WebView2ReviewPending }
internal enum AppOperationOutcome { Started, SettingsRequested, LocalCommandVerified, NotVerified, RuntimeAttemptReturned }

internal sealed record WebView2HistoryEvidence(string Machine, string User, string Review, string Pending)
{
    private static string Registration(WebView2Registration? value) =>
        value?.State is "PRESENT" or "NOT_REGISTERED" ? value.State : "UNKNOWN";

    internal static WebView2HistoryEvidence Capture(WebView2RuntimeSnapshot? value, string pending) =>
        new(Registration(value?.Machine), Registration(value?.User),
            WebView2RuntimeProbe.ReviewReason(value).ToString(),
            pending is "CLEAR" or "PENDING" ? pending : "UNKNOWN");

    internal bool Valid() =>
        (Machine is "PRESENT" or "NOT_REGISTERED" or "UNKNOWN") &&
        (User is "PRESENT" or "NOT_REGISTERED" or "UNKNOWN") &&
        (Pending is "CLEAR" or "PENDING" or "UNKNOWN") &&
        (Machine == "UNKNOWN" || User == "UNKNOWN"
            ? Review == "Unverified"
            : Machine == "NOT_REGISTERED" && User == "NOT_REGISTERED"
                ? Review == "RegistrationNotDetected"
                : Review is "Unverified" or "NoSpecificFinding" or "StandardFileNeedsReview");

    internal string Format() =>
        $"Machine registration: {Machine}; user registration: {User}; local finding: {Review}; setup state: {Pending}";
}


// Only fixed categorical evidence. No raw probe strings, paths, SIDs,
// account names, logs, credentials, or tenant data are persisted.
internal sealed record AppOperationEvidence(string Package, string PackageStatus,
    string WebView2, string Classic, string Redirection, string Migration)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public WebView2HistoryEvidence? Runtime { get; init; }

    internal static AppOperationEvidence FromWebView2(WebView2RuntimeSnapshot? value, string pending) =>
        new("UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN", "UNKNOWN")
        { Runtime = WebView2HistoryEvidence.Capture(value, pending) };

    private static string Known(string? value, params string[] values) =>
        value is not null && values.Contains(value, StringComparer.Ordinal) ? value : "UNKNOWN";

    private static string Field(string report, string name)
    {
        string prefix = name + ": ";
        return report.Split('\n', StringSplitOptions.TrimEntries)
            .FirstOrDefault(line => line.StartsWith(prefix, StringComparison.Ordinal))?[prefix.Length..] ?? "UNKNOWN";
    }

    internal static AppOperationEvidence FromTeams(TeamsLocalSnapshot value) =>
        FromPackage(value.Package, value.RuntimeState);

    internal static AppOperationEvidence FromPackage(NativeAppxEvidence package, string runtime) =>
        new(Known(package.State, "PRESENT", "NOT_REGISTERED"),
            package.State == "PRESENT" ? Known(package.Status, "OK", "ATTENTION") : "UNKNOWN",
            Known(runtime, "PRESENT", "NOT_DETECTED"), "UNKNOWN", "UNKNOWN", "UNKNOWN");

    internal static AppOperationEvidence FromOutlook(OutlookLocalSnapshot value) =>
        new(Known(value.NewOutlook, "PRESENT", "NOT_REGISTERED"),
            value.NewOutlook == "PRESENT" ? Known(Field(value.AppEvidence, "NewOutlookPackageStatus"), "OK", "ATTENTION") : "UNKNOWN",
            Known(Field(value.AppEvidence, "WebView2Runtime"), "PRESENT", "NOT_DETECTED"),
            value.ClassicDetected ? "DETECTED" : "NOT_DETECTED",
            Known(value.Redirection, "0", "1", "NOT_SET", "OTHER"),
            Known(value.Migration, "0", "1", "NOT_SET", "OTHER"));

    internal bool Valid(bool teams, bool runtime = false) =>
        (runtime
            ? Runtime is { } evidence && evidence.Valid() && Package == "UNKNOWN" && PackageStatus == "UNKNOWN" &&
                WebView2 == "UNKNOWN" && Classic == "UNKNOWN" && Redirection == "UNKNOWN" && Migration == "UNKNOWN"
            : Runtime is null) &&
        Package is "UNKNOWN" or "PRESENT" or "NOT_REGISTERED" &&
        PackageStatus is "UNKNOWN" or "OK" or "ATTENTION" &&
        (Package == "PRESENT" || PackageStatus == "UNKNOWN") &&
        WebView2 is "UNKNOWN" or "PRESENT" or "NOT_DETECTED" &&
        Classic is "UNKNOWN" or "DETECTED" or "NOT_DETECTED" &&
        Redirection is "UNKNOWN" or "0" or "1" or "NOT_SET" or "OTHER" &&
        Migration is "UNKNOWN" or "0" or "1" or "NOT_SET" or "OTHER" &&
        (!teams || (Classic == "UNKNOWN" && Redirection == "UNKNOWN" && Migration == "UNKNOWN"));

    internal string Format() => Runtime is { } runtime ? runtime.Format() :
        $"Package: {Package}; package status: {PackageStatus}; WebView2: {WebView2}" +
        Environment.NewLine + $"Classic Outlook: {Classic}; UseNewOutlook: {Redirection}; migration: {Migration}";
}

internal sealed record AppOperationEntry(string RunId, AppOperationKind Kind, DateTimeOffset StartedUtc,
    DateTimeOffset? FinishedUtc, AppOperationOutcome Outcome, AppOperationEvidence Before,
    DateTimeOffset? ObservedUtc, AppOperationEvidence? After)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public SignInTrial AppSignIn { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? ReportedUtc { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public DateTimeOffset? FirstFailureReportedUtc { get; init; }

    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? RuntimeResult { get; init; }

    internal bool IsRuntime => Kind is AppOperationKind.WebView2Initialize or AppOperationKind.WebView2Setup or AppOperationKind.WebView2ReviewPending;

    // Persist only known categories, never arbitrary exceptions or output.
    internal static bool KnownRuntimeResult(AppOperationKind kind, string? value) => kind switch
    {
        AppOperationKind.WebView2Initialize =>
            Enum.TryParse<WebView2InitializationProbe.Result>(value, false, out var result) &&
            Enum.IsDefined(result) && result.ToString() == value,
        AppOperationKind.WebView2Setup => value is
            "SETUP_STATE_UNVERIFIED" or "PREVIOUS_SETUP_PENDING" or "INSTALLER_REJECTED" or
            "PREREQUISITES_BLOCKED" or "STAGING_UNAVAILABLE" or "INSTALLER_TRUST_UNVERIFIED" or
            "PREREQUISITES_CHANGED" or "PREREQUISITES_CHANGED_REVIEW_PENDING" or
            "SETUP_LAUNCH_UNVERIFIED" or "SETUP_PENDING_TIMEOUT" or
            "SETUP_EXITED_ZERO_REVIEW_REQUIRED" or "SETUP_EXITED_NONZERO_REVIEW_REQUIRED",
        AppOperationKind.WebView2ReviewPending => value is "ACKNOWLEDGED" or "NOT_CLEARED",
        _ => false
    };

    internal SignInApplication SignInTarget => Kind switch
    {
        AppOperationKind.TeamsSettings => SignInApplication.Teams,
        AppOperationKind.OutlookClassic => SignInApplication.ClassicOutlook,
        AppOperationKind.OutlookSettings or AppOperationKind.OutlookNew or AppOperationKind.OutlookResetNew => SignInApplication.NewOutlook,
        _ => SignInApplication.Unspecified
    };

    // Changing migration preferences is not a sign-in operation.
    internal bool CanReportSignIn => FinishedUtc is not null &&
        AppSignInAttribution.IsSpecific(SignInTarget) && Valid();

    internal AppOperationEntry? ReportSignIn(SignInTrial trial, DateTimeOffset now)
    {
        if (!CanReportSignIn || trial is not (SignInTrial.Works or SignInTrial.Fails) ||
            now < FinishedUtc!.Value ||
            (ReportedUtc is { } previous && (now < previous || now == previous && trial != AppSignIn)))
            return null;
        return this with
        {
            AppSignIn = trial, ReportedUtc = now,
            FirstFailureReportedUtc = FirstFailureReportedUtc ??
                (trial == SignInTrial.Fails ? now : (DateTimeOffset?)null)
        };
    }

    private bool ValidSignIn() =>
        AppSignIn == SignInTrial.Unknown
            ? ReportedUtc is null && FirstFailureReportedUtc is null
            : AppSignIn is (SignInTrial.Works or SignInTrial.Fails) &&
              AppSignInAttribution.IsSpecific(SignInTarget) &&
              FinishedUtc is { } finished && ReportedUtc is { } reported && reported >= finished &&
              (FirstFailureReportedUtc is { } failure
                  ? failure >= finished && failure <= reported
                  : AppSignIn == SignInTrial.Works);

    internal bool IsTeams => Kind == AppOperationKind.TeamsSettings;
    internal bool IsSettings => Kind is AppOperationKind.TeamsSettings or AppOperationKind.OutlookSettings;
    internal string Label => Kind switch
    {
        AppOperationKind.TeamsSettings => "Teams / Windows app settings",
        AppOperationKind.OutlookSettings => "Outlook / Windows app settings",
        AppOperationKind.OutlookClassic => "Outlook / Switch to Classic",
        AppOperationKind.OutlookNew => "Outlook / Switch to New",
        AppOperationKind.OutlookStopMigration => "Outlook / Stop local migration",
        AppOperationKind.WebView2Initialize => "WebView2 / Isolated initialization",
        AppOperationKind.WebView2Setup => "WebView2 / Missing Runtime setup",
        AppOperationKind.WebView2ReviewPending => "WebView2 / Pending setup review",
        _ => "Outlook / New Outlook reset"
    };

    internal static AppOperationEntry Start(AppOperationKind kind, AppOperationEvidence before, DateTimeOffset now) =>
        new(Guid.NewGuid().ToString("N"), kind, now, null, AppOperationOutcome.Started, before, null, null);

    internal AppOperationEntry Finish(AppOperationOutcome outcome, DateTimeOffset now) =>
        this with { Outcome = outcome, FinishedUtc = now < StartedUtc ? StartedUtc : now };

    internal AppOperationEntry FinishRuntime(string result, DateTimeOffset now) =>
        Finish(AppOperationOutcome.RuntimeAttemptReturned, now) with { RuntimeResult = result };

    internal AppOperationEntry Observe(AppOperationEvidence evidence, DateTimeOffset now) =>
        FinishedUtc is { } finished && now >= finished && After is null
            ? this with { ObservedUtc = now, After = evidence } : this;

    internal bool Valid() =>
        Guid.TryParseExact(RunId, "N", out var id) && id != Guid.Empty && id.ToString("N") == RunId &&
        Enum.IsDefined(Kind) && Enum.IsDefined(Outcome) && StartedUtc != default &&
        Before is not null && Before.Valid(IsTeams, IsRuntime) && ValidSignIn() &&
        (Outcome == AppOperationOutcome.RuntimeAttemptReturned
            ? IsRuntime && KnownRuntimeResult(Kind, RuntimeResult)
            : RuntimeResult is null) &&
        (!IsRuntime || Outcome is AppOperationOutcome.Started or AppOperationOutcome.NotVerified or AppOperationOutcome.RuntimeAttemptReturned) &&
        (Outcome != AppOperationOutcome.SettingsRequested || IsSettings) &&
        (Outcome != AppOperationOutcome.LocalCommandVerified || !IsSettings && !IsRuntime) &&
        (Outcome == AppOperationOutcome.Started
            ? FinishedUtc is null && ObservedUtc is null && After is null
            : FinishedUtc is { } finished && finished >= StartedUtc &&
              (After is null ? ObservedUtc is null :
                ObservedUtc is { } observed && observed >= finished && After.Valid(IsTeams, IsRuntime)));

    internal string Format() =>
        Label + Environment.NewLine +
        "Run ID: " + RunId + Environment.NewLine +
        "Started UTC: " + StartedUtc.ToUniversalTime().ToString("u") + Environment.NewLine +
        "Finished UTC: " + (FinishedUtc?.ToUniversalTime().ToString("u") ?? "NOT VERIFIED") + Environment.NewLine +
        "Local outcome: " + Outcome + Environment.NewLine +
        (IsRuntime ? "Runtime operation result: " + (RuntimeResult ?? "NOT VERIFIED") + Environment.NewLine : "") +
        "Before: " + Before.Format() + Environment.NewLine +
        "After: " + (After is null ? "NOT CHECKED" : After.Format()) + Environment.NewLine +
        "Observed UTC: " + (ObservedUtc?.ToUniversalTime().ToString("u") ?? "NOT CHECKED") + Environment.NewLine +
        (AppSignIn == SignInTrial.Unknown ? "Actual app sign-in: NOT VERIFIED" :
            "Actual app sign-in (user reported): " + SignInTarget + " / " + AppSignIn +
            Environment.NewLine + "Reported UTC: " + ReportedUtc!.Value.ToUniversalTime().ToString("u") +
            (FirstFailureReportedUtc is { } failure
                ? Environment.NewLine + "First failure reported UTC: " + failure.ToUniversalTime().ToString("u") +
                  (AppSignIn == SignInTrial.Works && failure < ReportedUtc ? " | Later sign-in reported working; exact recovery time unknown." : "")
                : "") +
            (RecoveryObservation.Describe(AppSignIn, FinishedUtc, FirstFailureReportedUtc, ReportedUtc) is { } timing
                ? Environment.NewLine + timing : "")) + Environment.NewLine +
        (IsRuntime
            ? "RuntimeAttemptReturned records a categorical result only. Installer exit, registration, controller initialization or pending acknowledgement do not prove actual app sign-in, recovery or causation."
            : "SettingsRequested means only that Windows Settings was requested, not that Repair or Reset was performed. Local evidence is not proof of recovery or causation.");
}

internal sealed record AppOperationHistoryRead(AppOperationEntry[] Entries, string State, int Skipped);

internal static class AppOperationHistory
{
    private const string KeyPath = @"Software\Microsoft365AuthRepair\AppOperationHistoryV1";
    internal const int MaxEntries = 100;
    private const int MaxValues = 512;
    private const int MaxChars = 4096;
    private sealed record Envelope(int Schema, AppOperationEntry Entry);
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        MaxDepth = 8, UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    internal static AppOperationKind OutlookKind(OutlookAction action) => action switch
    {
        OutlookAction.Classic => AppOperationKind.OutlookClassic,
        OutlookAction.New => AppOperationKind.OutlookNew,
        OutlookAction.StopLocalMigration => AppOperationKind.OutlookStopMigration,
        OutlookAction.ResetNew => AppOperationKind.OutlookResetNew,
        _ => throw new ArgumentOutOfRangeException(nameof(action))
    };

    private static bool OwnLimitedUser(string? expectedSid = null)
    {
        if (!UserProfileHealth.IsLimitedCurrentUser()) return false;
        return expectedSid is null ||
            string.Equals(Identity.CurrentSid(), expectedSid, StringComparison.OrdinalIgnoreCase);
    }

    private static string Encode(AppOperationEntry entry)
    {
        if (!entry.Valid()) throw new ArgumentException("Invalid app operation record.");
        string text = JsonSerializer.Serialize(new Envelope(1, entry), JsonOptions);
        return text.Length <= MaxChars ? text : throw new ArgumentException("App operation record too large.");
    }

    private static AppOperationEntry? Decode(string name, string? text)
    {
        if (!Guid.TryParseExact(name, "N", out _) || text is null || text.Length is < 80 or > MaxChars)
            return null;
        try
        {
            var envelope = JsonSerializer.Deserialize<Envelope>(text, JsonOptions);
            return envelope is { Schema: 1, Entry: { } entry } && entry.RunId == name && entry.Valid()
                ? entry : null;
        }
        catch (JsonException) { return null; }
        catch (NotSupportedException) { return null; }
    }

    private static AppOperationEntry? ReadEntry(RegistryKey key, string name)
    {
        if (!Guid.TryParseExact(name, "N", out _)) return null;
        try
        {
            return key.GetValueKind(name) == RegistryValueKind.String
                ? Decode(name, key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames) as string)
                : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException)
        { return null; }
    }

    private static AppOperationEntry[] Ordered(IEnumerable<AppOperationEntry> rows) =>
        rows.OrderByDescending(row => row.StartedUtc).ThenByDescending(row => row.RunId, StringComparer.Ordinal).ToArray();

    internal static AppOperationHistoryRead ReadCurrent()
    {
        try
        {
            if (!OwnLimitedUser()) return new([], "LIMITED_USER_REQUIRED", 0);
            using var key = Registry.CurrentUser.OpenSubKey(KeyPath, writable: false);
            return key is null ? new([], "OK", 0) : ReadKey(key);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return new([], "UNAVAILABLE", 0); }
    }

    private static AppOperationHistoryRead ReadKey(RegistryKey key)
    {
        if (key.ValueCount > MaxValues) return new([], "LIMIT_EXCEEDED", 0);
        var names = key.GetValueNames();
        if (names.Length > MaxValues) return new([], "LIMIT_EXCEEDED", 0);
        var rows = names.Select(name => ReadEntry(key, name)).OfType<AppOperationEntry>().ToArray();
        return new(Ordered(rows).Take(MaxEntries).ToArray(), "OK", names.Length - rows.Length);
    }

    // Serialize updates for the same account across application instances
    // and sessions. Compare the complete previous record while holding the
    // lease, so a late report cannot overwrite a newer post-check or report.
    // This is coordination, not a security boundary for user-writable HKCU.
    private static bool TrySave(string sid, AppOperationEntry entry, AppOperationEntry? previous)
    {
        try
        {
            if (!OwnLimitedUser(sid) || !entry.Valid()) return false;
            string suffix = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(
                System.Text.Encoding.UTF8.GetBytes(sid.ToUpperInvariant())));
            using var lease = new Mutex(false, @"Global\Microsoft365AuthRepair.AppHistory." + suffix);
            bool held = false;
            try
            {
                try { held = lease.WaitOne(TimeSpan.FromSeconds(2)); }
                catch (AbandonedMutexException) { held = true; }
                if (!held || !OwnLimitedUser(sid)) return false;
                return SaveUnderLease(entry, previous);
            }
            finally { if (held) lease.ReleaseMutex(); }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static bool SaveUnderLease(AppOperationEntry entry, AppOperationEntry? previous)
    {
        using var key = Registry.CurrentUser.CreateSubKey(KeyPath, writable: true);
        return key is not null && SaveKey(key, entry, previous);
    }

    private static bool SaveKey(RegistryKey key, AppOperationEntry entry, AppOperationEntry? previous)
    {
        if (key.ValueCount > MaxValues) return false;
        var existing = ReadEntry(key, entry.RunId);
        if (previous is null)
        {
            if (key.ValueCount >= MaxValues || key.GetValue(entry.RunId) is not null) return false;
        }
        else if (existing != previous) return false;
        key.SetValue(entry.RunId, Encode(entry), RegistryValueKind.String);
        if (key.ValueCount > MaxEntries)
        {
            var names = key.GetValueNames();
            if (names.Length <= MaxValues)
                foreach (var old in Ordered(names.Select(name => ReadEntry(key, name)).OfType<AppOperationEntry>()).Skip(MaxEntries))
                    if (old.RunId != entry.RunId && old.Outcome != AppOperationOutcome.Started)
                        key.DeleteValue(old.RunId, throwOnMissingValue: false);
        }
        return true;
    }

    internal static bool WriteRegistryFixture(RegistryKey key)
    {
        var now = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
        var evidence = AppOperationEvidence.FromPackage(new("PRESENT", "1.2.3.4", "OK", 0), "PRESENT");
        var started = AppOperationEntry.Start(AppOperationKind.TeamsSettings, evidence, now)
            with { RunId = "0123456789abcdef0123456789abcdef" };
        var finished = started.Finish(AppOperationOutcome.SettingsRequested, now.AddMinutes(1));
        var failed = finished.ReportSignIn(SignInTrial.Fails, now.AddMinutes(2));
        var works = failed?.ReportSignIn(SignInTrial.Works, now.AddMinutes(3));
        if (failed is null || works is null || !SaveKey(key, started, null) ||
            SaveKey(key, started, null) || !SaveKey(key, finished, started) ||
            !SaveKey(key, failed, finished) || !SaveKey(key, works, failed) ||
            SaveKey(key, failed, finished)) return false;
        key.SetValue("bad-name", "{invalid", RegistryValueKind.String);
        key.SetValue("abcdefabcdefabcdefabcdefabcdefab", 17, RegistryValueKind.DWord);
        return true;
    }

    internal static bool VerifyRegistryFixture(RegistryKey key)
    {
        var read = ReadKey(key);
        var now = new DateTimeOffset(2026, 12, 4, 0, 0, 0, TimeSpan.Zero);
        return read is { State: "OK", Skipped: 2 } && read.Entries.Length == 1 &&
            read.Entries[0] is { Kind: AppOperationKind.TeamsSettings,
                Outcome: AppOperationOutcome.SettingsRequested, AppSignIn: SignInTrial.Works } row &&
            row.RunId == "0123456789abcdef0123456789abcdef" &&
            row.FirstFailureReportedUtc == now.AddMinutes(2) &&
            row.ReportedUtc == now.AddMinutes(3) &&
            key.GetValueKind("abcdefabcdefabcdefabcdefabcdefab") == RegistryValueKind.DWord &&
            key.GetValue("bad-name") is string value && value == "{invalid";
    }

    internal static AppOperationEntry? TryStart(string sid, AppOperationKind kind, AppOperationEvidence evidence)
    {
        var entry = AppOperationEntry.Start(kind, evidence, DateTimeOffset.UtcNow);
        return TrySave(sid, entry, null) ? entry : null;
    }

    internal static AppOperationEntry? TryFinish(string sid, AppOperationEntry? previous, AppOperationOutcome outcome)
    {
        if (previous is null || previous.Outcome != AppOperationOutcome.Started || outcome == AppOperationOutcome.Started) return null;
        var entry = previous.Finish(outcome, DateTimeOffset.UtcNow);
        return TrySave(sid, entry, previous) ? entry : null;
    }

    internal static AppOperationEntry? TryFinishRuntime(string sid, AppOperationEntry? previous, string result)
    {
        if (previous is null || previous.Outcome != AppOperationOutcome.Started ||
            !AppOperationEntry.KnownRuntimeResult(previous.Kind, result)) return null;
        var entry = previous.FinishRuntime(result, DateTimeOffset.UtcNow);
        return TrySave(sid, entry, previous) ? entry : null;
    }

    internal static AppOperationEntry? TryObserve(string sid, AppOperationEntry? previous, AppOperationEvidence evidence)
    {
        if (previous is null || previous.FinishedUtc is null) return null;
        if (previous.After is not null) return previous;
        var entry = previous.Observe(evidence, DateTimeOffset.UtcNow);
        return entry != previous && TrySave(sid, entry, previous) ? entry : null;
    }

    internal static AppOperationEntry? TryReportSignIn(string sid, AppOperationEntry previous, SignInTrial trial)
    {
        var updated = previous.ReportSignIn(trial, DateTimeOffset.UtcNow);
        return updated is not null && TrySave(sid, updated, previous) ? updated : null;
    }

    internal static bool SelfTest()
    {
        var now = DateTimeOffset.UtcNow;
        var evidence = AppOperationEvidence.FromPackage(new("PRESENT", "1.2.3.4", "OK", 0), "PRESENT");
        var started = AppOperationEntry.Start(AppOperationKind.TeamsSettings, evidence, now);
        var complete = started.Finish(AppOperationOutcome.SettingsRequested, now.AddSeconds(1));
        var after = complete.Observe(evidence with { PackageStatus = "ATTENTION" }, now.AddSeconds(2));
        var bad = complete with { Before = evidence with { Package = "private@example.test" } };
        var outlook = AppOperationEntry.Start(OutlookKind(OutlookAction.ResetNew), evidence, now)
            .Finish(AppOperationOutcome.LocalCommandVerified, now.AddSeconds(1));
        var failed = after.ReportSignIn(SignInTrial.Fails, now.AddHours(1));
        var recovered = failed?.ReportSignIn(SignInTrial.Works, now.AddHours(3));
        var migration = AppOperationEntry.Start(OutlookKind(OutlookAction.StopLocalMigration), evidence, now)
            .Finish(AppOperationOutcome.LocalCommandVerified, now.AddSeconds(1));
        string encoded = Encode(after);
        var runtimeEvidence = AppOperationEvidence.FromWebView2(null, "PENDING");
        var runtimeStart = AppOperationEntry.Start(AppOperationKind.WebView2Setup, runtimeEvidence, now);
        var runtimeDone = runtimeStart.FinishRuntime("SETUP_EXITED_ZERO_REVIEW_REQUIRED", now.AddSeconds(1));
        var runtimeAfter = runtimeDone.Observe(AppOperationEvidence.FromWebView2(null, "PENDING"), now.AddSeconds(2));
        var init = AppOperationEntry.Start(AppOperationKind.WebView2Initialize, runtimeEvidence, now)
            .FinishRuntime("InitializedCleanupPending", now.AddSeconds(1));
        var review = AppOperationEntry.Start(AppOperationKind.WebView2ReviewPending, runtimeEvidence, now)
            .FinishRuntime("ACKNOWLEDGED", now.AddSeconds(1));
        return runtimeStart.Valid() && runtimeAfter.Valid() && init.Valid() && review.Valid() &&
            Decode(runtimeAfter.RunId, Encode(runtimeAfter)) == runtimeAfter &&
            !runtimeAfter.CanReportSignIn && !init.CanReportSignIn && !review.CanReportSignIn &&
            runtimeAfter.Format().Contains("SETUP_EXITED_ZERO_REVIEW_REQUIRED", StringComparison.Ordinal) &&
            runtimeAfter.Format().Contains("do not prove actual app sign-in", StringComparison.Ordinal) &&
            !(runtimeDone with { RuntimeResult = "private@example.test" }).Valid() &&
            !(runtimeDone with { RuntimeResult = "Initialized" }).Valid() &&
            !(init with { RuntimeResult = "0" }).Valid() &&
            !(runtimeDone with { RuntimeResult = null }).Valid() &&
            !(runtimeDone with { Before = evidence }).Valid() &&
            !(runtimeAfter with { After = evidence }).Valid() &&
            !(after with { Before = runtimeEvidence }).Valid() &&
            !(after with { RuntimeResult = "ACKNOWLEDGED" }).Valid() &&
            !runtimeStart.Finish(AppOperationOutcome.LocalCommandVerified, now).Valid() &&
            runtimeStart.Finish(AppOperationOutcome.NotVerified, now).Valid() &&
            !(runtimeEvidence with { Runtime = new("UNKNOWN", "UNKNOWN", "RegistrationNotDetected", "PENDING") }).Valid(false, true) &&
            !encoded.Contains("\"RuntimeResult\"", StringComparison.Ordinal) &&
            !encoded.Contains("\"Runtime\"", StringComparison.Ordinal) &&
            failed is not null && recovered is not null && recovered.Valid() &&
            Decode(recovered.RunId, Encode(recovered)) == recovered &&
            recovered.FirstFailureReportedUtc == now.AddHours(1) &&
            recovered.ReportedUtc == now.AddHours(3) &&
            recovered.Outcome == AppOperationOutcome.SettingsRequested &&
            recovered.After == after.After &&
            recovered.Format().Contains("exact recovery time unknown", StringComparison.Ordinal) &&
            after.SignInTarget == SignInApplication.Teams && outlook.SignInTarget == SignInApplication.NewOutlook &&
            !started.CanReportSignIn && !migration.CanReportSignIn &&
            started.ReportSignIn(SignInTrial.Works, now.AddHours(1)) is null &&
            migration.ReportSignIn(SignInTrial.Works, now.AddHours(1)) is null &&
            after.ReportSignIn(SignInTrial.NotAvailable, now.AddHours(1)) is null &&
            after.ReportSignIn(SignInTrial.Works, now) is null &&
            recovered.ReportSignIn(SignInTrial.Fails, now.AddHours(2)) is null &&
            !(after with { AppSignIn = SignInTrial.Works }).Valid() &&
            !(failed with { FirstFailureReportedUtc = null }).Valid() &&
            !(after with { ReportedUtc = now }).Valid() &&
            !encoded.Contains("\"AppSignIn\"", StringComparison.Ordinal) &&
            Decode(after.RunId, encoded)?.AppSignIn == SignInTrial.Unknown &&
            started.Valid() && complete.Valid() && after.Valid() && outlook.Valid() &&
            Decode(after.RunId, encoded) == after &&
            Decode(started.RunId, Encode(started)) == started &&
            Decode(Guid.NewGuid().ToString("N"), encoded) is null &&
            Decode(after.RunId, encoded.Replace("\"Schema\":1", "\"Schema\":2", StringComparison.Ordinal)) is null &&
            Decode(after.RunId, new string('x', MaxChars + 1)) is null &&
            !bad.Valid() &&
            !((complete with { Outcome = AppOperationOutcome.LocalCommandVerified }).Valid()) &&
            !((outlook with { Outcome = AppOperationOutcome.SettingsRequested }).Valid()) &&
            !((complete with { FinishedUtc = now.AddSeconds(-1) }).Valid()) &&
            !((after with { ObservedUtc = now }).Valid()) &&
            !((complete with { Kind = (AppOperationKind)999 }).Valid()) &&
            started.Observe(evidence, now.AddSeconds(3)) == started &&
            complete.Observe(evidence, now) == complete &&
            after.Observe(evidence, now.AddSeconds(4)) == after &&
            !encoded.Contains("example.test", StringComparison.Ordinal) &&
            complete.Format().Contains("Actual app sign-in: NOT VERIFIED", StringComparison.Ordinal);
    }
}
