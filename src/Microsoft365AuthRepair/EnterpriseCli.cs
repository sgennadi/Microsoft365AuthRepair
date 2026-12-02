using System.Text;
using System.Text.Json;
using System.Threading;

namespace Microsoft365AuthRepair;

// Public read-only CLI. The GUI executable writes JSON only to an explicitly
// redirected standard output; the caller owns the output file and its ACL.
internal static class EnterpriseCli
{
    internal const int NoFinding = 0, Review = 10, Incomplete = 20,
        InvalidArguments = 2, Failed = 3;
    internal const int DeadlineSeconds = 75;

    internal static bool TryParse(string[] args, out bool machine)
    {
        machine = args.Length >= 2 && args[1] == "--machine";
        return args.Length >= 1 && args[0] == "--check" &&
            (args.Length == 1 ||
             args.Length == 2 && args[1] is ("--json" or "--machine") ||
             args.Length == 3 && machine && args[2] == "--json");
    }

    internal static int Classify(bool incomplete, bool review) =>
        incomplete ? Incomplete : review ? Review : NoFinding;

    private static string Status(int code) => code switch
    {
        NoFinding => "NO_FINDING_IN_CHECKED_SCOPE",
        Review => "REVIEW_REQUIRED",
        Incomplete => "INCOMPLETE",
        _ => "FAILED"
    };

    private static string State(string? value, params string[] allowed) =>
        value is not null && allowed.Contains(value, StringComparer.Ordinal) ? value : "UNKNOWN";

    private static object Device(TpmBitLockerSnapshot d) => new
    {
        tpm_present = State(d.TpmPresent, "YES", "NO"),
        tpm_ready = d.TpmReady,
        tpm_locked_out = State(d.TpmLockedOut, "YES", "NO", "NOT_APPLICABLE"),
        bitlocker_protection = State(d.OsVolumeProtection, "ON", "OFF"),
        bitlocker_conversion = State(d.OsVolumeConversion, "FULLY_DECRYPTED", "FULLY_ENCRYPTED",
            "ENCRYPTING", "DECRYPTING", "ENCRYPTION_PAUSED", "DECRYPTION_PAUSED"),
        secure_boot = State(d.SecureBootState, "ON", "OFF", "UNSUPPORTED"),
        memory_integrity = State(d.MemoryIntegrityRuntime, "RUNNING", "NOT_RUNNING"),
        domain_join = State(d.DomainJoinStatus, "YES", "NO"),
        writable_dc = State(d.WritableDcStatus, "AVAILABLE", "NOT_FOUND", "NOT_APPLICABLE"),
        needs_tpm_review = d.NeedsTpmReview,
        needs_attestation_review = d.NeedsAttestationReview,
        needs_bitlocker_review = d.NeedsBitLockerReview
    };

    private static object? Policy(EnterprisePolicySnapshot? p, bool machine) => p is null ? null : new
    {
        appx_block_non_admin = p.AppxBlockNonAdmin.ToString(),
        workplace_join_block = p.WorkplaceJoinBlock.ToString(),
        fslogix_enabled = p.FslogixEnabled.ToString(),
        fslogix_roam_identity = p.FslogixRoamIdentity.ToString(),
        office_signin_policy = machine ? null : p.OfficeSignInPolicy.ToString(),
        office_signin_local = machine ? null : p.OfficeSignInLocal.ToString(),
        disable_aad_wam_policy = machine ? null : p.DisableAadWamPolicy.ToString(),
        disable_aad_wam_local = machine ? null : p.DisableAadWamLocal.ToString(),
        disable_adal_atop_wam_policy = machine ? null : p.DisableAdalAtopWamPolicy.ToString(),
        disable_adal_atop_wam_local = machine ? null : p.DisableAdalAtopWamLocal.ToString(),
        review_required = p.NeedsRepairReview
    };

    private static object? Office(OfficeLicenseSnapshot? o, OfficeActivationHealth? a, bool machine) =>
        o is null ? null : new
        {
            click_to_run_inventory_detected = o.Installed,
            product_family = State(o.ProductFamily, "Microsoft 365 Apps subscription",
                "Office volume / LTSC", "Office / Project / Visio Retail", "Unidentified Click-to-Run edition"),
            shared_computer_activation = o.SharedComputerActivation,
            device_based_licensing = o.DeviceBasedLicensing,
            user_scope_checked = !machine && o.UserLicenseScopeChecked,
            vnext_selected = machine ? null : o.VNextSelected,
            activation_verified = machine ? null : a?.VerifiedActivation,
            activation_review = machine ? null : a?.RequiresReview
        };

    private static object? Profile(UserProfileHealthSnapshot? p) => p is null ? null : new
    {
        context = State(p.Context, "CURRENT_USER", "WRONG_USER", "UNVERIFIED"),
        type = State(p.ProfileType, "LOCAL", "ROAMING", "MANDATORY", "TEMPORARY"),
        hive = State(p.Hive, "LOADED", "MISSING", "DENIED"),
        local_path_prerequisites_verified = p.ReadyForCleanup,
        profile_root = DirectoryState(p.ProfileRoot),
        local_app_data = DirectoryState(p.LocalAppData),
        broker_cache = DirectoryState(p.Broker),
        identity_cache = DirectoryState(p.IdentityCache),
        one_auth = DirectoryState(p.OneAuth),
        token_cache = DirectoryState(p.TokenCache),
        token_accounts = DirectoryState(p.TokenAccounts)
    };

    private static string DirectoryState(string state) =>
        State(state, "ACCESSIBLE", "MISSING", "DENIED", "REDIRECTED", "NOT_DIRECTORY");

    private static object? Wam(string? report)
    {
        if (report is null) return null;
        var result = WamHealthAnalysis.Evaluate(report, true);
        var join = WindowsJoinEvidence.FromReport(report, true);
        // Never serialize Details, Findings, labels, raw reports or values.
        // The evaluator has a fixed list of signal keys and enum states.
        return new
        {
            level = result.Level.ToString(),
            join = join.Kind.ToString(),
            workplace_joined = join.WorkplaceJoined,
            default_authority = join.WamAuthority,
            prt = State(WindowsJoinEvidence.ReadField(report, "AzureAdPrt"), "YES", "NO"),
            token_event_state = result.TokenEventState,
            signals = result.Signals.ToDictionary(s => s.Key, s => s.State.ToString())
        };
    }

    private static string ServiceState(WamServiceSnapshot? s) => s?.NeedsCoreReview == true
        ? "REVIEW" : s?.CoreReadyForReview == true ? "NO_BLOCKING_CONFIG" : "UNKNOWN";

    private sealed record Output(int Code, string Json);

    private static Output Build(bool machine, string context, string[] missing,
        bool review = false, ReadOnlyDiagnosticResult? scan = null,
        TpmBitLockerSnapshot? device = null, EnterprisePolicySnapshot? policy = null,
        OfficeLicenseSnapshot? office = null, WamServiceSnapshot? services = null)
    {
        var code = Classify(missing.Length != 0, review);
        var p = scan?.Preflight;
        // This is a separate CLI schema; anonymous report serialization and
        // transport are deliberately not called from this execution path.
        var json = JsonSerializer.Serialize(new
        {
            schema = "microsoft365-auth-repair-cli/v1",
            scope = machine ? "MACHINE" : "CURRENT_USER",
            status = Status(code),
            exit_code = code,
            user_context = context,
            read_only = true,
            sign_in_verified = false,
            review_required = review,
            unverified_sections = missing.Distinct(StringComparer.Ordinal).OrderBy(x => x, StringComparer.Ordinal).ToArray(),
            wam = machine ? null : Wam(scan?.WamReport),
            office = Office(office ?? scan?.OfficeLicense, scan?.OfficeActivation, machine),
            device = Device(device ?? scan?.DeviceProtection ?? TpmBitLockerSnapshot.Unknown),
            enterprise_settings = Policy(policy ?? p?.EnterprisePolicy, machine),
            profile = machine ? null : Profile(p?.ProfileHealth),
            wam_services = ServiceState(services ?? p?.Services),
            network = machine || p is null ? null : new
            {
                https_reachable = p.MicrosoftLoginReachable,
                clock_acceptable = p.ClockAcceptable
            }
        });
        return new(code, json);
    }

    private static bool DeviceReview(TpmBitLockerSnapshot d) =>
        d.NeedsTpmReview || d.NeedsAttestationReview || d.NeedsBitLockerReview ||
        d.DomainJoinStatus == "YES" && d.WritableDcStatus == "NOT_FOUND";

    private static bool DeviceCoreKnown(TpmBitLockerSnapshot d) =>
        d.TpmPresent is "YES" or "NO" &&
        (d.TpmPresent == "NO" || d.TpmReady is not null) &&
        d.OsVolumeProtection is "ON" or "OFF" &&
        d.SecureBootState is "ON" or "OFF" or "UNSUPPORTED";

    private static async Task<Output> CaptureAsync(bool machine, CancellationToken ct)
    {
        if (machine)
        {
            // No user WAM, user license files, HKCU or user-profile reads in
            // SYSTEM / machine-only mode. These checks do not validate login.
            var devices = IsolatedDeviceProbe.CaptureAsync(cancellationToken: ct);
            var serviceTask = WamServiceProbe.CaptureAsync(ct);
            var policies = EnterprisePolicyProbe.Capture(false);
            var office = OfficeLicenseDiagnostics.Capture(false);
            var run = await devices.ConfigureAwait(false);
            var services = await serviceTask.ConfigureAwait(false);
            var missing = run.UnverifiedParts.ToList();
            if (!DeviceCoreKnown(run.Snapshot)) missing.Add("DEVICE_CORE");
            if (!policies.FullyReadForScope(false)) missing.Add("ENTERPRISE_SETTINGS");
            if (ServiceState(services) == "UNKNOWN") missing.Add("WAM_SERVICES");
            return Build(true, "NOT_REQUESTED", missing.ToArray(),
                DeviceReview(run.Snapshot) || policies.NeedsRepairReview ||
                services?.NeedsCoreReview == true, device: run.Snapshot, policy: policies,
                office: office, services: services);
        }

        // Reuse the same interactive token rules as User Profile Health.
        // Reject service identities and elevated different/unknown desktops.
        var context = UserProfileHealth.CurrentContext();
        if (context != "CURRENT_USER")
            return Build(false, State(context, "WRONG_USER", "UNVERIFIED"),
                ["CURRENT_USER_CONTEXT"]);

        var scan = await ReadOnlyDiagnosticScan.RunAsync(true, null, ct).ConfigureAwait(false);
        var p = scan.Preflight;
        var missingUser = scan.UnverifiedSections.ToList();
        if (scan.ReachedDeadline) missingUser.Add("DEADLINE");
        if (!DeviceCoreKnown(scan.DeviceProtection)) missingUser.Add("DEVICE_CORE");
        if (p?.EnterprisePolicy?.FullyReadForScope(true) != true) missingUser.Add("ENTERPRISE_SETTINGS");
        if (p?.ProfileHealth?.Context != "CURRENT_USER") missingUser.Add("PROFILE_CONTEXT");
        if (ServiceState(p?.Services) == "UNKNOWN") missingUser.Add("WAM_SERVICES");
        if (p?.MicrosoftLoginReachable is null || p?.ClockAcceptable is null)
            missingUser.Add("NETWORK_OR_CLOCK");
        if (scan.OfficeLicense?.Installed == true && scan.OfficeActivation is null)
            missingUser.Add("OFFICE_ACTIVATION");
        var wam = WamHealthAnalysis.Evaluate(scan.WamReport, true);
        if (wam.TokenEventState == "UNVERIFIED") missingUser.Add("WAM_TOKEN_EVENTS");
        var decision = SmartRepairEngine.Evaluate(wam, scan.OfficeLicense, p, true, scan.DeviceProtection);
        bool review = wam.Level != WamHealthLevel.Healthy ||
            decision.Action is not (SmartRepairAction.None or SmartRepairAction.VerifyAppSignIn) ||
            p?.NeedsPolicyReview == true || p?.Services?.NeedsCoreReview == true ||
            p?.ProfileHealth is { ReadyForCleanup: false } ||
            DeviceReview(scan.DeviceProtection) || scan.OfficeActivation?.RequiresReview == true;
        return Build(false, context, missingUser.ToArray(), review, scan);
    }

    internal static int Run(string[] args)
    {
        if (!TryParse(args, out var machine)) return InvalidArguments;
        try
        {
            using var stdout = Console.OpenStandardOutput();
            if (ReferenceEquals(stdout, Stream.Null) || !stdout.CanWrite) return Failed;
            using var cancellation = new CancellationTokenSource(TimeSpan.FromSeconds(DeadlineSeconds));
            Output result;
            try
            {
                result = Task.Run(() => CaptureAsync(machine, cancellation.Token))
                    .WaitAsync(cancellation.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                result = Build(machine, machine ? "NOT_REQUESTED" : "UNVERIFIED", ["DEADLINE"]);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                result = Build(machine, machine ? "NOT_REQUESTED" : "UNVERIFIED", ["PROVIDER_FAILURE"]);
            }
            using var writer = new StreamWriter(stdout, new UTF8Encoding(false), 1024, leaveOpen: true);
            writer.WriteLine(result.Json);
            writer.Flush();
            return result.Code;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Do not print exception details, file paths or identity strings.
            return Failed;
        }
    }

    internal static bool SelfTest()
    {
        if (!TryParse(["--check"], out var machine) || machine ||
            !TryParse(["--check", "--json"], out machine) || machine ||
            !TryParse(["--check", "--machine", "--json"], out machine) || !machine ||
            TryParse(["--check", "--repair"], out _) ||
            TryParse(["--check", "--machine", "file.json"], out _) ||
            TryParse(["--check", "--json", "--machine"], out _) ||
            Classify(false, false) != 0 || Classify(false, true) != 10 ||
            Classify(true, true) != 20 || Classify(true, false) != 20) return false;
        var output = Build(true, "NOT_REQUESTED", ["DEVICE_CORE"], true,
            device: TpmBitLockerSnapshot.Unknown with { TpmPresent = "secret@example.test" },
            policy: EnterprisePolicySnapshot.Unknown with { DisableAadWamLocal = PolicyValue.One });
        using var parsed = JsonDocument.Parse(output.Json);
        var root = parsed.RootElement;
        var userWam = JsonSerializer.Serialize(Wam("WamTokenEventState: ACCOUNT_MISMATCH_OBSERVED\nAccount: private@example.test"));
        using var userParsed = JsonDocument.Parse(userWam);
        return userParsed.RootElement.GetProperty("token_event_state").GetString() == "ACCOUNT_MISMATCH_OBSERVED" &&
            !userWam.Contains("private@example.test", StringComparison.Ordinal) &&
            output.Code == Incomplete && root.GetProperty("exit_code").GetInt32() == 20 &&
            root.GetProperty("schema").GetString() == "microsoft365-auth-repair-cli/v1" &&
            root.GetProperty("scope").GetString() == "MACHINE" &&
            !root.GetProperty("sign_in_verified").GetBoolean() &&
            root.GetProperty("wam").ValueKind == JsonValueKind.Null &&
            root.GetProperty("profile").ValueKind == JsonValueKind.Null &&
            root.GetProperty("enterprise_settings").GetProperty("disable_aad_wam_local").ValueKind == JsonValueKind.Null &&
            root.GetProperty("device").GetProperty("tpm_present").GetString() == "UNKNOWN" &&
            !output.Json.Contains("secret@example.test", StringComparison.Ordinal);
    }
}
