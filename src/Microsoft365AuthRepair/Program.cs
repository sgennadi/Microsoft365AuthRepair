using System.Windows.Forms;

namespace Microsoft365AuthRepair;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        try
        {
            if (!OperatingSystem.IsWindows()) return 2;
            if (args.Length > 0 && args[0] == "--check")
                return EnterpriseCli.Run(args);
            if (args.Length == 5 && args[0] == "--worker")
                return Scheduling.Worker(args[1], args[2], args[3], args[4]);
            if (args.Length == 2 && args[0] == "--update-helper")
                return UpdateHandoff.RunHelper(args[1]);
            if (args.Length == 1 && args[0] == "--update-workspace-self-test")
                return ProtectedUpdateWorkspace.RunIntegrationTest();
            // Internal only. Fixed, read-only stages for bounded native
            // Windows WMI/TPM providers; no identity or account changes.
            if (args.Length == 6 && args[0] == "--native-task-register")
                return NativeTaskScheduler.RunRegisterWorker(args[1], args[2], args[3], args[4], args[5]);
            if (args.Length == 4 && args[0] == "--native-task-delete-own")
                return NativeTaskScheduler.RunDeleteOwnWorker(args[1], args[2], args[3]);
            if (args.Length == 2 && args[0] == "--native-task-inventory")
                return NativeTaskScheduler.RunInventoryWorker(args[1]);
            if (args.Length == 2 && args[0] == "--history-fixture-read")
                return HistoryRegistryFixture.ReadChild(args[1]);
            if (args.Length == 1 && args[0] == "--read-only-task-scheduler")
                return NativeTaskScheduler.RunReadOnlyProbe();
            if (args.Length == 3 && args[0] == "--native-wam-deployment")
                return NativeWamDeployment.RunWorker(args[1], args[2]);
            if (args.Length == 2 && args[0] == "--read-only-onedrive-installer")
                return OneDriveInstallerTrust.RunWorker(args[1]);
            if (args.Length == 2 && args[0] == "--read-only-webview2-installer")
                return OneDriveInstallerTrust.RunWebViewWorker(args[1]);
            if (args.Length == 1 && args[0] == "--webview2-init-probe")
                return WebView2InitializationProbe.RunWorker();
            if (args.Length == 1 && args[0] == "--webview2-loader-self-test")
                return WebView2InitializationProbe.LoaderSmokeTest();
            if (args.Length == 1 && args[0] == "--onedrive-installer-rejection-self-test")
                return OneDriveInstallerTrust.NativeRejectionSelfTest() ? 0 : 1;
            if (args.Length == 2 && args[0] == "--onedrive-installer-positive-self-test")
                return OneDriveInstallerTrust.NativePositiveSelfTest(args[1]);
            if (args.Length == 2 && args[0] == "--webview2-installer-positive-self-test")
                return OneDriveInstallerTrust.NativePositiveSelfTest(args[1], webView: true);
            if (args.Length == 2 && args[0] == "--read-only-appx")
                return NativeAppxProbe.RunWorker(args[1]);
            if (args.Length == 1 && args[0] == "--read-only-outlook-process-health")
                return OutlookProcessHealth.RunWorker();
            if (args.Length == 1 && args[0] == "--read-only-profile-health")
                return UserProfileHealth.RunWorker();
            if (args.Length == 1 && args[0] == "--read-only-desktop-environment")
                return DesktopEnvironmentProbe.RunWorker();
            // Explicit active DPAPI test; never part of automatic Check.
            if (args.Length == 1 && args[0] == "--dpapi-current-user-probe")
                return DpapiProbe.RunWorker();
            if (args.Length == 1 && args[0] == "--read-only-wam-services")
                return WamServiceProbe.RunReadOnlyWorker();
            if (args.Length == 3 && args[0] == "--read-only-event-log")
                return WindowsEventLogProbe.RunReadOnlyWorker(args[1], args[2]);
            if (args.Length == 4 && args[0] == "--read-only-live-signin")
                return LiveSignInProbe.RunWorker(args[1], args[2], args[3]);
            if (args.Length == 2 && args[0] == "--read-only-device-probe")
                return IsolatedDeviceProbe.RunReadOnlyWorker(args[1]);
            // First-logon auto-repair was removed: users without an existing
            // Windows profile have no previous WAM cache to recover.
            if (args.Length == 2 && args[0] == "--ui-visual-self-test")
                return UiVisualFixture.Run(args[1]);
            if (args.Length == 1 && args[0] == "--ui-self-test")
            {
                Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                using var form = new MainForm(uiSelfTest: true);
                using var updater = new UpdateCenter();
                using var reports = new DiagnosticsCenter(uiSelfTest: true);
                using var sendReview = new ReportSendDialog(
                    new PreparedDiagnostic("00000000-0000-4000-8000-000000000001", "{}"), null);
                using var taskStatus = new AllUsersTaskStatusForm();
                using var entraReview = new EntraSignInReviewDialog();
                using var tpmInspector = new TpmBitLockerDialog(TpmBitLockerSnapshot.Unknown);
                using var wizard = new AllUsersWizard(ScheduledWorkerMode.Exe,
                    initialScheduleOnly: false, elevated: false);
                using var signInGuide = new SignInErrorDialog();
                using var volumeLicensing = new OfficeVolumeLicenseForm();
                using var advancedSecurity = new DeviceSecurityAdvancedForm();
                using var outlookTools = new OutlookToolsForm(
                    new DesktopUser("UI self-test", "", false), elevated: true);
                form.CreateControl();
                updater.CreateControl();
                reports.CreateControl();
                sendReview.CreateControl();
                wizard.CreateControl();
                taskStatus.CreateControl();
                entraReview.CreateControl();
                tpmInspector.CreateControl();
                signInGuide.CreateControl();
                volumeLicensing.CreateControl();
                advancedSecurity.CreateControl();
                outlookTools.CreateControl();
                // On a headless Windows CI runner the GUI has no console.
                // Record boolean test names only; never log user identities.
                var tests = new (string Name, Func<bool> Run)[]
                {
                    ("Compact main minimum size", () => form.MinimumSize.Width >= 480 &&
                        form.MinimumSize.Height >= 300),
                    ("Responsive Setup and Language header", form.HeaderLayoutSelfTest),
                    ("Advanced workspace grouping and adaptive geometry", form.AdvancedWorkspaceSelfTest),
                    ("Shared application tools footer and adaptive button widths", AppToolsLayout.SelfTest),
                    ("Modern button nonoverlapping LTR/RTL content at 100/125/150/200 percent DPI", ModernButton.ContentBoundsSelfTest),
                    ("Compact default mode, update access and shared repair guards", form.SimpleModeSelfTest),
                    ("Direct current-user / wizard-only all-users mode", form.ScopeWorkflowSelfTest),
                    ("Main icon", () => UiIcons.Verify(form)),
                    ("Updater icon", () => UiIcons.Verify(updater)),
                    ("Reports icon", () => UiIcons.Verify(reports)),
                    ("Local report queue and repair logs", () => reports.HasLocalUtilities),
                    ("Send review icon", () => UiIcons.Verify(sendReview)),
                    ("Wizard icon", () => UiIcons.Verify(wizard)),
                    ("Sign-in guide window icon", () => UiIcons.HasBrandIcon &&
                        signInGuide.Icon is not null && signInGuide.ShowIcon),
                    ("Volume licensing icon", () => UiIcons.Verify(volumeLicensing)),
                    ("Entra review icon", () => UiIcons.Verify(entraReview)),
                    ("TPM inspector icon", () => UiIcons.Verify(tpmInspector)),
                    ("Device Advanced icon", () => UiIcons.Verify(advancedSecurity)),
                    ("Responsive geometry", ResponsiveLayout.SelfTest),
                    ("Main-window automatic height and scroll geometry",
                        () => form.AutoHeightLayoutSelfTest),
                    ("Updater channel precedence", UpdaterIntegration.SelfTest),
                    ("Updater default channel", () => updater.IncludesPreviews == UpdaterIntegration.InstalledIsPreview),
                    ("Update notes layout", () => updater.ChangeListHasSeparateLines),
                    ("Review approval default", () => sendReview.ConsentInitiallyChecked &&
                        sendReview.ConfirmedIssue is null),
                    ("Review JSON is unselected and can be copied manually",
                        () => sendReview.PreviewStartsUnselected),
                    ("WAM Office results, journal toggle and main viewport",
                        form.ResultsAndScrollLayoutSelfTest),
                    ("Failed repair details stay visible without diagnostic scan",
                        form.RepairDetailsVisibilitySelfTest),
                    ("All users wizard", AllUsersWizard.SelfTest),
                    ("Read-only task status window", taskStatus.SelfTest),
                    ("Task history reconciliation", TaskRunHistory.SelfTest),
                    ("Failed WAM selected retry guards", TaskRetryService.SelfTest),
                    ("Smart repair evidence priority", SmartRepairEngine.SelfTest),
                    ("Guided WAM repair common preflight and freshness gate", SmartRepairEngine.GuidedGateSelfTest),
                    ("Root Cause Analyzer ranking, app scope and unknown-evidence guards", RootCauseAnalyzer.SelfTest),
                    ("Combined evidence correlations, freshness and attribution guards", RootCauseCorrelation.SelfTest),
                    ("Outlook Loading and sign-in loop routing, scope and no-reset safeguards", OutlookLoadingAnalyzer.SelfTest),
                    ("Smart Repair 2.0 scenario routing and guarded escalation", SmartRepairEngine.ScenarioSelfTest),
                    ("Sign-in symptoms input and local-only evidence", SignInSymptomsDialog.SelfTest),
                    ("Explicit application sign-in attribution and unresolved case guards", AppSignInAttribution.SelfTest),
                    ("Native Windows event log fixed query, scope filtering and protocol", WindowsEventLogProbe.SelfTest),
                    ("Live sign-in fixed user/time query, bounded protocol and GUID privacy", LiveSignInProbe.SelfTest),
                    ("Live sign-in repeated-code advisory, ambiguity, coverage and privacy", SignInRepetitionAnalyzer.SelfTest),
                    ("Authentication timeline time window, mixed sources, coverage and privacy", AuthenticationTimeline.SelfTest),
                    ("Live sign-in monitor idle and wrong-user UI guards", LiveSignInMonitorForm.SelfTest),
                    ("WAM event 1098 account mismatch, scoping and sample comparison", WamTokenSample.SelfTest),
                    ("Windows event log viewer and controls", WindowsEventLogForm.SelfTest),
                    ("Before/after typed evidence, timing and correlation", RepairComparison.SelfTest),
                    ("Post-repair directional evidence, context, coverage and independent outcome", PostRepairVerification.SelfTest),
                    ("Before/after comparison viewer", RepairComparisonForm.SelfTest),
                    ("Local repair history schema, bounds and timeline validation", LocalRepairHistory.SelfTest),
                    ("Isolated HKCU history persistence across processes, malformed rows, stale report refusal and cleanup", HistoryRegistryFixture.SelfTest),
                    ("Local repair history viewer", LocalRepairHistoryForm.SelfTest),
                    ("Recent repair advisory scope, action and supersession", RecentRepairAdvice.SelfTest),
                    ("Outlook Loading history ordering, report timing, scope and advisory-only plan", LoadingHistoryReview.SelfTest),
                    ("Recovery plan order, partial scan and reported sign-in", RecoveryPlan.SelfTest),
                    ("Recovery plan read-only viewer", RecoveryPlanForm.SelfTest),
                    ("Outlook and Teams operation history schema and outcome validation", AppOperationHistory.SelfTest),
                    ("Read-only preflight safety", RepairPreflightProbe.SelfTest),
                    ("OneDrive fixed paths, policy and action guards", OneDriveRepairService.SelfTest),
                    ("OneDrive UI action eligibility without mutation", OneDriveRepairForm.SelfTest),
                    ("OneDrive persistent recovery observation schema and delayed result", OneDriveRecoveryHistory.SelfTest),
                    ("OneDrive installer verification policy and worker result validation", OneDriveInstallerTrust.SelfTest),
                    ("WebView2 registration, PE architecture and update-policy evidence", WebView2RuntimeProbe.SelfTest),
                    ("WebView2 installer identity and architecture selection", WebView2InstallerTrust.SelfTest),
                    ("WebView2 tools scope and idle controls", WebView2ToolsForm.SelfTest),
                    ("WebView2 initialization result and override guards", WebView2InitializationProbe.SelfTest),
                    ("WebView2 missing Runtime installation and pending-record guards", WebView2SetupService.SelfTest),
                    ("Enterprise registry evidence, wrong-user exclusion and classification", EnterprisePolicyProbe.SelfTest),
                    ("Enterprise CLI argument, status and privacy schema", EnterpriseCli.SelfTest),
                    ("Native WAM service status and conservative classification", WamServiceProbe.SelfTest),
                    ("Native AppX evidence, fixed families and strict worker protocol", NativeAppxProbe.SelfTest),
                    ("WAM services viewer", WamServiceForm.SelfTest),
                    ("Microsoft network classification and fixed destinations", MicrosoftNetworkProbe.SelfTest),
                    ("Network Diagnostics 2.0 interpretation, privacy and Smart Repair guard", NetworkAssessment.SelfTest),
                    ("Delayed recovery observation chronology and legacy history", RecoveryObservation.SelfTest),
                    ("Network and time viewer", MicrosoftNetworkForm.SelfTest),
                    ("Office subscription activation parser and native-only default", OfficeActivationProbe.SelfTest),
                    ("Explicit optional subscription tool UI", OfficeSubscriptionCheckForm.SelfTest),
                    ("Native TPM 2.0 lockout read-only command and response validation", NativeTpmLockout.SelfTest),
                    ("BitKeyBridge-style Graph session policy", GraphSignInSession.SelfTest),
                    ("Optional Entra review UI", entraReview.SelfTest),
                    ("TPM and BitLocker local-only diagnostics", TpmBitLockerSnapshot.SelfTest),
                    ("TPM inspector responsive controls", tpmInspector.SelfTest),
                    ("Sign-in error codes", SignInIssueAdvisor.SelfTest),
                    ("Expanded Entra error catalog, multilingual guidance and repair safeguards", EntraErrorCatalog.SelfTest),
                    ("Sign-in guide", SignInErrorDialog.SelfTest),
                    ("Microsoft Learn knowledge base", SignInKnowledgeBase.SelfTest),
                    ("Native vNext license checks", OfficeLicenseDiagnostics.SelfTest),
                    ("Shared computer activation and token-roaming configuration categories", SharedComputerActivationProbe.SelfTest),
                    ("Office 2024 Volume product identity", OfficeVolumeLicensing.SelfTest),
                    ("Office report evidence privacy", OfficeDiagnosticEvidence.SelfTest),
                    ("Volume licensing UI", OfficeVolumeLicenseForm.SelfTest),
                    ("WAM health analysis", WamHealthAnalysis.SelfTest),
                    ("Windows join classification, PRT applicability and sanitized dsreg fields", WindowsJoinEvidence.SelfTest),
                    ("Current-user profile health, fixed cache paths and cleanup guards", UserProfileHealth.SelfTest),
                    ("Remote desktop and FSLogix categorical current-user evidence", DesktopEnvironmentProbe.SelfTest),
                    ("FSLogix storage metadata, documented mode categories and privacy guards", FsLogixStorageProbe.SelfTest),
                    ("FSLogix recorded Windows errors, status pairing and bounded reads", FsLogixRecordedError.SelfTest),
                    ("WTS local state and advisory matching account labels", WtsSessionProbe.SelfTest),
                    ("DPAPI fixed result protocol and elevated-context refusal", DpapiProbe.SelfTest),
                    ("DPAPI explicit-test UI and wrong-context guard", DpapiProbeForm.SelfTest),
                    ("Outlook tools user context and safe plans", OutlookToolsService.SelfTest),
                    ("Outlook process health bounded window observation and protocol", OutlookProcessHealth.SelfTest),
                    ("Smart Repair Outlook evidence freshness and no escalation", OutlookDecisionEvidence.SelfTest),
                    ("Classic Outlook typed profile and Autodiscover guidance without escalation", ClassicOutlookReview.SelfTest),
                    ("Classic Outlook profile and Autodiscover categorical read-only evidence", ClassicOutlookProfileProbe.SelfTest),
                    ("Autodiscover network plan, credential-free transport and status classification", OutlookAutodiscoverProbe.SelfTest),
                    ("Autodiscover network opt-in controls and user isolation", OutlookAutodiscoverForm.SelfTest),
                    ("Outlook tools responsive controls and disabled wrong-user actions", outlookTools.SelfTest),
                    ("Teams local evidence and repair settings guards", TeamsToolsService.SelfTest),
                    ("Teams tools wrong-user controls", TeamsToolsForm.SelfTest),
                    ("Deep WAM Repair plan and safety guards", Repair.TokenBrokerReinstallSelfTest),
                    ("Local repair log correlation and bounded HRESULT details", RepairLog.SelfTest),
                    ("Bounded read-only scan", ReadOnlyDiagnosticScan.SelfTest),
                    ("Monotonic diagnostic timings, duplicate and late completion guards", DiagnosticPerformanceTracker.SelfTest),
                    ("Parallel WAM diagnostic deadlines and fresh retry", Repair.DiagnosticDeadlineSelfTest),
                    ("Isolated provider security and timeout rules", IsolatedDeviceProbe.SelfTest),
                    ("Secure Boot and virtual-guest classification", PlatformSecurityProbe.SelfTest),
                    ("Live stage-only activity and copy log", ActivityJournalView.SelfTest),
                    ("Main activity panel", () => form.HasActivityJournal),
                    ("Local-only Entra key evidence", EntraKeySignals.SelfTest),
                    ("WAM result card", DiagnosticResultCard.SelfTest),
                    ("TPM and BitLocker main card", DeviceSecurityCard.SelfTest),
                    ("Main screen TPM link", () => form.HasDeviceSecuritySection),
                    ("Live device evidence and compact Cancel link", () =>
                        form.HasLiveDeviceSecurityAndCompactCancel),
                    ("What's New format", UpdateUiText.SelfTest),
                    ("Diagnostic payload", M365DiagnosticPayload.SelfTest),
                    ("Anonymous case metadata compatibility and privacy", DiagnosticCaseMetadata.SelfTest),
                    ("Optional anonymous case metadata selection", DiagnosticsCenter.CaseSelectionSelfTest),
                    ("UI health self-test excludes startup update receipt and backup lifecycle", () => !form.StartupUpdateActionsEnabled),
                    ("Updater helper", UpdateHandoff.SelfTest),
                    ("Advanced security commands and recovery-key restrictions",
                        DeviceSecurityAdvancedActions.SelfTest),
                    ("Advanced security explicit confirmation and buttons",
                        advancedSecurity.SelfTest),
                    ("User scope", UserScopeSupport.SelfTest),
                    ("Observed parallel same-user sessions", RepairSessionScope.SelfTest),
                    ("WAM cross-session mutex naming, contention and abandonment", WamRepairLease.SelfTest),
                    ("Scheduled worker resource", Scheduling.SelfTest),
                    ("Native scheduler fixed plan, bounded protocol and own-task guards", NativeTaskScheduler.SelfTest),
                    ("Protected worker maintenance rules", ScheduledWorkerMaintenance.SelfTest),
                    ("Legacy logon cleanup", FirstLogonDeployment.SelfTest),
                    ("Main buttons", () => UiTheme.VerifyButtons(form, 5)),
                    ("Updater buttons", () => UiTheme.VerifyButtons(updater, 4)),
                    ("Reports buttons", () => UiTheme.VerifyButtons(reports, 3)),
                    ("Review buttons", () => UiTheme.VerifyButtons(sendReview, 2)),
                    ("Wizard buttons", () => UiTheme.VerifyButtons(wizard, 3)),
                    ("Task status buttons", () => UiTheme.VerifyButtons(taskStatus, 2)),
                    ("Sign-in guide buttons", () => UiTheme.VerifyButtons(signInGuide, 1)),
                    ("Volume licensing buttons", () => UiTheme.VerifyButtons(volumeLicensing, 2)),
                    ("Entra review buttons", () => UiTheme.VerifyButtons(entraReview, 4)),
                    ("TPM inspector buttons", () => UiTheme.VerifyButtons(tpmInspector, 2)),
                    ("Advanced device security buttons", () =>
                        UiTheme.VerifyButtons(advancedSecurity, 7))
                };
                var outcomes = new List<string>();
                bool passed = true;
                foreach (var test in tests)
                {
                    try
                    {
                        bool ok = test.Run();
                        outcomes.Add(test.Name + ": " + (ok ? "PASS" : "FAIL"));
                        passed &= ok;
                    }
                    catch (Exception error)
                    {
                        outcomes.Add(test.Name + ": EXCEPTION " + error.GetType().Name);
                        passed = false;
                    }
                }
                File.WriteAllLines(Path.Combine(Path.GetTempPath(), "Microsoft365AuthRepair-UiTest.txt"), outcomes);
                return passed ? 0 : 2;
            }
            // Post-UAC launch selects All users only. It never starts repair
            // or full reset automatically; the operator must confirm again.
            // UAC option propagation is restricted to these literal flags;
            // no arbitrary command line is accepted for bulk user actions.
            var allOptions = args.Length >= 1 && args[0] == "--all-users"
                ? args.Skip(1).ToArray() : [];
            bool hasWamReview = allOptions.Contains("--review-wam", StringComparer.Ordinal);
            bool hasResetReview = allOptions.Contains("--review-reset", StringComparer.Ordinal);
            bool hasReinstallReview = allOptions.Contains("--review-tokenbroker", StringComparer.Ordinal);
            bool adminAll = args.Length >= 1 && args[0] == "--all-users"
                && allOptions.Length <= 3
                && allOptions.All(x => x is "--powershell-tasks" or "--schedule-only"
                    or "--review-wam" or "--review-reset" or "--review-tokenbroker")
                && allOptions.Distinct(StringComparer.Ordinal).Count() == allOptions.Length
                && new[] { hasWamReview, hasResetReview, hasReinstallReview }.Count(x => x) <= 1
                && !(hasResetReview && allOptions.Contains("--powershell-tasks", StringComparer.Ordinal));
            bool usePsTask = adminAll && allOptions.Contains("--powershell-tasks", StringComparer.Ordinal);
            bool onlySchedule = adminAll && allOptions.Contains("--schedule-only", StringComparer.Ordinal);
            if (args.Length > 0 && !adminAll) return 2;
            Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            UpdateHandoff.CleanupOldHelpers();
            Application.Run(new MainForm(
                    preferAllUsers: adminAll && Identity.IsElevated(),
                    usePowerShellTasks: usePsTask,
                    scheduleOnlyAtLogon: onlySchedule,
                    pendingAction: adminAll && Identity.IsElevated()
                        ? hasReinstallReview ? AllUsersWizardAction.ReinstallTokenBroker
                          : hasResetReview ? AllUsersWizardAction.ResetOffice
                          : hasWamReview ? AllUsersWizardAction.RepairWam
                          : AllUsersWizardAction.SaveOnly
                        : AllUsersWizardAction.SaveOnly));
            return 0;
        }
        catch (Exception ex)
        {
            // Avoid outputting account identities or raw diagnostic data.
            if (args.Length == 1 && args[0] == "--ui-self-test")
            {
                try
                {
                    File.WriteAllText(Path.Combine(Path.GetTempPath(), "Microsoft365AuthRepair-UiTest.txt"),
                        "GUI construction: EXCEPTION " + ex.GetType().Name);
                }
                catch { /* Read-only CI probe; never block startup on logging. */ }
            }
            if (args.Length == 0) MessageBox.Show(ex.Message, "Microsoft 365 Auth Repair", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 2;
        }
    }
}
