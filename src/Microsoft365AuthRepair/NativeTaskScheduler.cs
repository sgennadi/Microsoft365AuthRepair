using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;

namespace Microsoft365AuthRepair;

// The only action paths and argument forms accepted by the registration
// worker. No arbitrary command, executable, folder or trigger input.
internal sealed record NativeTaskPlan(string Sid, string RunId, string Action,
    ScheduledWorkerMode Mode, bool StartImmediately)
{
    private static readonly Regex SidPattern = new(
        @"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z", RegexOptions.CultureInvariant);
    private static readonly Regex RunPattern = new(
        @"\A[a-f0-9]{32}\z", RegexOptions.CultureInvariant);

    internal static NativeTaskPlan Create(string sid, string runId, string action,
        ScheduledWorkerMode mode, bool startImmediately)
    {
        if (sid.Length is < 15 or > 184 || !SidPattern.IsMatch(sid) ||
            runId.Length != 32 || !RunPattern.IsMatch(runId) ||
            !Scheduling.IsSupportedAction(action, mode))
            throw new ArgumentException("Invalid native task plan.");
        return new(sid, runId, action, mode, startImmediately);
    }

    internal string Name => "WAM_" + Sid.Replace('-', '_') + "_" + RunId[..8];
    internal string Engine => Mode == ScheduledWorkerMode.Exe ? "EXE" : "PowerShell";
    internal string Target => Mode == ScheduledWorkerMode.Exe ?
        Scheduling.ProtectedExe : ExternalCommand.PowerShellPath();
    internal string Arguments => Mode == ScheduledWorkerMode.Exe ?
        $"--worker {RunId} {Sid} {Name} {Action}" :
        $"-NoLogo -NoProfile -NonInteractive -File \"{Scheduling.ProtectedScript}\" -RunId {RunId} -ExpectedSid {Sid} -TaskName {Name} -Action {Action}";

    internal bool MatchesOwnExe(string name, string principalSid, int logonType, int runLevel,
        int actionCount, int actionType, string path, string arguments) =>
        Mode == ScheduledWorkerMode.Exe && name == Name &&
        principalSid.Equals(Sid, StringComparison.OrdinalIgnoreCase) &&
        logonType == 3 && runLevel == 0 && actionCount == 1 && actionType == 0 &&
        path.Equals(Target, StringComparison.OrdinalIgnoreCase) && arguments == Arguments;
}

internal sealed record NativeTaskRegistration(string State, string Stage, uint HResult)
{
    internal string Detail => "Task Scheduler native COM | " + Stage +
        " | HRESULT=0x" + HResult.ToString("X8", CultureInfo.InvariantCulture) +
        (State == "NOT_VERIFIED" ? " | Registration may already exist; inspect before retry." : "");
}

// Run COM inside short-lived children of the existing portable EXE. A
// stalled scheduler/RPC call never ties up the GUI. No automatic retry or
// fallback; a timed-out mutation is not evidence that nothing happened.
internal static partial class NativeTaskScheduler
{
    private const string FolderPath = @"\Microsoft365AuthRepair";
    private const string FolderName = "Microsoft365AuthRepair";
    private const int RegisterTimeout = 60;
    private const int DeleteTimeout = 20;

    // All COM wrappers belong to one isolated process and one STA thread.
    // Release each distinct runtime wrapper once, in reverse acquisition order.
    private sealed class ComScope : IDisposable
    {
        private readonly List<object> objects = new();
        private readonly HashSet<object> seen = new(ReferenceEqualityComparer.Instance);

        internal dynamic Own(object value)
        {
            if (!Marshal.IsComObject(value))
                throw new InvalidOperationException("Expected Task Scheduler COM object.");
            if (seen.Add(value)) objects.Add(value);
            return value;
        }

        internal dynamic Connect()
        {
            var type = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)
                ?? throw new InvalidOperationException("Task Scheduler COM class unavailable.");
            dynamic service = Own(Activator.CreateInstance(type)
                ?? throw new InvalidOperationException("Task Scheduler COM activation failed."));
            service.Connect();
            return service;
        }

        public void Dispose()
        {
            for (int i = objects.Count - 1; i >= 0; i--)
            {
                try { Marshal.FinalReleaseComObject(objects[i]); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
            }
        }
    }

    // Task Scheduler COM may return DOMAIN\\account (or another Windows
    // account name) even when the registration was supplied a SID. Never
    // compare an account name directly with an expected SID, and never
    // authorize by display name, suffix or a failed lookup. Normalize only
    // at the native COM boundary; all plans/protocols retain canonical SIDs.
    internal static string? ResolveTaskAccountSid(string? account)
    {
        if (string.IsNullOrWhiteSpace(account) || account.Length > 512 ||
            account.Any(char.IsControl) || account != account.Trim()) return null;
        try
        {
            return new SecurityIdentifier(account).Value;
        }
        catch (ArgumentException)
        {
            // A malformed SID is not an account-name lookup candidate.
            if (account.StartsWith("S-", StringComparison.OrdinalIgnoreCase)) return null;
        }
        try
        {
            return ((SecurityIdentifier)new NTAccount(account)
                .Translate(typeof(SecurityIdentifier))).Value;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return null; }
    }

    private static uint Hr(Exception ex) => unchecked((uint)ex.HResult);
    // CLR maps common HRESULTs to managed exception types, not always
    // COMException. Only the exact file/path-not-found HRESULTs mean absent.
    private static bool MissingFolder(Exception ex) => Hr(ex) is 0x80070002u or 0x80070003u;

    private static dynamic OpenOrCreateFolder(ComScope scope, dynamic service)
    {
        try { return scope.Own((object)service.GetFolder(FolderPath)); }
        catch (Exception ex) when (MissingFolder(ex))
        {
            // Access denied / RPC failure is NOT evidence of a missing folder.
            dynamic root = scope.Own((object)service.GetFolder(@"\"));
            try { return scope.Own((object)root.CreateFolder(FolderName, (object?)null)); }
            catch (Exception race) when (Hr(race) == 0x800700B7u)
            { return scope.Own((object)service.GetFolder(FolderPath)); }
        }
    }

    private static void VerifyStaging(NativeTaskPlan plan)
    {
        var root = Scheduling.ProtectedRoot;
        var worker = plan.Mode == ScheduledWorkerMode.Exe ?
            Scheduling.ProtectedExe : Scheduling.ProtectedScript;
        if (!Directory.Exists(root) ||
            (File.GetAttributes(root) & FileAttributes.ReparsePoint) != 0 ||
            !File.Exists(worker) ||
            (File.GetAttributes(worker) & FileAttributes.ReparsePoint) != 0 ||
            !File.Exists(plan.Target))
            throw new IOException("Protected worker is missing or redirected.");
    }

    private static NativeTaskRegistration RegisterNative(NativeTaskPlan plan)
    {
        string stage = "STAGING";
        try
        {
            if (!Identity.IsElevated()) throw new UnauthorizedAccessException();
            VerifyStaging(plan);
            stage = "CONNECT";
            using var scope = new ComScope();
            dynamic service = scope.Connect();
            stage = "FOLDER";
            dynamic folder = OpenOrCreateFolder(scope, service);
            stage = "DEFINITION";
            dynamic definition = scope.Own((object)service.NewTask(0));
            dynamic info = scope.Own((object)definition.RegistrationInfo);
            info.Description = plan.Mode == ScheduledWorkerMode.PowerShell
                ? "One-time WAM repair via protected PowerShell script"
                : "One-time WAM repair by protected Microsoft365AuthRepair.exe";
            dynamic principal = scope.Own((object)definition.Principal);
            principal.UserId = plan.Sid;
            principal.LogonType = 3; // TASK_LOGON_INTERACTIVE_TOKEN
            principal.RunLevel = 0; // TASK_RUNLEVEL_LUA
            dynamic settings = scope.Own((object)definition.Settings);
            settings.Enabled = true;
            settings.AllowDemandStart = true;
            settings.StartWhenAvailable = true;
            settings.ExecutionTimeLimit = "PT15M";
            settings.DeleteExpiredTaskAfter = "PT15M";
            settings.MultipleInstances = 2; // TASK_INSTANCES_IGNORE_NEW
            dynamic triggers = scope.Own((object)definition.Triggers);
            dynamic trigger = scope.Own((object)triggers.Create(9)); // TASK_TRIGGER_LOGON
            trigger.UserId = plan.Sid;
            var now = DateTime.Now;
            trigger.StartBoundary = now.AddMinutes(-1).ToString("s", CultureInfo.InvariantCulture);
            trigger.EndBoundary = now.AddDays(90).ToString("s", CultureInfo.InvariantCulture);
            dynamic actions = scope.Own((object)definition.Actions);
            dynamic action = scope.Own((object)actions.Create(0)); // TASK_ACTION_EXEC
            action.Path = plan.Target;
            action.Arguments = plan.Arguments;

            stage = "REGISTER";
            // A fresh random name must be created, never overwrite a
            // pre-existing task. Password and security descriptor are null;
            // the same interactive user principal/ACL behavior is retained.
            dynamic registered = scope.Own((object)folder.RegisterTaskDefinition(plan.Name,
                definition, 2, plan.Sid, (object?)null, 3, (object?)null));
            if (!plan.StartImmediately) return new("QUEUED", "REGISTER", 0);
            try
            {
                object instance = registered.Run((object?)null);
                if (instance is not null) scope.Own(instance);
                return new("START_REQUESTED", "START", 0);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { return new("START_REJECTED", "START", Hr(ex)); }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return new("NOT_VERIFIED", stage, Hr(ex)); }
    }

    private static void Write(string line)
    {
        using var writer = new StreamWriter(Console.OpenStandardOutput(),
            new UTF8Encoding(false), 1024, leaveOpen: true);
        writer.WriteLine(line);
        writer.Flush();
    }

    private static string Encode(NativeTaskRegistration result) =>
        "TASK|" + result.State + "|" + result.Stage + "|" +
        result.HResult.ToString("X8", CultureInfo.InvariantCulture);

    internal static NativeTaskRegistration? ParseRegistration(string text, bool immediate)
    {
        if (text.Length > 160) return null;
        var parts = text.Trim().Split('|');
        if (parts.Length != 4 || parts[0] != "TASK" ||
            parts[3].Length != 8 ||
            !uint.TryParse(parts[3], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint hr))
            return null;
        bool valid = parts[1] switch
        {
            "QUEUED" => !immediate && parts[2] == "REGISTER" && hr == 0,
            "START_REQUESTED" => immediate && parts[2] == "START" && hr == 0,
            "START_REJECTED" => immediate && parts[2] == "START" && hr != 0,
            "NOT_VERIFIED" => parts[2] is "STAGING" or "CONNECT" or "FOLDER" or "DEFINITION" or "REGISTER" && hr != 0,
            _ => false
        };
        return valid ? new(parts[1], parts[2], hr) : null;
    }

    private static NativeTaskPlan? ParsePlan(string sid, string runId, string action, string engine, string immediate)
    {
        if (engine is not ("EXE" or "PowerShell") || immediate is not ("0" or "1")) return null;
        try
        {
            return NativeTaskPlan.Create(sid, runId, action,
                engine == "EXE" ? ScheduledWorkerMode.Exe : ScheduledWorkerMode.PowerShell,
                immediate == "1");
        }
        catch (ArgumentException) { return null; }
    }

    internal static int RunRegisterWorker(string sid, string runId, string action, string engine, string immediate)
    {
        var plan = ParsePlan(sid, runId, action, engine, immediate);
        if (plan is null || !Identity.IsElevated()) return 2;
        try { Write(Encode(RegisterNative(plan))); return 0; }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    internal static NativeTaskRegistration Register(NativeTaskPlan plan)
    {
        if (!Identity.IsElevated()) throw new UnauthorizedAccessException();
        // Validate again at the boundary, even if an internal record was
        // constructed directly rather than by the checked factory.
        plan = NativeTaskPlan.Create(plan.Sid, plan.RunId, plan.Action, plan.Mode, plan.StartImmediately);
        var response = ExternalCommand.Run(Environment.ProcessPath ?? throw new IOException("Missing EXE path."),
            ["--native-task-register", plan.Sid, plan.RunId, plan.Action, plan.Engine,
                plan.StartImmediately ? "1" : "0"], RegisterTimeout);
        return response.ExitCode == 0 && ParseRegistration(response.StdOut, plan.StartImmediately) is { } result
            ? result : throw new IOException("Unconfirmed native scheduler response (exit " + response.ExitCode + ").");
    }

    internal static int RunDeleteOwnWorker(string sid, string runId, string action)
    {
        var plan = ParsePlan(sid, runId, action, "EXE", "0");
        if (plan is null) return 2;
        try
        {
            Identity.RequireInteractiveUser();
            if (!string.Equals(Identity.CurrentSid(), plan.Sid, StringComparison.OrdinalIgnoreCase)) return 2;
            using var scope = new ComScope();
            dynamic service = scope.Connect();
            dynamic folder = scope.Own((object)service.GetFolder(FolderPath));
            dynamic task = scope.Own((object)folder.GetTask(plan.Name));
            dynamic definition = scope.Own((object)task.Definition);
            dynamic principal = scope.Own((object)definition.Principal);
            dynamic actions = scope.Own((object)definition.Actions);
            int count = (int)actions.Count;
            if (count != 1) return 2;
            dynamic entry = scope.Own((object)actions.Item(1));
            if ((int)entry.Type != 0) return 2;
            // Never remove a foreign task just because its name resembles
            // ours. Compare the exact worker, full run ID, SID and action.
            var ownerSid = ResolveTaskAccountSid((string?)principal.UserId);
            if (ownerSid is null || !plan.MatchesOwnExe((string)task.Name, ownerSid,
                (int)principal.LogonType, (int)principal.RunLevel, count,
                (int)entry.Type, (string)entry.Path, (string)entry.Arguments))
                return 2;
            folder.DeleteTask(plan.Name, 0);
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { return 3; } // Limited-user ACL may legitimately forbid removal.
    }

    internal static void TryDeleteOwnTask(string sid, string runId, string action)
    {
        try
        {
            var plan = NativeTaskPlan.Create(sid, runId, action, ScheduledWorkerMode.Exe, false);
            if (!string.Equals(Identity.CurrentSid(), plan.Sid, StringComparison.OrdinalIgnoreCase)) return;
            _ = ExternalCommand.Run(Environment.ProcessPath ?? throw new IOException("Missing EXE path."),
                ["--native-task-delete-own", plan.Sid, plan.RunId, plan.Action], DeleteTimeout);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Same existing expiry + attempted marker prevent replay if
            // self-removal is unavailable. No alternate elevated deletion.
        }
    }

    internal static int RunReadOnlyProbe()
    {
        try
        {
            using var scope = new ComScope();
            dynamic service = scope.Connect();
            _ = scope.Own((object)service.GetFolder(@"\"));
            Write("SCHEDULER|CONNECTED");
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    internal static bool SelfTest()
    {
        const string sid = "S-1-5-21-1-2-3-1001", run = "abcdef0123456789abcdef0123456789";
        var plan = NativeTaskPlan.Create(sid, run, "reinstall", ScheduledWorkerMode.Exe, true);
        var ps = NativeTaskPlan.Create(sid, run, "reregister", ScheduledWorkerMode.PowerShell, false);
        bool Own(string name, string owner, int logon, int level, int count, int type, string path, string args) =>
            plan.MatchesOwnExe(name, owner, logon, level, count, type, path, args);
        var rejected = ParseRegistration("TASK|START_REJECTED|START|80070005", true);
        return plan.Name == "WAM_S_1_5_21_1_2_3_1001_abcdef01" &&
            plan.Arguments == "--worker " + run + " " + sid + " " + plan.Name + " reinstall" &&
            ps.Arguments.EndsWith(" -Action reregister", StringComparison.Ordinal) &&
            !ps.Arguments.Contains("ExecutionPolicy", StringComparison.OrdinalIgnoreCase) &&
            ResolveTaskAccountSid(sid) == sid &&
            ResolveTaskAccountSid(null) is null &&
            ResolveTaskAccountSid(" ") is null &&
            ResolveTaskAccountSid(sid + "\n") is null &&
            ResolveTaskAccountSid("S-not-a-sid") is null &&
            ResolveTaskAccountSid(new string('x', 513)) is null &&
            Own(plan.Name, sid, 3, 0, 1, 0, plan.Target, plan.Arguments) &&
            !Own(plan.Name, sid, 3, 1, 1, 0, plan.Target, plan.Arguments) &&
            !Own(plan.Name, sid, 3, 0, 2, 0, plan.Target, plan.Arguments) &&
            !Own(plan.Name, sid, 3, 0, 1, 0, "foreign.exe", plan.Arguments) &&
            !Own(plan.Name, sid + "1", 3, 0, 1, 0, plan.Target, plan.Arguments) &&
            !Own(plan.Name, sid, 3, 0, 1, 0, plan.Target, plan.Arguments + " ") &&
            !Own(plan.Name, sid, 1, 0, 1, 0, plan.Target, plan.Arguments) &&
            ParsePlan(sid, run, "full", "PowerShell", "0") is null &&
            ParsePlan(sid, run, "arbitrary", "EXE", "0") is null &&
            ParsePlan(sid + "\n", run, "reregister", "EXE", "0") is null &&
            ParsePlan(sid, run, "reregister", "EXE", "true") is null &&
            ParsePlan(sid, run, "reregister", "other.exe", "0") is null &&
            RunRegisterWorker("INVALID", run, "reregister", "EXE", "0") == 2 &&
            RunDeleteOwnWorker(sid, "INVALID", "reregister") == 2 &&
            ParseRegistration("TASK|QUEUED|REGISTER|00000000", false)?.State == "QUEUED" &&
            ParseRegistration("TASK|QUEUED|REGISTER|00000000", true) is null &&
            ParseRegistration("TASK|START_REQUESTED|START|00000000", true)?.State == "START_REQUESTED" &&
            rejected?.HResult == 0x80070005u && rejected.Detail.Contains("0x80070005", StringComparison.Ordinal) &&
            ParseRegistration("TASK|NOT_VERIFIED|REGISTER|80070005", true)?.State == "NOT_VERIFIED" &&
            ParseRegistration("TASK|NOT_VERIFIED|REGISTER|00000000", true) is null &&
            ParseRegistration("TASK|QUEUED|REGISTER|00000000\nPRIVATE", false) is null &&
            ParseRegistration("TASK|QUEUED|UNKNOWN|00000000", false) is null;
    }
}
