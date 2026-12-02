using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace Microsoft365AuthRepair;

// Foundation only. No production update path invokes the creator. A machine
// updater still requires independent publisher trust and a protected transaction.
internal static class ProtectedUpdateWorkspace
{
    private const string Administrators = "S-1-5-32-544";
    private const string SystemAccount = "S-1-5-18";
    private const string TrustedInstaller =
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    private const int FullControlMask = 0x001f01ff;
    private const int MutationMask = 0x000d0156 | 0x10000000 | 0x40000000;
    private const int AncestorReplacementMask = 0x000d0040 | 0x10000000;
    private const AceFlags InheritBoth = AceFlags.ObjectInherit | AceFlags.ContainerInherit;

    private static bool AdminOrSystem(SecurityIdentifier? sid) =>
        sid?.Value is Administrators or SystemAccount;

    private static bool TrustedParentOwner(SecurityIdentifier? sid) =>
        AdminOrSystem(sid) || sid?.Value == TrustedInstaller;

    // Conservative ACL shape check, not effective-rights computation.
    // Unknown ACE types fail closed. Ancestors must not allow replacement.
    internal static bool SafeParent(RawSecurityDescriptor descriptor, bool directParent)
    {
        if (!TrustedParentOwner(descriptor.Owner) ||
            (descriptor.ControlFlags & ControlFlags.DiscretionaryAclPresent) == 0 ||
            descriptor.DiscretionaryAcl is not { } acl) return false;
        int mask = directParent ? MutationMask : AncestorReplacementMask;
        foreach (GenericAce entry in acl)
        {
            if (entry is not CommonAce ace || ace.IsCallback) return false;
            if ((ace.AceFlags & AceFlags.InheritOnly) != 0) continue;
            if (ace.AceQualifier == AceQualifier.AccessDenied) continue;
            if (ace.AceQualifier != AceQualifier.AccessAllowed) return false;
            if (!TrustedParentOwner(ace.SecurityIdentifier) &&
                (ace.AccessMask & mask) != 0) return false;
        }
        return true;
    }

    internal static bool SafeWorkspace(RawSecurityDescriptor descriptor)
    {
        if (!AdminOrSystem(descriptor.Owner) ||
            (descriptor.ControlFlags & (ControlFlags.DiscretionaryAclProtected |
                ControlFlags.DiscretionaryAclPresent)) !=
                (ControlFlags.DiscretionaryAclProtected | ControlFlags.DiscretionaryAclPresent) ||
            descriptor.DiscretionaryAcl is not { Count: 2 } acl) return false;
        bool admins = false, system = false;
        foreach (GenericAce entry in acl)
        {
            if (entry is not CommonAce ace || ace.IsCallback ||
                ace.AceQualifier != AceQualifier.AccessAllowed ||
                ace.AceFlags != InheritBoth ||
                ace.AccessMask != FullControlMask ||
                !AdminOrSystem(ace.SecurityIdentifier)) return false;
            if (ace.SecurityIdentifier.Value == Administrators) admins = true;
            if (ace.SecurityIdentifier.Value == SystemAccount) system = true;
        }
        return admins && system;
    }

    private static DirectorySecurity NewSecurity()
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.SetOwner(new SecurityIdentifier(Administrators));
        foreach (var sid in new[] { Administrators, SystemAccount })
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid),
                FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        return security;
    }

    private static RawSecurityDescriptor ReadDescriptor(string path)
    {
        var security = new DirectoryInfo(path).GetAccessControl(
            AccessControlSections.Owner | AccessControlSections.Access);
        return new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0);
    }

    private static void RequireDirectory(string path)
    {
        var attributes = File.GetAttributes(path);
        if ((attributes & FileAttributes.Directory) == 0 ||
            (attributes & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Untrusted update directory.");
    }

    private static string ProgramFilesParent()
    {
        if (!Identity.IsElevated())
            throw new UnauthorizedAccessException("Machine workspace requires elevation.");
        var path = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            throw new InvalidDataException("Program Files is unavailable.");
        path = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var root = Path.GetPathRoot(path);
        if (root is null || root.Length != 3 || root[1] != ':' ||
            path == root || path[root.Length..].Contains(':'))
            throw new InvalidDataException("Machine workspace requires a local path.");
        var drive = new DriveInfo(root);
        if (drive.DriveType != DriveType.Fixed ||
            !drive.DriveFormat.Equals("NTFS", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Machine workspace requires a fixed NTFS drive.");
        bool direct = true;
        for (string? parent = path; parent is not null; parent = Path.GetDirectoryName(parent))
        {
            RequireDirectory(parent);
            if (!SafeParent(ReadDescriptor(parent), direct))
                throw new UnauthorizedAccessException("Machine update parent ACL is not verified.");
            direct = false;
        }
        return path;
    }

    // Explicit DACL at creation. Never reset ownership or permissions on a
    // pre-existing directory; reject it if its descriptor is not trusted.
    private static void CreateOrVerify(string path)
    {
        if (!Directory.Exists(path))
            new DirectoryInfo(path).Create(NewSecurity());
        RequireDirectory(path);
        if (!SafeWorkspace(ReadDescriptor(path)))
            throw new UnauthorizedAccessException("Machine update workspace ACL is not verified.");
    }

    // Reserved for a future independently authenticated machine updater.
    internal static string Prepare()
    {
        var root = Path.Combine(ProgramFilesParent(), "Microsoft365AuthRepair.Updater");
        CreateOrVerify(root);
        foreach (var child in new[] { "state", "helpers", "receipts" })
            CreateOrVerify(Path.Combine(root, child));
        return root;
    }

    internal static bool SelfTest()
    {
        static RawSecurityDescriptor S(string s) => new(s);
        const string good = "O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)";
        return SafeWorkspace(S(good)) &&
            !SafeWorkspace(S("O:BUD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")) &&
            !SafeWorkspace(S("O:BAD:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")) &&
            !SafeWorkspace(S("O:BAD:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;FR;;;BU)")) &&
            !SafeWorkspace(S("O:BAD:P(A;OICI;FR;;;BA)(A;OICI;FA;;;SY)")) &&
            SafeParent(S("O:SYD:(A;;FA;;;BA)(A;;FA;;;SY)(A;;FRFX;;;BU)(A;OICIIO;FA;;;CO)"), true) &&
            !SafeParent(S("O:SYD:(A;;FA;;;BA)(A;;FW;;;BU)"), true) &&
            !SafeParent(S("O:SYD:(A;;FA;;;BA)(A;;0x40;;;BU)"), false) &&
            !SafeParent(S("O:BUD:(A;;FA;;;BA)"), true) &&
            !SafeParent(new RawSecurityDescriptor(ControlFlags.DiscretionaryAclPresent,
                new SecurityIdentifier(SystemAccount), null, null, null), true);
    }

    // Fixed CI-only test. No arbitrary paths, packages or production ACL changes.
    internal static int RunIntegrationTest()
    {
        if (!SelfTest()) return WriteResult("FAILED", 3);
        if (!Identity.IsElevated()) return WriteResult("SKIP_NOT_ELEVATED", 0);
        string? root = null, child = null;
        bool rootCreated = false, childCreated = false;
        try
        {
            root = Path.Combine(ProgramFilesParent(),
                ".Microsoft365AuthRepair-Update-Test-" + Guid.NewGuid().ToString("N"));
            if (Directory.Exists(root) || File.Exists(root)) return 3;
            new DirectoryInfo(root).Create(NewSecurity());
            rootCreated = true;
            CreateOrVerify(root);
            child = Path.Combine(root, "state");
            new DirectoryInfo(child).Create(NewSecurity());
            childCreated = true;
            CreateOrVerify(child);
            var before = ReadDescriptor(child).GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
            CreateOrVerify(child);
            var after = ReadDescriptor(child).GetSddlForm(AccessControlSections.Owner | AccessControlSections.Access);
            if (before != after) return 3;
            Directory.Delete(child, recursive: false);
            childCreated = false;
            Directory.Delete(root, recursive: false);
            rootCreated = false;
            return WriteResult("PASS", 0);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return WriteResult("FAILED", 3);
        }
        finally
        {
            if (childCreated && child is not null) TryDeleteEmpty(child);
            if (rootCreated && root is not null) TryDeleteEmpty(root);
        }
    }

    private static void TryDeleteEmpty(string path)
    {
        try
        {
            RequireDirectory(path);
            if (SafeWorkspace(ReadDescriptor(path))) Directory.Delete(path, recursive: false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { }
    }

    private static int WriteResult(string state, int code)
    {
        using var output = new StreamWriter(Console.OpenStandardOutput(),
            new UTF8Encoding(false), 1024, leaveOpen: true);
        output.WriteLine("UPDATE_WORKSPACE|" + state);
        output.Flush();
        return code;
    }
}
