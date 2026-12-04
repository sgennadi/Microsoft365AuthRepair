using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Microsoft365AuthRepair;

// Read-only preflight of a user-selected local installer. Windows trust policy
// is supplemented by the native Microsoft root-key policy, using the same
// verified signer chain. This class never executes or elevates the inspected file.
internal static class OneDriveInstallerTrust
{
    internal const string DownloadUrl = "https://www.microsoft.com/en-us/microsoft-365/onedrive/download";
    internal const string MachineUrl = "https://learn.microsoft.com/en-us/sharepoint/per-machine-installation";
    internal enum Result { Verified = 0, InvalidFile = 10, TrustFailed = 11,
        PublisherUnverified = 12, ProductUnverified = 13, Unverified = 14, TimedOut = 15 }

    internal const long MaxBytes = 512L * 1024 * 1024;
    private static bool CorrectName(string? name) =>
        string.Equals(name, "OneDriveSetup.exe", StringComparison.OrdinalIgnoreCase);
    internal static bool PublisherMatches(string? cn, string? organization) =>
        string.Equals(cn, "Microsoft Corporation", StringComparison.Ordinal) &&
        string.Equals(organization, "Microsoft Corporation", StringComparison.Ordinal);
    internal static bool ProductMatches(string? original, string? product) =>
        CorrectName(original) && product is not null &&
        product.Contains("OneDrive", StringComparison.OrdinalIgnoreCase);

    internal static bool LocalFile(string path) => LocalInstallerFile(path, false);
    internal static bool LocalWebViewFile(string path) => LocalInstallerFile(path, true);

    private static bool LocalInstallerFile(string path, bool webView)
    {
        if (!Path.IsPathFullyQualified(path) || !(webView
            ? WebView2InstallerTrust.KnownName(Path.GetFileName(path))
            : CorrectName(Path.GetFileName(path)))) return false;
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full);
        if (root is null || root.Length != 3 || root[1] != ':' ||
            full[root.Length..].Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
            return false;
        var current = root;
        var parts = full[root.Length..].Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = 0; i < parts.Length; ++i)
        {
            current = Path.Combine(current, parts[i]);
            var attributes = File.GetAttributes(current);
            if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                ((attributes & FileAttributes.Directory) != 0) != (i < parts.Length - 1))
                return false;
        }
        return parts.Length != 0;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct FileInfoNative
    {
        internal uint Size;
        [MarshalAs(UnmanagedType.LPWStr)] internal string Path;
        internal IntPtr File, KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        internal uint Size;
        internal IntPtr PolicyCallback, SipClient;
        internal uint UIChoice, RevocationChecks, UnionChoice;
        internal IntPtr FileInfo;
        internal uint StateAction;
        internal IntPtr StateData, UrlReference;
        internal uint ProviderFlags, UIContext;
        internal IntPtr SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderCertPrefix
    {
        internal uint Size;
        internal IntPtr Certificate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProviderSigner
    {
        internal uint Size;
        internal System.Runtime.InteropServices.ComTypes.FILETIME VerifyAsOf;
        internal uint CertChainCount;
        internal IntPtr CertChain;
        internal uint SignerType;
        internal IntPtr SignerInfo;
        internal uint Error, CounterSignerCount;
        internal IntPtr CounterSigners, ChainContext;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChainPolicyParameters
    {
        internal uint Size, Flags;
        internal IntPtr Extra;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ChainPolicyStatus
    {
        internal uint Size, Error;
        internal int ChainIndex, ElementIndex;
        internal IntPtr Extra;
    }

    [DllImport("crypt32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertVerifyCertificateChainPolicy(IntPtr policy, IntPtr chain,
        ref ChainPolicyParameters parameters, ref ChainPolicyStatus status);

    private static bool MicrosoftRoot(IntPtr chain, uint flags)
    {
        // Policy 7 compares the root public key to Windows' built-in Microsoft
        // keys. No test roots, no flight roots; application/product roots only.
        // WinVerifyTrust must also succeed: root policy alone is not signature
        // or certificate-chain validation.
        var parameters = new ChainPolicyParameters
        {
            Size = (uint)Marshal.SizeOf<ChainPolicyParameters>(), Flags = flags
        };
        var status = new ChainPolicyStatus { Size = (uint)Marshal.SizeOf<ChainPolicyStatus>() };
        return CertVerifyCertificateChainPolicy(new IntPtr(7), chain, ref parameters, ref status)
            && status.Error == 0;
    }

    private static bool MicrosoftSigner(IntPtr signer)
    {
        if (signer == IntPtr.Zero ||
            unchecked((uint)Marshal.ReadInt32(signer)) < (uint)Marshal.SizeOf<ProviderSigner>())
            return false;
        var native = Marshal.PtrToStructure<ProviderSigner>(signer);
        if (native.Error != 0 || native.ChainContext == IntPtr.Zero ||
            native.CertChainCount == 0 || (native.SignerType & 0x10) != 0) return false;
        const uint disableFlightRoot = 0x00040000;
        const uint applicationRoot = 0x00020000;
        return MicrosoftRoot(native.ChainContext, disableFlightRoot | applicationRoot) ||
            MicrosoftRoot(native.ChainContext, disableFlightRoot);
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref TrustData data);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr state);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr provider, uint index,
        [MarshalAs(UnmanagedType.Bool)] bool counterSigner, uint counterIndex);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr signer, uint index);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint CertGetNameStringW(IntPtr cert, uint type, uint flags,
        [MarshalAs(UnmanagedType.LPStr)] string oid, StringBuilder buffer, uint chars);

    private static string SubjectAttribute(IntPtr cert, string oid)
    {
        var buffer = new StringBuilder(256);
        uint count = CertGetNameStringW(cert, 3, 0, oid, buffer, 256);
        return count > 1 && count < 256 ? buffer.ToString() : "";
    }

    private static Result Verify(FileStream file, string path, bool webView = false)
    {
        var action = new Guid("00AAC56B-CD44-11D0-8CC2-00C04FC295EE");
        var info = new FileInfoNative { Size = (uint)Marshal.SizeOf<FileInfoNative>(),
            Path = path, File = file.SafeFileHandle.DangerousGetHandle() };
        var pointer = Marshal.AllocHGlobal(Marshal.SizeOf<FileInfoNative>());
        bool initialized = false;
        var data = new TrustData { Size = (uint)Marshal.SizeOf<TrustData>(),
            UIChoice = 2, RevocationChecks = 1, UnionChoice = 1, StateAction = 1,
            FileInfo = pointer, ProviderFlags = 0x80 | 0x2000 | 0x4000 };
        try
        {
            Marshal.StructureToPtr(info, pointer, false);
            initialized = true;
            // Generic Authenticode policy, no UI, chain revocation requested.
            // The return value is a LONG, not a HRESULT success range.
            if (WinVerifyTrust(new IntPtr(-1), ref action, ref data) != 0)
                return Result.TrustFailed;
            if (data.StateData == IntPtr.Zero) return Result.Unverified;
            var provider = WTHelperProvDataFromStateData(data.StateData);
            if (provider == IntPtr.Zero) return Result.Unverified;
            var signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if (signer == IntPtr.Zero) return Result.Unverified;
            if (!MicrosoftSigner(signer)) return Result.PublisherUnverified;
            var cert = WTHelperGetProvCertFromChain(signer, 0);
            if (cert == IntPtr.Zero) return Result.Unverified;
            if (unchecked((uint)Marshal.ReadInt32(cert)) < (uint)Marshal.SizeOf<ProviderCertPrefix>())
                return Result.Unverified;
            var prefix = Marshal.PtrToStructure<ProviderCertPrefix>(cert);
            if (prefix.Certificate == IntPtr.Zero) return Result.Unverified;
            // Inspect the actual verified leaf, not a separate untrusted
            // certificate extracted from a potentially multi-signed file.
            if (!PublisherMatches(SubjectAttribute(prefix.Certificate, "2.5.4.3"),
                                  SubjectAttribute(prefix.Certificate, "2.5.4.10")))
                return Result.PublisherUnverified;
            var version = FileVersionInfo.GetVersionInfo(path);
            bool productMatches;
            if (webView)
            {
                string name = Path.GetFileName(path);
                productMatches = WebView2InstallerTrust.ProductMatches(name, version.OriginalFilename, version.ProductName);
                if (!productMatches && WebView2InstallerTrust.IsObservedMetadata(name, version.OriginalFilename, version.ProductName))
                {
                    // Hash the same locked file handle that passed native
                    // Microsoft signer and Authenticode validation above.
                    file.Position = 0;
                    string digest = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(file));
                    productMatches = WebView2InstallerTrust.ObservedPackageMatches(
                        name, version.OriginalFilename, version.ProductName, digest);
                }
            }
            else productMatches = ProductMatches(version.OriginalFilename, version.ProductName);
            return productMatches ? Result.Verified : Result.ProductUnverified;
        }
        finally
        {
            try
            {
                if (data.StateData != IntPtr.Zero)
                {
                    data.StateAction = 2;
                    _ = WinVerifyTrust(new IntPtr(-1), ref action, ref data);
                }
            }
            finally
            {
                if (initialized) Marshal.DestroyStructure<FileInfoNative>(pointer);
                Marshal.FreeHGlobal(pointer);
            }
        }
    }

    private static Result VerifyLocalFile(string path, bool webView = false)
    {
        try
        {
            if (!LocalInstallerFile(path, webView)) return Result.InvalidFile;
            using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (!Native.IsExpectedLocalFile(file.SafeFileHandle, path) ||
                file.Length < 1024 || file.Length > MaxBytes ||
                file.ReadByte() != 'M' || file.ReadByte() != 'Z')
                return Result.InvalidFile;
            file.Position = 0;
            return Verify(file, path, webView);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Result.Unverified; }
    }

    internal static int RunWorker(string path) =>
        !WamTokenSample.CorrectContext() ? (int)Result.InvalidFile : (int)VerifyLocalFile(path);

    internal static int RunWebViewWorker(string path) =>
        !WamTokenSample.CorrectContext() ? (int)Result.InvalidFile : (int)VerifyLocalFile(path, webView: true);

    // Actual native rejection, not just enum/predicate tests. Run only on the
    // app's own temporary fixtures; no elevation, downloads, account changes
    // or execution of the files. This is also safe on elevated CI runners.
    internal static bool NativeRejectionSelfTest()
    {
        string root = Path.Combine(Path.GetTempPath(), "m365-installer-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(root);
            string fixture = Path.Combine(root, "OneDriveSetup.exe");
            File.WriteAllBytes(fixture, new byte[64]);
            if (VerifyLocalFile(fixture) != Result.InvalidFile) return false;
            var malformed = new byte[2048];
            malformed[0] = (byte)'M'; malformed[1] = (byte)'Z';
            File.WriteAllBytes(fixture, malformed);
            // Must reach the native trust API and fail there, rather than
            // silently pass a mock or a generic path-validation failure.
            if (VerifyLocalFile(fixture) != Result.TrustFailed) return false;
            string wrongProduct = Path.Combine(Environment.SystemDirectory, "notepad.exe");
            if (!File.Exists(wrongProduct))
                wrongProduct = Path.Combine(Environment.SystemDirectory, "cmd.exe");
            File.Copy(wrongProduct, fixture, true);
            // A different signed Windows program (or a catalog-only signature)
            // cannot be accepted as OneDrive merely by renaming it.
            return VerifyLocalFile(fixture) is Result.TrustFailed or
                Result.PublisherUnverified or Result.ProductUnverified;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
        finally
        {
            try
            {
                File.Delete(Path.Combine(root, "OneDriveSetup.exe"));
                Directory.Delete(root, false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException) { }
        }
    }

    // Integration test only. Read the official fixture under a read lease,
    // make a private copy, verify it, then alter a byte covered by Authenticode.
    // Never execute either file or modify the caller's original.
    internal static int NativePositiveSelfTest(string path, bool webView = false)
    {
        string root = Path.Combine(Path.GetTempPath(), "m365-installer-positive-" + Guid.NewGuid().ToString("N"));
        string copy = Path.Combine(root, webView ? "MicrosoftEdgeWebView2RuntimeInstallerX64.exe" : "OneDriveSetup.exe");
        try
        {
            if (!LocalInstallerFile(path, webView)) return (int)Result.InvalidFile;
            Directory.CreateDirectory(root);
            using (var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (source.Length < 1024 || source.Length > MaxBytes) return (int)Result.InvalidFile;
                using var destination = new FileStream(copy, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                source.CopyTo(destination);
            }
            var genuine = VerifyLocalFile(copy, webView);
            if (genuine != Result.Verified) return (int)genuine;

            // The DOS header byte is inside the Authenticode digest (unlike
            // the PE checksum and certificate-table fields). Retain MZ.
            using (var stream = new FileStream(copy, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                stream.Position = 2;
                int value = stream.ReadByte();
                if (value < 0) return (int)Result.InvalidFile;
                stream.Position = 2;
                stream.WriteByte((byte)(value ^ 1));
            }
            return VerifyLocalFile(copy, webView) == Result.TrustFailed ? 0 : 16;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return (int)Result.Unverified; }
        finally
        {
            try
            {
                File.Delete(copy);
                Directory.Delete(root, false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException) { }
        }
    }

    internal static async Task<Result> CaptureAsync(string path, bool webView = false)
    {
        try
        {
            if (!WamTokenSample.CorrectContext() || Environment.ProcessPath is not { } exe)
                return Result.Unverified;
            var info = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true };
            info.ArgumentList.Add(webView ? "--read-only-webview2-installer" : "--read-only-onedrive-installer");
            info.ArgumentList.Add(path);
            using var process = Process.Start(info);
            if (process is null) return Result.Unverified;
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            try { await process.WaitForExitAsync(timeout.Token).ConfigureAwait(false); }
            catch (OperationCanceledException)
            {
                // Terminate only this application's read-only verifier worker.
                try { if (!process.HasExited) process.Kill(); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
                return Result.TimedOut;
            }
            return Decode(process.ExitCode);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return Result.Unverified; }
    }

    internal static Result Decode(int code) => code switch
    {
        0 => Result.Verified, 10 => Result.InvalidFile, 11 => Result.TrustFailed,
        12 => Result.PublisherUnverified, 13 => Result.ProductUnverified,
        14 => Result.Unverified, 15 => Result.TimedOut, _ => Result.Unverified
    };

    internal static bool SelfTest() =>
        PublisherMatches("Microsoft Corporation", "Microsoft Corporation") &&
        !PublisherMatches("Other Publisher", "Microsoft Corporation") &&
        !PublisherMatches("Microsoft Corporation", null) &&
        ProductMatches("OneDriveSetup.exe", "Microsoft OneDrive") &&
        !ProductMatches("Other.exe", "OneDrive") &&
        !ProductMatches("OneDriveSetup.exe", "Other") &&
        !LocalFile(@"\\example.invalid\share\OneDriveSetup.exe") &&
        !LocalFile("OneDriveSetup.exe") &&
        Decode(0) == Result.Verified && Decode(-1) == Result.Unverified &&
        Decode(11) == Result.TrustFailed;
}
