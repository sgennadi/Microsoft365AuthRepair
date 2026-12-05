using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Microsoft365AuthRepair;

internal enum DpapiProbeState { Unverified, Passed, ProtectFailed, UnprotectFailed, DataMismatch }
internal sealed record DpapiProbeResult(DpapiProbeState State, uint Error = 0)
{
    internal static DpapiProbeResult Unknown { get; } = new(DpapiProbeState.Unverified);
}

// Explicitly requested active diagnostic, NOT a read-only Check stage.
// Windows DPAPI may provision/backup a master key as part of normal use.
// No existing key files, credentials, app caches or ciphertext are read by
// this application. No caller-supplied data, machine scope, UI or output file.
internal static class DpapiProbe
{
    private const uint UiForbidden = 1;
    private const int SampleBytes = 32;

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob
    {
        internal int Size;
        internal IntPtr Data;
    }

    [DllImport("crypt32.dll", SetLastError = true, ExactSpelling = true, CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(ref Blob input, string? description,
        IntPtr entropy, IntPtr reserved, IntPtr prompt, uint flags, out Blob output);

    [DllImport("crypt32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptUnprotectData(ref Blob input, IntPtr description,
        IntPtr entropy, IntPtr reserved, IntPtr prompt, uint flags, out Blob output);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr LocalFree(IntPtr memory);

    private static bool Context(string sid, int session)
    {
        try
        {
            return session > 0 && session == Identity.SessionId() &&
                !string.IsNullOrWhiteSpace(sid) &&
                string.Equals(sid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase) &&
                UserProfileHealth.IsLimitedCurrentUser();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static DpapiProbeResult RoundTrip(string sid, int session)
    {
        if (!Context(sid, session)) return DpapiProbeResult.Unknown;
        byte[] input = RandomNumberGenerator.GetBytes(SampleBytes);
        byte[] recovered = new byte[SampleBytes];
        GCHandle pin = default;
        Blob protectedData = default, plain = default;
        try
        {
            pin = GCHandle.Alloc(input, GCHandleType.Pinned);
            var source = new Blob { Size = input.Length, Data = pin.AddrOfPinnedObject() };
            if (!CryptProtectData(ref source, null, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    UiForbidden, out protectedData))
            {
                uint error = unchecked((uint)Marshal.GetLastWin32Error());
                return Context(sid, session) && error != 0
                    ? new(DpapiProbeState.ProtectFailed, error) : DpapiProbeResult.Unknown;
            }
            if (protectedData.Data == IntPtr.Zero || protectedData.Size is <= 0 or > 65536 ||
                !Context(sid, session)) return DpapiProbeResult.Unknown;
            if (!CryptUnprotectData(ref protectedData, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero,
                    IntPtr.Zero, UiForbidden, out plain))
            {
                uint error = unchecked((uint)Marshal.GetLastWin32Error());
                return Context(sid, session) && error != 0
                    ? new(DpapiProbeState.UnprotectFailed, error) : DpapiProbeResult.Unknown;
            }
            if (!Context(sid, session) || plain.Data == IntPtr.Zero)
                return DpapiProbeResult.Unknown;
            if (plain.Size != SampleBytes) return new(DpapiProbeState.DataMismatch);
            Marshal.Copy(plain.Data, recovered, 0, SampleBytes);
            return CryptographicOperations.FixedTimeEquals(input, recovered)
                ? new(DpapiProbeState.Passed) : new(DpapiProbeState.DataMismatch);
        }
        finally
        {
            if (pin.IsAllocated) pin.Free();
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(recovered);
            if (plain.Data != IntPtr.Zero)
            {
                try
                {
                    if (plain.Size is > 0 and <= 65536)
                        Marshal.Copy(new byte[plain.Size], 0, plain.Data, plain.Size);
                }
                finally { _ = LocalFree(plain.Data); }
            }
            if (protectedData.Data != IntPtr.Zero) _ = LocalFree(protectedData.Data);
        }
    }

    internal static int RunWorker()
    {
        try
        {
            string sid = Identity.CurrentSid();
            int session = Identity.SessionId();
            if (!Context(sid, session)) return 19;
            var result = RoundTrip(sid, session);
            if (!Context(sid, session)) return 19;
            using var writer = new StreamWriter(Console.OpenStandardOutput(), new UTF8Encoding(false),
                1024, leaveOpen: true);
            writer.WriteLine("DPAPI_V1|" + result.State + "|" + result.Error.ToString("X8", CultureInfo.InvariantCulture));
            writer.Flush();
            // Protocol success means an observation was returned, NOT a passed round trip.
            return 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    internal static DpapiProbeResult Parse(string output)
    {
        if (output.Length > 96) return DpapiProbeResult.Unknown;
        var parts = output.TrimEnd('\r', '\n').Split('|');
        if (parts.Length != 3 || parts[0] != "DPAPI_V1" ||
            !Enum.TryParse<DpapiProbeState>(parts[1], false, out var state) ||
            !Enum.IsDefined(state) || state.ToString() != parts[1] ||
            parts[2].Length != 8 ||
            !uint.TryParse(parts[2], NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint error) ||
            error.ToString("X8", CultureInfo.InvariantCulture) != parts[2] ||
            ((state is DpapiProbeState.ProtectFailed or DpapiProbeState.UnprotectFailed) != (error != 0)))
            return DpapiProbeResult.Unknown;
        return new(state, error);
    }

    internal static DpapiProbeResult Capture(string sid)
    {
        try
        {
            int session = Identity.SessionId();
            if (!Context(sid, session)) return DpapiProbeResult.Unknown;
            var result = ExternalCommand.Run(System.Windows.Forms.Application.ExecutablePath,
                ["--dpapi-current-user-probe"], 25);
            return result.ExitCode == 0 && result.StdErr.Length == 0 && Context(sid, session)
                ? Parse(result.StdOut) : DpapiProbeResult.Unknown;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return DpapiProbeResult.Unknown; }
    }

    // No positive active cryptographic operation in unattended regression.
    internal static bool SelfTest() =>
        Parse("DPAPI_V1|Passed|00000000\r\n") == new DpapiProbeResult(DpapiProbeState.Passed) &&
        Parse("DPAPI_V1|ProtectFailed|80090016") == new DpapiProbeResult(DpapiProbeState.ProtectFailed, 0x80090016u) &&
        Parse("DPAPI_V1|UnprotectFailed|00000005") == new DpapiProbeResult(DpapiProbeState.UnprotectFailed, 5u) &&
        Parse("DPAPI_V1|DataMismatch|00000000") == new DpapiProbeResult(DpapiProbeState.DataMismatch) &&
        Parse("DPAPI_V1|Passed|00000005") == DpapiProbeResult.Unknown &&
        Parse("DPAPI_V1|ProtectFailed|00000000") == DpapiProbeResult.Unknown &&
        Parse("DPAPI_V1|passed|00000000") == DpapiProbeResult.Unknown &&
        Parse("DPAPI_V1|1|00000000") == DpapiProbeResult.Unknown &&
        Parse("DPAPI_V1|ProtectFailed|8009001a") == DpapiProbeResult.Unknown &&
        Parse("DPAPI_V1|Passed|person@example.invalid") == DpapiProbeResult.Unknown &&
        Parse("DPAPI_V1|Passed|00000000\nPRIVATE") == DpapiProbeResult.Unknown &&
        Parse(new string('x', 97)) == DpapiProbeResult.Unknown &&
        Capture("invalid") == DpapiProbeResult.Unknown &&
        (!Identity.IsElevated() || RunWorker() == 19);
}
