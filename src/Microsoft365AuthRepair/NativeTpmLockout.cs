using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Microsoft365AuthRepair;

// One fixed unauthenticated read-only TPM2_GetCapability command for
// TPM_PT_PERMANENT. No caller-supplied command buffers, key handles,
// authorization values, physical presence, TPM reset/clear or write.
internal static class NativeTpmLockout
{
    private const uint Version20 = 2;
    private const uint IncludeTpm20 = 4;
    private const ushort NoSessions = 0x8001;
    private const uint GetCapability = 0x0000017A;
    private const uint TpmProperties = 0x00000006;
    private const uint Permanent = 0x00000200;
    private const uint InLockout = 0x00000200;
    private const uint NormalPriority = 200;

    [StructLayout(LayoutKind.Sequential)]
    private struct ContextParams2
    {
        internal uint Version;
        internal uint Flags;
    }

    [DllImport("tbs.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint Tbsi_Context_Create(ref ContextParams2 parameters, out IntPtr context);

    [DllImport("tbs.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint Tbsip_Context_Close(IntPtr context);

    [DllImport("tbs.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint Tbsip_Submit_Command(IntPtr context, uint locality, uint priority,
        [In] byte[] command, uint commandSize, [Out] byte[] response, ref uint responseSize);

    private static byte[] BuildCommand()
    {
        var command = new byte[22];
        BinaryPrimitives.WriteUInt16BigEndian(command, NoSessions);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(2), (uint)command.Length);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(6), GetCapability);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(10), TpmProperties);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(14), Permanent);
        BinaryPrimitives.WriteUInt32BigEndian(command.AsSpan(18), 1);
        return command;
    }

    internal static string ParseResponse(ReadOnlySpan<byte> response)
    {
        // TPM response header (10), moreData (1), capability (4),
        // property count (4), one tagged property and its value (8).
        // Check both transport and TPM status before reading any flag.
        if (response.Length != 27 ||
            BinaryPrimitives.ReadUInt16BigEndian(response) != NoSessions ||
            BinaryPrimitives.ReadUInt32BigEndian(response[2..]) != (uint)response.Length ||
            BinaryPrimitives.ReadUInt32BigEndian(response[6..]) != 0 ||
            response[10] > 1 ||
            BinaryPrimitives.ReadUInt32BigEndian(response[11..]) != TpmProperties ||
            BinaryPrimitives.ReadUInt32BigEndian(response[15..]) != 1 ||
            BinaryPrimitives.ReadUInt32BigEndian(response[19..]) != Permanent)
            return "UNKNOWN";
        uint flags = BinaryPrimitives.ReadUInt32BigEndian(response[23..]);
        return (flags & InLockout) != 0 ? "YES" : "NO";
    }

    // Called inside the existing isolated, timed TPM_LOCKOUT provider.
    // TPM 1.2, missing/disabled TBS, denied requests, malformed firmware
    // responses and all exceptions remain UNKNOWN, never healthy.
    internal static string Read()
    {
        IntPtr context = IntPtr.Zero;
        try
        {
            var parameters = new ContextParams2 { Version = Version20, Flags = IncludeTpm20 };
            if (Tbsi_Context_Create(ref parameters, out context) != 0 || context == IntPtr.Zero)
                return "UNKNOWN";
            var command = BuildCommand();
            var response = new byte[128];
            uint length = (uint)response.Length;
            uint status = Tbsip_Submit_Command(context, 0, NormalPriority,
                command, (uint)command.Length, response, ref length);
            return status == 0 && length <= response.Length
                ? ParseResponse(response.AsSpan(0, (int)length)) : "UNKNOWN";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return "UNKNOWN"; }
        finally
        {
            if (context != IntPtr.Zero)
            {
                try { _ = Tbsip_Context_Close(context); }
                catch (Exception ex) when (ex is not OutOfMemoryException) { }
            }
        }
    }

    internal static bool SelfTest()
    {
        var good = Convert.FromHexString("80010000001B000000000100000006000000010000020000000205");
        var no = (byte[])good.Clone();
        no[25] = 0;
        var error = (byte[])good.Clone();
        error[9] = 1;
        var wrongProperty = (byte[])good.Clone();
        wrongProperty[22] = 1;
        var wrongCount = (byte[])good.Clone();
        wrongCount[18] = 2;
        var invalidMore = (byte[])good.Clone();
        invalidMore[10] = 2;
        var wrongTag = (byte[])good.Clone();
        wrongTag[1] = 2;
        var wrongLength = (byte[])good.Clone();
        wrongLength[5] = 26;
        return Marshal.SizeOf<ContextParams2>() == 8 &&
            Convert.ToHexString(BuildCommand()) == "8001000000160000017A000000060000020000000001" &&
            ParseResponse(good) == "YES" && ParseResponse(no) == "NO" &&
            ParseResponse(error) == "UNKNOWN" &&
            ParseResponse(wrongProperty) == "UNKNOWN" &&
            ParseResponse(wrongCount) == "UNKNOWN" &&
            ParseResponse(invalidMore) == "UNKNOWN" &&
            ParseResponse(wrongTag) == "UNKNOWN" &&
            ParseResponse(wrongLength) == "UNKNOWN" &&
            ParseResponse(good.AsSpan(0, 26)) == "UNKNOWN" &&
            ParseResponse([]) == "UNKNOWN";
    }
}
