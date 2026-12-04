using Microsoft.Win32;

namespace Microsoft365AuthRepair;

// Explicit UI self-test only. Each run owns a random disposable HKCU subtree
// separate from all production history. The child can only read this fixed
// fixture namespace; it cannot accept arbitrary registry keys or write data.
internal static class HistoryRegistryFixture
{
    private const string Prefix = @"Software\Microsoft365AuthRepair-HistoryFixture-";

    internal static int ReadChild(string id)
    {
        if (!Guid.TryParseExact(id, "N", out var guid) || guid == Guid.Empty ||
            guid.ToString("N") != id) return 2;
        try
        {
            using var root = Registry.CurrentUser.OpenSubKey(Prefix + id, writable: false);
            using var wam = root?.OpenSubKey("Wam", writable: false);
            using var apps = root?.OpenSubKey("Apps", writable: false);
            return wam is not null && apps is not null &&
                LocalRepairHistory.VerifyRegistryFixture(wam) &&
                AppOperationHistory.VerifyRegistryFixture(apps) ? 0 : 1;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return 3; }
    }

    internal static bool SelfTest()
    {
        // On an elevated CI runner, check the actual read-only production
        // guards without creating or changing any real history.
        if (Identity.IsElevated() &&
            (LocalRepairHistory.ReadCurrent().State != "LIMITED_USER_REQUIRED" ||
             AppOperationHistory.ReadCurrent().State != "LIMITED_USER_REQUIRED")) return false;
        if (ReadChild("invalid") != 2) return false;
        var id = Guid.NewGuid().ToString("N");
        var path = Prefix + id;
        bool created = false, passed = false, cleaned = false;
        try
        {
            using (var existing = Registry.CurrentUser.OpenSubKey(path, writable: false))
                if (existing is not null) return false;
            using (var key = Registry.CurrentUser.CreateSubKey(path, writable: true))
            {
                if (key is null) return false;
                created = true;
                using var wam = key.CreateSubKey("Wam", writable: true);
                using var apps = key.CreateSubKey("Apps", writable: true);
                if (wam is null || apps is null || !LocalRepairHistory.WriteRegistryFixture(wam) ||
                    !AppOperationHistory.WriteRegistryFixture(apps)) return false;
                wam.Flush();
                apps.Flush();
            }
            // No registry handle stays open. A second real EXE process reads
            // the persisted synthetic records using the same production parser.
            var exe = Environment.ProcessPath ?? throw new IOException("Missing EXE path.");
            var result = ExternalCommand.Run(exe, ["--history-fixture-read", id], 30);
            passed = result.ExitCode == 0 && result.StdOut.Length == 0 && result.StdErr.Length == 0;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { passed = false; }
        finally
        {
            if (created)
            {
                try
                {
                    Registry.CurrentUser.DeleteSubKeyTree(path, throwOnMissingSubKey: false);
                    using var verify = Registry.CurrentUser.OpenSubKey(path, writable: false);
                    cleaned = verify is null;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException) { cleaned = false; }
            }
        }
        return passed && cleaned;
    }
}
