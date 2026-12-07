using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace Microsoft365AuthRepair;

// Same-host, current-SID, cooperating WAM workers only.
// Thread-affine: do not hold across await. No wait or automatic retry.
internal sealed class WamRepairLease : IDisposable
{
    private Mutex? mutex;
    private WamRepairLease(Mutex mutex) => this.mutex = mutex;

    internal static string Name(string sid)
    {
        if (sid.Length > 184 || !Regex.IsMatch(sid, @"\AS-1-[0-9]+(?:-[0-9]+)+\z", RegexOptions.CultureInvariant))
            throw new InvalidOperationException("Current account SID is unavailable.");
        return @"Global\Microsoft365AuthRepair.WamRepair.v1." +
            Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sid))).ToLowerInvariant();
    }

    internal static WamRepairLease Enter() => Acquire(Name(Identity.CurrentSid()));

    private static WamRepairLease Acquire(string name)
    {
        Mutex handle;
        try { handle = new Mutex(false, name); }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        { throw new InvalidOperationException("WAM repair lock unavailable; no repair started."); }
        try
        {
            bool entered;
            try { entered = handle.WaitOne(0); }
            catch (AbandonedMutexException)
            {
                // Ownership was transferred despite the exception.
                handle.ReleaseMutex();
                throw new InvalidOperationException("Previous WAM repair may have been interrupted. Review repair history and run Check before retrying.");
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            { throw new InvalidOperationException("WAM repair lock unavailable; no repair started."); }
            if (!entered) throw new InvalidOperationException("Another WAM repair is running for this Windows account. No repair started.");
            return new WamRepairLease(handle);
        }
        catch { handle.Dispose(); throw; }
    }

    public void Dispose()
    {
        var handle = mutex;
        if (handle is null) return;
        mutex = null;
        try { handle.ReleaseMutex(); }
        finally { handle.Dispose(); }
    }

    internal static bool SelfTest()
    {
        const string expected = @"Global\Microsoft365AuthRepair.WamRepair.v1.c169ebe52e9c0ba43200ce3a6af1b392219cdaf6006bba3e879ccb699a245fae";
        if (Name("S-1-5-21-1-2-3-1001") != expected || Name("S-1-5-21-1-2-3-1002") == expected)
            return false;
        string fixture = @"Global\Microsoft365AuthRepair.Test." + Guid.NewGuid().ToString("N");
        bool busy = false;
        using (Acquire(fixture))
        {
            var contender = new Thread(() =>
            {
                try { using var unexpected = Acquire(fixture); }
                catch (InvalidOperationException ex) { busy = ex.Message.StartsWith("Another WAM repair", StringComparison.Ordinal); }
            }) { IsBackground = true };
            contender.Start();
            if (!contender.Join(TimeSpan.FromSeconds(5)) || !busy) return false;
            using var unrelated = Acquire(fixture + ".other");
        }
        using (Acquire(fixture)) { }
        using var observer = new Mutex(false, fixture);
        bool entered = false;
        var abandoner = new Thread(() =>
        {
            try
            {
                using var handle = new Mutex(false, fixture);
                entered = handle.WaitOne(0);
                // Deliberately exit without releasing synthetic ownership.
            }
            catch (Exception ex) when (ex is not OutOfMemoryException) { entered = false; }
        }) { IsBackground = true };
        abandoner.Start();
        if (!abandoner.Join(TimeSpan.FromSeconds(5)) || !entered) return false;
        bool refused = false;
        try { using var unexpected = Acquire(fixture); }
        catch (InvalidOperationException ex) { refused = ex.Message.StartsWith("Previous WAM repair", StringComparison.Ordinal); }
        if (!refused) return false;
        using var recovered = Acquire(fixture);
        return true;
    }
}
