using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using UniversalUpdater;

// Lab-only, no production updater helper, remote publication or installed app.
// Real official Stable and CI RC copies, synthetic release metadata for the
// unreleased candidate, exact pinned UniversalUpdater module.
const string Exe = "Microsoft365AuthRepair.exe";
const string Asset = "Microsoft365AuthRepair-win-x64.zip";
const string Repo = "sgennadi/Microsoft365AuthRepair";
const string StableDigest = "6efacc48e7e4fb9243d10fef394e85733255cd0cb3c4ee9570b94c376428b751";
const string Product = "M365RealBinaryTransactionLab";
string Hash(string path)
{
    using var file = File.OpenRead(path);
    return Convert.ToHexStringLower(SHA256.HashData(file));
}
void Require(bool condition, string stage)
{
    if (!condition) throw new InvalidOperationException(stage);
}
if (!OperatingSystem.IsWindows() || args.Length != 2 ||
    Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
    Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
    Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") != Repo ||
    Environment.GetEnvironmentVariable("GITHUB_REF") != "refs/heads/lab/outlook-vm-recovery") return 2;
var stableZip = Path.GetFullPath(args[0]);
var rcZip = Path.GetFullPath(args[1]);
var rcDigest = Hash(rcZip);
Require(Hash(stableZip) == StableDigest, "STABLE_DIGEST");
var root = Path.Combine(Path.GetTempPath(), "M365RealTransaction-" + Guid.NewGuid().ToString("N"));
Require(!Directory.Exists(root) && !File.Exists(root), "ROOT_EXISTS");
Directory.CreateDirectory(root);
void Extract(string zipPath, string target, string version)
{
    using var zip = ZipFile.OpenRead(zipPath);
    Require(zip.Entries.Count == 1 && zip.Entries[0].FullName == Exe &&
        zip.Entries[0].Length is > 1048576 and < 536870912, "ARCHIVE_ENTRY");
    zip.Entries[0].ExtractToFile(target, false);
    using (var f = File.OpenRead(target))
    using (var b = new BinaryReader(f))
    {
        Require(b.ReadUInt16() == 0x5a4d, "PE_MZ");
        f.Position = 0x3c;
        int offset = b.ReadInt32();
        Require(offset >= 64 && offset <= f.Length - 6, "PE_OFFSET");
        f.Position = offset;
        Require(b.ReadUInt32() == 0x4550 && b.ReadUInt16() == 0x8664, "PE_X64");
    }
    Require(FileVersionInfo.GetVersionInfo(target).ProductVersion?.Split('+')[0] == version, "PRODUCT_VERSION");
}
async Task<bool> Health(string target, CancellationToken ct)
{
    var info = new ProcessStartInfo(target) { UseShellExecute = false, CreateNoWindow = true };
    info.ArgumentList.Add("--ui-self-test");
    using var process = Process.Start(info);
    if (process is null) return false;
    using var deadline = CancellationTokenSource.CreateLinkedTokenSource(ct);
    deadline.CancelAfter(TimeSpan.FromSeconds(75));
    try { await process.WaitForExitAsync(deadline.Token); }
    catch (OperationCanceledException)
    {
        try { process.Kill(entireProcessTree: true); await process.WaitForExitAsync(); } catch (InvalidOperationException) { }
        return false;
    }
    return process.ExitCode == 0;
}
async Task RunCase(bool accept)
{
    string fixture = Path.Combine(root, accept ? "success" : "rollback");
    var install = Path.Combine(fixture, "install");
    var state = Path.Combine(fixture, "state");
    var stage = Path.Combine(state, Product, "staging", Guid.NewGuid().ToString("N"));
    Directory.CreateDirectory(install);
    Directory.CreateDirectory(stage);
    var target = Path.Combine(install, Exe);
    var next = Path.Combine(stage, Exe);
    var archive = Path.Combine(stage, Asset);
    Extract(stableZip, target, "1.0.10");
    File.Copy(rcZip, archive, false);
    Require(Hash(archive) == rcDigest, "RC_STAGE_HASH");
    Extract(archive, next, "1.0.12-rc.1");
    string oldHash = Hash(target), newHash = Hash(next);
    var rule = new UpdateAssetRule("win-x64", Asset, PackageKind.SingleExeZip, Exe);
    var options = new UpdateOptions
    {
        ProductId = Product, Repository = Repo, InstalledVersion = "1.0.10",
        Architecture = "win-x64", Assets = [rule], StateDirectory = state,
        Channel = UpdateChannel.Prerelease
    };
    var release = new UpdateRelease(Repo, SemanticVersion.Parse("1.0.12-rc.1"), "v1.0.12-rc.1",
        "https://github.com/" + Repo + "/releases/tag/v1.0.12-rc.1", "", null, rule,
        new Uri("https://github.com/" + Repo + "/releases/download/v1.0.12-rc.1/" + Asset),
        new FileInfo(archive).Length, rcDigest);
    var package = new StagedPackage(release, archive, rcDigest, next, newHash);
    var transaction = new PortableExeTransaction();
    int probes = 0;
    bool healthPassed = false;
    using var timeout = new CancellationTokenSource(TimeSpan.FromMinutes(4));
    var result = await transaction.ApplyManualAsync(options, package, install, Exe, true,
        async (path, ct) =>
        {
            probes++;
            Require(path == target && Hash(path) == newHash && Hash(target + ".bak") == oldHash, "REPLACEMENT_BYTES");
            healthPassed = await Health(path, ct);
            // Negative case deliberately rejects the otherwise healthy RC.
            return healthPassed && accept;
        }, timeout.Token);
    Require(probes == 1 && healthPassed, "REAL_RC_HEALTH");
    Require(Hash(target + ".bak") == oldHash, "BACKUP_BYTES");
    var persisted = new UpdateStateStore(options).Read();
    if (accept)
    {
        Require(result.Success && !result.RolledBack && result.Summary == "INSTALL_OK" &&
            Hash(target) == newHash && persisted.Phase == UpdatePhase.Healthy &&
            !persisted.FailureHold, "COMMIT");
        Console.WriteLine("REAL_BINARY_COMMIT=PASS");
    }
    else
    {
        Require(!result.Success && result.RolledBack && result.Summary == "INSTALL_FAILED_RESTORED" &&
            Hash(target) == oldHash && persisted.FailureHold, "ROLLBACK");
        Require(await Health(target, timeout.Token), "RESTORED_STABLE_HEALTH");
        try
        {
            await transaction.ApplyManualAsync(options, package, install, Exe, true,
                (_, _) => { probes++; return Task.FromResult(true); }, timeout.Token);
            throw new Exception("HOLD_NOT_ENFORCED");
        }
        catch (InvalidOperationException)
        {
            Require(probes == 1 && Hash(target) == oldHash && Hash(target + ".bak") == oldHash &&
                new UpdateStateStore(options).Read().FailureHold, "HOLD_BYTES");
        }
        Console.WriteLine("REAL_BINARY_ROLLBACK_AND_HOLD=PASS");
    }
}
bool pass = false;
try
{
    await RunCase(true);
    await RunCase(false);
    pass = true;
}
finally
{
    // Only this fresh lab-owned tree. Do not touch any actual update receipts.
    if ((File.GetAttributes(root) & FileAttributes.ReparsePoint) == 0)
        Directory.Delete(root, true);
}
Require(pass && !Directory.Exists(root), "CLEANUP");
Console.WriteLine("REAL_BINARY_TRANSACTION_LAB=PASS");
return 0;
