using UniversalUpdater;

// Actual public GitHub HTTPS reads through the pinned production client.
// No download, update handoff, credentials, state write or publication.
const string Repository = "sgennadi/Microsoft365AuthRepair";
const string Executable = "Microsoft365AuthRepair.exe";
if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true" ||
    Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") != Repository ||
    Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted" ||
    Environment.GetEnvironmentVariable("GITHUB_REF") != "refs/heads/lab/outlook-vm-recovery") return 2;
UpdateOptions Options(string installed, string arch, UpdateChannel channel) => new()
{
    ProductId = "Microsoft365AuthRepair",
    Repository = Repository,
    InstalledVersion = installed,
    Architecture = arch,
    Channel = channel,
    Assets =
    [
        new UpdateAssetRule("win-x64", "Microsoft365AuthRepair-win-x64.zip", PackageKind.SingleExeZip, Executable),
        new UpdateAssetRule("win-arm64", "Microsoft365AuthRepair-win-arm64.zip", PackageKind.SingleExeZip, Executable)
    ]
};
using var client = new GitHubReleaseClient();
using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(2));
void Require(bool value, string stage)
{
    if (!value) throw new InvalidOperationException(stage);
}
async Task CheckExpected(string installed, string arch, UpdateChannel channel, string version, string hash, long size)
{
    var options = Options(installed, arch, channel);
    var result = await client.CheckAsync(options, deadline.Token);
    var rule = options.Assets.Single(x => x.Architecture == arch);
    Require(result is not null, "EXPECTED_RELEASE_MISSING");
    var candidate = result!;
    Require(candidate.Repository == Repository && candidate.Version.ToString() == version &&
        candidate.Tag == "v" + version && candidate.Rule == rule &&
        candidate.ReleaseUrl == $"https://github.com/{Repository}/releases/tag/v{version}" &&
        candidate.AssetUrl.OriginalString == $"https://github.com/{Repository}/releases/download/v{version}/{rule.AssetName}" &&
        candidate.Sha256 == hash && candidate.SizeBytes == size &&
        candidate.Version > SemanticVersion.Parse(installed) &&
        GitHubReleaseClient.MatchesChannel(channel, candidate.Version.IsPrerelease, candidate.Version),
        "PUBLIC_METADATA_CHANGED_OR_MISMATCH");
    Console.WriteLine($"LIVE_RELEASE|{channel}|{arch}|v{version}|PASS");
}
await CheckExpected("1.0.9", "win-x64", UpdateChannel.Stable, "1.0.10",
    "6efacc48e7e4fb9243d10fef394e85733255cd0cb3c4ee9570b94c376428b751", 52955724);
await CheckExpected("1.0.9", "win-arm64", UpdateChannel.Stable, "1.0.10",
    "9afc7904fcbea323bfbd816547575d3c47128a9a8ab37f3a8cc7ec69524e93cf", 51042763);
await CheckExpected("1.0.1", "win-x64", UpdateChannel.Prerelease, "1.0.2-preview.30",
    "e8be243ed62231062407a59d4f9a45ec2ee20fdab40a98085658b095e9e2efef", 46571570);
foreach (var channel in new[] { UpdateChannel.Stable, UpdateChannel.Prerelease })
{
    var newer = await client.CheckAsync(Options("1.0.12-rc.1", "win-x64", channel), deadline.Token);
    // Fixed repository snapshot: no newer published release at preparation.
    // A changed release list is a new acceptance checkpoint, not a downgrade.
    Require(newer is null, "NEW_RELEASE_REQUIRES_REVIEW");
    Console.WriteLine($"RC_NO_OLDER_RELEASE|{channel}|PASS");
}
Console.WriteLine("LIVE_RELEASE_DISCOVERY=PASS");
return 0;
