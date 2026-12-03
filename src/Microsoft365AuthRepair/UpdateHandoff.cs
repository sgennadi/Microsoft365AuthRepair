using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using UniversalUpdater;

namespace Microsoft365AuthRepair;

// A self-contained, same-user helper copied from the installed EXE. The helper
// waits for the parent process to exit before invoking UniversalUpdater's
// transactional File.Replace + .bak rollback + post-install UI self-test.
// Never copy or run a user-writable helper with an elevated security token.
internal static class UpdateHandoff
{
    private const string ExeName = "Microsoft365AuthRepair.exe";
    private const string HelperName = "Microsoft365AuthRepair.UpdateHelper.exe";
    private const string HelpersSubfolder = "UpdaterHelpers";
    private const string ReceiptsSubfolder = "UpdaterReceipts";

    private sealed class Ticket
    {
        public int ParentPid { get; set; }
        public string OriginalPath { get; set; } = "";
        public string OriginalSha256 { get; set; } = "";
        public string InstalledVersion { get; set; } = "";
        public string Version { get; set; } = "";
        public string Architecture { get; set; } = "";
        public string Channel { get; set; } = "";
        public string ArchivePath { get; set; } = "";
        public string ArchiveSha256 { get; set; } = "";
        public string ExtractedPath { get; set; } = "";
        public string ExtractedSha256 { get; set; } = "";
    }

    private sealed class Receipt
    {
        public string Code { get; set; } = "";
        public string Version { get; set; } = "";
        // Newer helpers include exact-file evidence. Older Preview helpers
        // wrote Code/Version only; legacy cleanup requires PE version proof.
        public string InstalledPath { get; set; } = "";
        public string InstalledSha256 { get; set; } = "";
        public string BackupSha256 { get; set; } = "";
    }

    private static string Root => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "Microsoft365AuthRepair");

    private static string HelperRoot => Path.Combine(Root, HelpersSubfolder);
    private static FileStream OpenReadPinned(string path)
    {
        RejectLinkedAncestors(path);
        var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!Native.IsExpectedLocalFile(file.SafeFileHandle, path))
                throw new InvalidDataException("Update file path changed.");
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    private static string Digest(Stream file)
    {
        file.Position = 0;
        var hash = Convert.ToHexStringLower(SHA256.HashData(file));
        file.Position = 0;
        return hash;
    }

    private static string Digest(string path)
    {
        using var file = OpenReadPinned(path);
        return Digest(file);
    }

    // Stable per-target same-user lease. Never remove the lock file: unlinking
    // a lock can permit two processes to hold different file objects.
    private static string TargetKey(string target) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(Full(target).ToUpperInvariant())));

    private static string TargetLockName(string target) => TargetKey(target) + ".lock";
    private static string ReceiptPath(string target) =>
        Path.Combine(Root, ReceiptsSubfolder, TargetKey(target) + ".json");

    private static FileStream AcquireTargetLease(string root, string target)
    {
        Directory.CreateDirectory(root);
        RejectLinkedAncestors(root);
        string path = Path.Combine(root, TargetLockName(target));
        if (File.Exists(path)) RejectLinkedAncestors(path);
        var file = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        try
        {
            if (!Native.IsExpectedLocalFile(file.SafeFileHandle, path))
                throw new InvalidDataException("Update lock path changed.");
            return file;
        }
        catch { file.Dispose(); throw; }
    }

    // File.Exists hides access errors. Recovery artifacts must be treated as
    // unknown (and block replacement) rather than absent on such failures.
    private static bool ArtifactPresent(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    // The shared transaction can be terminated between moving an older
    // backup and replacing the target. Detect its exact orphan filenames too.
    private static bool RecoveryArtifactExists(string target) =>
        ArtifactPresent(target + ".bak") || RecoveryOrphanExists(target);

    private static bool RecoveryOrphanExists(string target)
    {
        var directory = Path.GetDirectoryName(target)!;
        var name = Path.GetFileName(target);
        foreach (var pattern in new[] { name + ".bak.prior-*", "." + name + ".*.new", "." + name + ".*.restore" })
        {
            foreach (var path in Directory.EnumerateFileSystemEntries(directory, pattern, SearchOption.TopDirectoryOnly))
            {
                string candidate = Path.GetFileName(path);
                var segments = candidate.Split('.');
                // .EXE.GUID.new, .EXE.GUID.restore, EXE.bak.prior-GUID
                string id = candidate.StartsWith(name + ".bak.prior-", StringComparison.OrdinalIgnoreCase)
                    ? candidate[(name.Length + ".bak.prior-".Length)..]
                    : segments.Length >= 3 ? segments[^2] : "";
                if (Guid.TryParseExact(id, "N", out _)) return true;
            }
        }
        return false;
    }

    private static bool RequiresRecoveryReview(string code) =>
        code is "INSTALL_PENDING" or "ROLLBACK_REQUIRES_ATTENTION" or "RESTART_INTEGRITY_FAILED";

    private static bool RecoveryBlocksInstall(bool hasReceipt, string? validCode, bool hasBackup) =>
        hasBackup || hasReceipt && (validCode is null || validCode == "INSTALL_OK" ||
            RequiresRecoveryReview(validCode));

    // Caller holds the target lease. Never replace a backup that has not
    // already been reviewed/cleaned by the verified successful-startup path.
    private static void RequireNoUnresolvedUpdate(string target)
    {
        bool hasReceipt = ArtifactPresent(ReceiptPath(target));
        var receipt = hasReceipt ? ReadReceipt(target) : null;
        if (RecoveryBlocksInstall(hasReceipt, receipt?.Code, RecoveryArtifactExists(target)))
            throw new InvalidOperationException(RecoveryReviewMessage());
        if (new UpdateStateStore(UpdaterIntegration.Options(UpdateChannel.Stable)).Read().FailureHold)
            throw new InvalidOperationException(SharedHoldMessage());
    }

    private static string RecoveryReviewMessage() => UpdateUiText.T(
        "Previous update requires review. Keep recovery files; use a separate folder for manual deployment.",
        "Предыдущее обновление требует проверки. Сохраните файлы восстановления; для ручной установки используйте отдельную папку.",
        "נדרשת בדיקת העדכון הקודם. שמור את קובצי השחזור; להתקנה ידנית השתמש בתיקייה נפרדת.");

    private static string SharedHoldMessage() => UpdateUiText.T(
        "Automatic installation is blocked by an unresolved updater failure. Manual review is required.",
        "Автоматическая установка заблокирована после сбоя обновления. Требуется ручная проверка.",
        "ההתקנה האוטומטית חסומה עקב כשל עדכון שלא נבדק. נדרשת בדיקה ידנית.");

    // Advisory preflight for Update Center, before any package download.
    // Queue and the helper still revalidate under the target lease.
    internal static string? InstallBlockReason()
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated()))
            return UpdateUiText.T(
                "Automatic elevated installation is disabled. Use the release page for manual deployment.",
                "Автоматическая установка с повышенными правами отключена. Используйте страницу релиза.",
                "התקנה אוטומטית בהרשאות מנהל מושבתת. השתמש בדף הגרסה.");
        try
        {
            var target = CurrentTarget();
            if (target is null) return RecoveryReviewMessage();
            using var lease = AcquireTargetLease(Path.Combine(Root, "UpdaterLocks"), target);
            RequireNoUnresolvedUpdate(target);
            return null;
        }
        catch (InvalidOperationException ex) when (ex.Message == RecoveryReviewMessage() ||
            ex.Message == SharedHoldMessage()) { return ex.Message; }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            return UpdateUiText.T(
                "Update readiness could not be verified. Close other updater windows or use manual deployment.",
                "Готовность к обновлению не подтверждена. Закройте другие окна обновления или используйте ручную установку.",
                "לא ניתן לאמת מוכנות לעדכון. סגור חלונות עדכון אחרים או השתמש בהתקנה ידנית.");
        }
    }

    private static bool Sha(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);

    private static string Full(string path) => Path.GetFullPath(path);

    private static void RejectLink(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new InvalidDataException("Reparse-point paths are forbidden during an update.");
    }

    private static string NormalizeRoot(string path) =>
        Full(path).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;

    // Until staging, state and receipts have a separately verified machine ACL
    // boundary, automatic replacement is deliberately non-elevated only.
    internal static bool AllowsAutomaticInstall(bool elevated) => !elevated;

    private static void RequireAutomaticInstall()
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated()))
            throw new UnauthorizedAccessException("Automatic elevated updates are disabled; use the release page and your administrator deployment process.");
    }

    // Check every existing ancestor, not just the final directory/file.
    // This is a point-in-time path guard; it is not an ACL or signature proof.
    private static void RejectLinkedAncestors(string path)
    {
        path = Full(path);
        var root = Path.GetPathRoot(path);
        if (root is null || root.Length != 3 || root[1] != ':' ||
            path[root.Length..].Contains(':') || new DriveInfo(root).DriveType != DriveType.Fixed)
            throw new InvalidDataException("Automatic update requires a local fixed drive.");
        RejectLink(path);
        for (var parent = Path.GetDirectoryName(path); parent is not null;
             parent = Path.GetDirectoryName(parent))
            RejectLink(parent);
    }

    internal static void Queue(StagedPackage package)
    {
        RequireAutomaticInstall();

        var target = Environment.ProcessPath ??
            throw new InvalidOperationException("Installed application path is unavailable.");
        target = Full(target);
        if (!Path.GetFileName(target).Equals(ExeName, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The application must be launched from its normal EXE.");
        if (target.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidOperationException("Automatic update is not available from a network share.");

        var installDir = Path.GetDirectoryName(target)!;
        RejectLinkedAncestors(target);
        using (var lease = AcquireTargetLease(Path.Combine(Root, "UpdaterLocks"), target))
            RequireNoUnresolvedUpdate(target);
        var options = UpdaterIntegration.Options(UpdaterIntegration.ChannelFor(package.Release));
        options.Validate();
        if (package.Release.Repository != UpdaterIntegration.Repository ||
            !string.Equals(package.Release.Rule.Architecture, options.Architecture, StringComparison.Ordinal) ||
            package.Release.Rule.Kind != PackageKind.SingleExeZip ||
            package.ExtractedExecutablePath is null ||
            package.ExtractedExecutableSha256 is null ||
            !Sha(package.ArchiveSha256) || !Sha(package.ExtractedExecutableSha256) ||
            package.Release.Version <= SemanticVersion.Parse(Repair.Version))
            throw new InvalidDataException("Staged update does not match the installed application.");

        // Fail early on read-only directories, without escalating or creating
        // an executable in Program Files or another protected folder.
        var writeProbe = Path.Combine(installDir, ".m365-update-probe-" + Guid.NewGuid().ToString("N"));
        try
        {
            using var file = new FileStream(writeProbe, FileMode.CreateNew, FileAccess.Write, FileShare.None);
        }
        finally
        {
            try { if (File.Exists(writeProbe)) File.Delete(writeProbe); } catch (IOException) { }
        }

        var helperBase = HelperRoot;
        Directory.CreateDirectory(helperBase);
        RejectLinkedAncestors(helperBase);
        var helperDir = Path.Combine(helperBase, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(helperDir);
        RejectLinkedAncestors(helperDir);
        var helperPath = Path.Combine(helperDir, HelperName);
        var ticketPath = Path.Combine(helperDir, "update-ticket.json");
        try
        {
            using var original = OpenReadPinned(target);
            var sourceHash = Digest(original);
            using (var copy = new FileStream(helperPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                if (!Native.IsExpectedLocalFile(copy.SafeFileHandle, helperPath))
                    throw new InvalidDataException("Update helper path changed.");
                original.CopyTo(copy);
                copy.Flush(flushToDisk: true);
            }
            // Retain the verified helper file handle through process creation.
            using var pinnedHelper = OpenReadPinned(helperPath);
            if (Digest(pinnedHelper) != sourceHash)
                throw new InvalidDataException("Updater helper copy verification failed.");

            var ticket = new Ticket
            {
                ParentPid = Environment.ProcessId,
                OriginalPath = target,
                OriginalSha256 = sourceHash,
                InstalledVersion = Repair.Version,
                Version = package.Release.Version.ToString(),
                Architecture = options.Architecture,
                Channel = options.Channel.ToString(),
                ArchivePath = package.ArchivePath,
                ArchiveSha256 = package.ArchiveSha256,
                ExtractedPath = package.ExtractedExecutablePath,
                ExtractedSha256 = package.ExtractedExecutableSha256
            };
            File.WriteAllText(ticketPath, JsonSerializer.Serialize(ticket), Encoding.UTF8);
            var psi = new ProcessStartInfo(helperPath)
            {
                UseShellExecute = false,
                WorkingDirectory = helperDir,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("--update-helper");
            psi.ArgumentList.Add(ticketPath);
            using var started = Process.Start(psi) ??
                throw new InvalidOperationException("Unable to start the update helper.");
        }
        catch
        {
            try { CleanupHelperDirectory(helperDir); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            throw;
        }
    }

    internal static int RunHelper(string ticketPath)
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated())) return 2;
        try
        {
            return RunHelperAsync(ticketPath).GetAwaiter().GetResult();
        }
        catch
        {
            // A ticket or path rejected before acquiring the per-target lease
            // must not overwrite another installation's valid receipt.
            return 2;
        }
    }

    private static async Task<int> RunHelperAsync(string ticketPath)
    {
        var self = Full(Environment.ProcessPath ??
            throw new InvalidOperationException("Update helper executable unavailable."));
        RequireAutomaticInstall();
        var expectedHelperRoot = HelperRoot;
        if (!Path.GetFileName(self).Equals(HelperName, StringComparison.Ordinal) ||
            !Path.GetDirectoryName(self)!.StartsWith(NormalizeRoot(expectedHelperRoot), StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Updater helper is not in its expected directory.");

        ticketPath = Full(ticketPath);
        if (!Path.GetDirectoryName(ticketPath)!.Equals(Path.GetDirectoryName(self), StringComparison.OrdinalIgnoreCase) ||
            Path.GetFileName(ticketPath) != "update-ticket.json")
            throw new InvalidDataException("Updater ticket is outside the helper directory.");
        RejectLinkedAncestors(ticketPath);
        RejectLinkedAncestors(self);
        Ticket ticket;
        using (var ticketFile = OpenReadPinned(ticketPath))
        {
            if (ticketFile.Length is < 1 or > 16384)
                throw new InvalidDataException("Invalid update ticket length.");
            ticket = JsonSerializer.Deserialize<Ticket>(ticketFile, new JsonSerializerOptions
            {
                MaxDepth = 4,
                UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
            }) ?? throw new InvalidDataException("Update ticket is missing.");
        }
        if (ticket.ParentPid <= 0 || ticket.InstalledVersion != Repair.Version ||
            !Sha(ticket.OriginalSha256) || !Sha(ticket.ArchiveSha256) ||
            !Sha(ticket.ExtractedSha256) || !RegexVersion(ticket.Version) ||
            ticket.Architecture != UpdaterIntegration.Options(UpdateChannel.Stable).Architecture ||
            ticket.Channel is not ("Stable" or "Prerelease"))
            throw new InvalidDataException("Invalid update ticket.");

        if (Digest(self) != ticket.OriginalSha256)
            throw new InvalidDataException("Updater helper differs from the installed application.");

        var target = Full(ticket.OriginalPath);
        if (!Path.GetFileName(target).Equals(ExeName, StringComparison.OrdinalIgnoreCase) ||
            target.StartsWith(@"\\", StringComparison.Ordinal))
            throw new InvalidDataException("Invalid installed EXE target.");
        RejectLinkedAncestors(target);
        using var lease = AcquireTargetLease(Path.Combine(Root, "UpdaterLocks"), target);
        // Do not overwrite a prior recovery record on admission failure.
        RequireNoUnresolvedUpdate(target);
        bool transactionStarted = false;
        try
        {
            // Parent has to exit normally; do not kill user processes.
            try
            {
                if (ticket.ParentPid == Environment.ProcessId)
                    throw new InvalidDataException("Update helper cannot wait for itself.");
                using var parent = Process.GetProcessById(ticket.ParentPid);
                if (!parent.HasExited)
                {
                    if (parent.SessionId != Identity.SessionId() ||
                        !string.Equals(Native.ExplorerOwnerSid(parent.Id), Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase) ||
                        !string.Equals(parent.MainModule?.FileName, target, StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Update parent identity or executable path differs.");
                }
                if (!parent.WaitForExit(60000))
                    throw new TimeoutException("The application did not exit for the update.");
            }
            catch (ArgumentException) { /* parent already exited */ }

            if (Digest(target) != ticket.OriginalSha256)
                throw new InvalidDataException("Installed EXE changed before replacement.");

            var channel = ticket.Channel == "Stable" ? UpdateChannel.Stable : UpdateChannel.Prerelease;
            var options = UpdaterIntegration.Options(channel);
            var rule = options.Assets.Single(a => a.Architecture == ticket.Architecture);
            var version = SemanticVersion.Parse(ticket.Version);
            if (version <= SemanticVersion.Parse(ticket.InstalledVersion) ||
                channel == UpdateChannel.Stable && version.IsPrerelease)
                throw new InvalidDataException("Refusing a downgrade or an incompatible channel.");

            // The ticket is a handoff, NOT an authority for expected hashes.
            // Re-read authenticated GitHub HTTPS metadata after the parent exits.
            // If a newer release appeared, fail closed and let the user recheck.
            using var deadline = new CancellationTokenSource(TimeSpan.FromMinutes(3));
            using var metadata = new GitHubReleaseClient();
            var release = await metadata.CheckAsync(options, deadline.Token);
            if (release is null || release.Version != version ||
                release.Tag != "v" + ticket.Version || release.Rule != rule ||
                !string.Equals(release.Sha256, ticket.ArchiveSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Release metadata changed; check for updates again.");

            var archivePath = Full(ticket.ArchivePath);
            var extractedPath = Full(ticket.ExtractedPath);
            var stageDir = Path.GetDirectoryName(extractedPath)!;
            var stagingRoot = Full(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "UniversalUpdater", options.ProductId, "staging"));
            if (!string.Equals(Path.GetDirectoryName(stageDir), stagingRoot, StringComparison.OrdinalIgnoreCase) ||
                !Guid.TryParseExact(Path.GetFileName(stageDir), "N", out _) ||
                !string.Equals(Path.GetDirectoryName(archivePath), stageDir, StringComparison.OrdinalIgnoreCase) ||
                Path.GetFileName(archivePath) != rule.AssetName || Path.GetFileName(extractedPath) != ExeName)
                throw new InvalidDataException("Update files are outside the expected staging directory.");
            RejectLinkedAncestors(archivePath);
            RejectLinkedAncestors(extractedPath);

            // Keep both files open without write/delete sharing until the core
            // transaction finishes. Match the EXE bytes to the verified ZIP entry,
            // not merely to another locally supplied digest in the ticket.
            using var archive = OpenReadPinned(archivePath);
            using var extracted = OpenReadPinned(extractedPath);
            if (archive.Length != release.SizeBytes ||
                !string.Equals(Convert.ToHexStringLower(SHA256.HashData(archive)),
                    release.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Release archive no longer matches GitHub SHA-256.");
            archive.Position = 0;
            if (!ArchiveMatchesExecutable(archive, extracted, options.MaxExpandedBytes, ticket.ExtractedSha256))
                throw new InvalidDataException("The staged executable does not match the verified ZIP entry.");

            RejectLinkedAncestors(target);
            if (!Digest(target).Equals(ticket.OriginalSha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Installed EXE changed before transaction.");
            var staged = new StagedPackage(release, archivePath, release.Sha256,
                extractedPath, ticket.ExtractedSha256);
            RequireNoUnresolvedUpdate(target);
            // Persist the exact intent before the common module can touch the
            // installation. A terminated helper leaves this record in place.
            if (!SaveResult(target, "INSTALL_PENDING", ticket.Version,
                    ticket.ExtractedSha256, ticket.OriginalSha256))
                return 2;
            transactionStarted = true;
            var result = await new PortableExeTransaction().ApplyManualAsync(
                options, staged, Path.GetDirectoryName(target)!, ExeName,
                explicitlyApproved: true, async (exe, ct) =>
                {
                    using var pinned = OpenReadPinned(exe);
                    return Digest(pinned).Equals(ticket.ExtractedSha256, StringComparison.OrdinalIgnoreCase) &&
                        await HealthProbe(exe, ct);
                }, deadline.Token);

            // The module's RolledBack flag means a replacement actually
            // occurred and was restored; a pre-replacement failure can have
            // RolledBack=false even though the original remains intact.
            // Trust neither flag alone: inspect the exact installed bytes.
            FileStream pinned;
            try { pinned = OpenReadPinned(target); }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                _ = SaveResult(target, result.Success ? "RESTART_INTEGRITY_FAILED" :
                    "ROLLBACK_REQUIRES_ATTENTION", ticket.Version);
                return 3;
            }
            using (pinned)
            {
                string code = TransactionOutcome(result.Success, result.Summary, Digest(pinned),
                    ticket.OriginalSha256, ticket.ExtractedSha256);
                bool installed = code == "INSTALL_OK";
                if (!SaveResult(target, code, ticket.Version,
                    installed ? ticket.ExtractedSha256 : "",
                    installed ? ticket.OriginalSha256 : "")) return 3;
                if (code is not ("INSTALL_OK" or "INSTALL_FAILED_RESTORED")) return 3;

                // Commit the receipt and release the transaction lease before
                // the child constructs its UI. Keep the exact executable
                // pinned through launch so another helper cannot replace it.
                lease.Dispose();
                try
                {
                    using var restarted = Process.Start(new ProcessStartInfo(target)
                    {
                        UseShellExecute = false, WorkingDirectory = Path.GetDirectoryName(target)!
                    });
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    // A launch failure cannot invalidate verified on-disk
                    // bytes. Preserve the receipt/backup for manual startup.
                }
                return installed ? 0 : 4;
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // After the intent was persisted, an unexpected exception is
            // not proof that replacement was never attempted or restored.
            // Preserve INSTALL_PENDING rather than erase recovery evidence.
            if (transactionStarted) return 3;
            _ = SaveResult(target, "HELPER_FAILED", ticket.Version);
            return 2;
        }
    }

    internal static string TransactionOutcome(bool success, string summary, string observedHash,
        string originalHash, string expectedHash)
    {
        if (success)
            return summary == "INSTALL_OK" && Sha(expectedHash) &&
                string.Equals(observedHash, expectedHash, StringComparison.OrdinalIgnoreCase)
                ? "INSTALL_OK" : "RESTART_INTEGRITY_FAILED";

        return summary == "INSTALL_FAILED_RESTORED" && Sha(originalHash) &&
            string.Equals(observedHash, originalHash, StringComparison.OrdinalIgnoreCase)
            ? "INSTALL_FAILED_RESTORED" : "ROLLBACK_REQUIRES_ATTENTION";
    }

    private static bool TransactionOutcomeSelfTest()
    {
        string old = new('a', 64), next = new('b', 64), other = new('c', 64);
        return TransactionOutcome(true, "INSTALL_OK", next, old, next) == "INSTALL_OK" &&
            TransactionOutcome(true, "INSTALL_OK", old, old, next) == "RESTART_INTEGRITY_FAILED" &&
            TransactionOutcome(false, "INSTALL_FAILED_RESTORED", old, old, next) == "INSTALL_FAILED_RESTORED" &&
            TransactionOutcome(false, "INSTALL_FAILED_RESTORED", other, old, next) == "ROLLBACK_REQUIRES_ATTENTION" &&
            TransactionOutcome(false, "ROLLBACK_REQUIRES_ATTENTION", old, old, next) == "ROLLBACK_REQUIRES_ATTENTION" &&
            TransactionOutcome(false, "unexpected", old, old, next) == "ROLLBACK_REQUIRES_ATTENTION";
    }

    internal static bool ArchiveMatchesExecutable(Stream archive, Stream executable,
        long maxExpanded, string expectedHash)
    {
        if (!Sha(expectedHash) || executable.Length < 1 || executable.Length > maxExpanded)
            return false;
        try
        {
            using var zip = new ZipArchive(archive, ZipArchiveMode.Read, leaveOpen: true);
            if (zip.Entries.Count != 1) return false;
            var entry = zip.Entries[0];
            if (entry.FullName != ExeName || entry.Length != executable.Length ||
                entry.Length > maxExpanded) return false;
            using var source = entry.Open();
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[81920];
            long total = 0;
            int n;
            while ((n = source.Read(buffer, 0, buffer.Length)) != 0)
            {
                total += n;
                if (total > entry.Length || total > maxExpanded) return false;
                hash.AppendData(buffer, 0, n);
            }
            if (total != entry.Length) return false;
            executable.Position = 0;
            var stagedHash = Convert.ToHexStringLower(SHA256.HashData(executable));
            return stagedHash.Equals(expectedHash, StringComparison.OrdinalIgnoreCase) &&
                Convert.ToHexStringLower(hash.GetHashAndReset())
                    .Equals(stagedHash, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or NotSupportedException)
        { return false; }
    }

    private static bool ArchiveBindingSelfTest()
    {
        byte[] expected = [1, 2, 3, 4];
        byte[] modified = [4, 3, 2, 1];
        using var archive = new MemoryStream();
        using (var zip = new ZipArchive(archive, ZipArchiveMode.Create, leaveOpen: true))
        using (var entry = zip.CreateEntry(ExeName).Open())
            entry.Write(expected);
        using var good = new MemoryStream(expected);
        using var bad = new MemoryStream(modified);
        var hash = Convert.ToHexStringLower(SHA256.HashData(expected));
        var badHash = Convert.ToHexStringLower(SHA256.HashData(modified));
        archive.Position = 0;
        if (!ArchiveMatchesExecutable(archive, good, 100, hash)) return false;
        archive.Position = 0;
        if (ArchiveMatchesExecutable(archive, bad, 100, badHash)) return false;
        archive.Position = 0;
        return !ArchiveMatchesExecutable(archive, good, 3, hash);
    }

    private static bool RegexVersion(string v) =>
        System.Text.RegularExpressions.Regex.IsMatch(v,
            @"\A[0-9]+\.[0-9]+\.[0-9]+(?:-(?:preview|rc)\.[0-9]+)?\z",
            System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    private static async Task<bool> HealthProbe(string installedExe, CancellationToken ct)
    {
        try
        {
            var info = new ProcessStartInfo(installedExe) { UseShellExecute = false, CreateNoWindow = true };
            info.ArgumentList.Add("--ui-self-test");
            using var test = Process.Start(info);
            if (test is null) return false;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(45));
            try { await test.WaitForExitAsync(timeout.Token); }
            catch (OperationCanceledException)
            {
                try { test.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                return false;
            }
            return test.ExitCode == 0;
        }
        catch { return false; }
    }

    private static bool ValidReceipt(Receipt? receipt, string target) =>
        receipt is not null && receipt.Version is { Length: <= 70 } &&
        receipt.Code is ("INSTALL_PENDING" or "INSTALL_OK" or "INSTALL_FAILED_RESTORED" or
            "ROLLBACK_REQUIRES_ATTENTION" or "RESTART_INTEGRITY_FAILED" or "HELPER_FAILED") &&
        string.Equals(receipt.InstalledPath, target, StringComparison.OrdinalIgnoreCase) &&
        RegexVersion(receipt.Version) &&
        (receipt.Code is not ("INSTALL_PENDING" or "INSTALL_OK") ||
            Sha(receipt.InstalledSha256) && Sha(receipt.BackupSha256));

    // Called only while holding the exact target's update lease.
    private static bool SaveResult(string target, string code, string version,
        string installedHash = "", string backupHash = "")
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated())) return false;
        try
        {
            var destination = ReceiptPath(target);
            var directory = Path.GetDirectoryName(destination)!;
            Directory.CreateDirectory(directory);
            RejectLinkedAncestors(directory);
            var record = new Receipt
            {
                Code = code, Version = version, InstalledPath = target,
                InstalledSha256 = installedHash, BackupSha256 = backupHash
            };
            if (!ValidReceipt(record, target)) return false;
            if (ArtifactPresent(destination)) RejectLinkedAncestors(destination);
            var temporary = Path.Combine(directory, Guid.NewGuid().ToString("N") + ".receipt.tmp");
            try
            {
                using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                {
                    if (!Native.IsExpectedLocalFile(stream.SafeFileHandle, temporary))
                        throw new InvalidDataException("Receipt path changed.");
                    JsonSerializer.Serialize(stream, record);
                    stream.Flush(flushToDisk: true);
                }
                File.Move(temporary, destination, overwrite: true);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
            return true;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return false; }
    }

    private static Receipt? ReadReceipt(string target)
    {
        try
        {
            var path = ReceiptPath(target);
            if (!File.Exists(path)) return null;
            using var file = OpenReadPinned(path);
            if (file.Length is < 1 or > 4096) return null;
            var receipt = JsonSerializer.Deserialize<Receipt>(file, new JsonSerializerOptions
            {
                MaxDepth = 4,
                UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow
            });
            return ValidReceipt(receipt, target) ? receipt : null;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    private static void DeleteReceipt(string target)
    {
        var path = ReceiptPath(target);
        if (!File.Exists(path)) return;
        RejectLinkedAncestors(path);
        File.Delete(path);
    }

    private static string? CurrentTarget()
    {
        var current = Environment.ProcessPath;
        if (string.IsNullOrWhiteSpace(current)) return null;
        current = Full(current);
        if (!Path.GetFileName(current).Equals(ExeName, StringComparison.OrdinalIgnoreCase)) return null;
        RejectLinkedAncestors(current);
        return current;
    }

    // Receipt lookup is per installation, not global to a user's profile.
    // Legacy global receipts are intentionally not used to delete backups.
    internal static string? ConsumeResult()
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated())) return null;
        try
        {
            var target = CurrentTarget();
            if (target is null) return null;
            using var lease = AcquireTargetLease(Path.Combine(Root, "UpdaterLocks"), target);
            var receipt = ReadReceipt(target);
            if (receipt is null)
                return ArtifactPresent(ReceiptPath(target)) || RecoveryArtifactExists(target)
                    ? UpdateUiText.T("Previous update requires review. Keep the backup and recovery record.",
                        "Предыдущее обновление требует проверки. Сохраните резервную копию и запись восстановления.",
                        "נדרשת בדיקת העדכון הקודם. שמור את הגיבוי ואת רשומת השחזור.") : null;
            if (receipt.Code != "INSTALL_OK")
            {
                if (!RequiresRecoveryReview(receipt.Code)) DeleteReceipt(target);
                return receipt.Code switch
                {
                    "INSTALL_PENDING" => DescribePending(target, receipt),
                    "INSTALL_FAILED_RESTORED" => UpdateUiText.T(
                        "Update failed; previous version restored. Check updater logs.",
                        "Обновление не удалось; предыдущая версия восстановлена. Проверьте журнал обновления.",
                        "העדכון נכשל; הגרסה הקודמת שוחזרה. בדוק את יומן העדכון."),
                    "ROLLBACK_REQUIRES_ATTENTION" => UpdateUiText.T(
                        "Update failed; manual rollback review is required.",
                        "Обновление не удалось; необходимо проверить откат вручную.",
                        "העדכון נכשל; נדרשת בדיקת שחזור ידנית."),
                    "RESTART_INTEGRITY_FAILED" => UpdateUiText.T(
                        "Installed update integrity is unverified. Keep the backup.",
                        "Целостность обновления не подтверждена. Сохраните резервную копию.",
                        "שלמות העדכון לא אומתה. שמור את הגיבוי."),
                    _ => UpdateUiText.T(
                        "Update did not finish. Check updater logs.",
                        "Обновление не завершено. Проверьте журнал обновления.",
                        "העדכון לא הושלם. בדוק את יומן העדכון.") + " (" + receipt.Code + ")"
                };
            }
            if (receipt.Version != Repair.Version ||
                !Digest(target).Equals(receipt.InstalledSha256, StringComparison.OrdinalIgnoreCase))
                return UpdateUiText.T(
                    "Previous update record does not match this executable. Keep the backup.",
                    "Запись обновления не соответствует этому EXE. Сохраните резервную копию.",
                    "רשומת העדכון אינה תואמת לקובץ ההפעלה. שמור את הגיבוי.");
            if (RecoveryOrphanExists(target))
                return UpdateUiText.T(
                    "The new EXE matches, but recovery files remain. Keep the backup and review the update.",
                    "Новый EXE совпадает, но остались файлы восстановления. Сохраните резервную копию и проверьте обновление.",
                    "קובץ ההפעלה החדש תואם, אך נשארו קובצי שחזור. שמור את הגיבוי ובדוק את העדכון.");
            return "Updated successfully to v" + receipt.Version + ".";
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return null; }
    }

    // These are read-only file comparisons, not a completed transaction.
    // Do not infer success or authorize automatic cleanup from matching bytes.
    private static string PendingBytes(string actualHash, string oldHash, string newHash) =>
        Sha(actualHash) && Sha(oldHash) && Sha(newHash) &&
        !string.Equals(oldHash, newHash, StringComparison.OrdinalIgnoreCase)
            ? string.Equals(actualHash, oldHash, StringComparison.OrdinalIgnoreCase) ? "OLD_BYTES" :
              string.Equals(actualHash, newHash, StringComparison.OrdinalIgnoreCase) ? "NEW_BYTES" :
              "UNKNOWN_BYTES"
            : "UNKNOWN_BYTES";

    private static string DescribePending(string target, Receipt receipt)
    {
        string state;
        try { state = PendingBytes(Digest(target), receipt.BackupSha256, receipt.InstalledSha256); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { state = "UNKNOWN_BYTES"; }
        return state switch
        {
            "OLD_BYTES" => UpdateUiText.T(
                "Interrupted update: previous EXE matches. Keep recovery files; review required.",
                "Обновление прервано: исходный EXE совпадает. Сохраните файлы восстановления.",
                "העדכון הופסק: הקובץ הקודם תואם. שמור את קובצי השחזור."),
            "NEW_BYTES" => UpdateUiText.T(
                "Interrupted update: new EXE matches, completion unverified. Keep recovery files.",
                "Обновление прервано: новый EXE совпадает, завершение не подтверждено. Сохраните файлы восстановления.",
                "העדכון הופסק: הקובץ החדש תואם, ההשלמה לא אומתה. שמור את קובצי השחזור."),
            _ => UpdateUiText.T(
                "Interrupted update: EXE unverified. Keep recovery files; manual review required.",
                "Обновление прервано: EXE не подтверждён. Сохраните файлы восстановления.",
                "העדכון הופסק: הקובץ לא אומת. שמור את קובצי השחזור; נדרשת בדיקה ידנית.")
        };
    }

    internal static bool CanDeleteSuccessfulBackup(string code,
        string receiptVersion, string runningVersion, string exeName,
        string receiptPath, string actualPath) =>
        code == "INSTALL_OK" && receiptVersion == runningVersion &&
        exeName.Equals(ExeName, StringComparison.OrdinalIgnoreCase) &&
        !actualPath.StartsWith(@"\\", StringComparison.Ordinal) &&
        !string.IsNullOrEmpty(receiptPath) &&
        string.Equals(receiptPath, actualPath, StringComparison.OrdinalIgnoreCase);

    // Called only after the new main window is shown. Exact previous/current
    // hashes and exact target binding are mandatory. Never infer ownership of
    // a legacy backup from version or product-name metadata.
    internal static void CleanupSuccessfulBackupAfterStartup()
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated())) return;
        try
        {
            var current = CurrentTarget();
            if (current is null) return;
            using var lease = AcquireTargetLease(Path.Combine(Root, "UpdaterLocks"), current);
            var receipt = ReadReceipt(current);
            if (receipt is null || !CanDeleteSuccessfulBackup(receipt.Code, receipt.Version,
                Repair.Version, Path.GetFileName(current), receipt.InstalledPath, current)) return;
            if (TryCleanupVerifiedBackup(current, receipt.InstalledSha256, receipt.BackupSha256))
                DeleteReceipt(current);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Retry on another normal startup if the helper still holds
            // the lease. Preserve rollback evidence on any uncertainty.
        }
    }

    // Caller holds the per-target lease. Any orphan or inaccessible artifact
    // is unresolved evidence, even if the current EXE and .bak hashes match.
    // Return true only when the exact backup is removed or was already absent.
    private static bool TryCleanupVerifiedBackup(string current, string currentHash, string backupHash)
    {
        using var installed = OpenReadPinned(current);
        if (!Digest(installed).Equals(currentHash, StringComparison.OrdinalIgnoreCase) ||
            RecoveryOrphanExists(current)) return false;

        var backup = current + ".bak";
        if (!ArtifactPresent(backup)) return true;
        using (var previous = OpenReadPinned(backup))
        {
            if (!Digest(previous).Equals(backupHash, StringComparison.OrdinalIgnoreCase)) return false;
        }
        RejectLinkedAncestors(backup);
        if (RecoveryOrphanExists(current)) return false;
        File.Delete(backup);
        return !ArtifactPresent(backup) && !RecoveryOrphanExists(current);
    }

    private static void CleanupHelperDirectory(string dir)
    {
        RejectLinkedAncestors(dir);
        // Only fixed updater-owned filenames; never recursively delete unknown
        // files or directories. A still-running helper cannot be removed.
        foreach (var name in new[] { HelperName, "update-ticket.json" })
        {
            string path = Path.Combine(dir, name);
            if (File.Exists(path))
            {
                RejectLinkedAncestors(path);
                File.Delete(path);
            }
        }
        if (!Directory.EnumerateFileSystemEntries(dir).Any()) Directory.Delete(dir, false);
    }

    internal static void CleanupOldHelpers()
    {
        if (!AllowsAutomaticInstall(Identity.IsElevated())) return;
        try
        {
            // Never delete a protected machine worker from a non-elevated
            // process. It might still be needed for offline profile logons.
            var baseDir = HelperRoot;
            if (!Directory.Exists(baseDir)) return;
            RejectLinkedAncestors(baseDir);
            foreach (var dir in Directory.EnumerateDirectories(baseDir))
            {
                if (!Guid.TryParseExact(Path.GetFileName(dir), "N", out _) ||
                    (File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0 ||
                    Directory.GetCreationTimeUtc(dir) > DateTime.UtcNow.AddDays(-1)) continue;
                try { CleanupHelperDirectory(dir); } catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
            or InvalidDataException or System.Security.SecurityException or ArgumentException) { }
    }

    private static bool TargetLeaseSelfTest()
    {
        var root = Path.Combine(Path.GetTempPath(), "m365-update-lease-test-" + Guid.NewGuid().ToString("N"));
        var target = Path.Combine(root, ExeName);
        try
        {
            if (TargetLockName(target) != TargetLockName(target.ToUpperInvariant()) ||
                TargetLockName(target) == TargetLockName(Path.Combine(root, "other", ExeName))) return false;
            using (var first = AcquireTargetLease(root, target))
            {
                try { using var second = AcquireTargetLease(root, target); return false; }
                catch (IOException ex) when ((ex.HResult & 0xffff) is 32 or 33) { }
            }
            using (var next = AcquireTargetLease(root, target)) { }
            return true;
        }
        finally
        {
            File.Delete(Path.Combine(root, TargetLockName(target)));
            if (Directory.Exists(root)) Directory.Delete(root, false);
        }
    }

    private static bool ReceiptBindingSelfTest()
    {
        const string target = @"C:\Apps\Microsoft365AuthRepair.exe";
        const string other = @"C:\Other\Microsoft365AuthRepair.exe";
        var receipt = new Receipt
        {
            Code = "INSTALL_OK", Version = Repair.Version, InstalledPath = target,
            InstalledSha256 = new string('a', 64), BackupSha256 = new string('b', 64)
        };
        if (!ValidReceipt(receipt, target) || ValidReceipt(receipt, other) ||
            ReceiptPath(target) == ReceiptPath(other) ||
            ReceiptPath(target) != ReceiptPath(target.ToUpperInvariant())) return false;
        receipt.BackupSha256 = "";
        return !ValidReceipt(receipt, target);
    }

    private static bool RecoveryGuardSelfTest()
    {
        if (RecoveryBlocksInstall(false, null, false) ||
            RecoveryBlocksInstall(true, "HELPER_FAILED", false) ||
            RecoveryBlocksInstall(true, "INSTALL_FAILED_RESTORED", false) ||
            !RecoveryBlocksInstall(true, null, false) ||
            !RecoveryBlocksInstall(true, "INSTALL_PENDING", false) ||
            !RecoveryBlocksInstall(true, "INSTALL_OK", false) ||
            !RecoveryBlocksInstall(true, "ROLLBACK_REQUIRES_ATTENTION", false) ||
            !RecoveryBlocksInstall(true, "RESTART_INTEGRITY_FAILED", false) ||
            !RecoveryBlocksInstall(false, null, true) ||
            !RecoveryBlocksInstall(true, "INSTALL_FAILED_RESTORED", true)) return false;

        const string target = @"C:\Apps\Microsoft365AuthRepair.exe";
        var pending = new Receipt
        {
            Code = "INSTALL_PENDING", Version = Repair.Version,
            InstalledPath = target,
            InstalledSha256 = new string('a', 64), BackupSha256 = new string('b', 64)
        };
        if (!ValidReceipt(pending, target) || ValidReceipt(pending, @"C:\Other\Microsoft365AuthRepair.exe") ||
            CanDeleteSuccessfulBackup(pending.Code, pending.Version, Repair.Version, ExeName, target, target))
            return false;
        pending.BackupSha256 = "";
        return !ValidReceipt(pending, target);
    }

    private static bool RecoveryFileSelfTest()
    {
        var root = Path.Combine(Path.GetTempPath(), "m365-recovery-test-" + Guid.NewGuid().ToString("N"));
        var target = Path.Combine(root, ExeName);
        var id = Guid.NewGuid().ToString("N");
        var files = new[] { target, target + ".bak", target + ".bak.prior-" + id,
            Path.Combine(root, "." + ExeName + "." + id + ".new"),
            Path.Combine(root, "." + ExeName + "." + id + ".restore"),
            target + ".bak.prior-unrelated" };
        try
        {
            Directory.CreateDirectory(root);
            File.WriteAllText(target, "old fixture");
            File.WriteAllText(files[^1], "unrelated fixture");
            if (RecoveryArtifactExists(target)) return false;
            var oldHash = Digest(target);
            for (int i = 1; i < files.Length - 1; i++)
            {
                File.WriteAllText(files[i], "recovery fixture");
                if (!RecoveryArtifactExists(target)) return false;
                File.Delete(files[i]);
                if (RecoveryArtifactExists(target)) return false;
            }
            File.WriteAllText(target, "new fixture");
            var newHash = Digest(target);
            if (PendingBytes(oldHash, oldHash, newHash) != "OLD_BYTES" ||
                PendingBytes(newHash, oldHash, newHash) != "NEW_BYTES" ||
                PendingBytes(oldHash, oldHash, oldHash) != "UNKNOWN_BYTES") return false;
            File.WriteAllText(target, "modified fixture");
            return PendingBytes(Digest(target), oldHash, newHash) == "UNKNOWN_BYTES" &&
                File.ReadAllText(files[^1]) == "unrelated fixture";
        }
        finally
        {
            foreach (var file in files) File.Delete(file);
            if (Directory.Exists(root)) Directory.Delete(root, false);
        }
    }

    private static bool SuccessfulCleanupSelfTest()
    {
        var root = Path.Combine(Path.GetTempPath(), "m365-cleanup-test-" + Guid.NewGuid().ToString("N"));
        var target = Path.Combine(root, ExeName);
        var backup = target + ".bak";
        var id = Guid.NewGuid().ToString("N");
        var orphans = new[]
        {
            target + ".bak.prior-" + id,
            Path.Combine(root, "." + ExeName + "." + id + ".new"),
            Path.Combine(root, "." + ExeName + "." + id + ".restore")
        };
        try
        {
            Directory.CreateDirectory(root);
            File.WriteAllText(target, "new fixture");
            File.WriteAllText(backup, "old fixture");
            var newHash = Digest(target);
            var oldHash = Digest(backup);
            if (TryCleanupVerifiedBackup(target, oldHash, oldHash) ||
                TryCleanupVerifiedBackup(target, newHash, newHash) ||
                !ArtifactPresent(backup) || Digest(backup) != oldHash) return false;
            foreach (var orphan in orphans)
            {
                File.WriteAllText(orphan, "unresolved fixture");
                if (TryCleanupVerifiedBackup(target, newHash, oldHash) ||
                    !ArtifactPresent(backup) || Digest(backup) != oldHash ||
                    File.ReadAllText(orphan) != "unresolved fixture") return false;
                File.Delete(orphan);
            }
            if (!TryCleanupVerifiedBackup(target, newHash, oldHash) || ArtifactPresent(backup))
                return false;
            // Idempotent after an interruption between backup and receipt cleanup.
            if (!TryCleanupVerifiedBackup(target, newHash, oldHash)) return false;
            File.WriteAllText(orphans[0], "unresolved fixture");
            return !TryCleanupVerifiedBackup(target, newHash, oldHash) &&
                File.ReadAllText(orphans[0]) == "unresolved fixture" && Digest(target) == newHash;
        }
        finally
        {
            foreach (var file in orphans) File.Delete(file);
            File.Delete(backup);
            File.Delete(target);
            if (Directory.Exists(root)) Directory.Delete(root, false);
        }
    }

    // Exercise the actual pinned shared module's File.Replace and rollback
    // using non-runnable PE header fixtures. No network, process launch,
    // production update state or real installation is involved.
    private static async Task<bool> TransactionFixtureAsync(bool healthy)
    {
        var root = Path.Combine(Path.GetTempPath(), "m365-transaction-test-" + Guid.NewGuid().ToString("N"));
        var install = Path.Combine(root, "install");
        var stateRoot = Path.Combine(root, "state");
        const string product = "M365RepairFixture";
        const string executable = "Fixture.exe";
        const string asset = "Fixture-win-x64.zip";
        const string repository = "fixture/fixture";
        var productRoot = Path.Combine(stateRoot, product);
        var stagingRoot = Path.Combine(productRoot, "staging");
        var stage = Path.Combine(stagingRoot, Guid.NewGuid().ToString("N"));
        var target = Path.Combine(install, executable);
        var next = Path.Combine(stage, executable);
        var archive = Path.Combine(stage, asset);
        var rule = new UpdateAssetRule("win-x64", asset, PackageKind.SingleExeZip, executable);
        var options = new UpdateOptions
        {
            ProductId = product, Repository = repository, InstalledVersion = "1.0.0",
            Architecture = "win-x64", Assets = [rule], StateDirectory = stateRoot
        };
        try
        {
            Directory.CreateDirectory(install);
            Directory.CreateDirectory(stage);
            byte[] fixture = new byte[512];
            fixture[0] = 0x4d; fixture[1] = 0x5a;
            fixture[0x3c] = 0x80;
            fixture[0x80] = 0x50; fixture[0x81] = 0x45;
            fixture[0x84] = 0x64; fixture[0x85] = 0x86;
            fixture[^1] = 1;
            File.WriteAllBytes(target, fixture);
            fixture[^1] = 2;
            File.WriteAllBytes(next, fixture);
            string oldHash = Digest(target), newHash = Digest(next);
            using (var zip = ZipFile.Open(archive, ZipArchiveMode.Create))
                zip.CreateEntryFromFile(next, executable);
            string archiveHash = Digest(archive);
            var release = new UpdateRelease(repository, SemanticVersion.Parse("1.0.1"), "v1.0.1",
                "https://github.com/fixture/fixture/releases/tag/v1.0.1", "", null, rule,
                new Uri("https://github.com/fixture/fixture/releases/download/v1.0.1/" + asset),
                new FileInfo(archive).Length, archiveHash);
            var package = new StagedPackage(release, archive, archiveHash, next, newHash);
            var transaction = new PortableExeTransaction();
            bool sawReplacement = false;
            int probes = 0;
            var result = await transaction.ApplyManualAsync(options, package, install, executable, true,
                (path, ct) =>
                {
                    probes++;
                    sawReplacement = path == target && Digest(path) == newHash &&
                        Digest(target + ".bak") == oldHash;
                    return Task.FromResult(healthy && sawReplacement);
                }).ConfigureAwait(false);
            var state = new UpdateStateStore(options).Read();
            string outcome = TransactionOutcome(result.Success, result.Summary, Digest(target), oldHash, newHash);
            if (!sawReplacement || probes != 1 || Digest(target + ".bak") != oldHash)
                return false;
            if (healthy)
                return result.Success && !result.RolledBack && outcome == "INSTALL_OK" &&
                    Digest(target) == newHash && !state.FailureHold && state.Phase == UpdatePhase.Healthy;
            if (result.Success || !result.RolledBack || outcome != "INSTALL_FAILED_RESTORED" ||
                Digest(target) != oldHash || !state.FailureHold) return false;

            // A failed transaction's hold must reject another apply before
            // the callback or any further changes to the installed bytes.
            try
            {
                await transaction.ApplyManualAsync(options, package, install, executable, true,
                    (_, _) => { probes++; return Task.FromResult(true); }).ConfigureAwait(false);
                return false;
            }
            catch (InvalidOperationException)
            {
                return probes == 1 && Digest(target) == oldHash && Digest(target + ".bak") == oldHash &&
                    new UpdateStateStore(options).Read().FailureHold;
            }
        }
        finally
        {
            // Exact test-owned paths only. Unexpected leftovers are retained.
            foreach (var file in new[] { target, target + ".bak", Path.Combine(install, ".universalupdater.lock"),
                next, archive, Path.Combine(productRoot, "state.json"), Path.Combine(productRoot, "history.json"),
                Path.Combine(productRoot, "history.lock") })
                File.Delete(file);
            foreach (var directory in new[] { stage, stagingRoot, productRoot, stateRoot, install, root })
                if (Directory.Exists(directory) && !Directory.EnumerateFileSystemEntries(directory).Any())
                    Directory.Delete(directory, false);
        }
    }

    private static bool TransactionFixtureSelfTest() => Task.Run(async () =>
        await TransactionFixtureAsync(true).ConfigureAwait(false) &&
        await TransactionFixtureAsync(false).ConfigureAwait(false)).GetAwaiter().GetResult();

    internal static bool SelfTest()
    {
        return TransactionFixtureSelfTest() && SuccessfulCleanupSelfTest() && RecoveryFileSelfTest() && RecoveryGuardSelfTest() && TransactionOutcomeSelfTest() && TargetLeaseSelfTest() && AllowsAutomaticInstall(false) && !AllowsAutomaticInstall(true) && ArchiveBindingSelfTest() &&
            RegexVersion(Repair.Version)
            && RegexVersion("1.0.2-preview.3")
            && RegexVersion("1.0.11-rc.1")
            && RegexVersion("1.2.3")
            && !RegexVersion("1.0.11-rc")
            && !RegexVersion("1.0.11-rc.1-extra")
            && !RegexVersion("1.0.11-rc.1/other")
            && !RegexVersion("1.0.11-beta.1")
            && !RegexVersion("1.0.11-rc.١")
            && !RegexVersion("0.0.3 && whoami")
            && !RegexVersion("../evil")
            && Sha(new string('a', 64)) &&
            ReceiptBindingSelfTest() &&
            CanDeleteSuccessfulBackup("INSTALL_OK", Repair.Version, Repair.Version,
                ExeName, @"C:\Apps\Microsoft365AuthRepair.exe", @"C:\Apps\Microsoft365AuthRepair.exe") &&
            !CanDeleteSuccessfulBackup("INSTALL_OK", Repair.Version, Repair.Version,
                ExeName, "", @"C:\Apps\Microsoft365AuthRepair.exe") &&
            !CanDeleteSuccessfulBackup("INSTALL_FAILED_RESTORED",
                Repair.Version, Repair.Version, ExeName, "",
                @"C:\Apps\Microsoft365AuthRepair.exe") &&
            !CanDeleteSuccessfulBackup("INSTALL_OK", "1.0.2-preview.26",
                Repair.Version, ExeName, "",
                @"C:\Apps\Microsoft365AuthRepair.exe") &&
            !CanDeleteSuccessfulBackup("INSTALL_OK", Repair.Version,
                Repair.Version, "unrelated.exe", "",
                @"C:\Apps\unrelated.exe") &&
            !CanDeleteSuccessfulBackup("INSTALL_OK", Repair.Version,
                Repair.Version, ExeName, @"C:\Other\Microsoft365AuthRepair.exe",
                @"C:\Apps\Microsoft365AuthRepair.exe");
    }
}
