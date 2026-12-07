# Standalone WAM repair worker for Microsoft365AuthRepair.
# Old tasks without -Action retain non-destructive re-registration.
# Deep repair uses fixed current-user targets only. Do not bypass policy.
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[a-f0-9]{32}$')]
    [string] $RunId,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^S-1-5-21-(?:\d+-){3}\d+$')]
    [string] $ExpectedSid,
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^WAM_S_1_5_21_[0-9_]+_[a-f0-9]{8}$')]
    [string] $TaskName,
    [ValidateSet('reregister', 'reinstall')]
    [string] $Action = 'reregister'
)
$ErrorActionPreference = 'Stop'
$rc = 2
$markerCreated = $false
$validatedTarget = $false
$alreadyAttempted = $false
$writer = $null
$repairMutex = $null
$errors = 0
$stage = 'Validate user'
function Format-Failure($record) {
    $message = ('{0} (0x{1:X8}): {2}; ErrorId={3}' -f
        $record.Exception.GetType().Name, $record.Exception.HResult,
        $record.Exception.Message, $record.FullyQualifiedErrorId)
    if ($message.Length -gt 4096) { $message = $message.Substring(0,4096) + ' [truncated]' }
    return $message
}
function Write-Stage([string] $level, [string] $message) {
    if ($null -ne $writer) {
        $writer.WriteLine(('[{0:O}] [{1}] {2}' -f [DateTimeOffset]::UtcNow, $level, $message))
    }
}
# Resolve the actual COM principal, not a display name or suffix.
function Resolve-TaskAccountSid([string] $Account) {
    if ([string]::IsNullOrWhiteSpace($Account) -or $Account.Length -gt 512 -or
        $Account -cne $Account.Trim() -or $Account -match '\p{Cc}') { return $null }
    try { return ([Security.Principal.SecurityIdentifier]::new($Account)).Value }
    catch {
        if ($Account.StartsWith('S-', [StringComparison]::OrdinalIgnoreCase)) { return $null }
    }
    try {
        return ([Security.Principal.NTAccount]::new($Account).Translate([Security.Principal.SecurityIdentifier])).Value
    } catch { return $null }
}
# Exact task definition comparison. Legacy tasks without Action only mean
# ordinary re-registration. A repair receipt does not authorize deletion
# of a foreign task with the same name.
function Test-OwnPowerShellTaskDefinition(
    [string] $Name, [string] $Principal, [int] $LogonType, [int] $RunLevel,
    [int] $ActionCount, [int] $ActionType, [string] $Path, [string] $Arguments,
    [string] $ExpectedTaskName, [string] $ExpectedUserSid, [string] $ExpectedRunId,
    [string] $ExpectedAction
) {
    if ($Name -cne $ExpectedTaskName -or $LogonType -ne 3 -or $RunLevel -ne 0 -or
        $ActionCount -ne 1 -or $ActionType -ne 0 -or
        $ExpectedRunId -cnotmatch '\A[a-f0-9]{32}\z' -or
        $ExpectedUserSid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z' -or
        $ExpectedAction -cnotin @('reregister','reinstall')) { return $false }
    $canonicalTask = 'WAM_' + $ExpectedUserSid.Replace('-', '_') + '_' + $ExpectedRunId.Substring(0,8)
    if ($ExpectedTaskName -cne $canonicalTask) { return $false }
    if ((Resolve-TaskAccountSid $Principal) -cne $ExpectedUserSid) { return $false }
    $psExe = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $worker = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)) 'Microsoft365AuthRepair\WamReregisterWorker.ps1'
    if ($Path -ine $psExe) { return $false }
    $prefix = '-NoLogo -NoProfile -NonInteractive -File "' + $worker + '" -RunId ' + $ExpectedRunId +
        ' -ExpectedSid ' + $ExpectedUserSid + ' -TaskName ' + $ExpectedTaskName
    return ($Arguments -ceq ($prefix + ' -Action ' + $ExpectedAction) -or
        ($ExpectedAction -ceq 'reregister' -and $Arguments -ceq $prefix))
}
function Assert-OrdinaryPath([string] $path, [bool] $allowMissing) {
    $full = [IO.Path]::GetFullPath($path)
    if ($full -cnotmatch '^[A-Za-z]:\\') { throw 'Non-local profile path refused.' }
    $drive = [IO.Path]::GetPathRoot($full)
    $cursor = $drive
    foreach ($part in $full.Substring($drive.Length).Split('\')) {
        if ([string]::IsNullOrEmpty($part)) { continue }
        $cursor = [IO.Path]::Combine($cursor, $part)
        if (-not [IO.Directory]::Exists($cursor)) {
            if ([IO.File]::Exists($cursor)) { throw 'Non-directory path refused.' }
            if ($allowMissing) { return }
            throw 'Profile directory unavailable.'
        }
        $attributes = [IO.File]::GetAttributes($cursor)
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Redirected profile directory refused.'
        }
    }
}
# Positive evidence only, not a complete session census. No command lines,
# credentials, profile storage or other-user files are inspected.
function Get-SessionConflictCategory([int] $session, [string] $sid, [object[]] $rows, [bool] $incomplete) {
    if ($session -le 0 -or $sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') { return 'UNVERIFIED' }
    $parallel = $false
    foreach ($row in $rows) {
        if ($null -eq $row -or $row.SessionId -le 0 -or
            $row.Sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') {
            $incomplete = $true
            continue
        }
        if ($row.SessionId -eq $session -and $row.Sid -ine $sid) { return 'CURRENT_SHELL_CONFLICT' }
        if ($row.SessionId -ne $session -and $row.Sid -ieq $sid) { $parallel = $true }
    }
    if ($parallel) { return 'SAME_USER_OTHER_SESSION' }
    if ($incomplete) { return 'UNVERIFIED' }
    return 'NOT_OBSERVED'
}
function Read-SessionConflictCategory([int] $session, [string] $sid) {
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $incomplete = $false
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $shells = @(Get-CimInstance -ClassName Win32_Process -Filter "Name = 'explorer.exe'" -Property Name,ProcessId,SessionId -OperationTimeoutSec 3 -ErrorAction Stop)
        if ($shells.Count -gt 64) { $incomplete = $true }
        $checked = 0
        foreach ($shell in $shells) {
            if ($checked -ge 64 -or $clock.Elapsed.TotalSeconds -ge 5) { $incomplete = $true; break }
            $checked++
            if ($shell.SessionId -le 0) { continue }
            try {
                $owner = Invoke-CimMethod -InputObject $shell -MethodName GetOwnerSid -OperationTimeoutSec 3 -ErrorAction Stop
                if ($null -eq $owner -or $owner.ReturnValue -ne 0 -or
                    [string]$owner.Sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') {
                    $incomplete = $true
                    continue
                }
                $rows.Add([pscustomobject]@{SessionId=[int]$shell.SessionId; Sid=[string]$owner.Sid})
            } catch { $incomplete = $true }
        }
    } catch { $incomplete = $true }
    return Get-SessionConflictCategory $session $sid ($rows.ToArray()) $incomplete
}
function Assert-NoObservedSessionConflict([int] $session, [string] $sid) {
    $observation = Read-SessionConflictCategory $session $sid
    Write-Stage 'INFO' ('Explorer session observation: ' + $observation + '; isolation not verified.')
    if ($observation -cin @('CURRENT_SHELL_CONFLICT','SAME_USER_OTHER_SESSION')) {
        throw 'Conflicting current or parallel same-user Explorer shell observed. Review Windows sessions before identity repair.'
    }
}
# Same name as native EXE. Global is machine-wide, not distributed.
function Get-WamRepairMutexName([string] $sid) {
    if ($sid.Length -gt 184 -or $sid -cnotmatch '\AS-1-[0-9]+(?:-[0-9]+)+\z') {
        throw 'Current account SID is unavailable.'
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hex = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($sid))).Replace('-','').ToLowerInvariant()
        return ('Global\Microsoft365AuthRepair.WamRepair.v1.' + $hex)
    } finally { $sha.Dispose() }
}
function Enter-WamRepairMutex([string] $sid) {
    $name = Get-WamRepairMutexName $sid
    try { $handle = [Threading.Mutex]::new($false, $name) }
    catch { throw 'WAM repair lock unavailable; no repair started.' }
    try {
        try { $entered = $handle.WaitOne(0) }
        catch [Threading.AbandonedMutexException] {
            $handle.ReleaseMutex()
            throw 'Previous WAM repair may have been interrupted. Review repair history and run Check before retrying.'
        }
        catch { throw 'WAM repair lock unavailable; no repair started.' }
        if (-not $entered) { throw 'Another WAM repair is running for this Windows account. No repair started.' }
        return $handle
    } catch { $handle.Dispose(); throw }
}
function Exit-WamRepairMutex([Threading.Mutex] $handle) {
    try { $handle.ReleaseMutex() }
    finally { $handle.Dispose() }
}
function Assert-AppsClosed([int] $session) {
    $names = @('WINWORD','EXCEL','POWERPNT','OUTLOOK','ONENOTE','MSACCESS','MSPUB',
        'VISIO','WINPROJ','Teams','ms-teams','olk','OneDrive')
    $processes = [Diagnostics.Process]::GetProcesses()
    try {
        foreach ($p in $processes) {
            if ($names -contains $p.ProcessName -and $p.SessionId -eq $session) {
                throw 'Close Office, both Outlook clients, Teams and OneDrive before Deep WAM Repair.'
            }
        }
    } finally { foreach ($p in $processes) { $p.Dispose() } }
}
try {
    $actualSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $session = (Get-Process -Id $PID -ErrorAction Stop).SessionId
    if ($actualSid -cne $ExpectedSid -or $session -eq 0) {
        throw 'Worker user token/session does not match the assigned profile.'
    }
    $expectedTaskName = 'WAM_' + $ExpectedSid.Replace('-', '_') + '_' + $RunId.Substring(0, 8)
    if ($TaskName -cne $expectedTaskName) { throw 'Invalid scheduled-task identity.' }
    # Reject an elevated deep worker: the GUI must dispatch a limited token.
    if ($Action -eq 'reinstall') {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        try {
            $principal = New-Object Security.Principal.WindowsPrincipal($identity)
            if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
                throw 'Deep repair must run under the target user limited interactive token.'
            }
        } finally { $identity.Dispose() }
    }
    $local = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
    if ([string]::IsNullOrWhiteSpace($local)) { throw 'LocalApplicationData unavailable.' }
    Assert-OrdinaryPath $local $false
    $base = [IO.Path]::Combine($local, 'Microsoft365AuthRepair')
    $logs = Join-Path $base 'Logs'
    $markers = Join-Path $base 'Completed'
    Assert-OrdinaryPath $logs $true
    Assert-OrdinaryPath $markers $true
    [void][IO.Directory]::CreateDirectory($logs)
    [void][IO.Directory]::CreateDirectory($markers)
    Assert-OrdinaryPath $logs $false
    Assert-OrdinaryPath $markers $false
    $validatedTarget = $true
    $attempted = Join-Path $markers ($RunId + '.attempted')
    $complete = Join-Path $markers ($RunId + '.ok')
    $stage = 'One-time receipt'
    try {
        $once = [IO.File]::Open($attempted, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::None)
        $once.Dispose()
        $markerCreated = $true
    } catch [System.IO.IOException] {
        if (-not [IO.File]::Exists($attempted)) { throw }
        $alreadyAttempted = $true
        $rc = if ([IO.File]::Exists($complete) -and
            -not [IO.File]::Exists((Join-Path $markers ($RunId + '.failed')))) { 0 } else { 2 }
    }
    if (-not $alreadyAttempted) {
        $stage = 'Open local log'
        $path = Join-Path $logs ('repair_' + $RunId + '.log')
        $stream = [IO.File]::Open($path, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::Read)
        $writer = New-Object IO.StreamWriter($stream)
        $writer.AutoFlush = $true
        Write-Stage 'INFO' ('Run=' + $RunId + '; action=' + $Action + '; session=' + $session + '; current account only.')
        $stage = 'WAM concurrency guard'
        $repairMutex = Enter-WamRepairMutex $actualSid
        $stage = 'Preflight'
        $manifest = Join-Path ([Environment]::GetFolderPath([Environment+SpecialFolder]::Windows)) 'SystemApps\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\AppxManifest.xml'
        if (-not [IO.File]::Exists($manifest)) { throw 'System AAD BrokerPlugin manifest is not present.' }
        $command = Get-Command Add-AppxPackage -ErrorAction Stop
        $null = Get-Command Get-AppxPackage -ErrorAction Stop
        $arguments = @{ Path = $manifest; Register = $true; DisableDevelopmentMode = $true; ErrorAction = 'Stop' }
        if ($Action -eq 'reinstall') {
            if (-not $command.Parameters.ContainsKey('ForceApplicationShutdown')) {
                throw 'Required AppX shutdown parameter unavailable.'
            }
            $arguments.ForceApplicationShutdown = $true
            if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
                throw 'Deep WAM Repair PowerShell requires permitted FullLanguage/Add-Type; use EXE if authorized. No policy bypass.'
            }
            Assert-AppsClosed $session
            # Add-Type is compiled before identity cleanup. The helper never
            # reads, outputs or exports credential blobs, passwords or tokens.
            # Native enumeration is used only to delete matching generic entries.
            $nativeCode = @'
using System;
using System.IO;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class AuthRepairFixedUserTargets
{
    private static readonly string[] Relative = {
        @"Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy",
        @"Microsoft\IdentityCache",
        @"Microsoft\OneAuth"
    };
    [StructLayout(LayoutKind.Sequential)]
    private struct CredentialHeader
    {
        public uint Flags;
        public uint Type;
        public IntPtr TargetName;
    }
    [DllImport("advapi32.dll", EntryPoint="CredEnumerateW", SetLastError=true, CharSet=CharSet.Unicode)]
    private static extern bool CredEnumerate(string filter, uint flags, out uint count, out IntPtr credentials);
    [DllImport("advapi32.dll", EntryPoint="CredDeleteW", SetLastError=true, CharSet=CharSet.Unicode)]
    private static extern bool CredDelete(string target, uint type, uint flags);
    [DllImport("advapi32.dll", EntryPoint="CredFree")]
    private static extern void CredFree(IntPtr pointer);

    private static bool Match(uint type, string name)
    {
        return type == 1 && !String.IsNullOrWhiteSpace(name) &&
            !name.StartsWith("TERMSRV/", StringComparison.OrdinalIgnoreCase) &&
            !name.StartsWith(@"TERMSRV\", StringComparison.OrdinalIgnoreCase) &&
            !name.StartsWith("Domain:target=", StringComparison.OrdinalIgnoreCase) &&
            name.IndexOf("microsoft", StringComparison.OrdinalIgnoreCase) >= 0;
    }
    // Pure predicate test for CI. It does not access Credential Manager,
    // profile directories, the registry or any Windows account.
    public static bool SelectionSelfTest()
    {
        return Relative.Length == 3 &&
            Match(1, "MicrosoftOffice16_Data") &&
            Match(1, "MICROSOFT") &&
            !Match(1, "office-only") &&
            !Match(2, "MicrosoftOffice16_Data") &&
            !Match(1, "TERMSRV/microsoft-host") &&
            !Match(1, @"TERMSRV\microsoft-host") &&
            !Match(1, "Domain:target=microsoft-host") &&
            !Match(1, null) && !Match(1, "");
    }
    public static void ValidateCredentialApi()
    {
        uint count; IntPtr list;
        if (!CredEnumerate(null, 0, out count, out list))
        {
            int error = Marshal.GetLastWin32Error();
            if (error == 1168) return;
            throw new Win32Exception(error, "Credential Manager preflight failed");
        }
        CredFree(list);
    }
    public static int DeleteMatchingGeneric()
    {
        uint count; IntPtr list;
        if (!CredEnumerate(null, 0, out count, out list))
        {
            int error = Marshal.GetLastWin32Error();
            if (error == 1168) return 0;
            throw new Win32Exception(error, "Credential Manager enumeration failed");
        }
        int removed = 0, failed = 0;
        var errors = new HashSet<int>();
        try
        {
            for (uint i = 0; i < count; i++)
            {
                IntPtr ptr = Marshal.ReadIntPtr(list, checked((int)i * IntPtr.Size));
                var header = (CredentialHeader)Marshal.PtrToStructure(ptr, typeof(CredentialHeader));
                if (header.Type != 1 || header.TargetName == IntPtr.Zero) continue;
                string target = Marshal.PtrToStringUni(header.TargetName);
                if (!Match(header.Type, target)) continue;
                if (CredDelete(target, 1, 0)) removed++;
                else { errors.Add(Marshal.GetLastWin32Error()); failed++; }
            }
        }
        finally { CredFree(list); }
        if (failed != 0)
        {
            var codes = new List<string>();
            foreach (int code in errors)
                codes.Add(code + " (0x" + (0x80070000u | (unchecked((uint)code) & 0xFFFFu)).ToString("X8") + ")");
            throw new IOException("Credential Manager partial failure: removed=" + removed +
                "; failed=" + failed + "; Win32=" + String.Join(", ", codes.ToArray()));
        }
        return removed;
    }

    private static bool PlainDirectory(string path, bool missingAllowed)
    {
        try
        {
            FileAttributes a = File.GetAttributes(path);
            if ((a & FileAttributes.Directory) == 0 || (a & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Non-directory or redirected cache path refused.");
            return true;
        }
        catch (FileNotFoundException) { if (!missingAllowed) throw; return false; }
        catch (DirectoryNotFoundException) { if (!missingAllowed) throw; return false; }
    }
    private static string Target(int index)
    {
        if (index < 0 || index >= Relative.Length) throw new ArgumentException("Invalid fixed cache index.");
        string root = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (String.IsNullOrWhiteSpace(root)) throw new IOException("LocalApplicationData unavailable.");
        root = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar);
        string drive = Path.GetPathRoot(root);
        if (drive == null || drive.Length != 3 || drive[1] != ':')
            throw new IOException("Non-local profile path refused.");
        string cursor = drive;
        foreach (string part in root.Substring(drive.Length).Split('\\'))
        {
            cursor = Path.Combine(cursor, part);
            PlainDirectory(cursor, false);
        }
        cursor = root;
        foreach (string part in Relative[index].Split('\\'))
        {
            cursor = Path.Combine(cursor, part);
            if (!PlainDirectory(cursor, true)) break;
        }
        string target = Path.GetFullPath(Path.Combine(root, Relative[index]));
        if (!target.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase))
            throw new IOException("Cache target outside the current profile.");
        return target;
    }
    private static void InspectTree(string root)
    {
        if (!PlainDirectory(root, true)) return;
        var stack = new Stack<string>();
        stack.Push(root);
        int visited = 0;
        while (stack.Count != 0)
        {
            string folder = stack.Pop();
            PlainDirectory(folder, false);
            foreach (string path in Directory.EnumerateFileSystemEntries(folder))
            {
                if (++visited > 100000) throw new IOException("Cache inspection limit exceeded.");
                FileAttributes a = File.GetAttributes(path);
                if ((a & FileAttributes.ReparsePoint) != 0)
                    throw new IOException("Redirected cache entry refused.");
                if ((a & FileAttributes.Directory) != 0) stack.Push(path);
            }
        }
    }
    public static void ValidateCaches()
    {
        for (int i = 0; i < Relative.Length; i++) InspectTree(Target(i));
    }
    public static bool DeleteCache(int index)
    {
        string target = Target(index);
        if (!PlainDirectory(target, true)) return false;
        InspectTree(target);
        Directory.Delete(target, true);
        if (PlainDirectory(target, true)) throw new IOException("Cache still exists or was recreated.");
        return true;
    }
}
'@
            Add-Type -TypeDefinition $nativeCode -Language CSharp -ErrorAction Stop
            [AuthRepairFixedUserTargets]::ValidateCredentialApi()
            [AuthRepairFixedUserTargets]::ValidateCaches()
            Assert-AppsClosed $session
            Assert-NoObservedSessionConflict $session $actualSid
            Write-Stage 'INFO' 'Preflight passed. No registration before cleanup.'
            $stage = 'Credential Manager'
            try {
                $removed = [AuthRepairFixedUserTargets]::DeleteMatchingGeneric()
                Write-Stage 'OK' ('Microsoft generic credentials removed: ' + $removed)
            } catch {
                $errors++
                Write-Stage 'ERROR' ($stage + ': ' + (Format-Failure $_))
            }
            $stage = 'HKCU identity keys'
            foreach ($keyPath in @('Software\Microsoft\Office\16.0\Common\Identity',
                'Software\Microsoft\IdentityCRL\TokenBroker\DefaultAccount')) {
                try {
                    [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($keyPath, $false)
                    $remaining = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey($keyPath)
                    if ($null -ne $remaining) {
                        $remaining.Dispose()
                        throw 'Identity key still exists or was recreated.'
                    }
                    Write-Stage 'OK' ('Identity key absent after cleanup: ' + $keyPath)
                } catch {
                    $errors++
                    Write-Stage 'ERROR' ($keyPath + ': ' + (Format-Failure $_))
                }
            }
            $stage = 'Identity caches'
            $cacheNames = @('BrokerPlugin','IdentityCache','OneAuth')
            for ($i = 0; $i -lt $cacheNames.Count; $i++) {
                try {
                    $removed = [AuthRepairFixedUserTargets]::DeleteCache($i)
                    Write-Stage 'OK' ($cacheNames[$i] + ': absent after cleanup; removed=' + $removed)
                } catch {
                    $errors++
                    Write-Stage 'ERROR' ($cacheNames[$i] + ': ' + (Format-Failure $_))
                }
            }
        } elseif ($command.Parameters.ContainsKey('ForceTargetApplicationShutdown')) {
            $arguments.ForceTargetApplicationShutdown = $true
        } elseif ($command.Parameters.ContainsKey('ForceApplicationShutdown')) {
            $arguments.ForceApplicationShutdown = $true
        }
        # Always attempt registration after partial deep cleanup, but never
        # claim success when any stage failed.
        $stage = 'Final AppX registration'
        # Preserve final recovery registration after partial deep cleanup.
        # Ordinary re-registration checks before its first identity mutation.
        if ($Action -eq 'reregister') { Assert-NoObservedSessionConflict $session $actualSid }
        Add-AppxPackage @arguments | Out-Null
        $stage = 'Final AppX verification'
        # Registration is invoked once. A bounded read-only wait allows the
        # AppX provider to publish its updated registration. Every returned
        # current-user main package must match the expected family and be OK,
        # for both ordinary re-registration and deep repair.
        $verified = $false
        for ($attempt = 0; $attempt -lt 7; $attempt++) {
            $packages = @(Get-AppxPackage -Name 'Microsoft.AAD.BrokerPlugin' -PackageTypeFilter Main -ErrorAction Stop)
            if ($packages.Count -gt 32 -or @($packages | Where-Object {
                $_.PackageFamilyName -ine 'Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy'
            }).Count -gt 0) { throw 'Unexpected BrokerPlugin package identity.' }
            if ($packages.Count -gt 0 -and @($packages | Where-Object {
                [string]$_.Status -ne 'Ok'
            }).Count -eq 0) {
                $verified = $true
                break
            }
            if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
        }
        if (-not $verified) {
            throw 'BrokerPlugin registration/status not verified after bounded observation. No second registration was attempted.'
        }
        Write-Stage 'OK' 'BrokerPlugin registration verified. Actual Microsoft 365 sign-in is not verified.'
        if ($errors -ne 0) { throw ('Partial cleanup failure; failed stages=' + $errors) }
        $stage = 'Completion receipt'
        $receipt = [IO.File]::Open($complete, [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write, [IO.FileShare]::Read)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes([DateTimeOffset]::UtcNow.ToString('O'))
            $receipt.Write($bytes, 0, $bytes.Length)
        } finally { $receipt.Dispose() }
        $rc = 0
    }
} catch {
    $rc = 2
    $detail = $stage + ': ' + (Format-Failure $_)
    try { Write-Stage 'ERROR' $detail } catch { }
    [Console]::Error.WriteLine($detail)
} finally {
    if ($null -ne $repairMutex) {
        try { Exit-WamRepairMutex $repairMutex }
        catch { $rc = 2; [Console]::Error.WriteLine('WAM repair lock release failed; review repair history.') }
    }
    if ($markerCreated -and $rc -ne 0) {
        try {
            $failed = Join-Path $markers ($RunId + '.failed')
            $receipt = [IO.File]::Open($failed, [IO.FileMode]::CreateNew,
                [IO.FileAccess]::Write, [IO.FileShare]::Read)
            try {
                $bytes = [Text.Encoding]::UTF8.GetBytes([DateTimeOffset]::UtcNow.ToString('O'))
                $receipt.Write($bytes, 0, $bytes.Length)
            } finally { $receipt.Dispose() }
        } catch { }
    }
    if ($null -ne $writer) {
        try { Write-Stage 'INFO' ('Completed. Exit=' + $rc + '; errors=' + $errors) }
        finally { $writer.Dispose() }
    }
    # The one-time receipt prevents a destructive retry even if task cleanup
    # is not permitted. Never delete a task for an unverified target.
    if ($validatedTarget -and -not $alreadyAttempted) {
        try {
            $service = New-Object -ComObject Schedule.Service
            $service.Connect()
            $folder = $service.GetFolder('\Microsoft365AuthRepair')
            $task = $folder.GetTask($TaskName)
            $definition = $task.Definition
            $principal = $definition.Principal
            $actions = $definition.Actions
            if ([int]$actions.Count -eq 1) {
                $entry = $actions.Item(1)
                $ownership = @{
                    Name = [string]$task.Name
                    Principal = [string]$principal.UserId
                    LogonType = [int]$principal.LogonType
                    RunLevel = [int]$principal.RunLevel
                    ActionCount = [int]$actions.Count
                    ActionType = [int]$entry.Type
                    Path = [string]$entry.Path
                    Arguments = [string]$entry.Arguments
                    ExpectedTaskName = $TaskName
                    ExpectedUserSid = $ExpectedSid
                    ExpectedRunId = $RunId
                    ExpectedAction = $Action
                }
                if (Test-OwnPowerShellTaskDefinition @ownership) {
                    $folder.DeleteTask($TaskName, 0)
                }
            }
        } catch { }
    }
}
exit $rc
