using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using TheFirewall.Core;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Ipc;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Service.Windows;

/// <summary>
/// Shows and changes Windows Firewall itself: network profile settings, every rule (Windows', other programs' and
/// TheFirewall's), rule groups, logging and configuration backups. Every change except logging is preceded by an
/// automatic backup of the whole configuration (netsh advfirewall export).
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsFirewallManager(WindowsFirewallBackend backend, FirewallPaths paths, Func<string> rulePrefix, ILogger logger)
    : IWindowsFirewallManager
{
    private const int MaxBackups = 30;
    private static readonly TimeSpan AutoBackupInterval = TimeSpan.FromMinutes(5);
    private static readonly (WfProfile Profile, string Key, string Netsh)[] ProfileNames =
    [
        (WfProfile.Domain, "DomainProfile", "domainprofile"),
        (WfProfile.Private, "StandardProfile", "privateprofile"),
        (WfProfile.Public, "PublicProfile", "publicprofile"),
    ];

    private readonly object backupSync = new();

    private string BackupDirectory => Path.Combine(paths.DataDirectory, "firewall-backups");

    private string BackupIndex => Path.Combine(BackupDirectory, "backups.json");

    // ------------------------------------------------------------------ Profiles

    public WfStatus GetStatus() => backend.Use(policy =>
    {
        int current = policy.CurrentProfileTypes;
        var status = new WfStatus();
        foreach (var (profile, key, _) in ProfileNames)
        {
            int p = (int)profile;
            var logging = ReadLogging(key);
            status.Profiles.Add(new WfProfileStatus
            {
                Profile = profile,
                IsActive = (current & p) != 0,
                Enabled = policy.get_FirewallEnabled(p),
                DefaultInboundBlock = policy.get_DefaultInboundAction(p) == NetFw.ActionBlock,
                DefaultOutboundBlock = policy.get_DefaultOutboundAction(p) == NetFw.ActionBlock,
                BlockAllInbound = policy.get_BlockAllInboundTraffic(p),
                NotificationsDisabled = policy.get_NotificationsDisabled(p),
                LogDropped = logging.Dropped,
                LogAllowed = logging.Allowed,
                LogPath = logging.Path,
                LogMaxKilobytes = logging.SizeKb,
            });
        }

        status.PolicyWarning = policy.LocalPolicyModifyState switch
        {
            1 => "Group Policy controls some Windows Firewall settings on this computer, so changes made here can be overridden.",
            2 => "A policy blocks all incoming connections on this computer, so allow rules have no effect.",
            _ => null,
        };
        status.LastBackup = GetBackups().FirstOrDefault();
        return status;
    });

    public WfChangeResult SetProfiles(WfProfileChange change)
    {
        var result = new WfChangeResult();
        var targets = ProfileNames.Where(p => change.Profiles.HasFlag(p.Profile)).ToList();
        if (targets.Count == 0)
        {
            result.Errors.Add("No network type was chosen.");
            return result;
        }

        if (!change.IsLoggingOnly)
        {
            result.Backup = AutoBackup("Before: change network profile settings");
            backend.Use(policy =>
            {
                foreach (var (profile, _, _) in targets)
                {
                    int p = (int)profile;
                    Try(result, $"{profile} network", () =>
                    {
                        if (change.Enabled is { } enabled)
                        {
                            policy.set_FirewallEnabled(p, enabled);
                        }

                        if (change.DefaultInboundBlock is { } inbound)
                        {
                            policy.set_DefaultInboundAction(p, inbound ? NetFw.ActionBlock : NetFw.ActionAllow);
                        }

                        if (change.DefaultOutboundBlock is { } outbound)
                        {
                            policy.set_DefaultOutboundAction(p, outbound ? NetFw.ActionBlock : NetFw.ActionAllow);
                        }

                        if (change.BlockAllInbound is { } blockAll)
                        {
                            policy.set_BlockAllInboundTraffic(p, blockAll);
                        }

                        if (change.NotificationsDisabled is { } quiet)
                        {
                            policy.set_NotificationsDisabled(p, quiet);
                        }
                    });
                }

                return 0;
            });
        }

        foreach (var (profile, _, netsh) in targets)
        {
            if (change.LogDropped is { } dropped)
            {
                Netsh(result, $"advfirewall set {netsh} logging droppedconnections {(dropped ? "enable" : "disable")}");
            }

            if (change.LogAllowed is { } allowed)
            {
                Netsh(result, $"advfirewall set {netsh} logging allowedconnections {(allowed ? "enable" : "disable")}");
            }
        }

        result.Changed = result.Errors.Count == 0 ? 1 : 0;
        return result;
    }

    /// <summary>Logging settings of a profile from the registry (Group Policy values win over local ones).</summary>
    private static (bool Dropped, bool Allowed, string Path, int SizeKb) ReadLogging(string profileKey)
    {
        bool dropped = false, allowed = false;
        string path = @"%systemroot%\system32\LogFiles\Firewall\pfirewall.log";
        int size = 4096;
        foreach (var keyPath in new[]
                 {
                     $@"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\{profileKey}\Logging",
                     $@"SOFTWARE\Policies\Microsoft\WindowsFirewall\{profileKey}\Logging",
                 })
        {
            using var key = Registry.LocalMachine.OpenSubKey(keyPath);
            if (key is null)
            {
                continue;
            }

            if (key.GetValue("LogDroppedPackets") is int d)
            {
                dropped = d != 0;
            }

            if (key.GetValue("LogSuccessfulConnections") is int a)
            {
                allowed = a != 0;
            }

            if (key.GetValue("LogFilePath", null, RegistryValueOptions.DoNotExpandEnvironmentNames) is string p && p.Length > 0)
            {
                path = p;
            }

            if (key.GetValue("LogFileSize") is int s && s > 0)
            {
                size = s;
            }
        }

        return (dropped, allowed, Environment.ExpandEnvironmentVariables(path), size);
    }

    // ------------------------------------------------------------------ Rules

    public List<WfRule> GetRules() => backend.Use(policy =>
    {
        var list = new List<WfRule>();
        var counter = new WfRuleKey.Counter();
        var prefix = rulePrefix();
        Enumerate(policy, rule =>
        {
            list.Add(ToDto(rule, counter, prefix));
            return false;
        });
        return list;
    });

    public WfChangeResult SaveRule(WfRuleEdit edit)
    {
        var result = new WfChangeResult();
        result.Errors.AddRange(edit.Validate());
        if (result.Errors.Count > 0)
        {
            return result;
        }

        bool isNew = string.IsNullOrEmpty(edit.Key);
        result.Backup = AutoBackup(isNew ? $"Before: create the rule \"{edit.Name}\"" : $"Before: change the rule \"{edit.Name}\"");
        backend.Use(policy =>
        {
            var rules = policy.Rules;
            try
            {
                if (isNew)
                {
                    var rule = CreateRule();
                    try
                    {
                        WriteNew(rule, edit);
                        rules.Add(rule);
                        result.Changed++;
                    }
                    catch (Exception ex) when (ex is COMException or ArgumentException or UnauthorizedAccessException)
                    {
                        result.Errors.Add($"Windows Firewall did not accept the rule: {ex.Message}");
                    }
                    finally
                    {
                        Marshal.ReleaseComObject(rule);
                    }

                    return 0;
                }

                var found = Find(policy, [edit.Key!]);
                try
                {
                    if (found.Count == 0)
                    {
                        result.Errors.Add("The rule was changed or removed in the meantime. Refresh the list and try again.");
                        return 0;
                    }

                    var (existing, _, isOurs) = found[0];
                    if (isOurs)
                    {
                        result.Errors.Add("This rule is managed by TheFirewall. Change it on the page that created it (Ports, Firewall rules, bans...).");
                        return 0;
                    }

                    try
                    {
                        if (existing.Protocol == edit.Protocol && existing.Direction == ToDirection(edit.Direction))
                        {
                            WriteInPlace(existing, edit);
                        }
                        else
                        {
                            // Protocol or direction changes are not reliable in place: write a new rule, then remove the old one.
                            var replacement = CreateRule();
                            try
                            {
                                WriteNew(replacement, edit);
                                CopyHiddenProperties(existing, replacement);
                                rules.Add(replacement);
                            }
                            finally
                            {
                                Marshal.ReleaseComObject(replacement);
                            }

                            RemoveExact(rules, existing);
                        }

                        result.Changed++;
                    }
                    catch (Exception ex) when (ex is COMException or ArgumentException or UnauthorizedAccessException)
                    {
                        result.Errors.Add($"Windows Firewall did not accept the change: {ex.Message}");
                    }
                }
                finally
                {
                    Release(found);
                }
            }
            finally
            {
                Marshal.ReleaseComObject(rules);
            }

            return 0;
        });
        return result;
    }

    public WfChangeResult SetEnabled(WfRuleEnableRequest request)
    {
        var result = new WfChangeResult { Backup = AutoBackup($"Before: turn {request.Keys.Count} rule(s) {(request.Enabled ? "on" : "off")}") };
        backend.Use(policy =>
        {
            var found = Find(policy, request.Keys);
            try
            {
                ReportMissing(result, request.Keys.Count, found.Count);
                foreach (var (rule, name, isOurs) in found)
                {
                    if (isOurs)
                    {
                        result.Errors.Add($"\"{name}\" is managed by TheFirewall and was left as it is.");
                        continue;
                    }

                    Try(result, name, () =>
                    {
                        rule.Enabled = request.Enabled;
                        result.Changed++;
                    });
                }
            }
            finally
            {
                Release(found);
            }

            return 0;
        });
        return result;
    }

    public WfChangeResult DeleteRules(WfRuleDeleteRequest request)
    {
        var result = new WfChangeResult { Backup = AutoBackup($"Before: delete {request.Keys.Count} rule(s)") };
        backend.Use(policy =>
        {
            var rules = policy.Rules;
            var found = Find(policy, request.Keys);
            try
            {
                ReportMissing(result, request.Keys.Count, found.Count);
                foreach (var (rule, name, isOurs) in found)
                {
                    if (isOurs)
                    {
                        result.Errors.Add($"\"{name}\" is managed by TheFirewall and was left as it is.");
                        continue;
                    }

                    Try(result, name, () =>
                    {
                        RemoveExact(rules, rule);
                        result.Changed++;
                    });
                }
            }
            finally
            {
                Release(found);
                Marshal.ReleaseComObject(rules);
            }

            return 0;
        });
        return result;
    }

    public WfChangeResult SetGroup(WfGroupRequest request)
    {
        var result = new WfChangeResult();
        if (string.IsNullOrWhiteSpace(request.Group))
        {
            result.Errors.Add("Choose a rule group.");
            return result;
        }

        result.Backup = AutoBackup($"Before: turn the group \"{WindowsFirewallBackend.DisplayName(request.Group)}\" {(request.Enabled ? "on" : "off")}");
        backend.Use(policy =>
        {
            Try(result, WindowsFirewallBackend.DisplayName(request.Group), () =>
            {
                policy.EnableRuleGroup(NetFw.ProfileAll, request.Group, request.Enabled);
                result.Changed++;
            });
            return 0;
        });
        return result;
    }

    private static WfRule ToDto(INetFwRule rule, WfRuleKey.Counter counter, string prefix)
    {
        var rawName = rule.Name ?? string.Empty;
        var rawGroup = rule.Grouping ?? string.Empty;
        var package = WindowsFirewallBackend.Rule3(rule, r => r.LocalAppPackageId);
        int profiles = rule.Profiles;
        return new WfRule
        {
            Key = KeyOf(rule, counter, package),
            Name = WindowsFirewallBackend.DisplayName(rawName),
            RawName = rawName,
            Description = WindowsFirewallBackend.DisplayName(rule.Description),
            Group = WindowsFirewallBackend.DisplayName(rawGroup),
            RawGroup = rawGroup,
            Enabled = rule.Enabled,
            Direction = rule.Direction == NetFw.DirectionOutbound ? RuleDirection.Outbound : RuleDirection.Inbound,
            Action = rule.Action == NetFw.ActionAllow ? RuleAction.Allow : RuleAction.Block,
            Protocol = rule.Protocol,
            LocalPorts = Clean(rule.LocalPorts),
            RemotePorts = Clean(rule.RemotePorts),
            LocalAddresses = Clean(rule.LocalAddresses),
            RemoteAddresses = Clean(rule.RemoteAddresses),
            Program = rule.ApplicationName ?? string.Empty,
            Service = Clean(rule.ServiceName),
            Profiles = profiles == NetFw.ProfileAll ? WfProfile.All : (WfProfile)(profiles & (int)WfProfile.All),
            IcmpTypes = Clean(rule.IcmpTypesAndCodes),
            AppPackageId = package,
            Owner = WindowsFirewallBackend.AccountName(WindowsFirewallBackend.Rule3(rule, r => r.LocalUserOwner)),
            IsTheFirewall = rawName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase),
        };
    }

    private static string KeyOf(INetFwRule rule, WfRuleKey.Counter counter, string? package = null) =>
        counter.Next(WfRuleKey.Fingerprint(rule.Name ?? string.Empty, rule.Direction, rule.Action, rule.Protocol, rule.LocalPorts, rule.RemotePorts,
            rule.LocalAddresses, rule.RemoteAddresses, rule.ApplicationName, rule.ServiceName, rule.Grouping, rule.Profiles,
            package ?? WindowsFirewallBackend.Rule3(rule, r => r.LocalAppPackageId)));

    private static string Clean(string? value) => WfProtocols.IsAny(value) ? string.Empty : value!.Trim();

    /// <summary>The rules with the given keys (COM objects the caller must release), with their names and whether TheFirewall owns them.</summary>
    private List<(INetFwRule Rule, string Name, bool IsOurs)> Find(INetFwPolicy2 policy, IReadOnlyCollection<string> keys)
    {
        var wanted = new HashSet<string>(keys, StringComparer.Ordinal);
        var counter = new WfRuleKey.Counter();
        var prefix = rulePrefix();
        var found = new List<(INetFwRule, string, bool)>();
        Enumerate(policy, rule =>
        {
            if (!wanted.Contains(KeyOf(rule, counter)))
            {
                return false;
            }

            var raw = rule.Name ?? string.Empty;
            found.Add((rule, WindowsFirewallBackend.DisplayName(raw), raw.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)));
            return true;
        });
        return found;
    }

    /// <summary>Visits every rule; a rule is released after the callback unless the callback returns true (then the caller releases it).</summary>
    private static void Enumerate(INetFwPolicy2 policy, Func<INetFwRule, bool> visit)
    {
        var rules = policy.Rules;
        var enumerator = rules.GetEnumeratorVariant();
        var buffer = new object[64];
        IntPtr fetchedPointer = Marshal.AllocCoTaskMem(sizeof(int));
        try
        {
            while (true)
            {
                Marshal.WriteInt32(fetchedPointer, 0);
                enumerator.Next(buffer.Length, buffer, fetchedPointer);
                int fetched = Marshal.ReadInt32(fetchedPointer);
                for (int i = 0; i < fetched; i++)
                {
                    if (buffer[i] is INetFwRule rule)
                    {
                        bool keep = false;
                        try
                        {
                            keep = visit(rule);
                        }
                        catch (COMException)
                        {
                            // A rule that cannot be read is skipped.
                        }
                        finally
                        {
                            if (!keep)
                            {
                                Marshal.ReleaseComObject(rule);
                            }
                        }
                    }

                    buffer[i] = null!;
                }

                if (fetched < buffer.Length)
                {
                    break;
                }
            }
        }
        finally
        {
            Marshal.FreeCoTaskMem(fetchedPointer);
            Marshal.ReleaseComObject(enumerator);
            Marshal.ReleaseComObject(rules);
        }
    }

    private static void Release(List<(INetFwRule Rule, string Name, bool IsOurs)> found)
    {
        foreach (var item in found)
        {
            Marshal.ReleaseComObject(item.Rule);
        }
    }

    private static void ReportMissing(WfChangeResult result, int requested, int found)
    {
        if (found < requested)
        {
            result.Errors.Add($"{requested - found} rule(s) were changed or removed in the meantime. Refresh the list and try again.");
        }
    }

    /// <summary>
    /// Removes exactly this rule. Windows removes rules by name and several rules can share a name, so the rule gets a
    /// unique name first.
    /// </summary>
    private static void RemoveExact(INetFwRules rules, INetFwRule rule)
    {
        var unique = "TheFirewall_Removing_" + Guid.NewGuid().ToString("N");
        rule.Name = unique;
        rules.Remove(unique);
    }

    private static INetFwRule CreateRule()
    {
        var type = Type.GetTypeFromCLSID(new Guid(NetFw.RuleClsid), throwOnError: true)!;
        return (INetFwRule)(Activator.CreateInstance(type) ?? throw new InvalidOperationException("Unable to create a firewall rule object."));
    }

    private static int ToDirection(RuleDirection direction) => direction == RuleDirection.Outbound ? NetFw.DirectionOutbound : NetFw.DirectionInbound;

    private static string AnyIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? "*" : value.Trim();

    /// <summary>Windows Firewall clears a property when it is set to null.</summary>
    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static void WriteNew(INetFwRule rule, WfRuleEdit edit)
    {
        rule.Name = edit.Name.Trim();
        rule.Direction = ToDirection(edit.Direction);
        rule.Protocol = edit.Protocol;
        if (edit.Protocol is WfProtocols.Tcp or WfProtocols.Udp)
        {
            if (!WfProtocols.IsAny(edit.LocalPorts))
            {
                rule.LocalPorts = edit.LocalPorts.Trim();
            }

            if (!WfProtocols.IsAny(edit.RemotePorts))
            {
                rule.RemotePorts = edit.RemotePorts.Trim();
            }
        }

        WriteCommon(rule, edit);
    }

    private static void WriteInPlace(INetFwRule rule, WfRuleEdit edit)
    {
        if (edit.Protocol is WfProtocols.Tcp or WfProtocols.Udp)
        {
            rule.LocalPorts = AnyIfEmpty(edit.LocalPorts);
            rule.RemotePorts = AnyIfEmpty(edit.RemotePorts);
        }

        if (!string.Equals(rule.Name, edit.Name, StringComparison.Ordinal))
        {
            rule.Name = edit.Name.Trim();
        }

        WriteCommon(rule, edit);
    }

    private static void WriteCommon(INetFwRule rule, WfRuleEdit edit)
    {
        rule.Action = edit.Action == RuleAction.Allow ? NetFw.ActionAllow : NetFw.ActionBlock;
        rule.LocalAddresses = AnyIfEmpty(edit.LocalAddresses);
        rule.RemoteAddresses = AnyIfEmpty(edit.RemoteAddresses);
        if (!string.Equals(rule.ApplicationName ?? string.Empty, edit.Program.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            rule.ApplicationName = NullIfEmpty(edit.Program)!;
        }

        if (!string.Equals(Clean(rule.ServiceName), edit.Service.Trim(), StringComparison.OrdinalIgnoreCase))
        {
            rule.ServiceName = NullIfEmpty(edit.Service)!;
        }

        rule.Profiles = edit.Profiles == WfProfile.All ? NetFw.ProfileAll : (int)edit.Profiles;
        if (!string.Equals(rule.Description ?? string.Empty, edit.Description, StringComparison.Ordinal))
        {
            rule.Description = NullIfEmpty(edit.Description)!;
        }

        if (!string.Equals(rule.Grouping ?? string.Empty, edit.Group, StringComparison.Ordinal))
        {
            rule.Grouping = NullIfEmpty(edit.Group)!;
        }

        rule.Enabled = edit.Enabled;
    }

    /// <summary>Keeps settings the editor does not show when a rule has to be re-created.</summary>
    private static void CopyHiddenProperties(INetFwRule from, INetFwRule to)
    {
        try
        {
            to.InterfaceTypes = from.InterfaceTypes;
            to.EdgeTraversal = from.EdgeTraversal;
        }
        catch (COMException)
        {
            // Best effort: the defaults are fine.
        }
    }

    private static void Try(WfChangeResult result, string what, Action action)
    {
        try
        {
            action();
        }
        catch (Exception ex) when (ex is COMException or ArgumentException or UnauthorizedAccessException)
        {
            result.Errors.Add($"{what}: {ex.Message}");
        }
    }

    // ------------------------------------------------------------------ Log

    public WfLogResponse ReadLog(int limit)
    {
        var status = GetStatus();
        var active = status.Profiles.Where(p => p.IsActive).DefaultIfEmpty(status.Profiles.First(p => p.Profile == WfProfile.Public)).ToList();
        var response = new WfLogResponse
        {
            LogPath = active[0].LogPath,
            LoggingDropped = active.Any(p => p.LogDropped),
            LoggingAllowed = active.Any(p => p.LogAllowed),
        };

        try
        {
            foreach (var path in active.Select(p => p.LogPath).Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (File.Exists(path))
                {
                    response.Entries.AddRange(ReadTail(path));
                }
            }

            response.Entries = [.. response.Entries.OrderByDescending(e => e.Time).Take(limit)];
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            response.Error = $"The firewall log could not be read: {ex.Message}";
        }

        return response;
    }

    private static List<WfLogEntry> ReadTail(string path)
    {
        const int TailBytes = 2 * 1024 * 1024;
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var header = new byte[(int)Math.Min(4096, stream.Length)];
        stream.ReadExactly(header);
        var fields = FirewallLogParser.ReadFields(Encoding.UTF8.GetString(header).Split('\n'));

        long start = Math.Max(0, stream.Length - TailBytes);
        stream.Position = start;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        var text = reader.ReadToEnd();
        var lines = text.Split('\n');
        return FirewallLogParser.Parse(start > 0 ? lines.Skip(1) : lines, fields);
    }

    // ------------------------------------------------------------------ Backups

    public List<WfBackupInfo> GetBackups()
    {
        lock (backupSync)
        {
            var index = LoadIndex();
            var result = new List<WfBackupInfo>();
            if (!Directory.Exists(BackupDirectory))
            {
                return result;
            }

            foreach (var file in new DirectoryInfo(BackupDirectory).GetFiles("*.wfw"))
            {
                var known = index.FirstOrDefault(b => b.FileName.Equals(file.Name, StringComparison.OrdinalIgnoreCase));
                result.Add(new WfBackupInfo
                {
                    FileName = file.Name,
                    CreatedUtc = known?.CreatedUtc ?? new DateTimeOffset(file.CreationTimeUtc, TimeSpan.Zero),
                    SizeBytes = file.Length,
                    Reason = known?.Reason ?? string.Empty,
                });
            }

            return [.. result.OrderByDescending(b => b.CreatedUtc)];
        }
    }

    public WfBackupInfo CreateBackup(string reason)
    {
        lock (backupSync)
        {
            Directory.CreateDirectory(BackupDirectory);
            var now = DateTimeOffset.UtcNow;
            var name = $"windows-firewall-{now.ToLocalTime():yyyyMMdd-HHmmss}.wfw";
            var path = Path.Combine(BackupDirectory, name);
            if (File.Exists(path))
            {
                name = $"windows-firewall-{now.ToLocalTime():yyyyMMdd-HHmmss}-{Guid.NewGuid().ToString("N")[..4]}.wfw";
                path = Path.Combine(BackupDirectory, name);
            }

            var result = new WfChangeResult();
            Netsh(result, $"advfirewall export \"{path}\"");
            if (result.Errors.Count > 0 || !File.Exists(path))
            {
                throw new IpcException("The Windows Firewall configuration could not be backed up, so nothing was changed. " + string.Join(" ", result.Errors));
            }

            var info = new WfBackupInfo { FileName = name, CreatedUtc = now, SizeBytes = new FileInfo(path).Length, Reason = reason };
            var index = LoadIndex();
            index.Insert(0, info);
            foreach (var old in index.Skip(MaxBackups).ToList())
            {
                TryDelete(Path.Combine(BackupDirectory, old.FileName));
                index.Remove(old);
            }

            SaveIndex(index);
            logger.LogInformation("Windows Firewall configuration backed up to {File} ({Reason})", name, reason);
            return info;
        }
    }

    /// <summary>A backup before a change, unless one was made in the last few minutes (several quick changes share one backup).</summary>
    private WfBackupInfo? AutoBackup(string reason)
    {
        var last = GetBackups().FirstOrDefault();
        if (last is not null && DateTimeOffset.UtcNow - last.CreatedUtc < AutoBackupInterval)
        {
            return null;
        }

        return CreateBackup(reason);
    }

    public WfChangeResult RestoreBackup(string fileName)
    {
        var path = BackupPath(fileName);
        var result = new WfChangeResult { Backup = CreateBackup($"Before: restore {fileName}") };
        Netsh(result, $"advfirewall import \"{path}\"");
        result.Changed = result.Errors.Count == 0 ? 1 : 0;
        return result;
    }

    public void DeleteBackup(string fileName)
    {
        lock (backupSync)
        {
            var path = BackupPath(fileName);
            File.Delete(path);
            var index = LoadIndex();
            index.RemoveAll(b => b.FileName.Equals(fileName, StringComparison.OrdinalIgnoreCase));
            SaveIndex(index);
        }
    }

    private string BackupPath(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName.IndexOfAny(Path.GetInvalidFileNameChars()) >= 0 || fileName.Contains("..", StringComparison.Ordinal) ||
            !fileName.EndsWith(".wfw", StringComparison.OrdinalIgnoreCase))
        {
            throw new IpcException("That is not a backup file name.");
        }

        var path = Path.Combine(BackupDirectory, fileName);
        return File.Exists(path) ? path : throw new IpcException($"The backup {fileName} no longer exists.", IpcErrorCodes.NotFound);
    }

    private List<WfBackupInfo> LoadIndex()
    {
        try
        {
            return File.Exists(BackupIndex)
                ? JsonSerializer.Deserialize<List<WfBackupInfo>>(File.ReadAllText(BackupIndex), IpcJson.SettingsOptions) ?? []
                : [];
        }
        catch (Exception ex) when (ex is IOException or JsonException)
        {
            return [];
        }
    }

    private void SaveIndex(List<WfBackupInfo> index) =>
        File.WriteAllText(BackupIndex, JsonSerializer.Serialize(index, IpcJson.SettingsOptions));

    private static void TryDelete(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>Runs netsh.exe; adds its output to the errors when it fails.</summary>
    private void Netsh(WfChangeResult result, string arguments)
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "netsh.exe"), arguments)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            }) ?? throw new InvalidOperationException("netsh.exe did not start.");
            var output = process.StandardOutput.ReadToEndAsync();
            var errors = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(TimeSpan.FromMinutes(2)))
            {
                process.Kill(entireProcessTree: true);
                result.Errors.Add($"netsh {arguments.Split(' ')[0]} did not finish in time.");
                return;
            }

            var text = (errors.Result + " " + output.Result).Trim();
            if (process.ExitCode != 0)
            {
                logger.LogWarning("netsh {Arguments} failed ({Code}): {Output}", arguments, process.ExitCode, text);
                result.Errors.Add($"netsh failed ({process.ExitCode}): {text}");
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            result.Errors.Add("netsh could not be run: " + ex.Message);
        }
    }
}
