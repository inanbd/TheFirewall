using System.Text.Json;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Data;
using TheFirewall.Core.Ipc;
using TheFirewall.Core.Monitoring;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Core.Service;

/// <summary>Maps pipe commands to <see cref="FirewallCoordinator"/> calls.</summary>
public sealed class CoordinatorRequestHandler(FirewallCoordinator coordinator) : IIpcRequestHandler
{
    public async Task<object?> HandleAsync(string command, JsonElement? payload, IpcClientInfo client, CancellationToken cancellationToken)
    {
        switch (command)
        {
            case IpcCommands.Hello:
                return new HelloResponse
                {
                    ServiceVersion = coordinator.Version,
                    MachineName = Environment.MachineName,
                    IsAdministrator = client.IsAdministrator,
                    UserName = client.UserName,
                };

            case IpcCommands.Status:
                return coordinator.GetStatus();

            case IpcCommands.Stats:
                return coordinator.GetStats();

            case IpcCommands.Activity:
                return coordinator.QueryActivity(Read<ActivityQuery>(payload) ?? new ActivityQuery());

            case IpcCommands.Bans:
                return coordinator.GetBans();

            case IpcCommands.Watched:
                return coordinator.GetWatched((Read<WatchedListRequest>(payload) ?? new WatchedListRequest()).Limit);

            case IpcCommands.Lookup:
                return coordinator.Lookup(Require<LookupRequest>(payload).IPAddress);

            case IpcCommands.GetSettings:
                return coordinator.Settings;

            case IpcCommands.Sources:
                return coordinator.GetSources();

            case IpcCommands.TestSource:
                return FirewallCoordinator.TestSource(Require<SourceTestRequest>(payload));

            case IpcCommands.Countries:
                return coordinator.GetCountries();

            case IpcCommands.Feeds:
                return coordinator.GetFeeds();

            case IpcCommands.ListeningPorts:
                return await Task.Run(coordinator.GetListeningPorts, cancellationToken).ConfigureAwait(false);

            case IpcCommands.SecurityCheck:
                return await coordinator.GetSecurityReportAsync(Read<Security.SecurityCheckRequest>(payload)?.Refresh ?? false, cancellationToken)
                    .ConfigureAwait(false);

            case IpcCommands.SecurityFix:
                return await coordinator.FixSecurityAsync(Require<Security.SecurityFixRequest>(payload), cancellationToken).ConfigureAwait(false);

            case IpcCommands.SqlServers:
                return await Task.Run(coordinator.GetSqlServers, cancellationToken).ConfigureAwait(false);

            case IpcCommands.SqlAuditing:
                return await coordinator.ChangeSqlAuditingAsync(Require<SqlAuditingRequest>(payload), cancellationToken).ConfigureAwait(false);

            case IpcCommands.AccessStatus:
                return coordinator.GetAccessStatus();

            case IpcCommands.AccessCertificates:
                return await Task.Run(coordinator.GetAccessCertificates, cancellationToken).ConfigureAwait(false);

            case IpcCommands.AccessAddUser:
                return await coordinator.AddAccessUserAsync(Require<Access.AccessUserRequest>(payload), cancellationToken).ConfigureAwait(false);

            case IpcCommands.AccessResetUser:
                return coordinator.ResetAccessUser(Require<Access.AccessUserRequest>(payload));

            case IpcCommands.AccessRevoke:
                return coordinator.RevokeAccess(Require<Access.AccessGrantRequest>(payload));

            case IpcCommands.IpGroupHosts:
                return coordinator.GetHostNames();

            case IpcCommands.IpGroupExpand:
                return coordinator.ExpandIpGroups(Require<IpGroupExpandRequest>(payload));

            // ---- Windows Firewall itself
            case IpcCommands.WfStatus:
                return await Task.Run(() => coordinator.Wf.GetStatus(), cancellationToken).ConfigureAwait(false);

            case IpcCommands.WfRules:
                return await Task.Run(() => coordinator.Wf.GetRules(), cancellationToken).ConfigureAwait(false);

            case IpcCommands.WfLog:
                return await Task.Run(() => coordinator.ReadWindowsFirewallLog((Read<WfLogRequest>(payload) ?? new WfLogRequest()).Limit), cancellationToken)
                    .ConfigureAwait(false);

            case IpcCommands.WfBackups:
                return coordinator.Wf.GetBackups();

            // ---- Changes (the server only lets elevated clients get here)
            case IpcCommands.Ban:
                coordinator.Ban(Require<BanRequest>(payload));
                return null;

            case IpcCommands.Unban:
                return await coordinator.UnbanAsync(Require<UnbanRequest>(payload), cancellationToken).ConfigureAwait(false);

            case IpcCommands.ClearBans:
                return coordinator.ClearBans();

            case IpcCommands.ImportBans:
                return coordinator.ImportBans(Require<ImportBansRequest>(payload));

            case IpcCommands.SaveSettings:
                return await coordinator.SaveSettingsAsync(Require<FirewallSettings>(payload), cancellationToken).ConfigureAwait(false);

            case IpcCommands.SetProtection:
                await coordinator.SetProtectionAsync(Require<ProtectionRequest>(payload).Enabled, cancellationToken).ConfigureAwait(false);
                return coordinator.GetStatus();

            case IpcCommands.UpdateGeo:
                if (!await coordinator.UpdateGeoAsync(force: true, cancellationToken).ConfigureAwait(false))
                {
                    throw new IpcException(coordinator.GetStatus().GeoDatabaseError ?? "The country database could not be updated.");
                }

                return coordinator.GetStatus();

            case IpcCommands.RefreshFeeds:
                await coordinator.RefreshFeedsAsync(force: true, cancellationToken).ConfigureAwait(false);
                return coordinator.GetFeeds();

            case IpcCommands.SyncFirewall:
                await coordinator.SyncFirewallAsync(cancellationToken).ConfigureAwait(false);
                return coordinator.GetStatus();

            case IpcCommands.WfSetProfiles:
                return coordinator.WindowsFirewallChanged(await Task.Run(() => coordinator.Wf.SetProfiles(Require<WfProfileChange>(payload)), cancellationToken)
                    .ConfigureAwait(false), "network profile settings changed");

            case IpcCommands.WfSaveRule:
            {
                var edit = Require<WfRuleEdit>(payload);
                return coordinator.WindowsFirewallChanged(await Task.Run(() => coordinator.Wf.SaveRule(edit), cancellationToken).ConfigureAwait(false),
                    string.IsNullOrEmpty(edit.Key) ? $"rule \"{edit.Name}\" created" : $"rule \"{edit.Name}\" changed");
            }

            case IpcCommands.WfEnableRules:
            {
                var request = Require<WfRuleEnableRequest>(payload);
                return coordinator.WindowsFirewallChanged(await Task.Run(() => coordinator.Wf.SetEnabled(request), cancellationToken).ConfigureAwait(false),
                    $"{request.Keys.Count} rule(s) turned {(request.Enabled ? "on" : "off")}");
            }

            case IpcCommands.WfDeleteRules:
            {
                var request = Require<WfRuleDeleteRequest>(payload);
                return coordinator.WindowsFirewallChanged(await Task.Run(() => coordinator.Wf.DeleteRules(request), cancellationToken).ConfigureAwait(false),
                    $"{request.Keys.Count} rule(s) deleted");
            }

            case IpcCommands.WfSetGroup:
            {
                var request = Require<WfGroupRequest>(payload);
                return coordinator.WindowsFirewallChanged(await Task.Run(() => coordinator.Wf.SetGroup(request), cancellationToken).ConfigureAwait(false),
                    $"rule group turned {(request.Enabled ? "on" : "off")}");
            }

            case IpcCommands.WfCreateBackup:
                return await Task.Run(() => coordinator.Wf.CreateBackup("Made by hand"), cancellationToken).ConfigureAwait(false);

            case IpcCommands.WfRestoreBackup:
                return await coordinator.RestoreWindowsFirewallAsync(Require<WfBackupRequest>(payload).FileName, cancellationToken).ConfigureAwait(false);

            case IpcCommands.WfDeleteBackup:
                coordinator.Wf.DeleteBackup(Require<WfBackupRequest>(payload).FileName);
                return null;

            default:
                throw new IpcException($"Unknown command '{command}'.", IpcErrorCodes.NotFound);
        }
    }

    private static T? Read<T>(JsonElement? payload) where T : class =>
        payload is { ValueKind: not JsonValueKind.Null and not JsonValueKind.Undefined } p ? p.Deserialize<T>(IpcJson.Options) : null;

    private static T Require<T>(JsonElement? payload) where T : class =>
        Read<T>(payload) ?? throw new IpcException("The request is missing its data.");
}
