using TheFirewall.Core.Configuration;
using TheFirewall.Core.Data;
using TheFirewall.Core.Ipc;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.App.Services;

/// <summary>Everything the UI needs from the service. Implemented over the named pipe, or with fake data in demo mode.</summary>
public interface IFirewallClient
{
    bool IsConnected { get; }

    /// <summary>Whether the service accepts changes from this app (it runs elevated).</summary>
    bool CanMakeChanges { get; }

    string? ServiceVersion { get; }

    ServiceStatusDto? LastStatus { get; }

    bool IsDemo { get; }

    /// <summary>Raised on the UI thread when the connection is established or lost.</summary>
    event EventHandler? ConnectionChanged;

    /// <summary>Raised on the UI thread for every new activity entry.</summary>
    event EventHandler<ActivityEntry>? ActivityReceived;

    /// <summary>Raised on the UI thread when an existing activity entry changed (same id).</summary>
    event EventHandler<ActivityEntry>? ActivityUpdated;

    /// <summary>Raised on the UI thread when activity entries were removed (ids).</summary>
    event EventHandler<IReadOnlyList<long>>? ActivityRemoved;

    /// <summary>Raised on the UI thread when the service reports a new status.</summary>
    event EventHandler<ServiceStatusDto>? StatusReceived;

    void Start();

    Task StopAsync();

    Task<ServiceStatusDto> GetStatusAsync();

    Task<DashboardStats> GetStatsAsync();

    Task<List<ActivityEntry>> QueryActivityAsync(ActivityQuery query);

    Task<List<IPRecord>> GetBansAsync();

    Task<List<IPRecord>> GetWatchedAsync(int limit = 1000);

    Task BanAsync(BanRequest request);

    Task<int> UnbanAsync(UnbanRequest request);

    Task<int> ClearBansAsync();

    Task<int> ImportBansAsync(ImportBansRequest request);

    Task<LookupResult> LookupAsync(string ip);

    Task<FirewallSettings> GetSettingsAsync();

    Task<SaveSettingsResponse> SaveSettingsAsync(FirewallSettings settings);

    Task<ServiceStatusDto> SetProtectionAsync(bool enabled);

    Task<List<SourceInfoDto>> GetSourcesAsync();

    Task<SourceTestResult> TestSourceAsync(SourceTestRequest request);

    Task<List<CountryDto>> GetCountriesAsync();

    Task<ServiceStatusDto> UpdateGeoAsync();

    Task<List<FeedInfoDto>> GetFeedsAsync();

    // ---- IP groups
    /// <summary>Last lookups of the host names used in IP groups.</summary>
    Task<List<TheFirewall.Core.Networking.HostNameState>> GetHostNamesAsync();

    /// <summary>The addresses of IP groups right now (for writing them into a Windows Firewall rule).</summary>
    Task<IpGroupAddresses> ExpandIpGroupsAsync(IReadOnlyList<string> groupIds);

    // ---- Windows Firewall itself
    Task<WfStatus> GetWindowsFirewallStatusAsync();

    Task<List<WfRule>> GetWindowsFirewallRulesAsync();

    Task<WfLogResponse> GetWindowsFirewallLogAsync(int limit);

    Task<List<WfBackupInfo>> GetWindowsFirewallBackupsAsync();

    Task<WfChangeResult> SetWindowsFirewallProfilesAsync(WfProfileChange change);

    Task<WfChangeResult> SaveWindowsFirewallRuleAsync(WfRuleEdit edit);

    Task<WfChangeResult> EnableWindowsFirewallRulesAsync(WfRuleEnableRequest request);

    Task<WfChangeResult> DeleteWindowsFirewallRulesAsync(WfRuleDeleteRequest request);

    Task<WfChangeResult> SetWindowsFirewallGroupAsync(WfGroupRequest request);

    Task<WfBackupInfo> CreateWindowsFirewallBackupAsync();

    Task<WfChangeResult> RestoreWindowsFirewallBackupAsync(string fileName);

    Task DeleteWindowsFirewallBackupAsync(string fileName);

    /// <summary>Ports programs on this computer listen on, and whether each can be reached from the network.</summary>
    Task<TheFirewall.Core.Ports.ListeningPortsResponse> GetListeningPortsAsync();

    Task<List<FeedInfoDto>> RefreshFeedsAsync();

    /// <summary>SQL Server instances on this computer, and whether all of their logins reach the Windows log.</summary>
    Task<List<TheFirewall.Core.Monitoring.SqlServerInstance>> GetSqlServersAsync();

    /// <summary>Makes an instance log every login, or restarts it so that this applies.</summary>
    Task<List<TheFirewall.Core.Monitoring.SqlServerInstance>> ChangeSqlAuditingAsync(string instance, bool restart);

    // ---- Temporary access
    /// <summary>Whether the access page is running, its addresses and certificate, and what is open right now.</summary>
    Task<TheFirewall.Core.Access.AccessStatus> GetAccessStatusAsync();

    /// <summary>Certificates in the computer's store that can secure the access page.</summary>
    Task<List<TheFirewall.Core.Access.AccessCertificateInfo>> GetAccessCertificatesAsync();

    /// <summary>Adds a person and returns their authenticator secret (shown once).</summary>
    Task<TheFirewall.Core.Access.AccessUserSecret> AddAccessUserAsync(string name);

    /// <summary>Gives a person a new authenticator secret; the old one stops working.</summary>
    Task<TheFirewall.Core.Access.AccessUserSecret> ResetAccessUserAsync(string userId);

    /// <summary>Closes a temporary access before its time is up.</summary>
    Task RevokeAccessAsync(string grantId);

    // ---- Security checklist
    /// <summary>The security checklist (the last result unless <paramref name="refresh"/> asks to check again).</summary>
    Task<TheFirewall.Core.Security.SecurityReport> GetSecurityReportAsync(bool refresh);

    /// <summary>Applies the fix for one check and returns the checklist again.</summary>
    Task<TheFirewall.Core.Security.SecurityFixResult> FixSecurityAsync(string checkId, string? value);
}
