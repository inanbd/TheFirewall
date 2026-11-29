using System.Collections;
using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Windows.Data;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TheFirewall.App.Services;
using TheFirewall.App.Views.Dialogs;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Geo;
using TheFirewall.Core.Ipc;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.App.ViewModels;

/// <summary>One network profile (Domain, Private or Public) on the Overview tab.</summary>
public sealed partial class WfProfileItem(WfProfileStatus status, WindowsFirewallViewModel owner) : ObservableObject
{
    public WfProfileStatus Status { get; } = status;

    public string Title => Status.Profile switch
    {
        WfProfile.Domain => "Domain network",
        WfProfile.Private => "Private network",
        _ => "Public network",
    };

    public string Explanation => Status.Profile switch
    {
        WfProfile.Domain => "Used when this computer can reach its Active Directory domain.",
        WfProfile.Private => "Home or work networks you trust.",
        _ => "Untrusted networks, and the internet for most servers.",
    };

    public bool IsActive => Status.IsActive;

    public bool Enabled => Status.Enabled;

    public bool InboundBlock => Status.DefaultInboundBlock;

    public bool InboundAllow => !Status.DefaultInboundBlock;

    public bool OutboundBlock => Status.DefaultOutboundBlock;

    public bool OutboundAllow => !Status.DefaultOutboundBlock;

    public bool BlockAllInbound => Status.BlockAllInbound;

    public bool Notifications => !Status.NotificationsDisabled;

    public bool LogDropped => Status.LogDropped;

    public bool LogAllowed => Status.LogAllowed;

    [RelayCommand]
    private Task ToggleEnabledAsync() => owner.ChangeProfileAsync(this, new WfProfileChange { Enabled = !Status.Enabled });

    [RelayCommand]
    private Task SetInboundAsync(string? block) => owner.ChangeProfileAsync(this, new WfProfileChange { DefaultInboundBlock = block == "Block" });

    [RelayCommand]
    private Task SetOutboundAsync(string? block) => owner.ChangeProfileAsync(this, new WfProfileChange { DefaultOutboundBlock = block == "Block" });

    [RelayCommand]
    private Task ToggleBlockAllAsync() => owner.ChangeProfileAsync(this, new WfProfileChange { BlockAllInbound = !Status.BlockAllInbound });

    [RelayCommand]
    private Task ToggleNotificationsAsync() => owner.ChangeProfileAsync(this, new WfProfileChange { NotificationsDisabled = !Status.NotificationsDisabled });

    [RelayCommand]
    private Task ToggleLogDroppedAsync() => owner.ChangeProfileAsync(this, new WfProfileChange { LogDropped = !Status.LogDropped });

    [RelayCommand]
    private Task ToggleLogAllowedAsync() => owner.ChangeProfileAsync(this, new WfProfileChange { LogAllowed = !Status.LogAllowed });
}

/// <summary>A row on the Rules tab.</summary>
public sealed class WfRuleItem(WfRule rule)
{
    public WfRule Rule { get; } = rule;

    public string Key => Rule.Key;

    public string Name => Rule.Name;

    public string Group => Rule.Group;

    public bool Enabled => Rule.Enabled;

    public bool IsTheFirewall => Rule.IsTheFirewall;

    public bool CanChange => !Rule.IsTheFirewall;

    public bool IsAllow => Rule.Action == RuleAction.Allow;

    public string ActionText => IsAllow ? "Allow" : "Block";

    public string DirectionText => Rule.Direction == RuleDirection.Inbound ? "In" : "Out";

    public string ProtocolText
    {
        get
        {
            var protocol = WfProtocols.Name(Rule.Protocol);
            var ports = Rule.Direction == RuleDirection.Inbound ? Rule.LocalPorts : Rule.RemotePorts;
            if (string.IsNullOrEmpty(ports))
            {
                ports = Rule.Direction == RuleDirection.Inbound ? Rule.RemotePorts : Rule.LocalPorts;
            }

            return string.IsNullOrEmpty(ports) ? protocol : $"{protocol} {ports.Replace(",", ", ", StringComparison.Ordinal)}";
        }
    }

    public string ProgramText
    {
        get
        {
            var program = string.IsNullOrEmpty(Rule.Program) ? null : Path.GetFileName(Environment.ExpandEnvironmentVariables(Rule.Program));
            return (program, Rule.Service) switch
            {
                (null, "") => string.IsNullOrEmpty(Rule.Owner) ? "Any program" : $"Programs running as {Rule.Owner}",
                (null, var service) => $"Service {service}",
                (var p, "") => p!,
                (var p, var service) => $"{p} ({service})",
            };
        }
    }

    public string RemoteText => string.IsNullOrEmpty(Rule.RemoteAddresses) ? "Any address" : Rule.RemoteAddresses.Replace(",", ", ", StringComparison.Ordinal);

    public string ProfilesText => WindowsFirewallViewModel.ProfilesText(Rule.Profiles);

    public string ToolTip => string.Join(Environment.NewLine, new[]
    {
        Rule.Name,
        string.IsNullOrEmpty(Rule.Description) ? null : Rule.Description,
        string.IsNullOrEmpty(Rule.Group) ? null : $"Group: {Rule.Group}",
        string.IsNullOrEmpty(Rule.Program) ? null : $"Program: {Rule.Program}",
        string.IsNullOrEmpty(Rule.Service) ? null : $"Service: {Rule.Service}",
        string.IsNullOrEmpty(Rule.LocalAddresses) ? null : $"Local addresses: {Rule.LocalAddresses}",
        string.IsNullOrEmpty(Rule.AppPackageId) ? null : "Only for a Microsoft Store app",
        string.IsNullOrEmpty(Rule.Owner) ? null : $"Only for programs running as {Rule.Owner}",
        Rule.IsTheFirewall ? "Managed by TheFirewall: change it on the page that created it." : null,
    }.Where(l => l is not null));

    public bool Matches(string search) =>
        Contains(Rule.Name, search) || Contains(Rule.Group, search) || Contains(Rule.Program, search) || Contains(Rule.Service, search) ||
        Contains(Rule.LocalPorts, search) || Contains(Rule.RemotePorts, search) || Contains(Rule.RemoteAddresses, search) || Contains(Rule.Description, search);

    private static bool Contains(string? text, string search) => text?.Contains(search, StringComparison.CurrentCultureIgnoreCase) == true;
}

/// <summary>A rule group on the Groups tab.</summary>
public sealed partial class WfGroupItem(string name, string rawGroup, int total, int enabled, WindowsFirewallViewModel owner) : ObservableObject
{
    public string Name { get; } = name;

    public string RawGroup { get; } = rawGroup;

    public int Total { get; } = total;

    public int EnabledCount { get; } = enabled;

    public string CountText => $"{Total} rule{(Total == 1 ? string.Empty : "s")} · {(EnabledCount == Total ? "all on" : EnabledCount == 0 ? "all off" : $"{EnabledCount} on")}";

    public bool AllOn => EnabledCount == Total;

    public bool AllOff => EnabledCount == 0;

    [RelayCommand]
    private Task TurnOnAsync() => owner.SetGroupAsync(this, true);

    [RelayCommand]
    private Task TurnOffAsync() => owner.SetGroupAsync(this, false);
}

public enum WfRuleFilter
{
    All,
    Inbound,
    Outbound,
    Allow,
    Block,
    Enabled,
    Disabled,
    TheFirewall,
    Others,
}

public sealed partial class WindowsFirewallViewModel : PageViewModel
{
    public WindowsFirewallViewModel(AppServices services) : base(services)
    {
        RulesView = CollectionViewSource.GetDefaultView(Rules);
        RulesView.Filter = o => o is WfRuleItem r && MatchesFilter(r);
        GroupsView = CollectionViewSource.GetDefaultView(Groups);
        GroupsView.Filter = o => o is WfGroupItem g && (string.IsNullOrWhiteSpace(GroupSearch) || g.Name.Contains(GroupSearch.Trim(), StringComparison.CurrentCultureIgnoreCase));
        LogView = CollectionViewSource.GetDefaultView(LogEntries);
        LogView.Filter = o => o is WfLogEntry e && MatchesLog(e);
    }

    public override string Key => "windows-firewall";

    public override string Title => "Windows Firewall";

    public override string Glyph => "";

    public ObservableCollection<WfProfileItem> Profiles { get; } = [];

    public ObservableCollection<WfRuleItem> Rules { get; } = [];

    public ObservableCollection<WfGroupItem> Groups { get; } = [];

    public ObservableCollection<WfLogEntry> LogEntries { get; } = [];

    public ObservableCollection<WfBackupInfo> Backups { get; } = [];

    public ICollectionView RulesView { get; }

    public ICollectionView GroupsView { get; }

    public ICollectionView LogView { get; }

    public IReadOnlyList<KeyValuePair<WfRuleFilter, string>> RuleFilters { get; } =
    [
        new(WfRuleFilter.All, "All rules"),
        new(WfRuleFilter.Inbound, "Incoming"),
        new(WfRuleFilter.Outbound, "Outgoing"),
        new(WfRuleFilter.Allow, "Allow rules"),
        new(WfRuleFilter.Block, "Block rules"),
        new(WfRuleFilter.Enabled, "Turned on"),
        new(WfRuleFilter.Disabled, "Turned off"),
        new(WfRuleFilter.Others, "Windows and other programs"),
        new(WfRuleFilter.TheFirewall, "TheFirewall's rules"),
    ];

    public IReadOnlyList<KeyValuePair<string, string>> LogFilters { get; } =
    [
        new("all", "Everything"),
        new("DROP", "Dropped"),
        new("ALLOW", "Allowed"),
        new("in", "Incoming"),
        new("out", "Outgoing"),
    ];

    [ObservableProperty]
    public partial int SelectedTab { get; set; }

    [ObservableProperty]
    public partial string? PolicyWarning { get; set; }

    [ObservableProperty]
    public partial string BackupText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? RuleSearch { get; set; }

    [ObservableProperty]
    public partial WfRuleFilter RuleFilter { get; set; }

    [ObservableProperty]
    public partial string RuleCountText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string? GroupSearch { get; set; }

    [ObservableProperty]
    public partial string? LogSearch { get; set; }

    [ObservableProperty]
    public partial string LogFilter { get; set; } = "all";

    [ObservableProperty]
    public partial string LogStatus { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsLogging { get; set; }

    partial void OnRuleSearchChanged(string? value) => RefreshRules();

    partial void OnRuleFilterChanged(WfRuleFilter value) => RefreshRules();

    partial void OnGroupSearchChanged(string? value) => GroupsView.Refresh();

    partial void OnLogSearchChanged(string? value) => LogView.Refresh();

    partial void OnLogFilterChanged(string value) => LogView.Refresh();

    private void RefreshRules()
    {
        RulesView.Refresh();
        int shown = RulesView.Cast<object>().Count();
        RuleCountText = shown == Rules.Count ? $"{Rules.Count:N0} rules" : $"{shown:N0} of {Rules.Count:N0} rules";
    }

    private bool MatchesFilter(WfRuleItem item)
    {
        var rule = item.Rule;
        bool kind = RuleFilter switch
        {
            WfRuleFilter.Inbound => rule.Direction == RuleDirection.Inbound,
            WfRuleFilter.Outbound => rule.Direction == RuleDirection.Outbound,
            WfRuleFilter.Allow => rule.Action == RuleAction.Allow,
            WfRuleFilter.Block => rule.Action == RuleAction.Block,
            WfRuleFilter.Enabled => rule.Enabled,
            WfRuleFilter.Disabled => !rule.Enabled,
            WfRuleFilter.TheFirewall => rule.IsTheFirewall,
            WfRuleFilter.Others => !rule.IsTheFirewall,
            _ => true,
        };
        return kind && (string.IsNullOrWhiteSpace(RuleSearch) || item.Matches(RuleSearch.Trim()));
    }

    private bool MatchesLog(WfLogEntry entry)
    {
        bool kind = LogFilter switch
        {
            "DROP" or "ALLOW" => entry.Action.Equals(LogFilter, StringComparison.OrdinalIgnoreCase),
            "in" => entry.IsIncoming,
            "out" => !entry.IsIncoming,
            _ => true,
        };
        if (!kind || string.IsNullOrWhiteSpace(LogSearch))
        {
            return kind;
        }

        var s = LogSearch.Trim();
        return entry.SourceAddress.Contains(s, StringComparison.OrdinalIgnoreCase) || entry.DestinationAddress.Contains(s, StringComparison.OrdinalIgnoreCase) ||
               entry.DestinationPort?.ToString(CultureInfo.InvariantCulture) == s || entry.SourcePort?.ToString(CultureInfo.InvariantCulture) == s ||
               entry.Protocol.Contains(s, StringComparison.OrdinalIgnoreCase) || Countries.Matches(entry.Country, s);
    }

    protected override async Task LoadAsync()
    {
        var statusTask = Client.GetWindowsFirewallStatusAsync();
        var rulesTask = Client.GetWindowsFirewallRulesAsync();
        var backupsTask = Client.GetWindowsFirewallBackupsAsync();
        var logTask = Client.GetWindowsFirewallLogAsync(2000);
        await Task.WhenAll(statusTask, rulesTask, backupsTask, logTask);

        var status = statusTask.Result;
        Profiles.Clear();
        foreach (var profile in status.Profiles)
        {
            Profiles.Add(new WfProfileItem(profile, this));
        }

        PolicyWarning = status.PolicyWarning ?? status.Error;
        Backups.Clear();
        foreach (var backup in backupsTask.Result)
        {
            Backups.Add(backup);
        }

        BackupText = Backups.FirstOrDefault() is { } last
            ? $"Last backup {RelativeTime(last.CreatedUtc)}: {last.Reason}"
            : "No backup yet. TheFirewall makes one automatically before changing Windows Firewall.";

        Rules.Clear();
        foreach (var rule in rulesTask.Result.OrderBy(r => r.IsTheFirewall).ThenBy(r => r.Direction).ThenBy(r => r.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            Rules.Add(new WfRuleItem(rule));
        }

        RefreshRules();

        Groups.Clear();
        foreach (var group in rulesTask.Result.Where(r => !string.IsNullOrEmpty(r.RawGroup) && !r.IsTheFirewall)
                     .GroupBy(r => r.RawGroup).OrderBy(g => g.First().Group, StringComparer.CurrentCultureIgnoreCase))
        {
            Groups.Add(new WfGroupItem(group.First().Group, group.Key, group.Count(), group.Count(r => r.Enabled), this));
        }

        ApplyLog(logTask.Result);
    }

    private void ApplyLog(WfLogResponse log)
    {
        LogEntries.Clear();
        foreach (var entry in log.Entries)
        {
            LogEntries.Add(entry);
        }

        IsLogging = log.LoggingDropped || log.LoggingAllowed;
        LogStatus = log.Error ?? (IsLogging
            ? $"Logging {(log.LoggingDropped && log.LoggingAllowed ? "dropped and allowed" : log.LoggingDropped ? "dropped" : "allowed")} connections to {log.LogPath}. {log.Entries.Count:N0} recent entries."
            : "Windows Firewall is not logging connections on the network you are connected to. Turn on logging to see dropped connections here.");
    }

    public static string ProfilesText(WfProfile profiles) => profiles == WfProfile.All
        ? "All"
        : string.Join(", ", new[] { WfProfile.Domain, WfProfile.Private, WfProfile.Public }.Where(p => profiles.HasFlag(p)));

    private static string RelativeTime(DateTimeOffset time) => Converters.RelativeTimeConverter.Format(time);

    [RelayCommand]
    private void SelectBackupsTab() => SelectedTab = 4;

    // ------------------------------------------------------------------ Profiles

    internal async Task ChangeProfileAsync(WfProfileItem item, WfProfileChange change)
    {
        change.Profiles = item.Status.Profile;
        var where = item.Title.ToLowerInvariant() + (item.IsActive ? " (the network you are on now)" : string.Empty);
        string? warning = change switch
        {
            { Enabled: false } => $"Turn off Windows Firewall for the {where}?\n\nNothing will filter incoming connections there any more, including the bans and blocks TheFirewall adds.",
            { DefaultInboundBlock: false } => $"Allow incoming connections that no rule mentions on the {where}?\n\nEvery program that listens on a port becomes reachable from the network.",
            { DefaultOutboundBlock: true } => $"Block outgoing connections that no rule allows on the {where}?\n\nPrograms without an outbound allow rule (browsers, Windows Update, backup agents...) will lose network access.",
            { BlockAllInbound: true } => $"Block all incoming connections on the {where}, even the ones rules allow?\n\nRemote Desktop and every other service stop accepting connections. If you are connected remotely, you will lose the connection.",
            _ => null,
        };
        if (warning is not null && !UiDialogs.Confirm("Windows Firewall", warning + "\n\nA backup of the Windows Firewall configuration is saved first.", destructive: true))
        {
            await RefreshAsync();
            return;
        }

        await RunChangeAsync(() => Client.SetWindowsFirewallProfilesAsync(change), "Unable to change Windows Firewall");
    }

    [RelayCommand]
    private Task TurnOnLoggingAsync() =>
        RunChangeAsync(() => Client.SetWindowsFirewallProfilesAsync(new WfProfileChange { Profiles = WfProfile.All, LogDropped = true }), "Unable to turn on logging");

    // ------------------------------------------------------------------ Rules

    [RelayCommand]
    private Task NewRuleAsync() => EditRuleAsync(null, duplicate: false);

    [RelayCommand]
    private Task EditAsync(WfRuleItem? item)
    {
        if (item is null)
        {
            return Task.CompletedTask;
        }

        if (item.IsTheFirewall)
        {
            UiDialogs.Info("Managed by TheFirewall", $"\"{item.Name}\" is one of TheFirewall's own rules. TheFirewall rewrites it automatically, so change it on the page that created it (Ports, Firewall rules, Allow & block lists, Countries or bans).");
            return Task.CompletedTask;
        }

        return EditRuleAsync(item.Rule, duplicate: false);
    }

    [RelayCommand]
    private Task DuplicateAsync(WfRuleItem? item) => item is null ? Task.CompletedTask : EditRuleAsync(item.Rule, duplicate: true);

    private async Task EditRuleAsync(WfRule? rule, bool duplicate)
    {
        var groups = Rules.Select(r => r.Group).Where(g => !string.IsNullOrEmpty(g) && g != "TheFirewall").Distinct().Order(StringComparer.CurrentCultureIgnoreCase).ToList();
        IReadOnlyList<IpGroup> ipGroups = [];
        try
        {
            ipGroups = (await Services.Settings.LoadAsync()).IpGroups;
        }
        catch (Exception)
        {
            // The editor works without IP groups.
        }

        var dialog = new WindowsRuleEditorWindow(rule, duplicate, groups, ipGroups, ids => Client.ExpandIpGroupsAsync(ids))
        {
            Owner = System.Windows.Application.Current.MainWindow,
        };
        if (dialog.ShowDialog() == true)
        {
            await RunChangeAsync(() => Client.SaveWindowsFirewallRuleAsync(dialog.Result), "Unable to save the rule");
        }
    }

    [RelayCommand]
    private Task ToggleAsync(WfRuleItem? item)
    {
        if (item is null)
        {
            return Task.CompletedTask;
        }

        if (item.IsTheFirewall)
        {
            _ = EditAsync(item);
            return RefreshAsync();
        }

        return SetEnabledAsync([item], !item.Enabled);
    }

    [RelayCommand]
    private Task EnableSelectedAsync(IList? selection) => SetEnabledAsync(Selected(selection), true);

    [RelayCommand]
    private Task DisableSelectedAsync(IList? selection) => SetEnabledAsync(Selected(selection), false);

    private async Task SetEnabledAsync(List<WfRuleItem> items, bool enabled)
    {
        items = items.Where(i => i.CanChange && i.Enabled != enabled).ToList();
        if (items.Count == 0)
        {
            await RefreshAsync();
            return;
        }

        // Turning rules off can cut connections; turning incoming allow rules on opens ports.
        bool risky = !enabled || items.Any(i => i.IsAllow && i.Rule.Direction == RuleDirection.Inbound);
        var names = Describe(items);
        if (risky && !UiDialogs.Confirm("Windows Firewall rules",
                $"Turn {(enabled ? "on" : "off")} {names}?\n\n" +
                (enabled ? "Incoming allow rules let other computers connect to this one." : "Programs and services that rely on these rules may stop working.") +
                "\n\nA backup of the Windows Firewall configuration is saved first."))
        {
            await RefreshAsync();
            return;
        }

        await RunChangeAsync(() => Client.EnableWindowsFirewallRulesAsync(new WfRuleEnableRequest { Keys = [.. items.Select(i => i.Key)], Enabled = enabled }),
            "Unable to change the rules");
    }

    [RelayCommand]
    private async Task DeleteSelectedAsync(IList? selection)
    {
        var items = Selected(selection).Where(i => i.CanChange).ToList();
        if (items.Count == 0)
        {
            UiDialogs.Info("Delete rules", "Select one or more rules first. TheFirewall's own rules cannot be deleted here.");
            return;
        }

        if (!UiDialogs.Confirm("Delete rules", $"Delete {Describe(items)} from Windows Firewall?\n\nA backup of the Windows Firewall configuration is saved first, so you can restore it on the Backups tab.", destructive: true))
        {
            return;
        }

        await RunChangeAsync(() => Client.DeleteWindowsFirewallRulesAsync(new WfRuleDeleteRequest { Keys = [.. items.Select(i => i.Key)] }), "Unable to delete the rules");
    }

    [RelayCommand]
    private Task DeleteAsync(WfRuleItem? item) => item is null ? Task.CompletedTask : DeleteSelectedAsync(new[] { item });

    private static List<WfRuleItem> Selected(IList? selection) => selection?.OfType<WfRuleItem>().ToList() ?? [];

    private static string Describe(List<WfRuleItem> items) => items.Count == 1 ? $"the rule \"{items[0].Name}\"" : $"{items.Count} rules";

    // ------------------------------------------------------------------ Groups

    internal async Task SetGroupAsync(WfGroupItem group, bool enabled)
    {
        if (!UiDialogs.Confirm("Rule group",
                $"Turn {(enabled ? "on" : "off")} all {group.Total} rules in \"{group.Name}\"?\n\n" +
                (enabled ? "Incoming allow rules in the group let other computers connect to this one." : "Programs and services that rely on these rules may stop working.") +
                "\n\nA backup of the Windows Firewall configuration is saved first."))
        {
            return;
        }

        await RunChangeAsync(() => Client.SetWindowsFirewallGroupAsync(new WfGroupRequest { Group = group.RawGroup, Enabled = enabled }), "Unable to change the group");
    }

    // ------------------------------------------------------------------ Log

    [RelayCommand]
    private async Task RefreshLogAsync()
    {
        try
        {
            ApplyLog(await Client.GetWindowsFirewallLogAsync(2000));
        }
        catch (Exception ex)
        {
            UiDialogs.HandleError(ex, "Unable to read the firewall log");
        }
    }

    [RelayCommand]
    private async Task BanAsync(WfLogEntry? entry)
    {
        var ip = entry?.RemoteAddress;
        if (string.IsNullOrEmpty(ip) || !UiDialogs.Confirm("Ban address", $"Ban {ip} now using the normal ban duration?"))
        {
            return;
        }

        await RunAsync(() => Client.BanAsync(new BanRequest { IPAddress = ip, Reason = "Banned from the Windows Firewall log" }), "Unable to ban the address");
    }

    [RelayCommand]
    private void ShowAddress(WfLogEntry? entry)
    {
        if (!string.IsNullOrEmpty(entry?.RemoteAddress))
        {
            Services.ShowAddressDetails?.Invoke(entry.RemoteAddress);
        }
    }

    // ------------------------------------------------------------------ Backups

    [RelayCommand]
    private Task BackUpNowAsync() => RunAsync(async () =>
    {
        var backup = await Client.CreateWindowsFirewallBackupAsync();
        UiDialogs.Info("Backup saved", $"The Windows Firewall configuration was saved as {backup.FileName}.");
        await RefreshAsync();
    }, "Unable to back up Windows Firewall");

    [RelayCommand]
    private async Task RestoreAsync(WfBackupInfo? backup)
    {
        if (backup is null || !UiDialogs.Confirm("Restore backup",
                $"Replace the whole Windows Firewall configuration with the backup from {backup.CreatedUtc.ToLocalTime():g}?\n\n" +
                "Every rule and setting is put back as it was then. The current configuration is backed up first, and TheFirewall writes its own rules again afterwards.",
                destructive: true))
        {
            return;
        }

        await RunChangeAsync(() => Client.RestoreWindowsFirewallBackupAsync(backup.FileName), "Unable to restore the backup");
    }

    [RelayCommand]
    private async Task DeleteBackupAsync(WfBackupInfo? backup)
    {
        if (backup is null || !UiDialogs.Confirm("Delete backup", $"Delete the backup from {backup.CreatedUtc.ToLocalTime():g}?", destructive: true))
        {
            return;
        }

        if (await RunAsync(() => Client.DeleteWindowsFirewallBackupAsync(backup.FileName), "Unable to delete the backup"))
        {
            await RefreshAsync();
        }
    }

    /// <summary>Runs a change, reports problems the service found, and reloads the page.</summary>
    private async Task RunChangeAsync(Func<Task<WfChangeResult>> change, string failureTitle)
    {
        WfChangeResult? result = null;
        await RunAsync(async () => result = await change(), failureTitle);
        if (result is { Errors.Count: > 0 })
        {
            UiDialogs.Error(failureTitle, string.Join(Environment.NewLine, result.Errors.Take(10)));
        }

        await RefreshAsync();
    }
}
