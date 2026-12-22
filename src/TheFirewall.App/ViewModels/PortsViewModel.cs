using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TheFirewall.App.Services;
using TheFirewall.App.Views.Dialogs;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Firewall;
using TheFirewall.Core.Geo;
using TheFirewall.Core.Networking;
using TheFirewall.Core.Ports;

namespace TheFirewall.App.ViewModels;

/// <summary>A port on the Ports page.</summary>
public sealed partial class PortItem(PortRule rule, PortsViewModel owner) : ObservableObject
{
    public PortRule Rule { get; } = rule;

    public string Name => Rule.Name;

    public string PortText => $"{FirewallPlanner.PortProtocolName(Rule.Protocol)} {Rule.Ports.Replace(",", ", ", StringComparison.Ordinal)}";

    public bool IsOpen => Rule.Access == PortAccess.Everyone;

    public bool IsRestricted => Rule.Access == PortAccess.Restricted;

    public bool IsClosed => Rule.Access == PortAccess.Nobody;

    public PortState State => PortPolicy.Evaluate(Rule, DateTimeOffset.UtcNow, TimeZoneInfo.Local);

    public bool IsTemporarilyOpen => State.Reason == PortStateReason.TemporarilyOpen;

    /// <summary>Who may connect right now, in words.</summary>
    public string StateText
    {
        get
        {
            var state = State;
            return state.Reason switch
            {
                PortStateReason.TemporarilyOpen => $"Temporarily open to everyone until {FormatTime(state.NextChangeUtc)}",
                PortStateReason.OutsideSchedule => $"Closed now (outside its open hours){(state.NextChangeUtc is null ? string.Empty : $" · opens {FormatTime(state.NextChangeUtc)}")}",
                _ => Describe(Rule, owner.Groups) + (state.NextChangeUtc is null ? string.Empty : $" · until {FormatTime(state.NextChangeUtc)}"),
            };
        }
    }

    /// <summary>Exposure of the effective state, for the status dot.</summary>
    public PortExposure StateExposure => State.Access switch
    {
        PortAccess.Everyone => PortExposure.Open,
        PortAccess.Restricted => PortExposure.OpenToSome,
        _ => PortExposure.Blocked,
    };

    public string? ScheduleText => Rule.Schedule.Enabled
        ? $"Open hours: {DaysText(Rule.Schedule.Days)} {Rule.Schedule.From}–{Rule.Schedule.To}; closed at other times"
        : null;

    [ObservableProperty]
    public partial string UsageText { get; set; } = string.Empty;

    /// <summary>"People can open it from the access page" or who has it open right now.</summary>
    [ObservableProperty]
    public partial string? TemporaryAccessText { get; set; }

    /// <summary>True while someone has it open from the access page.</summary>
    [ObservableProperty]
    public partial bool HasTemporaryAccess { get; set; }

    public static string Describe(PortRule rule, IReadOnlyList<IpGroup>? groups = null) => rule.Access switch
    {
        PortAccess.Everyone => "Open to everyone",
        PortAccess.Restricted => $"Only {WhoText(rule, groups)} can connect",
        _ => "Closed · everyone is blocked except your whitelist and local network",
    };

    /// <summary>"Office, 203.0.113.7 and Germany": the groups, addresses and countries that may connect.</summary>
    public static string WhoText(PortRule rule, IReadOnlyList<IpGroup>? groups = null)
    {
        var names = (groups ?? []).Where(g => rule.AllowedGroups.Contains(g.Id)).Select(g => g.Name)
            .Concat(IPUtility.ParseList(rule.AllowedAddresses).Select(a => a.ToFirewallString()))
            .Concat(rule.AllowedCountries.Select(Countries.GetName)).ToList();
        return names.Count switch
        {
            0 => "nobody else",
            1 => names[0],
            2 => $"{names[0]} and {names[1]}",
            3 => $"{names[0]}, {names[1]} and {names[2]}",
            _ => $"{names[0]}, {names[1]} and {names.Count - 2} more",
        };
    }

    public static string DaysText(WeekDays days) => days switch
    {
        WeekDays.All => "every day",
        WeekDays.Weekdays => "Mon–Fri",
        WeekDays.Weekend => "Sat–Sun",
        _ => string.Join(", ", Enum.GetValues<DayOfWeek>().Select(d => (Day: d, Flag: PortSchedule.ToFlag(d)))
            .OrderBy(d => ((int)d.Day + 6) % 7).Where(d => days.HasFlag(d.Flag))
            .Select(d => CultureInfo.InvariantCulture.DateTimeFormat.GetAbbreviatedDayName(d.Day))),
    };

    private static string FormatTime(DateTimeOffset? utc)
    {
        if (utc is null)
        {
            return string.Empty;
        }

        var local = utc.Value.ToLocalTime();
        var time = local.ToString("t", CultureInfo.CurrentCulture);
        return local.Date == DateTime.Today ? time : $"{local.ToString("ddd", CultureInfo.CurrentCulture)} {time}";
    }

    [RelayCommand]
    private Task SetAccessAsync(string? access) => owner.SetAccessAsync(this, Enum.TryParse<PortAccess>(access, out var a) ? a : PortAccess.Everyone);

    [RelayCommand]
    private Task OpenForAsync(string? minutes) => owner.OpenForAsync(this, int.TryParse(minutes, CultureInfo.InvariantCulture, out var m) ? m : 60);

    [RelayCommand]
    private Task CloseNowAsync() => owner.CloseNowAsync(this);

    [RelayCommand]
    private Task EditAsync() => owner.EditAsync(Rule.Clone(), isNew: false);

    [RelayCommand]
    private Task DeleteAsync() => owner.DeleteAsync(this);
}

/// <summary>A choice in the "Show" list above the listening ports; the text includes how many ports it shows.</summary>
public sealed partial class PortFilterOption(string key, string name, Func<ListeningPortItem, bool> matches) : ObservableObject
{
    public string Key { get; } = key;

    public bool Matches(ListeningPortItem item) => matches(item);

    [ObservableProperty]
    public partial string Text { get; set; } = string.Empty;

    public void Count(IEnumerable<ListeningPortItem> items) => Text = $"{name} ({items.Count(Matches).ToString(CultureInfo.CurrentCulture)})";
}

/// <summary>A port a program listens on, in the "Listening on this computer" list.</summary>
public sealed partial class ListeningPortItem(ListeningPort port, PortAdvice advice, PortsViewModel owner) : ObservableObject
{
    public ListeningPort Port { get; } = port;

    public PortAdvice Advice { get; } = advice;

    public string PortText => Port.Port.ToString(CultureInfo.InvariantCulture);

    public string Protocol => Port.Protocol;

    public string ProgramText => Port.Services.Count > 0
        ? $"{Port.ProcessName} ({string.Join(", ", Port.Services.Take(2))}{(Port.Services.Count > 2 ? ", …" : string.Empty)})"
        : Port.ProcessName ?? $"Process {Port.ProcessId}";

    public string? ProgramToolTip => string.IsNullOrEmpty(Port.UserName) ? Port.ProcessPath : $"{Port.ProcessPath}\nRuns as {Port.UserName}";

    public string UseText => Port.KnownName ?? string.Empty;

    public string AddressText => Port.Exposure == PortExposure.LocalOnly
        ? "This computer only"
        : Port.Addresses.Any(a => a is "0.0.0.0" or "::") ? "All network addresses" : string.Join(", ", Port.Addresses);

    public PortExposure Exposure => Port.Exposure;

    public string ExposureText => Port.ExposureText;

    /// <summary>Every address that may connect, one per line, when the text only names a few.</summary>
    public string? ExposureToolTip
    {
        get
        {
            var addresses = Port.AllowedAddresses.Split(',', StringSplitOptions.RemoveEmptyEntries);
            return addresses.Length < 2 ? null : string.Join(Environment.NewLine, addresses.Take(60)) + (addresses.Length > 60 ? $"{Environment.NewLine}and {addresses.Length - 60} more" : string.Empty);
        }
    }

    /// <summary>Who is connected from outside right now, if anybody.</summary>
    public string? ConnectedText => PortGuide.ConnectedText(Port) is { } who ? $"Connected from outside right now: {who}." : null;

    public PortAdviceLevel AdviceLevel => Advice.Level;

    public string AdviceTitle => Advice.Level switch
    {
        PortAdviceLevel.SafeToClose => "Safe to close",
        PortAdviceLevel.KeepReachable => "Could cut you off",
        _ => "Check first",
    };

    public string AdviceText => CanClose ? $"{Advice.About} If you close it: {char.ToLower(Advice.IfClosed[0], CultureInfo.InvariantCulture)}{Advice.IfClosed[1..]}" : Advice.About;

    /// <summary>From most to least reachable, for sorting.</summary>
    public int ExposureRank => Port.Exposure switch
    {
        PortExposure.Open => 0,
        PortExposure.OpenToSome => 1,
        PortExposure.Unknown => 2,
        PortExposure.Blocked => 3,
        _ => 4,
    };

    public bool IsManaged => Port.ManagedPortId is not null;

    /// <summary>Offer the one-click "Close" when the port can be reached from outside.</summary>
    public bool CanClose => Port.Exposure is PortExposure.Open or PortExposure.OpenToSome;

    [RelayCommand]
    private Task ManageAsync() => owner.ManageAsync(this);

    [RelayCommand]
    private Task CloseAsync() => owner.CloseListeningAsync(this);
}

public sealed partial class PortsViewModel(AppServices services) : PageViewModel(services)
{
    private List<ListeningPort> listening = [];

    public override string Key => "ports";

    public override string Title => "Ports";

    public override string Glyph => "\uE839";

    public ObservableCollection<PortItem> Ports { get; } = [];

    /// <summary>The IP groups (for names in descriptions and for the port editor).</summary>
    public IReadOnlyList<IpGroup> Groups { get; private set; } = [];

    /// <summary>The listening ports that match <see cref="ListeningFilter"/>, in the chosen order.</summary>
    public ObservableCollection<ListeningPortItem> Listening { get; } = [];

    private List<ListeningPortItem> allListening = [];

    public IReadOnlyList<PortFilterOption> ListeningFilters { get; } =
    [
        new("all", "All ports", _ => true),
        new("open", "Open to everyone", p => p.Exposure == PortExposure.Open),
        new("some", "Open to some addresses", p => p.Exposure == PortExposure.OpenToSome),
        new("safe", "Open, but safe to close", p => p.CanClose && p.AdviceLevel == PortAdviceLevel.SafeToClose),
        new("blocked", "Blocked", p => p.Exposure == PortExposure.Blocked),
        new("local", "This computer only", p => p.Exposure == PortExposure.LocalOnly),
    ];

    public IReadOnlyList<KeyValuePair<string, string>> ListeningSorts { get; } =
    [
        new("reach", "Who can reach it"),
        new("advice", "Safe to close first"),
        new("port", "Port number"),
        new("program", "Program"),
    ];

    [ObservableProperty]
    public partial string ListeningFilter { get; set; } = "all";

    [ObservableProperty]
    public partial string ListeningSort { get; set; } = services.Preferences.PortsSort;

    /// <summary>True when there are listening ports but the filter hides all of them.</summary>
    [ObservableProperty]
    public partial bool IsListeningFilterEmpty { get; set; }

    /// <summary>False when the local network is treated like any other address (Protection settings).</summary>
    private bool localNetworkProtected = true;

    public IReadOnlyList<KnownPort> QuickAdd => PortCatalog.Common;

    [ObservableProperty]
    public partial string? ListeningError { get; set; }

    [ObservableProperty]
    public partial bool IsScanning { get; set; }

    protected override async Task LoadAsync()
    {
        var settingsTask = Services.Settings.LoadAsync(force: true);
        var listeningTask = LoadListeningAsync();
        var accessTask = LoadAccessGrantsAsync();
        var settings = await settingsTask;
        await listeningTask;
        var grants = await accessTask;
        Groups = [.. settings.IpGroups];
        localNetworkProtected = !settings.BanPolicy.ProcessInternalAddresses;

        Ports.Clear();
        foreach (var rule in settings.Ports)
        {
            var item = new PortItem(rule, this);
            if (rule.AllowTemporaryAccess)
            {
                var open = grants.Where(g => g.PortIds.Contains(rule.Id)).ToList();
                item.HasTemporaryAccess = open.Count > 0;
                item.TemporaryAccessText = open.Count > 0
                    ? "Opened from the access page for " + string.Join(", ", open.Select(g => $"{g.UserName} ({g.Address}) until {g.ExpiresUtc.ToLocalTime().ToString("t", CultureInfo.CurrentCulture)}"))
                    : settings.Access.Enabled
                        ? "People can open it for their address from the access page"
                        : "Allows temporary access (turned off on the Temporary access page)";
            }

            Ports.Add(item);
        }

        UpdateUsage();
    }

    private async Task<List<TheFirewall.Core.Access.AccessGrant>> LoadAccessGrantsAsync()
    {
        try
        {
            return (await Client.GetAccessStatusAsync()).Grants;
        }
        catch (Exception)
        {
            // An older service without temporary access: nothing to show.
            return [];
        }
    }

    private async Task LoadListeningAsync()
    {
        IsScanning = true;
        try
        {
            var response = await Client.GetListeningPortsAsync();
            listening = response.Ports;
            ListeningError = response.Error;
        }
        catch (Exception ex)
        {
            listening = [];
            ListeningError = ex.Message;
        }
        finally
        {
            IsScanning = false;
        }

        allListening = [.. listening.Select(p => new ListeningPortItem(p, PortGuide.Describe(p, listening), this))];
        foreach (var option in ListeningFilters)
        {
            option.Count(allListening);
        }

        ShowListening();
    }

    partial void OnListeningFilterChanged(string value) => ShowListening();

    partial void OnListeningSortChanged(string value)
    {
        Services.Preferences.PortsSort = value;
        Services.Preferences.Save();
        ShowListening();
    }

    /// <summary>Applies the filter and the order to the list.</summary>
    private void ShowListening()
    {
        var filter = ListeningFilters.FirstOrDefault(f => f.Key == ListeningFilter) ?? ListeningFilters[0];
        var shown = allListening.Where(filter.Matches);
        var ordered = ListeningSort switch
        {
            "port" => shown.OrderBy(p => p.Port.Port),
            "program" => shown.OrderBy(p => p.ProgramText, StringComparer.CurrentCultureIgnoreCase),
            "advice" => shown.OrderBy(p => p.CanClose ? 0 : 1).ThenBy(p => p.CanClose ? (int)p.AdviceLevel : p.ExposureRank),
            _ => shown.OrderBy(p => p.ExposureRank),
        };

        Listening.Clear();
        foreach (var item in ordered.ThenBy(p => p.Port.Port).ThenBy(p => p.Protocol, StringComparer.Ordinal))
        {
            Listening.Add(item);
        }

        IsListeningFilterEmpty = Listening.Count == 0 && allListening.Count > 0;
    }

    private void UpdateUsage()
    {
        foreach (var item in Ports)
        {
            var users = listening.Where(l => PortReachability.Covers(item.Rule, l.Protocol == "UDP" ? RuleProtocol.Udp : RuleProtocol.Tcp, l.Port))
                .Select(l => l.Services.Count > 0 ? $"{l.ProcessName} ({l.Services[0]})" : l.ProcessName ?? "?")
                .Distinct().ToList();
            item.UsageText = users.Count == 0 ? "Nothing listens on this port right now" : "Used by " + string.Join(", ", users.Take(3));
        }
    }

    [RelayCommand]
    private Task RescanAsync() => RefreshAsync();

    [RelayCommand]
    private Task AddAsync() => EditAsync(new PortRule { Protocol = RuleProtocol.Tcp, Access = PortAccess.Nobody }, isNew: true);

    [RelayCommand]
    private Task AddKnownAsync(KnownPort? known)
    {
        if (known is null)
        {
            return Task.CompletedTask;
        }

        var existing = Ports.FirstOrDefault(p => p.Rule.Protocol == known.Protocol &&
                                                 FirewallPlanner.NormalizePorts(p.Rule.Ports) == FirewallPlanner.NormalizePorts(known.Ports));
        if (existing is not null)
        {
            return EditAsync(existing.Rule.Clone(), isNew: false);
        }

        // Start from what the port does today, so saving without changes does not open or close anything unexpectedly.
        var probe = new PortRule { Protocol = known.Protocol, Ports = known.Ports };
        var current = ReachableListeners(probe).OrderBy(l => l.Exposure == PortExposure.Open ? 0 : l.Exposure == PortExposure.OpenToSome ? 1 : 2).FirstOrDefault();
        var rule = current is null ? new PortRule { Access = PortAccess.Nobody } : PortReachability.SuggestRule(current, localNetworkProtected);
        (rule.Name, rule.Protocol, rule.Ports) = (known.Name, known.Protocol, known.Ports);
        return EditAsync(rule, isNew: true, current);
    }

    internal PortEditorWindow CreateEditor(PortRule rule, bool isNew, ListeningPort? startedFrom = null)
    {
        var situation = Situation(startedFrom ?? ReachableListeners(rule).FirstOrDefault());
        if (startedFrom is not null && PortReachability.SuggestionNote(startedFrom, rule) is { } note)
        {
            situation = $"{situation} {note}".Trim();
        }

        return new PortEditorWindow(rule, isNew, situation, Groups);
    }

    /// <summary>The "Manage" dialog for a listening port that is not on the page yet.</summary>
    internal PortEditorWindow CreateManageDialog(ListeningPort port) => CreateEditor(PortReachability.SuggestRule(port, localNetworkProtected), isNew: true, port);

    /// <param name="rule">The port to edit (a copy).</param>
    /// <param name="isNew">True when the port is not on the page yet.</param>
    /// <param name="startedFrom">The listening port the entry was filled in from, to explain what was carried over.</param>
    internal async Task EditAsync(PortRule rule, bool isNew, ListeningPort? startedFrom = null)
    {
        var dialog = CreateEditor(rule, isNew, startedFrom);
        dialog.Owner = System.Windows.Application.Current.MainWindow;
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        var result = dialog.Result;
        var newGroups = dialog.NewGroups;
        if (!ConfirmLockout(result))
        {
            return;
        }

        await SaveAsync(s =>
        {
            s.IpGroups.AddRange(newGroups.Where(g => s.IpGroups.All(existing => existing.Id != g.Id)));
            var index = s.Ports.FindIndex(p => p.Id == result.Id);
            if (index >= 0)
            {
                s.Ports[index] = result;
            }
            else
            {
                s.Ports.Add(result);
            }
        });
    }

    internal async Task SetAccessAsync(PortItem item, PortAccess access)
    {
        if (item.Rule.Access == access && !item.IsTemporarilyOpen)
        {
            return;
        }

        var changed = item.Rule.Clone();
        changed.Access = access;
        changed.OpenUntilUtc = null;
        if (access == PortAccess.Restricted && string.IsNullOrWhiteSpace(changed.AllowedAddresses) && changed.AllowedCountries.Count == 0 &&
            changed.AllowedGroups.Count == 0)
        {
            // Choose who may connect first.
            await EditAsync(changed, isNew: false);
            return;
        }

        if (!ConfirmLockout(changed))
        {
            return;
        }

        await SaveAsync(s =>
        {
            var rule = s.Ports.FirstOrDefault(p => p.Id == item.Rule.Id);
            if (rule is not null)
            {
                rule.Access = access;
                rule.OpenUntilUtc = null;
            }
        });
    }

    internal Task OpenForAsync(PortItem item, int minutes) =>
        SaveAsync(s =>
        {
            var rule = s.Ports.FirstOrDefault(p => p.Id == item.Rule.Id);
            if (rule is not null)
            {
                rule.OpenUntilUtc = DateTimeOffset.UtcNow.AddMinutes(Math.Clamp(minutes, 1, 7 * 24 * 60));
            }
        });

    internal Task CloseNowAsync(PortItem item) =>
        SaveAsync(s =>
        {
            var rule = s.Ports.FirstOrDefault(p => p.Id == item.Rule.Id);
            if (rule is not null)
            {
                rule.OpenUntilUtc = null;
            }
        });

    internal async Task DeleteAsync(PortItem item)
    {
        if (!UiDialogs.Confirm("Stop managing this port",
                $"Remove \"{item.Name}\" ({item.PortText}) from the Ports page?\n\nTheFirewall deletes its rules for this port, and Windows Firewall's own rules decide who can connect again.",
                destructive: true))
        {
            return;
        }

        await SaveAsync(s => s.Ports.RemoveAll(p => p.Id == item.Rule.Id));
    }

    internal Task ManageAsync(ListeningPortItem item)
    {
        var existing = Ports.FirstOrDefault(p => p.Rule.Id == item.Port.ManagedPortId);
        if (existing is not null)
        {
            return EditAsync(existing.Rule.Clone(), isNew: false);
        }

        return EditAsync(PortReachability.SuggestRule(item.Port, localNetworkProtected), isNew: true, item.Port);
    }

    internal async Task CloseListeningAsync(ListeningPortItem item)
    {
        var existing = Ports.FirstOrDefault(p => p.Rule.Id == item.Port.ManagedPortId);
        if (existing is not null)
        {
            await SetAccessAsync(existing, PortAccess.Nobody);
            return;
        }

        var rule = PortReachability.SuggestRule(item.Port);
        rule.Access = PortAccess.Nobody;
        rule.AllowedAddresses = string.Empty;
        rule.AllowedGroups = [];
        if (!ConfirmLockout(rule))
        {
            return;
        }

        await SaveAsync(s => s.Ports.Add(rule));
    }

    /// <summary>Programs that accept connections from other computers on the ports of an entry.</summary>
    private IEnumerable<ListeningPort> ReachableListeners(PortRule rule) => listening.Where(l =>
        l.Exposure != PortExposure.LocalOnly && FirewallPlanner.NormalizePorts(rule.Ports).Length > 0 &&
        PortReachability.Covers(rule, l.Protocol == "UDP" ? RuleProtocol.Udp : RuleProtocol.Tcp, l.Port));

    /// <summary>What the port does today (from the listening list), shown in the editor.</summary>
    private static string? Situation(ListeningPort? port) =>
        port is null ? null : $"Right now port {port.Port} ({port.ProgramText()}): {port.ExposureText}";

    /// <summary>Warns before closing or restricting a port that may be how the user is connected right now.</summary>
    private bool ConfirmLockout(PortRule rule)
    {
        if (rule.Access == PortAccess.Everyone && !rule.Schedule.Enabled)
        {
            return true;
        }

        var what = rule.Access switch
        {
            PortAccess.Restricted => $"everyone except {PortItem.WhoText(rule, Groups)}, your whitelist and your local network will be blocked",
            PortAccess.Nobody => "everyone except your whitelist and your local network will be blocked",
            _ => "it will be closed outside its open hours",
        };
        return UiDialogs.Confirm($"Change {rule.Name}",
            $"{rule.Name} ({FirewallPlanner.PortProtocolName(rule.Protocol)} {rule.Ports}): {what}.\n\n{ImpactText(rule)}\n\nApply?");
    }

    /// <summary>What closing or restricting a port changes, and who is connected through it right now.</summary>
    private string ImpactText(PortRule rule)
    {
        var affected = ReachableListeners(rule).Select(l => (Port: l, Advice: PortGuide.Describe(l, listening))).OrderByDescending(a => a.Advice.Level).ToList();
        var paragraphs = new List<string>();
        if (affected.Count > 0 && rule.Access != PortAccess.Restricted)
        {
            paragraphs.Add($"{affected[0].Advice.About}\n{affected[0].Advice.IfClosed}");
        }

        // Addresses that the entry lets in anyway are not worth a warning; its countries and groups are only known to the service.
        var allowed = rule.Access == PortAccess.Restricted ? IPAddressRange.Merge(IPUtility.ParseList(rule.AllowedAddresses)) : [];
        var connected = affected.SelectMany(a => a.Port.OutsideConnections).Distinct()
            .Where(a => !System.Net.IPAddress.TryParse(a, out var ip) || !IPAddressRange.MergedContains(allowed, ip)).ToList();
        if (connected.Count > 0)
        {
            var who = PortReachability.DescribeAddresses(string.Join(",", connected));
            paragraphs.Add(rule.Access == PortAccess.Restricted && rule.AllowedCountries.Count + rule.AllowedGroups.Count > 0
                ? $"Connected right now: {who}. They stay connected only if your countries or groups include them."
                : $"Connected right now, and will be cut off: {who}.");
        }

        paragraphs.Add(affected.Count > 0 && affected[0].Advice.Level == PortAdviceLevel.SafeToClose && connected.Count == 0
            ? "You can open it again here at any time."
            : "If you are connected to this computer through this port from another address, you will lose the connection. Add your own address to the whitelist first if needed.");
        return string.Join("\n\n", paragraphs);
    }

    private async Task SaveAsync(Action<FirewallSettings> change)
    {
        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        await Services.Settings.SaveAsync(change);
        await RefreshAsync();
    }
}

internal static class ListeningPortText
{
    public static string ProgramText(this ListeningPort port) =>
        port.Services.Count > 0 ? $"{port.ProcessName}, {port.Services[0]}" : port.ProcessName ?? $"process {port.ProcessId}";
}
