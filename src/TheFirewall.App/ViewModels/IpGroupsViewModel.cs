using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TheFirewall.App.Converters;
using TheFirewall.App.Services;
using TheFirewall.App.Views.Dialogs;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Geo;
using TheFirewall.Core.Networking;

namespace TheFirewall.App.ViewModels;

/// <summary>A named address of a group, with what its host name currently resolves to.</summary>
public sealed record IpGroupEntryView(string Name, string Value, string? Detail, bool IsProblem);

/// <summary>A group card on the IP groups page.</summary>
public sealed partial class IpGroupItem(IpGroup group, IReadOnlyList<IpGroupEntryView> entries, string usage, IpGroupsViewModel owner) : ObservableObject
{
    public IpGroup Group { get; } = group;

    public string Name => Group.Name;

    public string Description => Group.Description;

    public IReadOnlyList<IpGroupEntryView> Entries { get; } = entries;

    public IReadOnlyList<CountryInfo> Countries { get; } =
        [.. group.Countries.Select(c => Core.Geo.Countries.All.FirstOrDefault(x => x.Code == c) ?? new CountryInfo(c, c, string.Empty))];

    public string SummaryText
    {
        get
        {
            int hosts = Group.Entries.Count(e => IpGroups.IsHostName(e.Value));
            int addresses = Group.Entries.Count - hosts;
            var parts = new List<string>();
            if (addresses > 0)
            {
                parts.Add($"{addresses} address{(addresses == 1 ? string.Empty : "es")}");
            }

            if (hosts > 0)
            {
                parts.Add($"{hosts} host name{(hosts == 1 ? string.Empty : "s")}");
            }

            if (Group.Countries.Count > 0)
            {
                parts.Add($"{Group.Countries.Count} countr{(Group.Countries.Count == 1 ? "y" : "ies")}");
            }

            return string.Join(" · ", parts);
        }
    }

    public string UsageText { get; } = usage;

    [RelayCommand]
    private Task EditAsync() => owner.EditAsync(Group.Clone(), isNew: false);

    [RelayCommand]
    private Task DuplicateAsync()
    {
        var copy = Group.Clone();
        copy.Id = Guid.NewGuid().ToString("N")[..10];
        copy.Name += " (copy)";
        return owner.EditAsync(copy, isNew: true);
    }

    [RelayCommand]
    private Task DeleteAsync() => owner.DeleteAsync(this);
}

public sealed partial class IpGroupsViewModel(AppServices services) : PageViewModel(services)
{
    private List<IpGroup> groups = [];

    public override string Key => "ip-groups";

    public override string Title => "IP groups";

    public override string Glyph => "";

    public ObservableCollection<IpGroupItem> Groups { get; } = [];

    protected override async Task LoadAsync()
    {
        var settings = await Services.Settings.LoadAsync(force: true);
        List<HostNameState> hosts;
        try
        {
            hosts = await Client.GetHostNamesAsync();
        }
        catch (Exception)
        {
            hosts = [];
        }

        groups = [.. settings.IpGroups];
        Groups.Clear();
        foreach (var group in settings.IpGroups.OrderBy(g => g.Name, StringComparer.CurrentCultureIgnoreCase))
        {
            var entries = group.Entries.Select(e => Describe(e, hosts)).ToList();
            var usage = IpGroups.Usage(settings, group.Id);
            Groups.Add(new IpGroupItem(group, entries, usage.Count == 0 ? "Not used yet" : "Used by " + string.Join(", ", usage), this));
        }
    }

    private static IpGroupEntryView Describe(IpGroupEntry entry, List<HostNameState> hosts)
    {
        if (!IpGroups.IsHostName(entry.Value))
        {
            return new IpGroupEntryView(entry.Name, entry.Value, null, false);
        }

        var state = hosts.FirstOrDefault(h => h.Host.Equals(entry.Value, StringComparison.OrdinalIgnoreCase));
        if (state is null || state.LastAttemptUtc is null)
        {
            return new IpGroupEntryView(entry.Name, entry.Value, "Not looked up yet", false);
        }

        if (state.Addresses.Count == 0)
        {
            return new IpGroupEntryView(entry.Name, entry.Value, $"Not found yet: {state.Error}", true);
        }

        var when = state.LastResolvedUtc is { } resolved ? RelativeTimeConverter.Format(resolved) : "earlier";
        var detail = $"→ {string.Join(", ", state.Addresses)} (looked up {when})";
        if (state.Error is not null)
        {
            detail += $" · last lookup failed, keeping this address: {state.Error}";
        }

        return new IpGroupEntryView(entry.Name, entry.Value, detail, state.Error is not null);
    }

    [RelayCommand]
    private Task NewGroupAsync() => EditAsync(new IpGroup(), isNew: true);

    internal async Task EditAsync(IpGroup group, bool isNew)
    {
        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        var dialog = new IpGroupEditorWindow(group, isNew, groups) { Owner = System.Windows.Application.Current.MainWindow };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        var result = dialog.Result;
        await Services.Settings.SaveAsync(s =>
        {
            int index = s.IpGroups.FindIndex(g => g.Id == result.Id);
            if (index >= 0)
            {
                s.IpGroups[index] = result;
            }
            else
            {
                s.IpGroups.Add(result);
            }
        });
        await RefreshAsync();
    }

    internal async Task DeleteAsync(IpGroupItem item)
    {
        var settings = Services.Settings.Current;
        var usage = settings is null ? [] : IpGroups.Usage(settings, item.Group.Id);
        var message = usage.Count == 0
            ? $"Delete the IP group \"{item.Name}\"?"
            : $"Delete the IP group \"{item.Name}\"? It is used by {string.Join(", ", usage)}, which will no longer include its addresses.\n\n" +
              "If a port allows only this group, change that port first.";
        if (!UiDialogs.Confirm("Delete IP group", message, destructive: true))
        {
            return;
        }

        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        await Services.Settings.SaveAsync(s => s.IpGroups.RemoveAll(g => g.Id == item.Group.Id));
        await RefreshAsync();
    }
}
