using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Media;
using CommunityToolkit.Mvvm.ComponentModel;
using TheFirewall.App.Converters;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Geo;

namespace TheFirewall.App.Views.Dialogs;

/// <summary>One named address in the group editor.</summary>
public sealed partial class IpGroupEntryRow : ObservableObject
{
    [ObservableProperty]
    public partial string Name { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(KindText), nameof(KindBrush))]
    public partial string Value { get; set; } = string.Empty;

    /// <summary>"IP address", "Host name (looked up every 5 minutes)" or a problem.</summary>
    public string? KindText => string.IsNullOrWhiteSpace(Value)
        ? null
        : IpGroups.IsAddress(Value)
            ? Value.Contains('/', StringComparison.Ordinal) ? "Address block" : Value.Contains('-', StringComparison.Ordinal) ? "Address range" : "IP address"
            : IpGroups.IsHostName(Value) ? "Host name: looked up every 5 minutes" : "Not an address or host name";

    public Brush KindBrush => !string.IsNullOrWhiteSpace(Value) && !IpGroups.IsAddress(Value) && !IpGroups.IsHostName(Value)
        ? ThemeBrushes.Danger
        : ThemeBrushes.Neutral;
}

/// <summary>Creates or edits an IP group.</summary>
public partial class IpGroupEditorWindow : Window
{
    private readonly IpGroup original;
    private readonly IReadOnlyList<IpGroup> otherGroups;
    private readonly ObservableCollection<IpGroupEntryRow> entries = [];
    private readonly ObservableCollection<CountryInfo> countries = [];
    private readonly bool ready;

    /// <param name="group">The group to edit (a copy), or a new one.</param>
    /// <param name="isNew">True for a new group.</param>
    /// <param name="otherGroups">The other groups, so the name stays unique.</param>
    public IpGroupEditorWindow(IpGroup group, bool isNew, IReadOnlyList<IpGroup> otherGroups)
    {
        original = group;
        this.otherGroups = otherGroups;
        InitializeComponent();
        Title = isNew ? "New IP group" : $"Edit {group.Name}";
        HeaderText.Text = Title;
        NameBox.Text = group.Name;
        DescriptionBox.Text = group.Description;
        foreach (var entry in group.Entries)
        {
            entries.Add(new IpGroupEntryRow { Name = entry.Name, Value = entry.Value });
        }

        if (entries.Count == 0)
        {
            entries.Add(new IpGroupEntryRow());
        }

        EntryList.ItemsSource = entries;
        CountryPicker.ItemsSource = Countries.All;
        foreach (var code in group.Countries)
        {
            if (Countries.All.FirstOrDefault(c => c.Code.Equals(code, StringComparison.OrdinalIgnoreCase)) is { } country)
            {
                countries.Add(country);
            }
        }

        CountryList.ItemsSource = countries;
        ready = true;
        Update();
        Loaded += (_, _) => NameBox.Focus();
    }

    public IpGroup Result { get; private set; } = new();

    private void OnChanged(object sender, RoutedEventArgs e) => Update();

    private IpGroup Build() => new()
    {
        Id = original.Id,
        Name = NameBox.Text.Trim(),
        Description = DescriptionBox.Text.Trim(),
        Entries = [.. entries.Where(e => !string.IsNullOrWhiteSpace(e.Value)).Select(e => new IpGroupEntry { Name = e.Name.Trim(), Value = e.Value.Trim() })],
        Countries = [.. countries.Select(c => c.Code)],
    };

    private List<string> Validate(IpGroup group)
    {
        var settings = new FirewallSettings { ThreatFeeds = [] };
        // This group first, so a name clash is reported under its own name.
        settings.IpGroups.Add(group.Clone());
        settings.IpGroups.AddRange(otherGroups.Where(g => g.Id != group.Id).Select(g => g.Clone()));
        SettingsStore.Normalize(settings);
        var label = $"IP group '{(group.Name.Length > 0 ? group.Name : group.Id)}': ";
        return [.. SettingsStore.Validate(settings).Where(e => e.StartsWith(label, StringComparison.Ordinal)).Select(e => e[label.Length..])];
    }

    private void Update()
    {
        if (ready)
        {
            ErrorText.Text = Validate(Build()).FirstOrDefault() ?? string.Empty;
        }
    }

    private void OnAddEntry(object sender, RoutedEventArgs e)
    {
        entries.Add(new IpGroupEntryRow());
        Update();
    }

    private void OnRemoveEntry(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: IpGroupEntryRow row })
        {
            entries.Remove(row);
            Update();
        }
    }

    private void OnAddCountry(object sender, RoutedEventArgs e)
    {
        var text = CountryPicker.Text?.Trim();
        var country = CountryPicker.SelectedItem as CountryInfo ??
                      Countries.All.FirstOrDefault(c => c.Name.Equals(text, StringComparison.CurrentCultureIgnoreCase) || c.Code.Equals(text, StringComparison.OrdinalIgnoreCase));
        if (country is not null && countries.All(c => c.Code != country.Code))
        {
            countries.Add(country);
        }

        CountryPicker.SelectedItem = null;
        CountryPicker.Text = string.Empty;
        Update();
    }

    private void OnRemoveCountry(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string code } && countries.FirstOrDefault(c => c.Code == code) is { } country)
        {
            countries.Remove(country);
            Update();
        }
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        var group = Build();
        var errors = Validate(group);
        if (errors.Count > 0)
        {
            ErrorText.Text = string.Join(" ", errors);
            return;
        }

        Result = group;
        DialogResult = true;
    }
}
