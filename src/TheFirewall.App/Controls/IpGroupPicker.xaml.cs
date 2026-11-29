using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using TheFirewall.App.Views.Dialogs;
using TheFirewall.Core.Configuration;

namespace TheFirewall.App.Controls;

/// <summary>
/// Chooses IP groups for a port or rule: a list of chosen groups, a box to add one, and "New group…" to create a
/// group on the spot (returned in <see cref="NewGroups"/> so the caller saves it together with the port or rule).
/// </summary>
public partial class IpGroupPicker : UserControl
{
    private readonly ObservableCollection<IpGroup> selected = [];
    private List<IpGroup> groups = [];

    public IpGroupPicker()
    {
        InitializeComponent();
        SelectedList.ItemsSource = selected;
        Refresh();
    }

    /// <summary>Raised when the chosen groups change.</summary>
    public event EventHandler? Changed;

    /// <summary>Groups created with "New group…" (not saved yet).</summary>
    public List<IpGroup> NewGroups { get; } = [];

    /// <summary>Every group that exists, including new ones.</summary>
    public IReadOnlyList<IpGroup> AllGroups => groups;

    public IReadOnlyList<string> SelectedIds => [.. selected.Select(g => g.Id)];

    /// <summary>Sets the existing groups and the chosen ones.</summary>
    public void Initialize(IEnumerable<IpGroup> available, IEnumerable<string> selectedIds)
    {
        groups = [.. available.Select(g => g.Clone())];
        selected.Clear();
        foreach (var id in selectedIds)
        {
            if (groups.FirstOrDefault(g => g.Id == id) is { } group)
            {
                selected.Add(group);
            }
        }

        Refresh();
    }

    private void Refresh()
    {
        GroupBox.ItemsSource = groups.Where(g => selected.All(s => s.Id != g.Id)).OrderBy(g => g.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
        GroupBox.SelectedIndex = GroupBox.Items.Count > 0 ? 0 : -1;
        GroupBox.IsEnabled = GroupBox.Items.Count > 0;
        EmptyText.Visibility = groups.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void OnAdd(object sender, RoutedEventArgs e)
    {
        if (GroupBox.SelectedItem is IpGroup group)
        {
            selected.Add(group);
            Refresh();
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private void OnRemove(object sender, RoutedEventArgs e)
    {
        if (sender is FrameworkElement { Tag: string id } && selected.FirstOrDefault(g => g.Id == id) is { } group)
        {
            selected.Remove(group);
            Refresh();
            Changed?.Invoke(this, EventArgs.Empty);
        }
    }

    private void OnNew(object sender, RoutedEventArgs e)
    {
        var dialog = new IpGroupEditorWindow(new IpGroup(), isNew: true, groups) { Owner = Window.GetWindow(this) };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        groups.Add(dialog.Result);
        NewGroups.Add(dialog.Result);
        selected.Add(dialog.Result);
        Refresh();
        Changed?.Invoke(this, EventArgs.Empty);
    }
}
