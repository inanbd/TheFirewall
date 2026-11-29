using System.Globalization;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using TheFirewall.App.ViewModels;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.App.Views.Dialogs;

/// <summary>Creates or edits any Windows Firewall rule (not only TheFirewall's).</summary>
public partial class WindowsRuleEditorWindow : Window
{
    private readonly WfRule? original;
    private readonly bool duplicate;
    private readonly bool ready;

    /// <param name="rule">The rule to edit or copy; null for a new rule.</param>
    /// <param name="duplicate">True to create a new rule from <paramref name="rule"/>.</param>
    /// <param name="groups">Existing group names, offered in the group box.</param>
    public WindowsRuleEditorWindow(WfRule? rule, bool duplicate, IReadOnlyList<string> groups)
    {
        original = rule;
        this.duplicate = duplicate;
        InitializeComponent();
        Title = rule is null ? "New Windows Firewall rule" : duplicate ? "Copy of a Windows Firewall rule" : "Edit Windows Firewall rule";
        HeaderText.Text = Title;
        GroupBox.ItemsSource = groups;

        rule ??= new WfRule { Direction = RuleDirection.Inbound, Action = RuleAction.Allow, Protocol = WfProtocols.Tcp, Enabled = true, Profiles = WfProfile.All };
        NameBox.Text = duplicate ? rule.Name + " (copy)" : rule.Name;
        DescriptionBox.Text = rule.Description;
        GroupBox.Text = rule.Group;
        DirectionIn.IsChecked = rule.Direction == RuleDirection.Inbound;
        DirectionOut.IsChecked = rule.Direction == RuleDirection.Outbound;
        ActionAllow.IsChecked = rule.Action == RuleAction.Allow;
        ActionBlock.IsChecked = rule.Action == RuleAction.Block;
        ProgramBox.Text = rule.Program;
        ServiceBox.Text = rule.Service;
        var protocolItem = ProtocolBox.Items.OfType<ComboBoxItem>().FirstOrDefault(i => (string)i.Tag == rule.Protocol.ToString(CultureInfo.InvariantCulture));
        ProtocolBox.SelectedItem = protocolItem ?? ProtocolBox.Items.OfType<ComboBoxItem>().Last();
        ProtocolNumberBox.Text = rule.Protocol.ToString(CultureInfo.InvariantCulture);
        LocalPortsBox.Text = rule.LocalPorts.Replace(",", ", ", StringComparison.Ordinal);
        RemotePortsBox.Text = rule.RemotePorts.Replace(",", ", ", StringComparison.Ordinal);
        RemoteAddressesBox.Text = string.Join(Environment.NewLine, Split(rule.RemoteAddresses));
        LocalAddressesBox.Text = string.Join(", ", Split(rule.LocalAddresses));
        ProfileDomain.IsChecked = rule.Profiles.HasFlag(WfProfile.Domain);
        ProfilePrivate.IsChecked = rule.Profiles.HasFlag(WfProfile.Private);
        ProfilePublic.IsChecked = rule.Profiles.HasFlag(WfProfile.Public);
        EnabledBox.IsChecked = rule.Enabled;

        var scope = new List<string>();
        if (!string.IsNullOrEmpty(rule.AppPackageId))
        {
            scope.Add("This rule only applies to a Microsoft Store app; that is kept as it is.");
        }

        if (!string.IsNullOrEmpty(rule.Owner))
        {
            scope.Add($"This rule only applies to programs running as {rule.Owner}; that is kept as it is.");
        }

        if (scope.Count > 0)
        {
            ScopeText.Text = string.Join(" ", scope);
            ScopeText.Visibility = Visibility.Visible;
        }

        ready = true;
        Update();
        Loaded += (_, _) => NameBox.Focus();
    }

    public WfRuleEdit Result { get; private set; } = new();

    private static string[] Split(string value) =>
        value.Split([',', ';', '\n', '\r'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

    private void OnChanged(object sender, RoutedEventArgs e) => Update();

    private int Protocol()
    {
        var tag = (string)((ComboBoxItem)ProtocolBox.SelectedItem).Tag;
        return tag == "other"
            ? int.TryParse(ProtocolNumberBox.Text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : -1
            : int.Parse(tag, CultureInfo.InvariantCulture);
    }

    private WfRuleEdit Build()
    {
        var profiles = (ProfileDomain.IsChecked == true ? WfProfile.Domain : WfProfile.None) |
                       (ProfilePrivate.IsChecked == true ? WfProfile.Private : WfProfile.None) |
                       (ProfilePublic.IsChecked == true ? WfProfile.Public : WfProfile.None);
        int protocol = Protocol();
        bool ports = protocol is WfProtocols.Tcp or WfProtocols.Udp;
        var name = NameBox.Text.Trim();
        var group = GroupBox.Text?.Trim() ?? string.Empty;
        return new WfRuleEdit
        {
            Key = duplicate ? null : original?.Key,

            // Windows stores many names and groups as references to translated text ("@FirewallAPI.dll,-28502");
            // keep the reference unless the text was changed.
            Name = original is not null && !duplicate && name == original.Name ? original.RawName : name,
            Group = original is not null && group == original.Group ? original.RawGroup : group,
            Description = original is not null && !duplicate && DescriptionBox.Text == original.Description ? original.Description : DescriptionBox.Text.Trim(),
            Enabled = EnabledBox.IsChecked == true,
            Direction = DirectionOut.IsChecked == true ? RuleDirection.Outbound : RuleDirection.Inbound,
            Action = ActionBlock.IsChecked == true ? RuleAction.Block : RuleAction.Allow,
            Protocol = protocol,
            LocalPorts = ports ? string.Join(",", Split(LocalPortsBox.Text)) : string.Empty,
            RemotePorts = ports ? string.Join(",", Split(RemotePortsBox.Text)) : string.Empty,
            LocalAddresses = string.Join(",", Split(LocalAddressesBox.Text.Replace(' ', ','))),
            RemoteAddresses = string.Join(",", Split(RemoteAddressesBox.Text.Replace(' ', ','))),
            Program = ProgramBox.Text.Trim(),
            Service = ServiceBox.Text.Trim(),
            Profiles = profiles,
        };
    }

    private void Update()
    {
        if (!ready)
        {
            return;
        }

        var edit = Build();
        ProtocolNumberPanel.Visibility = (string)((ComboBoxItem)ProtocolBox.SelectedItem).Tag == "other" ? Visibility.Visible : Visibility.Collapsed;
        bool ports = edit.Protocol is WfProtocols.Tcp or WfProtocols.Udp;
        PortsPanel.IsEnabled = ports;
        PortsHint.Text = ports
            ? "e.g. 3389 or 80, 443, 8000-8100; local ports may also be RPC, RPC-EPMap or IPHTTPS. Leave empty for all ports."
            : "Ports can only be set for TCP or UDP.";

        var direction = edit.Direction == RuleDirection.Inbound ? "incoming" : "outgoing";
        var program = string.IsNullOrEmpty(edit.Program) ? "any program" : System.IO.Path.GetFileName(edit.Program);
        var ports2 = edit.Direction == RuleDirection.Inbound ? edit.LocalPorts : edit.RemotePorts;
        var protocolText = edit.Protocol is >= 0 and <= 256 ? WfProtocols.Name(edit.Protocol) : "?";
        PreviewText.Text = $"{(edit.Action == RuleAction.Allow ? "Allow" : "Block")} {direction} {protocolText}" +
                           (string.IsNullOrEmpty(ports2) ? string.Empty : $" port {ports2.Replace(",", ", ", StringComparison.Ordinal)}") +
                           $" for {program}" +
                           (string.IsNullOrEmpty(edit.RemoteAddresses) ? string.Empty : $", {(edit.Direction == RuleDirection.Inbound ? "from" : "to")} {edit.RemoteAddresses.Replace(",", ", ", StringComparison.Ordinal)}") +
                           $" on {WindowsFirewallViewModel.ProfilesText(edit.Profiles).ToLowerInvariant()} networks.";
        ErrorText.Text = edit.Validate().FirstOrDefault() ?? string.Empty;
    }

    private void OnBrowse(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "Choose a program", Filter = "Programs (*.exe)|*.exe|All files (*.*)|*.*" };
        if (dialog.ShowDialog(this) == true)
        {
            ProgramBox.Text = dialog.FileName;
        }
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        var edit = Build();
        var errors = edit.Validate();
        if (errors.Count > 0)
        {
            ErrorText.Text = string.Join(" ", errors);
            return;
        }

        Result = edit;
        DialogResult = true;
    }
}
