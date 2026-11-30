using System.Windows;
using TheFirewall.Core.Security;

namespace TheFirewall.App.Views.Dialogs;

/// <summary>Explains a checklist fix before it is applied; risky fixes must be confirmed, some ask for a value.</summary>
public partial class SecurityFixWindow : Window
{
    private readonly SecurityFix fix;

    public SecurityFixWindow(SecurityCheck check)
    {
        fix = check.Fix ?? throw new ArgumentException("The check has no fix.", nameof(check));
        InitializeComponent();
        Title = fix.Label;
        TitleText.Text = check.Title;
        FindingText.Text = check.Finding;
        DescriptionText.Text = fix.Description;
        OkButton.Content = fix.Label;
        if (fix.InputLabel is not null)
        {
            InputPanel.Visibility = Visibility.Visible;
            InputLabel.Text = fix.InputLabel;
            InputBox.Text = fix.InputDefault ?? string.Empty;
            Loaded += (_, _) =>
            {
                InputBox.Focus();
                InputBox.SelectAll();
            };
        }

        if (fix.Warning is not null)
        {
            WarningPanel.Visibility = Visibility.Visible;
            WarningText.Text = fix.Warning;
        }

        Update();
    }

    /// <summary>The value typed in (for fixes that ask for one).</summary>
    public string? Value => fix.InputLabel is null ? null : InputBox.Text.Trim();

    private void OnChanged(object sender, RoutedEventArgs e) => Update();

    private void Update() =>
        OkButton.IsEnabled = (fix.Warning is null || UnderstandBox.IsChecked == true) && (fix.InputLabel is null || InputBox.Text.Trim().Length > 0);

    private void OnOk(object sender, RoutedEventArgs e)
    {
        if (OkButton.IsEnabled)
        {
            DialogResult = true;
        }
    }
}
