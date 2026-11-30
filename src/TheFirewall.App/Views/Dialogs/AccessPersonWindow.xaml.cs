using System.Windows;

namespace TheFirewall.App.Views.Dialogs;

/// <summary>Asks for the name of a new person for temporary access.</summary>
public partial class AccessPersonWindow : Window
{
    private readonly IReadOnlyList<string> existing;

    public AccessPersonWindow(IReadOnlyList<string> existingNames)
    {
        existing = existingNames;
        InitializeComponent();
        Loaded += (_, _) => NameBox.Focus();
    }

    public string PersonName => NameBox.Text.Trim();

    private string? Problem()
    {
        if (PersonName.Length == 0)
        {
            return null;
        }

        return existing.Any(n => n.Equals(PersonName, StringComparison.CurrentCultureIgnoreCase))
            ? $"Someone is already called \"{PersonName}\". Names must be different because people type them on the access page."
            : null;
    }

    private void OnChanged(object sender, RoutedEventArgs e)
    {
        var problem = Problem();
        ErrorText.Text = problem ?? string.Empty;
        ErrorText.Visibility = problem is null ? Visibility.Collapsed : Visibility.Visible;
        OkButton.IsEnabled = PersonName.Length > 0 && problem is null;
    }

    private void OnOk(object sender, RoutedEventArgs e)
    {
        if (PersonName.Length > 0 && Problem() is null)
        {
            DialogResult = true;
        }
    }
}
