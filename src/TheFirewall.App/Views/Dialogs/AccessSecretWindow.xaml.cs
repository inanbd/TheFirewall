using System.Windows;
using TheFirewall.App.Controls;
using TheFirewall.Core.Access;

namespace TheFirewall.App.Views.Dialogs;

/// <summary>Shows a person's new authenticator secret once, as a QR code and as text.</summary>
public partial class AccessSecretWindow : Window
{
    private readonly AccessUserSecret secret;
    private readonly string url;

    public AccessSecretWindow(AccessUserSecret secret, string url, bool isNew, AccessCertificateInfo? certificate)
    {
        this.secret = secret;
        this.url = url;
        InitializeComponent();
        Title = isNew ? $"Set up {secret.Name}" : $"New code for {secret.Name}";
        HeaderText.Text = isNew ? $"Set up {secret.Name}'s authenticator app" : $"New authenticator code for {secret.Name}";
        QrImage.Source = QrCode.Render(secret.OtpAuthUri);
        StepScan.Text = $"Open an authenticator app on {secret.Name}'s phone (Microsoft Authenticator, Google Authenticator, 1Password, Bitwarden and others work) " +
                        "and scan this code. The app then shows a new 6-digit code every 30 seconds." +
                        (isNew ? string.Empty : " Remove the old TheFirewall entry from the app first.");
        StepSignIn.Text = $"On the computer or phone {secret.Name} connects from, open this address in a browser and enter the name \"{secret.Name}\" and the current code:";
        UrlText.Text = url;
        StepOpen.Text = "Choose what to open and for how long. Only the address the request comes from is let in, and only until the time is up.";
        SecretBox.Text = Group(secret.Secret);
        if (certificate is { IsSelfSigned: true })
        {
            CertificateText.Text = "The browser will warn that the page's certificate isn't trusted, because TheFirewall made it itself. " +
                                   $"Check that its SHA-256 fingerprint is {certificate.Sha256}, then continue to the page.";
            CertificateText.Visibility = Visibility.Visible;
        }

        WarningText.Text = "This code is shown only now. Anyone who has it can sign in as " + secret.Name +
                           ", so set it up in person or over a call rather than sending it by email or chat. If it is lost or shared, choose New code.";
    }

    /// <summary>"JBSW Y3DP EHPK 3PXP": easier to read and type.</summary>
    public static string Group(string base32) =>
        string.Join(' ', Enumerable.Range(0, (base32.Length + 3) / 4).Select(i => base32.Substring(i * 4, Math.Min(4, base32.Length - (i * 4)))));

    private static void Copy(string text)
    {
        try
        {
            Clipboard.SetText(text);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // The clipboard is busy; the text can still be selected and copied by hand.
        }
    }

    private void OnCopySecret(object sender, RoutedEventArgs e) => Copy(secret.Secret);

    private void OnCopyUrl(object sender, RoutedEventArgs e) => Copy(url);

    private void OnDone(object sender, RoutedEventArgs e) => Close();
}
