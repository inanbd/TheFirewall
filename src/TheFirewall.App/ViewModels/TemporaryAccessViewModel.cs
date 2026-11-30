using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using TheFirewall.App.Services;
using TheFirewall.App.Views.Dialogs;
using TheFirewall.Core.Access;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Firewall;

namespace TheFirewall.App.ViewModels;

/// <summary>A choice in a duration list, e.g. 120 → "2 hours".</summary>
public sealed record DurationChoice(int Minutes, string Text)
{
    public override string ToString() => Text;
}

/// <summary>A certificate choice for the access page; an empty thumbprint is TheFirewall's own self-signed certificate.</summary>
public sealed record CertificateChoice(string Thumbprint, string Text, string? Detail)
{
    public override string ToString() => Text;
}

/// <summary>A person who may use the access page.</summary>
public sealed partial class AccessPersonItem(AccessUser user, bool hasSecret, string? openText, TemporaryAccessViewModel owner) : ObservableObject
{
    public AccessUser User { get; } = user;

    public string Name => User.Name;

    public bool HasSecret { get; } = hasSecret;

    public bool IsEnabled => User.Enabled;

    public string StatusText
    {
        get
        {
            var added = User.CreatedUtc.ToLocalTime().ToString("d MMM yyyy", CultureInfo.CurrentCulture);
            var state = !HasSecret ? "No authenticator set up yet: choose New code" : User.Enabled ? "Authenticator set up" : "Turned off: their code is not accepted";
            return $"{state} · added {added}";
        }
    }

    /// <summary>"Open now: Remote Desktop for 203.0.113.45" when the person has an access open.</summary>
    public string? OpenText { get; } = openText;

    [RelayCommand]
    private Task ToggleAsync() => owner.SetPersonEnabledAsync(this, !User.Enabled);

    /// <summary>Puts the switch back after a cancelled change.</summary>
    public void ResetToggle() => OnPropertyChanged(nameof(IsEnabled));

    [RelayCommand]
    private Task NewCodeAsync() => owner.NewCodeAsync(this);

    [RelayCommand]
    private Task RemoveAsync() => owner.RemovePersonAsync(this);
}

/// <summary>Ports opened for someone's address right now.</summary>
public sealed partial class AccessGrantItem(AccessGrant grant, TemporaryAccessViewModel owner) : ObservableObject
{
    public AccessGrant Grant { get; } = grant;

    public string UserName => Grant.UserName;

    public string Address => Grant.Address;

    public string PortsText => string.Join(", ", Grant.PortNames);

    public string UntilText
    {
        get
        {
            var local = Grant.ExpiresUtc.ToLocalTime();
            var time = local.ToString("t", CultureInfo.CurrentCulture);
            var when = local.Date == DateTime.Today ? time : $"{local.ToString("ddd", CultureInfo.CurrentCulture)} {time}";
            var left = Grant.ExpiresUtc - DateTimeOffset.UtcNow;
            return $"until {when} ({TemporaryAccessViewModel.LeftText(left)} left)";
        }
    }

    [RelayCommand]
    private Task RevokeAsync() => owner.RevokeAsync(this);
}

public sealed partial class TemporaryAccessViewModel(AppServices services) : PageViewModel(services)
{
    private static readonly int[] Steps = [15, 30, 60, 120, 240, 480, 720, 1440, 2880, 10080];
    private AccessSettings saved = new();
    private bool loading;

    public override string Key => "temporary-access";

    public override string Title => "Temporary access";

    public override string Glyph => "";

    [ObservableProperty]
    public partial bool IsEnabled { get; set; }

    [ObservableProperty]
    public partial AccessStatus? Status { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasChanges))]
    public partial string PortText { get; set; } = "8443";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasChanges))]
    public partial DurationChoice? MaxDuration { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasChanges))]
    public partial DurationChoice? DefaultDuration { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasChanges))]
    public partial CertificateChoice? Certificate { get; set; }

    [ObservableProperty]
    public partial string? SettingsError { get; set; }

    /// <summary>Whether people may also add addresses to the whitelist from the page (set in Settings).</summary>
    [ObservableProperty]
    public partial string WhitelistText { get; set; } = string.Empty;

    public IReadOnlyList<DurationChoice> Durations { get; } = [.. Steps.Select(m => new DurationChoice(m, DurationText(m)))];

    public ObservableCollection<CertificateChoice> Certificates { get; } = [];

    public ObservableCollection<AccessPersonItem> People { get; } = [];

    public ObservableCollection<AccessGrantItem> Grants { get; } = [];

    /// <summary>Names of the ports people may open, e.g. "Remote Desktop (TCP/UDP 3389)".</summary>
    public ObservableCollection<string> Ports { get; } = [];

    public bool HasChanges =>
        !loading && (PortText.Trim() != saved.Port.ToString(CultureInfo.InvariantCulture) ||
                     (MaxDuration?.Minutes ?? saved.MaxMinutes) != saved.MaxMinutes ||
                     (DefaultDuration?.Minutes ?? saved.DefaultMinutes) != saved.DefaultMinutes ||
                     (Certificate?.Thumbprint ?? saved.CertificateThumbprint) != saved.CertificateThumbprint);

    public string StateTitle => !IsEnabled ? "Temporary access is off"
        : Status is { Running: true } ? "The access page is running"
        : "The access page is not running";

    public string StateText => !IsEnabled
        ? "Turn it on to let the people below open ports for themselves with a code from their phone."
        : Status is { Running: true }
            ? $"People open {Status.Urls.FirstOrDefault() ?? "the page"} in a browser, enter their name and the code from their authenticator app, and choose what to open."
            : Status?.Error ?? "Waiting for the service to start the page.";

    public bool IsRunning => IsEnabled && Status is { Running: true };

    public bool HasError => IsEnabled && Status is { Running: false };

    public IReadOnlyList<string> Urls => IsEnabled ? Status?.Urls ?? [] : [];

    public string? CertificateText => Status?.Certificate is { } c
        ? $"{c.Subject}{(c.IsSelfSigned ? " (self-signed)" : $", issued by {c.Issuer}")} · valid until {c.NotAfter.ToLocalTime():d MMM yyyy}"
        : null;

    public string? FingerprintText => Status?.Certificate is { } c ? c.Sha256 : null;

    public bool IsSelfSigned => Status?.Certificate is { IsSelfSigned: true };

    /// <summary>Shown when nothing can be opened yet.</summary>
    public string? SetupWarning => !IsEnabled ? null
        : Ports.Count == 0 ? "No port allows temporary access yet. Edit a port on the Ports page and turn on \"Allow temporary access\"."
        : People.Count == 0 ? "Nobody can sign in yet. Add a person below and set up their authenticator app."
        : null;

    public bool NoPorts => IsEnabled && Ports.Count == 0;

    partial void OnIsEnabledChanged(bool value)
    {
        OnPropertyChanged(nameof(StateTitle));
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(Urls));
        OnPropertyChanged(nameof(SetupWarning));
        OnPropertyChanged(nameof(NoPorts));
    }

    partial void OnStatusChanged(AccessStatus? value)
    {
        OnPropertyChanged(nameof(StateTitle));
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(IsRunning));
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(Urls));
        OnPropertyChanged(nameof(CertificateText));
        OnPropertyChanged(nameof(FingerprintText));
        OnPropertyChanged(nameof(IsSelfSigned));
    }

    protected override async Task LoadAsync()
    {
        var settings = await Services.Settings.LoadAsync(force: true);
        var status = await Client.GetAccessStatusAsync();
        List<AccessCertificateInfo> certificates;
        try
        {
            certificates = CanEdit ? await Client.GetAccessCertificatesAsync() : [];
        }
        catch (Exception)
        {
            certificates = [];
        }

        loading = true;
        try
        {
            saved = settings.Access;
            WhitelistText = saved.AllowWhitelist
                ? $"On: after signing in, people can also add an address to the whitelist ({Core.Access.AccessPageHtml.DaysText(saved.WhitelistDays)} filled in, or no time limit)."
                : "Off: people can only open the ports below. You can allow it in Settings.";
            IsEnabled = saved.Enabled;
            Status = status;
            PortText = saved.Port.ToString(CultureInfo.InvariantCulture);
            MaxDuration = Choice(saved.MaxMinutes);
            DefaultDuration = Choice(saved.DefaultMinutes);
            SettingsError = null;

            Certificates.Clear();
            Certificates.Add(new CertificateChoice(string.Empty, "Self-signed (created by TheFirewall)",
                "Browsers warn the first time; check the fingerprint below and continue."));
            foreach (var certificate in certificates)
            {
                Certificates.Add(new CertificateChoice(certificate.Thumbprint, $"{certificate.Subject} (issued by {certificate.Issuer})",
                    $"Valid until {certificate.NotAfter.ToLocalTime():d MMM yyyy}"));
            }

            if (!string.IsNullOrEmpty(saved.CertificateThumbprint) && Certificates.All(c => c.Thumbprint != saved.CertificateThumbprint))
            {
                Certificates.Add(new CertificateChoice(saved.CertificateThumbprint, status.Certificate?.Subject ?? saved.CertificateThumbprint, null));
            }

            Certificate = Certificates.FirstOrDefault(c => c.Thumbprint == saved.CertificateThumbprint) ?? Certificates[0];

            Ports.Clear();
            foreach (var port in settings.Ports.Where(p => p.AllowTemporaryAccess))
            {
                Ports.Add($"{port.Name} ({FirewallPlanner.PortProtocolName(port.Protocol)} {port.Ports.Replace(",", ", ", StringComparison.Ordinal)})" +
                          (port.Access == PortAccess.Everyone ? ": open to everyone already" : string.Empty));
            }

            Grants.Clear();
            foreach (var grant in status.Grants.OrderBy(g => g.ExpiresUtc))
            {
                Grants.Add(new AccessGrantItem(grant, this));
            }

            People.Clear();
            foreach (var user in saved.Users.OrderBy(u => u.Name, StringComparer.CurrentCultureIgnoreCase))
            {
                var open = status.Grants.Where(g => g.UserId == user.Id).ToList();
                var openText = open.Count == 0 ? null : "Open now: " + string.Join("; ", open.Select(g => $"{string.Join(", ", g.PortNames)} for {g.Address}"));
                People.Add(new AccessPersonItem(user, status.UsersWithSecret.Contains(user.Id), openText, this));
            }
        }
        finally
        {
            loading = false;
        }

        // Also puts the on/off switch back if a change was refused.
        OnPropertyChanged(nameof(IsEnabled));
        OnPropertyChanged(nameof(HasChanges));
        OnPropertyChanged(nameof(SetupWarning));
        OnPropertyChanged(nameof(NoPorts));
    }

    private DurationChoice Choice(int minutes) =>
        Durations.FirstOrDefault(d => d.Minutes == minutes) ?? new DurationChoice(minutes, DurationText(minutes));

    public static string DurationText(int minutes) => minutes switch
    {
        < 60 => $"{minutes} minutes",
        60 => "1 hour",
        < 1440 when minutes % 60 == 0 => $"{minutes / 60} hours",
        1440 => "1 day",
        10080 => "1 week",
        _ when minutes % 1440 == 0 => $"{minutes / 1440} days",
        _ => $"{minutes / 60} h {minutes % 60} min",
    };

    public static string LeftText(TimeSpan left) => left.TotalMinutes switch
    {
        < 1 => "less than a minute",
        < 60 => $"{(int)left.TotalMinutes} min",
        < 1440 => $"{(int)left.TotalHours} h {left.Minutes} min",
        _ => $"{(int)left.TotalDays} d {left.Hours} h",
    };

    [RelayCommand]
    private async Task ToggleEnabledAsync()
    {
        bool turnOn = !saved.Enabled;
        if (turnOn && !UiDialogs.Confirm("Turn on temporary access",
                $"TheFirewall will start a sign-in page on port {saved.Port} and allow that port in Windows Firewall for everyone, " +
                "so people can reach it from anywhere.\n\nOnly people you add, with a code from their authenticator app, can open anything. " +
                "Wrong codes count as failed logins and lead to a ban like any other.\n\nTurn it on?"))
        {
            OnPropertyChanged(nameof(IsEnabled));
            return;
        }

        if (!turnOn && Grants.Count > 0 && !UiDialogs.Confirm("Turn off temporary access",
                $"Turning it off closes what is open now ({string.Join("; ", Grants.Select(g => $"{g.UserName}: {g.PortsText}"))}).\n\nTurn it off?",
                destructive: true))
        {
            OnPropertyChanged(nameof(IsEnabled));
            return;
        }

        if (!CanEdit)
        {
            OnPropertyChanged(nameof(IsEnabled));
            UiDialogs.RequestElevation();
            return;
        }

        await Services.Settings.SaveAsync(s => s.Access.Enabled = turnOn);
        await RefreshAfterChangeAsync();
    }

    [RelayCommand]
    private async Task SaveSettingsAsync()
    {
        if (!int.TryParse(PortText.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int port) || port is < 1 or > 65535)
        {
            SettingsError = "The port must be a number from 1 to 65535.";
            return;
        }

        int max = MaxDuration?.Minutes ?? saved.MaxMinutes;
        int @default = DefaultDuration?.Minutes ?? saved.DefaultMinutes;
        if (@default > max)
        {
            SettingsError = "The usual time can't be longer than the longest time.";
            return;
        }

        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        SettingsError = null;
        var thumbprint = Certificate?.Thumbprint ?? saved.CertificateThumbprint;
        if (await Services.Settings.SaveAsync(s =>
            {
                s.Access.Port = port;
                s.Access.MaxMinutes = max;
                s.Access.DefaultMinutes = @default;
                s.Access.CertificateThumbprint = thumbprint;
            }))
        {
            await RefreshAfterChangeAsync();
        }
    }

    [RelayCommand]
    private Task UndoSettingsAsync() => RefreshAsync();

    [RelayCommand]
    private void OpenPortsPage() => Services.Navigate?.Invoke("ports");

    [RelayCommand]
    private void OpenSettings() => Services.Navigate?.Invoke("settings");

    [RelayCommand]
    private void CopyText(string? text)
    {
        if (!string.IsNullOrEmpty(text))
        {
            try
            {
                System.Windows.Clipboard.SetText(text);
            }
            catch (System.Runtime.InteropServices.COMException)
            {
                // The clipboard is in use by another program; nothing to do.
            }
        }
    }

    [RelayCommand]
    private async Task AddPersonAsync()
    {
        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        var dialog = new AccessPersonWindow(saved.Users.Select(u => u.Name).ToList()) { Owner = System.Windows.Application.Current.MainWindow };
        if (dialog.ShowDialog() != true)
        {
            return;
        }

        AccessUserSecret secret;
        try
        {
            secret = await Client.AddAccessUserAsync(dialog.PersonName);
        }
        catch (Exception ex)
        {
            UiDialogs.HandleError(ex, "Unable to add the person");
            return;
        }

        Services.Settings.Invalidate();
        await RefreshAsync();
        ShowSecret(secret, isNew: true);
    }

    internal async Task NewCodeAsync(AccessPersonItem item)
    {
        if (item.HasSecret && !UiDialogs.Confirm("New authenticator code",
                $"Give {item.Name} a new authenticator code?\n\nThe code in their app now stops working; they need to scan the new one."))
        {
            return;
        }

        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        AccessUserSecret secret;
        try
        {
            secret = await Client.ResetAccessUserAsync(item.User.Id);
        }
        catch (Exception ex)
        {
            UiDialogs.HandleError(ex, "Unable to create a new code");
            return;
        }

        await RefreshAsync();
        ShowSecret(secret, isNew: false);
    }

    private void ShowSecret(AccessUserSecret secret, bool isNew)
    {
        var url = Status?.Urls.FirstOrDefault() ?? $"https://{Client.LastStatus?.MachineName ?? Environment.MachineName}:{saved.Port}";
        new AccessSecretWindow(secret, url, isNew, Status?.Certificate) { Owner = System.Windows.Application.Current.MainWindow }.ShowDialog();
    }

    internal async Task SetPersonEnabledAsync(AccessPersonItem item, bool enabled)
    {
        if (!enabled && Grants.Any(g => g.Grant.UserId == item.User.Id) &&
            !UiDialogs.Confirm("Turn off", $"{item.Name} has access open right now. Turning them off closes it.\n\nContinue?", destructive: true))
        {
            item.ResetToggle();
            return;
        }

        if (!CanEdit)
        {
            item.ResetToggle();
            UiDialogs.RequestElevation();
            return;
        }

        await Services.Settings.SaveAsync(s =>
        {
            if (s.Access.Users.FirstOrDefault(u => u.Id == item.User.Id) is { } user)
            {
                user.Enabled = enabled;
            }
        });
        await RefreshAfterChangeAsync();
    }

    internal async Task RemovePersonAsync(AccessPersonItem item)
    {
        if (!UiDialogs.Confirm("Remove person",
                $"Remove {item.Name}?\n\nTheir authenticator code stops working{(item.OpenText is null ? string.Empty : " and what they opened is closed")}. " +
                "You can add them again later with a new code.", destructive: true))
        {
            return;
        }

        if (!CanEdit)
        {
            UiDialogs.RequestElevation();
            return;
        }

        await Services.Settings.SaveAsync(s => s.Access.Users.RemoveAll(u => u.Id == item.User.Id));
        await RefreshAfterChangeAsync();
    }

    internal async Task RevokeAsync(AccessGrantItem item)
    {
        if (!UiDialogs.Confirm("Close access",
                $"Close {item.PortsText} for {item.UserName} ({item.Address}) now?\n\nNew connections from that address are blocked again. " +
                "They can open it again with a new code.", destructive: true))
        {
            return;
        }

        if (await RunAsync(() => Client.RevokeAccessAsync(item.Grant.Id), "Unable to close the access"))
        {
            await RefreshAsync();
        }
    }

    /// <summary>The page restarts in the background after a change; wait a moment so its new state shows.</summary>
    private async Task RefreshAfterChangeAsync()
    {
        await RefreshAsync();
        if (IsEnabled && Status is { Running: false, Error: null })
        {
            await Task.Delay(1500);
            await RefreshAsync();
        }
    }
}
