using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using TheFirewall.App.ViewModels;
using TheFirewall.App.Views;

namespace TheFirewall.App;

/// <summary>
/// "--screenshots &lt;folder&gt;" renders every page (with demo data) to PNG files and exits.
/// Used by CI to catch XAML errors at runtime and to produce documentation images.
/// </summary>
internal static class ScreenshotRunner
{
    public static bool IsRunning { get; set; }

    public static async Task RunAsync(App app, MainViewModel viewModel, string outputDirectory)
    {
        IsRunning = true;
        int exitCode = 0;
        try
        {
            Directory.CreateDirectory(outputDirectory);
            var window = new MainWindow(viewModel, new Services.AppPreferences())
            {
                Width = 1280,
                Height = 840,
                WindowStartupLocation = WindowStartupLocation.Manual,
                Left = 0,
                Top = 0,
                ShowActivated = false,
            };
            app.MainWindow = window;
            window.Show();

            int index = 1;
            foreach (var page in viewModel.Pages.Concat(viewModel.FooterPages).ToList())
            {
                viewModel.Navigate(page.Key);
                await SettleAsync();
                Save(window, Path.Combine(outputDirectory, $"{index++:00}-{page.Key}.png"));
                if (page is WindowsFirewallViewModel firewall)
                {
                    foreach (var (tab, name) in new[] { (1, "rules"), (3, "log") })
                    {
                        firewall.SelectedTab = tab;
                        await SettleAsync();
                        Save(window, Path.Combine(outputDirectory, $"{index++:00}-{page.Key}-{name}.png"));
                    }

                    firewall.SelectedTab = 0;
                }

                if (page is SettingsViewModel settingsPage)
                {
                    // The Updates section with a (pretend) new version found.
                    await settingsPage.CheckForUpdatesCommand.ExecuteAsync(null);
                    await SettleAsync();
                    if (FindText(window.Content as DependencyObject, "Updates") is { } heading)
                    {
                        heading.BringIntoView(new Rect(0, 0, 1, 700));
                        await SettleAsync();
                        Save(window, Path.Combine(outputDirectory, $"{index++:00}-{page.Key}-updates.png"));
                    }
                }

                if (page.Key == "ports" && FindScrollViewer(window.Content as DependencyObject) is { } scroller)
                {
                    // The listening ports are further down the page.
                    if (FindText(window.Content as DependencyObject, "Listening on this computer") is { } listening)
                    {
                        scroller.ScrollToVerticalOffset(scroller.VerticalOffset + listening.TranslatePoint(new Point(0, 0), scroller).Y - 12);
                        await SettleAsync();
                        Save(window, Path.Combine(outputDirectory, $"{index++:00}-{page.Key}-reach.png"));
                    }

                    scroller.ScrollToEnd();
                    await SettleAsync();
                    Save(window, Path.Combine(outputDirectory, $"{index++:00}-{page.Key}-listening.png"));
                }
            }

            App.ApplyTheme("Dark");
            viewModel.Navigate("dashboard");
            await SettleAsync();
            Save(window, Path.Combine(outputDirectory, $"{index++:00}-dashboard-dark.png"));
            viewModel.Navigate("activity");
            if (viewModel.Pages.OfType<ActivityViewModel>().FirstOrDefault() is { Items.Count: > 2 } activity)
            {
                // A selected row shows the "block this country" button in its Country cell.
                activity.Selected = activity.Items[2];
            }

            await SettleAsync();
            Save(window, Path.Combine(outputDirectory, $"{index++:00}-activity-dark.png"));
            App.ApplyTheme("Light");

            // Dialogs
            var services = new AppServices(new Services.DemoClient(app.Dispatcher, live: false), new Services.SettingsSession(new Services.DemoClient(app.Dispatcher, live: false)), new Services.AppPreferences());
            foreach (var (name, dialog) in new (string, Window)[]
            {
                ("dialog-rule", new Views.Dialogs.RuleEditorWindow(new Core.Configuration.CustomFirewallRule
                {
                    Name = "Remote Desktop from office only",
                    Action = Core.Configuration.RuleAction.Allow,
                    Protocol = Core.Configuration.RuleProtocol.Tcp,
                    LocalPorts = "3389",
                    RemoteAddresses = "203.0.113.0/24",
                }, isNew: false)),
                ("dialog-source", new Views.Dialogs.SourceEditorWindow(services.Client, Core.Configuration.BuiltInSources.Find("custom-logfile")!.Clone(), isBuiltIn: false, isNew: true)),
                ("dialog-ban", new Views.Dialogs.BanDialog()),
                ("dialog-ip-group", new Views.Dialogs.IpGroupEditorWindow(new Core.Configuration.IpGroup
                {
                    Name = "Admins at home",
                    Description = "Home connections with changing addresses.",
                    Entries =
                    [
                        new Core.Configuration.IpGroupEntry { Name = "Kaizar's home", Value = "kaizar-home.ddns.net" },
                        new Core.Configuration.IpGroupEntry { Name = "Monitoring", Value = "198.51.100.17" },
                        new Core.Configuration.IpGroupEntry { Name = "Branch office", Value = "203.0.113.0/24" },
                    ],
                    Countries = ["DE"],
                }, isNew: false, [])),
                ("dialog-windows-rule", new Views.Dialogs.WindowsRuleEditorWindow(new Core.WindowsFirewall.WfRule
                {
                    Key = "demo",
                    Name = "Remote Desktop - User Mode (TCP-In)",
                    RawName = "@FirewallAPI.dll,-28775",
                    Group = "Remote Desktop",
                    RawGroup = "@FirewallAPI.dll,-28752",
                    Description = "Inbound rule for the Remote Desktop service to allow RDP traffic. [TCP 3389]",
                    Direction = Core.Configuration.RuleDirection.Inbound,
                    Action = Core.Configuration.RuleAction.Allow,
                    Protocol = 6,
                    LocalPorts = "3389",
                    RemoteAddresses = "203.0.113.0/24",
                    Program = @"%SystemRoot%\system32\svchost.exe",
                    Service = "TermService",
                    Enabled = true,
                    Profiles = Core.WindowsFirewall.WfProfile.All,
                }, duplicate: false, ["Remote Desktop", "File and Printer Sharing", "Core Networking"])),
                ("dialog-port", new Views.Dialogs.PortEditorWindow(new Core.Configuration.PortRule
                {
                    Name = "Remote Desktop",
                    Protocol = Core.Configuration.RuleProtocol.Any,
                    Ports = "3389",
                    Access = Core.Configuration.PortAccess.Restricted,
                    AllowedAddresses = "203.0.113.0/24",
                    AllowedCountries = ["US", "DE"],
                    Schedule = new Core.Configuration.PortSchedule { Enabled = true, Days = Core.Configuration.WeekDays.Weekdays, From = "07:00", To = "20:00" },
                    AllowedGroups = ["g-office", "g-admins"],
                    AllowTemporaryAccess = true,
                }, isNew: false, "Right now port 3389 (svchost, Remote Desktop Services): Open to everyone: allowed by the Windows Firewall rule \"Remote Desktop - User Mode (TCP-In)\".",
                [
                    new Core.Configuration.IpGroup { Id = "g-office", Name = "Office" },
                    new Core.Configuration.IpGroup { Id = "g-admins", Name = "Admins at home" },
                    new Core.Configuration.IpGroup { Id = "g-partners", Name = "EU partners" },
                ])),
                ("dialog-port-manage", new PortsViewModel(services).CreateManageDialog(
                    (await services.Client.GetListeningPortsAsync()).Ports.First(p => p.Exposure == Core.Ports.PortExposure.OpenToSome && p.AllowedAddresses.Length > 0))),
                ("dialog-address", new Views.Dialogs.AddressDialog(whitelist: true)),
                ("dialog-access-person", new Views.Dialogs.AccessPersonWindow(["Alex", "Sam (IT support)"])),
                ("dialog-security-fix", new Views.Dialogs.SecurityFixWindow(
                    (await services.Client.GetSecurityReportAsync(refresh: false)).Checks.First(c => c.Id == "rdp-port"))),
                ("dialog-access-code", new Views.Dialogs.AccessSecretWindow(DemoSecret(), "https://DEMO-SERVER:8443", isNew: true,
                    new Core.Access.AccessCertificateInfo { IsSelfSigned = true, Sha256 = "4E:1B:9A:72:C3:05:DD:8F:61:2A:B7:E4:90:3C:5F:18:A6:D2:7B:0E:C9:44:83:F1:2D:6A:B5:09:E7:3C:58:A1" })),
                ("dialog-details", new Views.Dialogs.AddressDetailsWindow(services, "45.141.84.10")),
            })
            {
                dialog.ShowActivated = false;
                dialog.WindowStartupLocation = WindowStartupLocation.Manual;
                dialog.Left = 0;
                dialog.Top = 0;
                dialog.Show();
                await SettleAsync();
                Save(dialog, Path.Combine(outputDirectory, $"{index++:00}-{name}.png"));
                dialog.Close();
            }

            window.CloseForExit();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex);
            exitCode = 2;
        }

        app.Shutdown(exitCode);
    }

    /// <summary>A made-up secret for the screenshot (it opens nothing anywhere).</summary>
    private static Core.Access.AccessUserSecret DemoSecret()
    {
        var secret = Core.Access.Totp.ToBase32([.. Enumerable.Range(0, 20).Select(i => (byte)(i * 37 + 11))]);
        return new Core.Access.AccessUserSecret
        {
            UserId = "demo",
            Name = "Jordan",
            Secret = secret,
            OtpAuthUri = Core.Access.Totp.OtpAuthUri("TheFirewall DEMO-SERVER", "Jordan", secret),
        };
    }

    private static async Task SettleAsync()
    {
        for (int i = 0; i < 6; i++)
        {
            await Task.Delay(250);
            await Dispatcher.Yield(DispatcherPriority.ApplicationIdle);
        }
    }

    /// <summary>The first TextBlock showing exactly <paramref name="text"/>.</summary>
    private static FrameworkElement? FindText(DependencyObject? root, string text)
    {
        if (root is null)
        {
            return null;
        }

        if (root is System.Windows.Controls.TextBlock block && block.Text == text)
        {
            return block;
        }

        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            if (FindText(VisualTreeHelper.GetChild(root, i), text) is { } found)
            {
                return found;
            }
        }

        return null;
    }

    /// <summary>The scroll viewer of the page shown in the main window (the first one with something to scroll).</summary>
    private static System.Windows.Controls.ScrollViewer? FindScrollViewer(DependencyObject? root)
    {
        if (root is null)
        {
            return null;
        }

        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            if (child is System.Windows.Controls.ScrollViewer { ScrollableHeight: > 0 } viewer)
            {
                return viewer;
            }

            if (FindScrollViewer(child) is { } found)
            {
                return found;
            }
        }

        return null;
    }

    private static void Save(Window window, string path)
    {
        // The window's template root covers the whole client area, including the content's margins.
        var content = VisualTreeHelper.GetChildrenCount(window) > 0 && VisualTreeHelper.GetChild(window, 0) is FrameworkElement root
            ? root
            : window.Content as FrameworkElement;
        if (content is null || content.ActualWidth < 1 || content.ActualHeight < 1)
        {
            return;
        }

        var dpi = VisualTreeHelper.GetDpi(window);
        var rect = new Rect(0, 0, content.ActualWidth, content.ActualHeight);
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen())
        {
            var background = Application.Current.TryFindResource("SolidBackgroundFillColorBaseBrush") as Brush ?? Brushes.White;
            dc.DrawRectangle(background, null, rect);
            dc.DrawRectangle(new VisualBrush(content) { Stretch = Stretch.None, AlignmentX = AlignmentX.Left, AlignmentY = AlignmentY.Top }, null, rect);
        }

        var bitmap = new RenderTargetBitmap((int)Math.Ceiling(rect.Width * dpi.DpiScaleX), (int)Math.Ceiling(rect.Height * dpi.DpiScaleY),
            dpi.PixelsPerInchX, dpi.PixelsPerInchY, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var file = File.Create(path);
        encoder.Save(file);
    }
}
