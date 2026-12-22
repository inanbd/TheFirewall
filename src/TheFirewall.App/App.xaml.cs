using System.IO;
using System.Windows;
using System.Windows.Threading;
using TheFirewall.App.Services;
using TheFirewall.App.Tray;
using TheFirewall.App.ViewModels;
using TheFirewall.App.Views;

namespace TheFirewall.App;

public partial class App : Application
{
    private SingleInstance? singleInstance;
    private IFirewallClient? client;
    private TrayIcon? tray;
    private MainWindow? mainWindow;
    private MainViewModel? mainViewModel;
    private AppServices? services;

    public static bool IsDemo { get; private set; }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        var args = e.Args.Select(a => a.ToLowerInvariant()).ToHashSet();
        IsDemo = args.Contains("--demo");
        var screenshotIndex = Array.FindIndex(e.Args, a => a.Equals("--screenshots", StringComparison.OrdinalIgnoreCase));
        bool screenshots = screenshotIndex >= 0;
        ScreenshotRunner.IsRunning = screenshots;

        try
        {
            Start(e, args, screenshots, screenshotIndex);
        }
        catch (Exception ex)
        {
            LogError(ex);
            if (!screenshots)
            {
                MessageBox.Show("TheFirewall could not start:\n\n" + ex.Message, "TheFirewall", MessageBoxButton.OK, MessageBoxImage.Error);
            }

            singleInstance?.Dispose();
            Shutdown(1);
        }
    }

    private void Start(StartupEventArgs e, HashSet<string> args, bool screenshots, int screenshotIndex)
    {
        if (args.Contains("--ensure-service"))
        {
            // Headless: make sure the service is installed and running, then exit (used by scripts and CI).
            _ = EnsureServiceHeadlessAsync();
            return;
        }

        if (Argument(e, "--check-update") is { } checkOutput)
        {
            // Headless: ask GitHub for the latest release and write what was found to a file (used by CI).
            _ = CheckUpdateHeadlessAsync(checkOutput);
            return;
        }

        if (Argument(e, "--apply-update") is { } package)
        {
            // Headless: install an update from a file already on disk (used by CI to test the update script).
            Shutdown(ApplyUpdateHeadless(package, Argument(e, "--update-version") ?? AppUpdater.CurrentVersion.ToString(3), relaunch: !args.Contains("--no-relaunch")));
            return;
        }


        DispatcherUnhandledException += OnUnhandledException;
        Resources.MergedDictionaries.Add(new ResourceDictionary { Source = new Uri("/TheFirewall;component/Themes/Derived.xaml", UriKind.Relative) });

        var preferences = AppPreferences.Load();
        ApplyTheme(screenshots ? "Light" : preferences.Theme);

        if (!screenshots)
        {
            singleInstance = new SingleInstance();
            if (!singleInstance.TryAcquire(takeover: args.Contains("--takeover")))
            {
                // The service and the sign-in task only want the icon to be there, and it is.
                if (!args.Contains("--tray") || args.Contains("--show"))
                {
                    SingleInstance.Send(SingleInstance.CommandShow, waitFor: TimeSpan.FromSeconds(5));
                }

                singleInstance = null;
                Shutdown(0);
                return;
            }

            singleInstance.CommandReceived += OnInstanceCommand;
            singleInstance.Listen();
        }

        client = IsDemo || screenshots ? new DemoClient(Dispatcher, live: !screenshots) : new ServiceClient(Dispatcher);
        var settingsSession = new SettingsSession(client);
        services = new AppServices(client, settingsSession, preferences);
        services.ShowAddressDetails = ip => new Views.Dialogs.AddressDetailsWindow(services, ip) { Owner = mainWindow }.Show();
        mainViewModel = new MainViewModel(services);
        client.Start();

        if (screenshots)
        {
            var output = screenshotIndex + 1 < e.Args.Length ? e.Args[screenshotIndex + 1] : Path.Combine(Environment.CurrentDirectory, "screenshots");
            _ = ScreenshotRunner.RunAsync(this, mainViewModel, output);
            return;
        }

        tray = new TrayIcon(client, settingsSession, preferences, page => ShowMainWindow(page), ExitApplication, () => _ = ExitAndStopProtectionAsync());

        if (!args.Contains("--tray") || args.Contains("--show"))
        {
            ShowMainWindow(null);
        }

        if (!IsDemo)
        {
            _ = EnsureServiceAtStartupAsync(onlyTray: args.Contains("--tray") && !args.Contains("--show"));
            ShowUpdateResult();
        }
    }

    /// <summary>The value after an option, e.g. the file in "--check-update result.json".</summary>
    private static string? Argument(StartupEventArgs e, string option)
    {
        var index = Array.FindIndex(e.Args, a => a.Equals(option, StringComparison.OrdinalIgnoreCase));
        return index >= 0 && index + 1 < e.Args.Length ? e.Args[index + 1] : null;
    }

    /// <summary>After an update TheFirewall opens again; say whether it worked.</summary>
    private void ShowUpdateResult()
    {
        if (AppUpdater.TakeResult() is not { } result)
        {
            return;
        }

        if (result.Ok)
        {
            tray?.ShowNotification("TheFirewall was updated", $"You now have version {AppUpdater.CurrentVersion.ToString(3)}.", warning: false);
        }
        else
        {
            UiDialogs.Error("The update did not finish", result.Message + $"\n\nDetails are in {AppUpdater.LogFile}.");
        }
    }

    private async Task CheckUpdateHeadlessAsync(string output)
    {
        int exitCode = 0;
        try
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
            var result = await AppUpdater.CheckAsync(timeout.Token);
            await File.WriteAllTextAsync(output, System.Text.Json.JsonSerializer.Serialize(new
            {
                current = AppUpdater.CurrentVersion.ToString(3),
                installKind = AppUpdater.DetectInstallKind().ToString(),
                outcome = result.Outcome.ToString(),
                latest = result.Release?.Version.ToString(3),
                installer = result.Release?.Installer?.Url,
                portable = result.Release?.Portable?.Url,
                checksums = result.Release?.Checksums?.Url,
                error = result.Error,
            }));
            exitCode = result.Outcome == Core.Updates.UpdateCheckOutcome.Failed ? 1 : 0;
        }
        catch (Exception ex)
        {
            LogError(ex);
            exitCode = 2;
        }

        Shutdown(exitCode);
    }

    private static int ApplyUpdateHeadless(string package, string version, bool relaunch)
    {
        try
        {
            var kind = AppUpdater.DetectInstallKind();
            var staged = AppUpdater.StagePackage(Path.GetFullPath(package), version);
            AppUpdater.StartInstall(staged, kind, version, relaunch);
            return 0;
        }
        catch (Exception ex)
        {
            LogError(ex);
            return 1;
        }
    }

    /// <summary>
    /// The app always makes sure the protection service is installed and running, except when it was only started for the
    /// tray icon and the user doesn't want the service to start with Windows, or has removed it.
    /// </summary>
    private async Task EnsureServiceAtStartupAsync(bool onlyTray)
    {
        if (onlyTray && WindowsServiceControl.StartsWithWindows != true)
        {
            return;
        }

        EnsureServiceResult result;
        try
        {
            result = await ServiceBootstrapper.EnsureRunningAsync();
        }
        catch (Exception ex)
        {
            LogError(ex);
            return;
        }

        switch (result.Outcome)
        {
            case EnsureServiceOutcome.Installed:
                tray?.ShowNotification("TheFirewall is now protecting this computer",
                    "The service was installed. It runs in the background and starts automatically with Windows.", warning: false);
                break;
            case EnsureServiceOutcome.Declined:
                tray?.ShowNotification("TheFirewall is not running",
                    "Starting the protection service needs administrator permission. Open TheFirewall and choose Start service.", warning: true);
                break;
            case EnsureServiceOutcome.Failed or EnsureServiceOutcome.MissingServiceExe:
                if (mainWindow is { IsVisible: true })
                {
                    UiDialogs.Error("TheFirewall service could not be started", result.Message ?? "Unknown error.");
                }
                else
                {
                    tray?.ShowNotification("TheFirewall service could not be started", result.Message ?? "Unknown error.", warning: true);
                }

                break;
        }
    }

    private async Task EnsureServiceHeadlessAsync()
    {
        int exitCode;
        try
        {
            var result = await ServiceBootstrapper.EnsureRunningAsync();
            Console.WriteLine($"{result.Outcome}{(result.Message is null ? string.Empty : ": " + result.Message)}");
            exitCode = result.Outcome switch
            {
                _ when result.IsRunning => 0,
                EnsureServiceOutcome.Declined => 2,
                EnsureServiceOutcome.MissingServiceExe => 3,
                _ => 1,
            };
        }
        catch (Exception ex)
        {
            LogError(ex);
            Console.WriteLine(ex.Message);
            exitCode = 1;
        }

        Shutdown(exitCode);
    }

    public static void ApplyTheme(string theme)
    {
        Current.ThemeMode = theme switch
        {
            "Light" => ThemeMode.Light,
            "Dark" => ThemeMode.Dark,
            _ => ThemeMode.System,
        };
    }

    private void OnInstanceCommand(int command)
    {
        if (command == SingleInstance.CommandExit)
        {
            ExitApplication();
        }
        else
        {
            ShowMainWindow(null);
            if (!IsDemo)
            {
                // After an update the service may have started this copy before the update script did.
                ShowUpdateResult();
            }
        }
    }

    public void ShowMainWindow(string? page)
    {
        if (mainViewModel is null || services is null)
        {
            return;
        }

        if (mainWindow is null)
        {
            mainWindow = new MainWindow(mainViewModel, services.Preferences);
            MainWindow = mainWindow;
            mainWindow.Closed += (_, _) => mainWindow = null;
            if (mainViewModel.CurrentPage is null)
            {
                mainViewModel.Navigate("dashboard");
            }
        }

        if (page is not null)
        {
            mainViewModel.Navigate(page);
        }

        mainWindow.Show();
        if (mainWindow.WindowState == WindowState.Minimized)
        {
            mainWindow.WindowState = WindowState.Normal;
        }

        mainWindow.Activate();
        mainWindow.Topmost = true;
        mainWindow.Topmost = false;
        mainWindow.Focus();
    }

    public void ExitApplication()
    {
        tray?.Dispose();
        tray = null;
        mainWindow?.CloseForExit();
        _ = Dispatcher.InvokeAsync(async () =>
        {
            if (client is not null)
            {
                await client.StopAsync();
            }

            singleInstance?.Dispose();
            singleInstance = null;
            Shutdown(0);
        });
    }

    /// <summary>
    /// "Exit and stop protection": stops the protection service (with an administrator prompt when needed) and closes
    /// the app, so nothing of TheFirewall keeps running. Opening TheFirewall or restarting Windows starts it again.
    /// </summary>
    private async Task ExitAndStopProtectionAsync()
    {
        var settings = services?.Settings.Current;
        var message = "TheFirewall's service stops and this app closes, so nothing of TheFirewall keeps running.\n\n" +
                      "• Failed logins are no longer watched and nobody new is banned.\n" +
                      "• Addresses banned so far, and ports closed on the Ports page, stay blocked by Windows Firewall.\n";
        if (settings?.Access.Enabled == true)
        {
            message += "• The temporary access page stops too. If you reach this server through a port that only opens from that page, " +
                       "you can't open it again until the service runs.\n";
        }

        message += WindowsServiceControl.StartsWithWindows == false
            ? "\nProtection starts again when you open TheFirewall. Stop protection and exit?"
            : "\nProtection starts again when you open TheFirewall or restart Windows. Stop protection and exit?";
        if (!UiDialogs.Confirm("Exit and stop protection", message, destructive: true))
        {
            return;
        }

        if (WindowsServiceControl.GetState() is ServiceInstallState.Running or ServiceInstallState.Starting or ServiceInstallState.Stopping)
        {
            if (tray is not null)
            {
                tray.StoppingOnPurpose = true;
            }

            var result = await WindowsServiceControl.RunVerbAsync("stop");
            if (!result.Succeeded)
            {
                if (tray is not null)
                {
                    tray.StoppingOnPurpose = false;
                }

                if (!result.Cancelled)
                {
                    UiDialogs.Error("The service could not be stopped", (result.Error ?? "Unknown error.") + "\n\nTheFirewall is still running.");
                }

                return;
            }
        }

        ExitApplication();
    }

    protected override void OnExit(ExitEventArgs e)
    {
        tray?.Dispose();
        singleInstance?.Dispose();
        base.OnExit(e);
    }

    private static void LogError(Exception exception) => AppLog.Error(exception);

    private void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        LogError(e.Exception);

        if (ScreenshotRunner.IsRunning)
        {
            Console.Error.WriteLine(e.Exception);
            Environment.Exit(3);
        }

        UiDialogs.Error("Something went wrong", e.Exception.Message);
        e.Handled = true;
    }
}
