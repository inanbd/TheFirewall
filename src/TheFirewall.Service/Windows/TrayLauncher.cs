using System.Diagnostics;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using TheFirewall.Core.Platform;

namespace TheFirewall.Service.Windows;

/// <summary>
/// Shows the tray icon whenever protection is running: makes sure the sign-in task exists (portable copies have no
/// installer that creates it) and starts it for everybody who is already signed in when the service starts.
/// </summary>
[SupportedOSPlatform("windows")]
internal static class TrayLauncher
{
    private const int TaskRunUseSessionId = 4;

    public static async Task RunAsync(ILogger logger, CancellationToken token)
    {
        try
        {
            // The app may be what started the service: give it a moment to show its own icon.
            await Task.Delay(TimeSpan.FromSeconds(3), token).ConfigureAwait(false);
            var app = Path.Combine(AppContext.BaseDirectory, "TheFirewall.exe");
            if (!File.Exists(app) || !EnsureTask(app, logger))
            {
                return;
            }

            StartInOpenSessions(logger);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "The tray icon could not be started");
        }
    }

    /// <summary>Creates or repairs the sign-in task. False when the user turned it off.</summary>
    private static bool EnsureTask(string app, ILogger logger)
    {
        var task = TrayStartupTask.Find();
        if (task is null && !StartupPreferences.TrayTaskWanted)
        {
            return false;
        }

        if (task is null || !string.Equals(task.Command, app, StringComparison.OrdinalIgnoreCase))
        {
            if (!TrayStartupTask.Register(app, out var output))
            {
                logger.LogWarning("The tray sign-in task could not be created: {Output}", output);
                return false;
            }

            logger.LogInformation("The tray sign-in task now starts {App}", app);
        }

        return task?.Enabled ?? true;
    }

    /// <summary>
    /// Runs the task in every session with a desktop and no TheFirewall icon yet. The task scheduler starts the app as the
    /// signed-in user, with administrator rights and without a prompt; it refuses for users who are not administrators.
    /// </summary>
    private static void StartInOpenSessions(ILogger logger)
    {
        var running = Sessions("TheFirewall");
        var waiting = Sessions("explorer").Except(running).ToList();
        if (waiting.Count == 0)
        {
            return;
        }

        var type = Type.GetTypeFromProgID("Schedule.Service", throwOnError: true)!;
        var scheduler = Activator.CreateInstance(type)!;
        Call(scheduler, "Connect");
        var separator = TrayStartupTask.TaskName.LastIndexOf('\\');
        var folder = Call(scheduler, "GetFolder", "\\" + TrayStartupTask.TaskName[..separator])!;
        var task = (IRegisteredTask)Call(folder, "GetTask", TrayStartupTask.TaskName[(separator + 1)..])!;
        foreach (var session in waiting)
        {
            try
            {
                task.RunEx(null, TaskRunUseSessionId, session, null);
                logger.LogInformation("Tray icon started in session {Session}", session);
            }
            catch (Exception ex) when (ex is COMException or UnauthorizedAccessException or FileNotFoundException)
            {
                logger.LogInformation("No tray icon in session {Session}: {Message}", session, ex.Message);
            }
        }
    }

    private static HashSet<int> Sessions(string processName)
    {
        var result = new HashSet<int>();
        foreach (var process in Process.GetProcessesByName(processName))
        {
            using (process)
            {
                try
                {
                    result.Add(process.SessionId);
                }
                catch (InvalidOperationException)
                {
                    // It has just exited.
                }
            }
        }

        return result;
    }

    private static object? Call(object target, string method, params object?[] arguments) =>
        target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, arguments, System.Globalization.CultureInfo.InvariantCulture);

    /// <summary>Task Scheduler 2.0's IRegisteredTask up to the one method used here.</summary>
    [ComImport]
    [Guid("9C86F320-DEE3-4DD1-B972-A303F26B061E")]
    [InterfaceType(ComInterfaceType.InterfaceIsDual)]
    private interface IRegisteredTask
    {
        string Name { [return: MarshalAs(UnmanagedType.BStr)] get; }

        string Path { [return: MarshalAs(UnmanagedType.BStr)] get; }

        int State { get; }

        bool Enabled { [return: MarshalAs(UnmanagedType.VariantBool)] get; [param: MarshalAs(UnmanagedType.VariantBool)] set; }

        [return: MarshalAs(UnmanagedType.IDispatch)]
        object Run([MarshalAs(UnmanagedType.Struct)] object? parameters);

        [return: MarshalAs(UnmanagedType.IDispatch)]
        object RunEx([MarshalAs(UnmanagedType.Struct)] object? parameters, int flags, int sessionId, [MarshalAs(UnmanagedType.BStr)] string? user);
    }
}
