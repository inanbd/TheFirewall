using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using TheFirewall.App.Services;
using WinForms = System.Windows.Forms;

namespace TheFirewall.App.Tray;

/// <summary>
/// Windows drops or hides notification icons in a few situations; this keeps TheFirewall's icon visible:
/// the taskbar may start after the app (or restart), adding an icon can time out while Windows is busy signing in, and
/// Windows 11 and Server 2025 put every new icon behind the ^ arrow.
/// </summary>
internal static class TrayVisibility
{
    private const string NotifyIconSettings = @"Control Panel\NotifyIconSettings";

    /// <summary>
    /// Lets the taskbar tell this app that it (re)started, so the icon is added again. Without this Windows holds the
    /// message back, because the app runs as administrator and the taskbar doesn't.
    /// </summary>
    public static void AllowTaskbarMessages()
    {
        const uint add = 1;
        ChangeWindowMessageFilter(RegisterWindowMessage("TaskbarCreated"), add);
    }

    /// <summary>Whether the taskbar has the icon (also behind the ^ arrow); null when that can't be told.</summary>
    public static bool? IsShown(WinForms.NotifyIcon icon)
    {
        try
        {
            const BindingFlags fields = BindingFlags.Instance | BindingFlags.NonPublic;
            if (typeof(WinForms.NotifyIcon).GetField("_window", fields)?.GetValue(icon) is not WinForms.NativeWindow { Handle: var handle } ||
                handle == IntPtr.Zero || typeof(WinForms.NotifyIcon).GetField("_id", fields)?.GetValue(icon) is not { } id)
            {
                return null;
            }

            var identifier = new NotifyIconIdentifier
            {
                Size = (uint)Marshal.SizeOf<NotifyIconIdentifier>(),
                Window = handle,
                Id = Convert.ToUInt32(id, System.Globalization.CultureInfo.InvariantCulture),
            };
            return Shell_NotifyIconGetRect(ref identifier, out _) == 0;
        }
        catch (Exception ex) when (ex is TargetException or OverflowException or InvalidCastException or EntryPointNotFoundException)
        {
            return null;
        }
    }

    /// <summary>
    /// Moves the icon next to the clock, like "Other system tray icons" in the taskbar settings does. Done once per copy of
    /// the app: someone who hides the icon again keeps it hidden. Returns false while Windows hasn't listed the icon yet.
    /// Windows 10 and Server 2022 and older have no such list; there the user drags the icon out of the ^ menu.
    /// </summary>
    public static bool TryPin(AppPreferences preferences)
    {
        var exe = Environment.ProcessPath;
        if (exe is null || string.Equals(preferences.PinnedTrayApp, exe, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        try
        {
            using var root = Registry.CurrentUser.OpenSubKey(NotifyIconSettings);
            if (root is null)
            {
                return true;
            }

            foreach (var name in root.GetSubKeyNames())
            {
                using var entry = Registry.CurrentUser.OpenSubKey($@"{NotifyIconSettings}\{name}", writable: true);
                if (entry?.GetValue("ExecutablePath") is not string path || !string.Equals(Expand(path), exe, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // A value means that the user already decided in the taskbar settings.
                if (entry.GetValue("IsPromoted") is null)
                {
                    entry.SetValue("IsPromoted", 1, RegistryValueKind.DWord);
                    AppLog.Write("The tray icon was placed next to the clock.");
                }

                preferences.PinnedTrayApp = exe;
                preferences.Save();
                return true;
            }

            return false;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            return true;
        }
    }

    /// <summary>Windows writes known folders as ids: "{6D809377-…}\TheFirewall\TheFirewall.exe".</summary>
    private static string Expand(string path)
    {
        var end = path.IndexOf('}', StringComparison.Ordinal);
        if (!path.StartsWith('{') || end < 0 || !Guid.TryParse(path[..(end + 1)], out var folder))
        {
            return path;
        }

        if (SHGetKnownFolderPath(folder, 0, IntPtr.Zero, out var pointer) != 0)
        {
            return path;
        }

        try
        {
            return Marshal.PtrToStringUni(pointer) + path[(end + 1)..];
        }
        finally
        {
            Marshal.FreeCoTaskMem(pointer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NotifyIconIdentifier
    {
        public uint Size;
        public IntPtr Window;
        public uint Id;
        public Guid Item;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct NativeRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint RegisterWindowMessage(string message);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeWindowMessageFilter(uint message, uint action);

    [DllImport("shell32.dll")]
    private static extern int Shell_NotifyIconGetRect(ref NotifyIconIdentifier identifier, out NativeRect location);

    [DllImport("shell32.dll")]
    private static extern int SHGetKnownFolderPath([MarshalAs(UnmanagedType.LPStruct)] Guid id, uint flags, IntPtr token, out IntPtr path);
}
