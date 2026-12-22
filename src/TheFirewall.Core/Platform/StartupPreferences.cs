using System.Runtime.Versioning;
using Microsoft.Win32;

namespace TheFirewall.Core.Platform;

/// <summary>
/// What should start with Windows. The choices are kept in the registry, apart from the service's own settings, so
/// that updates and repairs (which set the service up again) respect them.
/// </summary>
[SupportedOSPlatform("windows")]
public static class StartupPreferences
{
    private const string PreferencesKey = @"SOFTWARE\TheFirewall";
    private const string ServiceValue = "StartWithWindows";
    private const string TrayValue = "ShowTrayIcon";

    /// <summary>Whether the protection service should start when Windows starts (the default).</summary>
    public static bool ServiceStartsWithWindows => Read(ServiceValue);

    /// <summary>False when the tray sign-in task was removed on purpose; the service then leaves it alone.</summary>
    public static bool TrayTaskWanted => Read(TrayValue);

    public static void SetServiceStartsWithWindows(bool value) => Write(ServiceValue, value);

    public static void SetTrayTaskWanted(bool value) => Write(TrayValue, value);

    /// <summary>Forgets every choice (used when TheFirewall is removed).</summary>
    public static void Clear() => Registry.LocalMachine.DeleteSubKeyTree(PreferencesKey, throwOnMissingSubKey: false);

    /// <summary>
    /// Whether Windows starts the installed service by itself right now, whoever set it up that way; null when the
    /// service is not installed.
    /// </summary>
    public static bool? GetServiceStartsAutomatically(string serviceName)
    {
        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{serviceName}");
        return key?.GetValue("Start") is int start ? start <= 2 : null; // 2 automatic, 3 by hand, 4 disabled
    }

    private static bool Read(string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(PreferencesKey);
        return key?.GetValue(name) is not 0;
    }

    private static void Write(string name, bool value)
    {
        using var key = Registry.LocalMachine.CreateSubKey(PreferencesKey);
        key.SetValue(name, value ? 1 : 0, RegistryValueKind.DWord);
    }
}
