using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;
using Microsoft.Win32;
using TheFirewall.Core.Updates;

namespace TheFirewall.App.Services;

/// <summary>Checks for, downloads and installs new versions of TheFirewall (only when the user asks).</summary>
public static class AppUpdater
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromMinutes(15) };

    /// <summary>This app's version, e.g. 1.0.7.</summary>
    public static Version CurrentVersion { get; } =
        UpdateChecker.ParseVersion(typeof(AppUpdater).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion)
        ?? new Version(1, 0, 0);

    public static string AppDirectory => Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);

    /// <summary>Downloads and the update log; only administrators and the system can change files here.</summary>
    public static string UpdatesDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "TheFirewall", "updates");

    public static string ResultFile => Path.Combine(UpdatesDirectory, UpdateScript.ResultFileName);

    public static string LogFile => Path.Combine(UpdatesDirectory, "update.log");

    public static Task<UpdateCheckResult> CheckAsync(CancellationToken cancellationToken) =>
        UpdateChecker.CheckAsync(Http, CurrentVersion, cancellationToken);

    /// <summary>Installed with the MSI (into the folder the installer recorded), or a portable copy.</summary>
    public static InstallKind DetectInstallKind()
    {
        try
        {
            using var uninstall = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
            foreach (var name in uninstall?.GetSubKeyNames() ?? [])
            {
                using var product = uninstall!.OpenSubKey(name);
                if (product?.GetValue("DisplayName") as string != "TheFirewall" || product.GetValue("WindowsInstaller") is not 1)
                {
                    continue;
                }

                // 1.0.8 and later record the install folder; earlier installers always used Program Files\TheFirewall.
                var location = product.GetValue("InstallLocation") as string;
                if (string.IsNullOrWhiteSpace(location))
                {
                    location = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "TheFirewall");
                }

                if (string.Equals(Path.TrimEndingDirectorySeparator(Path.GetFullPath(location)), AppDirectory, StringComparison.OrdinalIgnoreCase))
                {
                    return InstallKind.Installer;
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
        }

        return InstallKind.Portable;
    }

    /// <summary>Downloads the release into a new folder only administrators can change, and verifies its checksum.</summary>
    public static async Task<string> DownloadAsync(ReleaseInfo release, InstallKind kind, IProgress<double>? progress, CancellationToken cancellationToken)
    {
        var folder = NewSecureFolder(release.Version.ToString(3));
        return await UpdateChecker.DownloadAsync(Http, release, kind, folder, CurrentVersion, progress, cancellationToken);
    }

    /// <summary>Copies a package that is already on disk (used by "--apply-update" for testing) into a secure folder.</summary>
    public static string StagePackage(string path, string version)
    {
        var folder = NewSecureFolder(version);
        var target = Path.Combine(folder, Path.GetFileName(path));
        File.Copy(path, target);
        return target;
    }

    /// <summary>
    /// Starts the update in the background. The caller must close the app right after, so the files can be replaced;
    /// TheFirewall opens again when the update is done.
    /// </summary>
    public static void StartInstall(string package, InstallKind kind, string version, bool relaunch = true)
    {
        Directory.CreateDirectory(UpdatesDirectory);
        File.Delete(ResultFile);
        var plan = new UpdatePlan
        {
            Kind = kind,
            PackagePath = package,
            InstallDirectory = AppDirectory,
            Version = version,
            WaitForProcessIds = [Environment.ProcessId],
            ResultFile = ResultFile,
            LogFile = LogFile,
            Relaunch = relaunch,
        };
        var script = UpdateScript.Build(plan);

        // Kept next to the download so it can be read later; it runs from the command line, not from this file.
        File.WriteAllText(Path.Combine(Path.GetDirectoryName(package)!, "apply-update.ps1"), script);
        var powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        using var process = Process.Start(new ProcessStartInfo(powershell, UpdateScript.PowerShellArguments(script))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            WorkingDirectory = Path.GetDirectoryName(package)!,
        }) ?? throw new InvalidOperationException("Windows PowerShell could not be started to install the update.");
    }

    /// <summary>What the last update did, once: the file is removed after reading.</summary>
    public static UpdateResult? TakeResult()
    {
        try
        {
            if (!File.Exists(ResultFile))
            {
                return null;
            }

            var result = JsonSerializer.Deserialize<UpdateResult>(File.ReadAllText(ResultFile), new JsonSerializerOptions(JsonSerializerDefaults.Web));
            File.Delete(ResultFile);
            return result;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// A new, empty folder for one update whose permissions allow only SYSTEM and Administrators, so no other program
    /// can swap the verified file before it is installed.
    /// </summary>
    private static string NewSecureFolder(string version)
    {
        var root = UpdatesDirectory;
        if (Directory.Exists(root))
        {
            var owner = new DirectoryInfo(root).GetAccessControl().GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (owner is null || !(owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) ||
                                   owner == WindowsIdentity.GetCurrent().User))
            {
                throw new InvalidOperationException($"The folder {root} belongs to another account, so updates can't be stored there safely. Delete it and try again.");
            }
        }
        else
        {
            Directory.CreateDirectory(root);
        }

        Restrict(root);
        foreach (var old in Directory.EnumerateDirectories(root))
        {
            try
            {
                Directory.Delete(old, recursive: true);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        var folder = Path.Combine(root, $"{version}-{Guid.NewGuid():N}"[..20]);
        Directory.CreateDirectory(folder);
        Restrict(folder);
        return folder;
    }

    private static void Restrict(string directory)
    {
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { WellKnownSidType.LocalSystemSid, WellKnownSidType.BuiltinAdministratorsSid })
        {
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(sid, null), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        new DirectoryInfo(directory).SetAccessControl(security);
    }
}
