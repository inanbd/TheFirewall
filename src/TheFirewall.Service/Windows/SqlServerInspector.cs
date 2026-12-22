using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.Versioning;
using System.ServiceProcess;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using TheFirewall.Core.Monitoring;

namespace TheFirewall.Service.Windows;

/// <summary>
/// Finds the SQL Server instances on this computer and their "Login auditing" setting (Server Properties > Security in
/// SQL Server Management Studio), which decides which logins SQL Server writes to the Windows log.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class SqlServerInspector(ILogger<SqlServerInspector> logger) : ISqlServerInspector
{
    private const string Root = @"SOFTWARE\Microsoft\Microsoft SQL Server";

    public IReadOnlyList<SqlServerInstance> GetInstances()
    {
        var result = new List<SqlServerInstance>();
        foreach (var (name, view, path) in Find())
        {
            if (result.Any(r => r.Name.Equals(name, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var key = hive.OpenSubKey(path);
            if (key is null)
            {
                continue; // left over from an uninstalled instance
            }

            result.Add(new SqlServerInstance
            {
                Name = name,
                AuditLevel = key.GetValue("AuditLevel") as int? ?? SqlServerInstance.DefaultAuditLevel,
                StartedUtc = StartTime(SqlServerInstance.ServiceNameOf(name)),
            });
        }

        return result;
    }

    public void SetAuditLevel(string instance, int level)
    {
        var (_, view, path) = Find().FirstOrDefault(i => i.Name.Equals(instance, StringComparison.OrdinalIgnoreCase));
        if (path is null)
        {
            throw new InvalidOperationException($"SQL Server instance {instance} was not found on this computer.");
        }

        using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
        using var key = hive.OpenSubKey(path, writable: true) ?? throw new InvalidOperationException($"The settings of SQL Server instance {instance} were not found.");
        key.SetValue("AuditLevel", level, RegistryValueKind.DWord);
        logger.LogInformation("SQL Server instance {Instance}: login auditing set to {Level}", instance, level);
    }

    public void Restart(string instance)
    {
        // Only names of installed instances get here, never arbitrary service names.
        var name = Find().Select(i => i.Name).FirstOrDefault(n => n.Equals(instance, StringComparison.OrdinalIgnoreCase)) ??
                   throw new InvalidOperationException($"SQL Server instance {instance} was not found on this computer.");
        var serviceName = SqlServerInstance.ServiceNameOf(name);
        using var service = new ServiceController(serviceName);
        var dependents = service.DependentServices.Where(d => d.Status != ServiceControllerStatus.Stopped).Select(d => d.ServiceName).ToList();
        logger.LogInformation("Restarting SQL Server instance {Instance}", name);
        if (service.Status != ServiceControllerStatus.Stopped)
        {
            service.Stop(stopDependentServices: true);
            try
            {
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
            }
            catch (System.ServiceProcess.TimeoutException)
            {
                // A busy server can take minutes to stop. It must never stay stopped because nobody waited for it.
                logger.LogWarning("SQL Server instance {Instance} is still stopping; it is started again as soon as it has stopped", name);
                _ = Task.Run(() => StartWhenStopped(serviceName, dependents));
                throw new InvalidOperationException("it is still stopping. TheFirewall starts it again as soon as it has stopped.");
            }
        }

        service.Start();
        StartDependents(dependents);
        service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(45));
    }

    private void StartWhenStopped(string serviceName, IReadOnlyList<string> dependents)
    {
        try
        {
            using var service = new ServiceController(serviceName);
            service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromMinutes(30));
            service.Start();
            StartDependents(dependents);
            logger.LogInformation("{Service} was started again", serviceName);
        }
        catch (Exception ex)
        {
            logger.LogError(ex, "{Service} could not be started again after stopping it", serviceName);
        }
    }

    private void StartDependents(IReadOnlyList<string> dependents)
    {
        foreach (var dependentName in dependents)
        {
            try
            {
                using var dependent = new ServiceController(dependentName);
                if (dependent.Status == ServiceControllerStatus.Stopped)
                {
                    dependent.Start(); // Windows waits for SQL Server first
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or Win32Exception)
            {
                logger.LogWarning(ex, "{Service} could not be started again after restarting SQL Server", dependentName);
            }
        }
    }

    /// <summary>Installed instances: name, registry view and the key that holds "AuditLevel".</summary>
    private static IEnumerable<(string Name, RegistryView View, string Path)> Find()
    {
        // 32-bit SQL Server (2014 and older) on 64-bit Windows registers in the 32-bit view.
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hive = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var names = hive.OpenSubKey(Root + @"\Instance Names\SQL");
            foreach (var name in names?.GetValueNames() ?? [])
            {
                if (name.Length > 0 && names!.GetValue(name) is string { Length: > 0 } id)
                {
                    yield return (name, view, $@"{Root}\{id}\MSSQLServer");
                }
            }
        }
    }

    private static DateTimeOffset? StartTime(string serviceName)
    {
        var pid = WindowsPortInspector.ProcessOfService(serviceName);
        if (pid == 0)
        {
            return null;
        }

        try
        {
            using var process = Process.GetProcessById(pid);
            return process.StartTime.ToUniversalTime();
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            return null;
        }
    }
}
