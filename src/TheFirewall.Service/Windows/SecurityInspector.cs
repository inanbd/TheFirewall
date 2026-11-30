using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.ServiceProcess;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using TheFirewall.Core.Security;

namespace TheFirewall.Service.Windows;

/// <summary>Reads and changes the Windows settings the security checklist looks at.</summary>
[SupportedOSPlatform("windows")]
internal sealed class SecurityInspector(ILogger logger) : ISecurityInspector
{
    private const string TerminalServer = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    private const string RdpTcp = @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp";
    private const string RdpPolicy = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    private const uint AdministratorRid = 500;
    private const uint GuestRid = 501;

    public OsSecurityFacts Gather()
    {
        var facts = new OsSecurityFacts();
        Try(facts, "Windows edition", () => facts.IsDomainController = string.Equals(
            Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions")?.GetValue("ProductType") as string, "LanmanNT",
            StringComparison.OrdinalIgnoreCase));
        Try(facts, "Remote Desktop settings", () =>
        {
            using var server = Registry.LocalMachine.OpenSubKey(TerminalServer);
            using var tcp = Registry.LocalMachine.OpenSubKey(RdpTcp);
            using var policy = Registry.LocalMachine.OpenSubKey(RdpPolicy);
            var deny = policy?.GetValue("fDenyTSConnections") as int? ?? server?.GetValue("fDenyTSConnections") as int? ?? 1;
            facts.RdpEnabled = deny == 0;
            facts.RdpPort = tcp?.GetValue("PortNumber") as int? ?? SecurityChecklist.DefaultRdpPort;
            facts.RdpNlaRequired = (policy?.GetValue("UserAuthentication") as int? ?? tcp?.GetValue("UserAuthentication") as int? ?? 0) == 1;
        });
        Try(facts, "password and lockout policy", () =>
        {
            var modals0 = UserModals<USER_MODALS_INFO_0>(0);
            facts.MinPasswordLength = (int)modals0.usrmod0_min_passwd_len;
            var modals3 = UserModals<USER_MODALS_INFO_3>(3);
            facts.LockoutThreshold = (int)modals3.usrmod3_lockout_threshold;
            facts.LockoutDurationMinutes = (int)(modals3.usrmod3_lockout_duration / 60);
        });
        Try(facts, "local accounts", () =>
        {
            foreach (var (name, rid, flags) in LocalAccounts())
            {
                bool enabled = (flags & UF_ACCOUNTDISABLE) == 0;
                if (rid == AdministratorRid)
                {
                    facts.AdminName = name;
                    facts.AdminEnabled = enabled;
                }
                else if (rid == GuestRid)
                {
                    facts.GuestEnabled = enabled;
                }
            }
        });
        Try(facts, "SMB settings", () => facts.Smb1Enabled = ReadSmb1());
        Try(facts, "audit policy", () => facts.LogonFailureAudited = LogonFailureAudited());
        return facts;
    }

    public string Fix(string checkId, string? value)
    {
        try
        {
            return checkId switch
            {
                "rdp-nla" => RequireNla(),
                "rdp-port" => SetRdpPort(int.Parse(value ?? string.Empty, NumberStyles.None, CultureInfo.InvariantCulture)),
                "lockout" => SetLockout(),
                "password-length" => SetPasswordLength(),
                "admin-name" => RenameAdministrator(value),
                "guest" => DisableGuest(),
                "smb1" => DisableSmb1(),
                "audit-logon" => AuditPolicy.EnsureLogonFailureAuditing(logger) is { } problem
                    ? throw new InvalidOperationException(problem)
                    : "Failed logons are now written to the Security log.",
                _ => throw new InvalidOperationException("There is nothing to fix for this check."),
            };
        }
        catch (Exception ex) when (ex is Win32Exception or UnauthorizedAccessException or System.Security.SecurityException or IOException or FormatException)
        {
            logger.LogWarning(ex, "Security fix {Check} failed", checkId);
            throw new InvalidOperationException("It could not be changed: " + ex.Message, ex);
        }
    }

    private void Try(OsSecurityFacts facts, string what, Action read)
    {
        try
        {
            read();
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Could not read {What} for the security checklist", what);
            facts.Problems.Add($"The {what} could not be read: {ex.Message}");
        }
    }

    // ------------------------------------------------------------------ Remote Desktop

    private static string RequireNla()
    {
        using (var policy = Registry.LocalMachine.OpenSubKey(RdpPolicy))
        {
            if (policy?.GetValue("UserAuthentication") is int)
            {
                throw new InvalidOperationException("Group Policy decides this on this computer (\"Require user authentication for remote connections by using " +
                                                    "Network Level Authentication\"). Change it in the policy instead.");
            }
        }

        using var tcp = Registry.LocalMachine.OpenSubKey(RdpTcp, writable: true) ?? throw new InvalidOperationException("Remote Desktop is not installed.");
        tcp.SetValue("UserAuthentication", 1, RegistryValueKind.DWord);
        return "Remote Desktop now requires Network Level Authentication.";
    }

    private string SetRdpPort(int port)
    {
        using (var tcp = Registry.LocalMachine.OpenSubKey(RdpTcp, writable: true) ?? throw new InvalidOperationException("Remote Desktop is not installed."))
        {
            tcp.SetValue("PortNumber", port, RegistryValueKind.DWord);
        }

        // Restart Remote Desktop a moment later, so the answer reaches the app before sessions are disconnected.
        _ = Task.Run(async () =>
        {
            await Task.Delay(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            try
            {
                using var service = new ServiceController("TermService");
                if (service.Status == ServiceControllerStatus.Stopped)
                {
                    return;
                }

                var dependents = service.DependentServices.Where(d => d.Status != ServiceControllerStatus.Stopped).Select(d => d.ServiceName).ToList();
                service.Stop(stopDependentServices: true);
                service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
                service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
                foreach (var name in dependents)
                {
                    using var dependent = new ServiceController(name);
                    if (dependent.Status == ServiceControllerStatus.Stopped)
                    {
                        dependent.Start();
                    }
                }

                logger.LogInformation("Remote Desktop restarted on port {Port}", port);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Remote Desktop could not be restarted after changing its port");
            }
        });
        return $"Remote Desktop moved to port {port}; it restarts in a few seconds (connect with {Environment.MachineName}:{port}).";
    }

    // ------------------------------------------------------------------ Accounts and policies

    private static string SetLockout()
    {
        var info = new USER_MODALS_INFO_3
        {
            usrmod3_lockout_duration = SecurityChecklist.RecommendedLockoutMinutes * 60,
            usrmod3_lockout_observation_window = SecurityChecklist.RecommendedLockoutMinutes * 60,
            usrmod3_lockout_threshold = SecurityChecklist.RecommendedLockoutThreshold,
        };
        Check(NetUserModalsSet(null, 3, ref info, out _));
        return $"Accounts are now locked for {SecurityChecklist.RecommendedLockoutMinutes} minutes after {SecurityChecklist.RecommendedLockoutThreshold} wrong passwords.";
    }

    private static string SetPasswordLength()
    {
        var info = new USER_MODALS_INFO_1001 { usrmod1001_min_passwd_len = SecurityChecklist.RecommendedPasswordLength };
        Check(NetUserModalsSet(null, 1001, ref info, out _));
        return $"New passwords now need at least {SecurityChecklist.RecommendedPasswordLength} characters.";
    }

    private static string RenameAdministrator(string? value)
    {
        if (SecurityChecklist.CheckAccountName(value) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }

        var newName = value!.Trim();
        var admin = LocalAccounts().FirstOrDefault(a => a.Rid == AdministratorRid);
        if (admin.Name is null)
        {
            throw new InvalidOperationException("The built-in Administrator account was not found.");
        }

        if (LocalAccounts().Any(a => a.Name.Equals(newName, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException($"An account called \"{newName}\" already exists.");
        }

        var info = new USER_INFO_0 { usri0_name = newName };
        Check(NetUserSetInfo(null, admin.Name, 0, ref info, out _));
        return $"The built-in Administrator account \"{admin.Name}\" is now called \"{newName}\".";
    }

    private static string DisableGuest()
    {
        var guest = LocalAccounts().FirstOrDefault(a => a.Rid == GuestRid);
        if (guest.Name is null)
        {
            return "There is no Guest account.";
        }

        var info = new USER_INFO_1008 { usri1008_flags = guest.Flags | UF_ACCOUNTDISABLE };
        Check(NetUserSetInfo(null, guest.Name, 1008, ref info, out _));
        return $"The Guest account \"{guest.Name}\" is turned off.";
    }

    private static T UserModals<T>(int level) where T : struct
    {
        Check(NetUserModalsGet(null, level, out var buffer));
        try
        {
            return Marshal.PtrToStructure<T>(buffer);
        }
        finally
        {
            NetApiBufferFree(buffer);
        }
    }

    /// <summary>Local accounts with their relative id (500 = Administrator, 501 = Guest) and flags.</summary>
    private static List<(string Name, uint Rid, uint Flags)> LocalAccounts()
    {
        var accounts = new List<(string, uint, uint)>();
        uint resume = 0;
        int status;
        do
        {
            status = NetUserEnum(null, 20, FILTER_NORMAL_ACCOUNT, out var buffer, MAX_PREFERRED_LENGTH, out uint read, out _, ref resume);
            if (status != NERR_Success && status != ERROR_MORE_DATA)
            {
                throw new Win32Exception(status);
            }

            try
            {
                int size = Marshal.SizeOf<USER_INFO_20>();
                for (int i = 0; i < read; i++)
                {
                    var user = Marshal.PtrToStructure<USER_INFO_20>(buffer + (i * size));
                    accounts.Add((user.usri20_name ?? string.Empty, user.usri20_user_id, user.usri20_flags));
                }
            }
            finally
            {
                if (buffer != IntPtr.Zero)
                {
                    NetApiBufferFree(buffer);
                }
            }
        }
        while (status == ERROR_MORE_DATA);

        return accounts;
    }

    private static void Check(int status)
    {
        if (status != NERR_Success)
        {
            throw new Win32Exception(status);
        }
    }

    // ------------------------------------------------------------------ SMB1

    private bool? ReadSmb1()
    {
        var output = RunPowerShell("(Get-SmbServerConfiguration).EnableSMB1Protocol");
        if (bool.TryParse(output.Trim(), out var enabled))
        {
            return enabled;
        }

        // Without the SMB cmdlets: SMB1=0 under the server's parameters turns it off.
        using var parameters = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters");
        return parameters?.GetValue("SMB1") is int value ? value != 0 : null;
    }

    private string DisableSmb1()
    {
        RunPowerShell("Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false");
        if (ReadSmb1() == true)
        {
            throw new InvalidOperationException("Windows did not turn SMB1 off. Group Policy may control it.");
        }

        return "SMB1 is turned off for file sharing.";
    }

    private string RunPowerShell(string command)
    {
        var powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        using var process = Process.Start(new ProcessStartInfo(powershell, Core.Updates.UpdateScript.PowerShellArguments(command))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        }) ?? throw new InvalidOperationException("Windows PowerShell could not be started.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(TimeSpan.FromSeconds(60)))
        {
            process.Kill();
            throw new InvalidOperationException("Windows PowerShell did not finish in time.");
        }

        if (process.ExitCode != 0)
        {
            var message = error.Result.Trim();
            logger.LogWarning("PowerShell \"{Command}\" failed: {Error}", command, message);
            throw new InvalidOperationException(message.Length > 0 ? message.Split('\n')[0].Trim() : $"Windows PowerShell ended with code {process.ExitCode}.");
        }

        return output.Result;
    }

    // ------------------------------------------------------------------ Audit policy

    private static readonly Guid LogonSubcategory = new("0CCE9215-69AE-11D9-BED3-505054503030");
    private const uint PolicyAuditEventFailure = 0x2;

    private static bool? LogonFailureAudited()
    {
        using var privilege = Privilege.Enable("SeSecurityPrivilege");
        var guid = LogonSubcategory;
        if (!AuditQuerySystemPolicy(ref guid, 1, out var buffer))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error());
        }

        try
        {
            var info = Marshal.PtrToStructure<AUDIT_POLICY_INFORMATION>(buffer);
            return (info.AuditingInformation & PolicyAuditEventFailure) != 0;
        }
        finally
        {
            AuditFree(buffer);
        }
    }

    /// <summary>Turns a privilege the service's account holds on for this thread's work, and off again.</summary>
    private sealed class Privilege : IDisposable
    {
        private readonly IntPtr token;
        private readonly TOKEN_PRIVILEGES previous;
        private readonly bool changed;

        private Privilege(IntPtr token, TOKEN_PRIVILEGES previous, bool changed)
        {
            this.token = token;
            this.previous = previous;
            this.changed = changed;
        }

        public static Privilege Enable(string name)
        {
            if (!OpenProcessToken(Process.GetCurrentProcess().Handle, TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out var token))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            if (!LookupPrivilegeValue(null, name, out var luid))
            {
                CloseHandle(token);
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            var wanted = new TOKEN_PRIVILEGES { PrivilegeCount = 1, Luid = luid, Attributes = SE_PRIVILEGE_ENABLED };
            bool ok = AdjustTokenPrivileges(token, false, ref wanted, Marshal.SizeOf<TOKEN_PRIVILEGES>(), out var previous, out _);
            int error = Marshal.GetLastWin32Error();
            return new Privilege(token, previous, ok && error == 0);
        }

        public void Dispose()
        {
            if (changed)
            {
                var restore = previous;
                AdjustTokenPrivileges(token, false, ref restore, Marshal.SizeOf<TOKEN_PRIVILEGES>(), out _, out _);
            }

            CloseHandle(token);
        }
    }

    // ------------------------------------------------------------------ Native

    private const int NERR_Success = 0;
    private const int ERROR_MORE_DATA = 234;
    private const int MAX_PREFERRED_LENGTH = -1;
    private const uint FILTER_NORMAL_ACCOUNT = 2;
    private const uint UF_ACCOUNTDISABLE = 0x2;
    private const uint TOKEN_ADJUST_PRIVILEGES = 0x20;
    private const uint TOKEN_QUERY = 0x8;
    private const uint SE_PRIVILEGE_ENABLED = 0x2;

    [StructLayout(LayoutKind.Sequential)]
    private struct USER_MODALS_INFO_0
    {
        public uint usrmod0_min_passwd_len;
        public uint usrmod0_max_passwd_age;
        public uint usrmod0_min_passwd_age;
        public uint usrmod0_force_logoff;
        public uint usrmod0_password_hist_len;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct USER_MODALS_INFO_3
    {
        public uint usrmod3_lockout_duration;
        public uint usrmod3_lockout_observation_window;
        public uint usrmod3_lockout_threshold;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct USER_MODALS_INFO_1001
    {
        public uint usrmod1001_min_passwd_len;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_0
    {
        public string usri0_name;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct USER_INFO_1008
    {
        public uint usri1008_flags;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct USER_INFO_20
    {
        public string? usri20_name;
        public string? usri20_full_name;
        public string? usri20_comment;
        public uint usri20_flags;
        public uint usri20_user_id;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AUDIT_POLICY_INFORMATION
    {
        public Guid AuditSubCategoryGuid;
        public uint AuditingInformation;
        public Guid AuditCategoryGuid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LUID
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TOKEN_PRIVILEGES
    {
        public uint PrivilegeCount;
        public LUID Luid;
        public uint Attributes;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserModalsGet(string? server, int level, out IntPtr buffer);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserModalsSet(string? server, int level, ref USER_MODALS_INFO_3 buffer, out uint parameterError);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserModalsSet(string? server, int level, ref USER_MODALS_INFO_1001 buffer, out uint parameterError);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserEnum(string? server, int level, uint filter, out IntPtr buffer, int maxLength, out uint entriesRead,
        out uint totalEntries, ref uint resumeHandle);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserSetInfo(string? server, string userName, int level, ref USER_INFO_0 buffer, out uint parameterError);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetUserSetInfo(string? server, string userName, int level, ref USER_INFO_1008 buffer, out uint parameterError);

    [DllImport("netapi32.dll")]
    private static extern int NetApiBufferFree(IntPtr buffer);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AuditQuerySystemPolicy(ref Guid subCategoryGuids, uint count, out IntPtr policy);

    [DllImport("advapi32.dll")]
    private static extern void AuditFree(IntPtr buffer);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool LookupPrivilegeValue(string? system, string name, out LUID luid);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool AdjustTokenPrivileges(IntPtr token, bool disableAll, ref TOKEN_PRIVILEGES newState, int length,
        out TOKEN_PRIVILEGES previousState, out int returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
