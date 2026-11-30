using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TheFirewall.Service.Windows;

/// <summary>Files with secrets: readable by SYSTEM and administrators only.</summary>
[SupportedOSPlatform("windows")]
internal static class SecureFiles
{
    private static readonly SecurityIdentifier System = new(WellKnownSidType.LocalSystemSid, null);
    private static readonly SecurityIdentifier Administrators = new(WellKnownSidType.BuiltinAdministratorsSid, null);

    public static void Restrict(string path)
    {
        var directory = new DirectoryInfo(Path.GetDirectoryName(path)!);
        var folder = new DirectorySecurity();
        folder.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { System, Administrators })
        {
            folder.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }

        directory.SetAccessControl(folder);

        var file = new FileSecurity();
        file.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { System, Administrators })
        {
            file.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl, AccessControlType.Allow));
        }

        new FileInfo(path).SetAccessControl(file);
    }
}
