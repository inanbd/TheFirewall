using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;

namespace TheFirewall.Service.Windows;

/// <summary>
/// Which inbound rules Windows actually enforces right now (its "active store"). Some enabled rules are never put
/// in force, for example "WFD Driver-only" (only with a Wi-Fi Direct connection), so they must not make a port look open.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class RuleEnforcement(ILogger logger)
{
    private static readonly TimeSpan CacheTime = TimeSpan.FromMinutes(2);
    private readonly Lock sync = new();
    private Dictionary<string, bool>? enforced;
    private DateTime readAt = DateTime.MinValue;

    /// <summary>Display name → whether at least one enabled inbound rule with that name is enforced; null when unknown.</summary>
    public IReadOnlyDictionary<string, bool>? Get()
    {
        lock (sync)
        {
            if (DateTime.UtcNow - readAt < CacheTime)
            {
                return enforced;
            }

            readAt = DateTime.UtcNow;
            try
            {
                var output = PowerShell.Run(
                    "Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True | " +
                    "ForEach-Object { $_.DisplayName + [char]9 + ($_.EnforcementStatus -join ',') }",
                    TimeSpan.FromSeconds(90));
                var map = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
                foreach (var line in output.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    var tab = line.LastIndexOf('\t');
                    if (tab <= 0)
                    {
                        continue;
                    }

                    var name = line[..tab];
                    bool isEnforced = line[(tab + 1)..].Split(',').Any(s => s.Trim().Equals("Enforced", StringComparison.OrdinalIgnoreCase));
                    map[name] = map.GetValueOrDefault(name) || isEnforced;
                }

                enforced = map.Count > 0 ? map : null;
            }
            catch (InvalidOperationException ex)
            {
                logger.LogWarning("Could not read which firewall rules are enforced: {Error}", ex.Message);
                enforced = null;
            }

            return enforced;
        }
    }
}
