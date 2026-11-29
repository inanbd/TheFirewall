using System.Net;
using TheFirewall.Core.Networking;

namespace TheFirewall.Core.Configuration;

/// <summary>A named, reusable set of addresses, host names and countries (e.g. "Office" or "Admins at home").</summary>
public sealed class IpGroup
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];

    public string Name { get; set; } = string.Empty;

    public string Description { get; set; } = string.Empty;

    /// <summary>Named addresses: an IP address, CIDR block, range or host name each.</summary>
    public List<IpGroupEntry> Entries { get; set; } = [];

    /// <summary>Country codes whose addresses belong to the group.</summary>
    public List<string> Countries { get; set; } = [];

    public IpGroup Clone() => new()
    {
        Id = Id,
        Name = Name,
        Description = Description,
        Entries = [.. Entries.Select(e => new IpGroupEntry { Name = e.Name, Value = e.Value })],
        Countries = [.. Countries],
    };
}

public sealed class IpGroupEntry
{
    /// <summary>What the address is, e.g. "Main office" or "Kaizar's home".</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>An IP address, CIDR block (203.0.113.0/24), range, or host name (home.example.net).</summary>
    public string Value { get; set; } = string.Empty;
}

/// <summary>The addresses a set of groups stands for right now.</summary>
public sealed class IpGroupExpansion
{
    /// <summary>Addresses, blocks and ranges, including the current addresses of host names (merged).</summary>
    public List<IPAddressRange> Ranges { get; } = [];

    public HashSet<string> Countries { get; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Host names whose addresses are not known (never looked up successfully).</summary>
    public List<string> UnresolvedHosts { get; } = [];

    public bool IsEmpty => Ranges.Count == 0 && Countries.Count == 0;
}

public static class IpGroups
{
    /// <summary>True for an IP address, CIDR block or range (as opposed to a host name).</summary>
    public static bool IsAddress(string? value) => IPAddressRange.TryParse(value?.Trim(), out _);

    /// <summary>True for a DNS host name such as home.example.net.</summary>
    public static bool IsHostName(string? value)
    {
        var text = value?.Trim();
        return !string.IsNullOrEmpty(text) && !IsAddress(text) && text.Length <= 253 &&
               Uri.CheckHostName(text) == UriHostNameType.Dns && (text.Contains('.', StringComparison.Ordinal) ||
                                                                   text.Equals("localhost", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>The groups with the given ids, in the settings' order (unknown ids are ignored).</summary>
    public static IEnumerable<IpGroup> Find(FirewallSettings settings, IEnumerable<string>? ids)
    {
        if (ids is null)
        {
            return [];
        }

        var wanted = new HashSet<string>(ids, StringComparer.Ordinal);
        return settings.IpGroups.Where(g => wanted.Contains(g.Id));
    }

    /// <summary>Every host name used by any group (to look them up in the background).</summary>
    public static IEnumerable<string> HostNames(FirewallSettings settings) =>
        settings.IpGroups.SelectMany(g => g.Entries).Select(e => e.Value.Trim()).Where(IsHostName)
            .Distinct(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// The addresses the groups stand for. Host names use <paramref name="hostLookup"/> (their last known addresses);
    /// countries are returned as codes for the caller to turn into ranges.
    /// </summary>
    public static IpGroupExpansion Expand(IEnumerable<IpGroup> groups, Func<string, IReadOnlyList<IPAddress>?>? hostLookup)
    {
        var expansion = new IpGroupExpansion();
        var ranges = new List<IPAddressRange>();
        foreach (var group in groups)
        {
            foreach (var entry in group.Entries)
            {
                var value = entry.Value.Trim();
                if (IPAddressRange.TryParse(value, out var range))
                {
                    ranges.Add(range);
                }
                else if (IsHostName(value))
                {
                    var addresses = hostLookup?.Invoke(value);
                    if (addresses is null || addresses.Count == 0)
                    {
                        expansion.UnresolvedHosts.Add(value);
                        continue;
                    }

                    ranges.AddRange(addresses.Select(IPAddressRange.Single));
                }
            }

            foreach (var code in group.Countries)
            {
                expansion.Countries.Add(code.ToUpperInvariant());
            }
        }

        expansion.Ranges.AddRange(IPAddressRange.Merge(ranges));
        return expansion;
    }

    /// <summary>Where a group is used, in words (for the IP groups page and delete confirmations).</summary>
    public static List<string> Usage(FirewallSettings settings, string groupId)
    {
        var usage = new List<string>();
        if (settings.WhitelistGroups.Contains(groupId))
        {
            usage.Add("the whitelist");
        }

        usage.AddRange(settings.Ports.Where(p => p.AllowedGroups.Contains(groupId)).Select(p => $"port \"{p.Name}\""));
        usage.AddRange(settings.CustomRules.Where(r => r.RemoteGroups.Contains(groupId)).Select(r => $"firewall rule \"{r.Name}\""));
        return usage;
    }
}
