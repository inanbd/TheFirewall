using System.Net;
using System.Net.Sockets;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Data;
using TheFirewall.Core.Engine;
using TheFirewall.Core.Firewall;
using TheFirewall.Core.Networking;

namespace TheFirewall.Core.Tests;

public sealed class IpGroupTests : IDisposable
{
    private readonly TempDirectory dir = new();

    public void Dispose() => dir.Dispose();

    private static IpGroup Office() => new()
    {
        Id = "office",
        Name = "Office",
        Entries =
        [
            new IpGroupEntry { Name = "Main office", Value = "203.0.113.0/24" },
            new IpGroupEntry { Name = "VPN", Value = "198.51.100.7" },
        ],
    };

    private static IpGroup Home() => new()
    {
        Id = "home",
        Name = "Admins at home",
        Entries = [new IpGroupEntry { Name = "Kaizar", Value = "home.example.net" }],
    };

    private static IReadOnlyList<IPAddress>? Hosts(string host) =>
        host == "home.example.net" ? [IPAddress.Parse("192.0.2.44")] : null;

    private static bool Covers(IEnumerable<FirewallRuleSpec> rules, string address) =>
        rules.Any(r => r.RemoteAddresses.Split(',').Select(IPAddressRange.Parse).Any(range => range.Contains(IPAddress.Parse(address))));

    [Theory]
    [InlineData("203.0.113.7", true, false)]
    [InlineData("203.0.113.0/24", true, false)]
    [InlineData("10.0.0.1-10.0.0.9", true, false)]
    [InlineData("home.example.net", false, true)]
    [InlineData("localhost", false, true)]
    [InlineData("not a host", false, false)]
    [InlineData("intranet", false, false)]
    public void Entry_kinds(string value, bool address, bool host)
    {
        Assert.Equal(address, IpGroups.IsAddress(value));
        Assert.Equal(host, IpGroups.IsHostName(value));
    }

    [Fact]
    public void Expands_addresses_host_names_and_countries()
    {
        var home = Home();
        home.Entries.Add(new IpGroupEntry { Name = "Unknown", Value = "gone.example.org" });
        home.Countries = ["de"];

        var expansion = IpGroups.Expand([Office(), home], Hosts);
        Assert.Equal(["192.0.2.44", "198.51.100.7", "203.0.113.0/24"], expansion.Ranges.Select(r => r.ToFirewallString()).Order(StringComparer.Ordinal));
        Assert.Equal(["DE"], expansion.Countries);
        Assert.Equal(["gone.example.org"], expansion.UnresolvedHosts);
    }

    [Fact]
    public void Validation_and_dangling_references()
    {
        var settings = new FirewallSettings { ThreatFeeds = [] };
        settings.IpGroups.Add(Office());
        settings.IpGroups.Add(new IpGroup { Id = "bad", Name = "office", Entries = [new IpGroupEntry { Value = "not valid!" }], Countries = ["XX"] });
        settings.IpGroups.Add(new IpGroup { Id = "empty", Name = "Empty" });
        settings.WhitelistGroups = ["office", "deleted"];
        settings.Ports.Add(new PortRule { Name = "RDP", Ports = "3389", Access = PortAccess.Restricted, AllowedGroups = ["deleted"] });
        SettingsStore.Normalize(settings);

        Assert.Equal(["office"], settings.WhitelistGroups);
        Assert.Empty(settings.Ports[0].AllowedGroups);
        var errors = SettingsStore.Validate(settings);
        Assert.Contains(errors, e => e.Contains("same name", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("'not valid!' is not an IP address", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("'XX' is not a known country", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("'Empty': add at least one", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("Port 'RDP': add at least one address, country or IP group", StringComparison.Ordinal));
    }

    [Fact]
    public void Port_restricted_to_groups_allows_their_addresses()
    {
        var settings = new FirewallSettings();
        settings.IpGroups.AddRange([Office(), Home()]);
        settings.Ports.Add(new PortRule { Id = "rdp", Name = "RDP", Ports = "3389", Access = PortAccess.Restricted, AllowedGroups = ["office", "home"] });

        var plan = FirewallPlanner.Build(new FirewallPlanInput { Settings = settings, HostLookup = Hosts });
        var allow = plan.Rules.Where(r => r.Name.StartsWith("TheFirewall_Port_rdp", StringComparison.Ordinal) && r.Action == RuleAction.Allow).ToList();
        var block = plan.Rules.Where(r => r.Name.StartsWith("TheFirewall_Port_rdp", StringComparison.Ordinal) && r.Action == RuleAction.Block).ToList();
        Assert.True(Covers(allow, "203.0.113.50"));
        Assert.True(Covers(allow, "192.0.2.44"));
        Assert.False(Covers(block, "192.0.2.44"));
        Assert.True(Covers(block, "8.8.8.8"));
    }

    [Fact]
    public void Whitelisted_groups_are_never_blocked_or_banned_in_the_firewall()
    {
        var settings = new FirewallSettings { WhitelistGroups = ["home"] };
        settings.IpGroups.Add(Home());
        settings.Ports.Add(new PortRule { Id = "sql", Name = "SQL", Ports = "1433", Access = PortAccess.Nobody });

        var plan = FirewallPlanner.Build(new FirewallPlanInput { Settings = settings, HostLookup = Hosts, BannedAddresses = ["192.0.2.44", "8.8.4.4"] });
        var portBlock = plan.Rules.Where(r => r.Name.StartsWith("TheFirewall_Port_sql", StringComparison.Ordinal)).ToList();
        Assert.False(Covers(portBlock, "192.0.2.44"));
        Assert.True(Covers(portBlock, "8.8.8.8"));
        var bans = plan.Rules.Where(r => r.Name.StartsWith("TheFirewall_Ban_", StringComparison.Ordinal)).SelectMany(r => r.RemoteAddresses.Split(',')).ToList();
        Assert.Equal(["8.8.4.4"], bans);
    }

    [Fact]
    public void Custom_rule_with_groups_gets_their_addresses_or_is_turned_off()
    {
        var settings = new FirewallSettings();
        settings.IpGroups.AddRange([Office(), Home()]);
        settings.CustomRules.Add(new CustomFirewallRule { Id = "a", Name = "SQL from office", Action = RuleAction.Allow, Protocol = RuleProtocol.Tcp, LocalPorts = "1433", RemoteGroups = ["office"] });
        settings.CustomRules.Add(new CustomFirewallRule { Id = "b", Name = "Home only", Action = RuleAction.Allow, Protocol = RuleProtocol.Tcp, LocalPorts = "22", RemoteGroups = ["home"] });

        var plan = FirewallPlanner.Build(new FirewallPlanInput { Settings = settings, HostLookup = _ => null });
        var office = plan.Rules.Single(r => r.Name == "TheFirewall_Rule_a");
        Assert.Equal("198.51.100.7,203.0.113.0/24", office.RemoteAddresses);
        Assert.True(office.Enabled);

        // The home address is unknown: the rule must not fall back to "any address".
        var home = plan.Rules.Single(r => r.Name == "TheFirewall_Rule_b");
        Assert.False(home.Enabled);
    }

    [Fact]
    public void Ban_engine_never_bans_whitelisted_group_addresses_or_countries()
    {
        using var db = new FirewallDatabase(dir.File("groups.db"));
        var settings = new FirewallSettings();
        var engine = new BanEngine(db, settings, Log.Null, new ManualTimeProvider(DateTimeOffset.UtcNow), ip => ip.StartsWith("5.", StringComparison.Ordinal) ? "DE" : "US");
        var group = Home();
        group.Countries = ["DE"];
        engine.SetWhitelistGroups(IpGroups.Expand([group], Hosts));

        Assert.True(engine.Context.IsWhitelisted(IPAddress.Parse("192.0.2.44"), "192.0.2.44"));
        Assert.True(engine.Context.IsWhitelisted(IPAddress.Parse("5.6.7.8"), "5.6.7.8"));
        Assert.False(engine.Context.IsWhitelisted(IPAddress.Parse("8.8.8.8"), "8.8.8.8"));

        // Settings changes keep the group whitelist.
        engine.UpdateSettings(new FirewallSettings());
        Assert.True(engine.Context.IsWhitelisted(IPAddress.Parse("192.0.2.44"), "192.0.2.44"));
    }

    [Fact]
    public async Task Host_names_keep_their_last_known_addresses()
    {
        var answers = new Queue<Func<IPAddress[]>>();
        answers.Enqueue(() => [IPAddress.Parse("192.0.2.44")]);
        answers.Enqueue(() => throw new SocketException((int)SocketError.TryAgain));
        answers.Enqueue(() => [IPAddress.Parse("192.0.2.99")]);
        var file = dir.File("hosts.json");
        var resolver = new HostNameResolver(file, Log.Null, resolve: (_, _) => Task.FromResult(answers.Dequeue()()));

        Assert.True(await resolver.RefreshAsync(["home.example.net"], CancellationToken.None));
        Assert.Equal([IPAddress.Parse("192.0.2.44")], resolver.Lookup("home.example.net"));

        // A failed lookup keeps the last known address, so nobody is locked out by a DNS hiccup.
        Assert.False(await resolver.RefreshAsync(["home.example.net"], CancellationToken.None));
        Assert.Equal([IPAddress.Parse("192.0.2.44")], resolver.Lookup("HOME.example.net"));
        Assert.NotNull(resolver.GetStates()[0].Error);

        Assert.True(await resolver.RefreshAsync(["home.example.net"], CancellationToken.None));

        // Remembered across restarts.
        var reloaded = new HostNameResolver(file, Log.Null, resolve: (_, _) => throw new InvalidOperationException("not called"));
        Assert.Equal([IPAddress.Parse("192.0.2.99")], reloaded.Lookup("home.example.net"));
    }
}
