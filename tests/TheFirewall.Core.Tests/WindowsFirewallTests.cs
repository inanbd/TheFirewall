using TheFirewall.Core.Configuration;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Core.Tests;

public class WindowsFirewallTests
{
    private const string Log = """
        #Version: 1.5
        #Software: Microsoft Windows Firewall
        #Time Format: Local
        #Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid

        2026-11-29 10:15:01 DROP TCP 203.0.113.9 10.0.0.5 51234 3389 52 S 1234 0 64240 - - - RECEIVE 4
        2026-11-29 10:15:02 ALLOW UDP 10.0.0.5 8.8.8.8 53012 53 0 - - - - - - - SEND 1888
        2026-11-29 10:15:03 DROP ICMP 198.51.100.7 10.0.0.5 - - 60 - - - - 8 0 - RECEIVE
        garbage line
        """;

    [Fact]
    public void Parses_the_firewall_log()
    {
        var lines = Log.Split('\n');
        var entries = FirewallLogParser.Parse(lines, FirewallLogParser.ReadFields(lines));
        Assert.Equal(3, entries.Count);

        var drop = entries[0];
        Assert.Equal(new DateTime(2026, 11, 29, 10, 15, 1), drop.Time);
        Assert.Equal("DROP", drop.Action);
        Assert.Equal("TCP", drop.Protocol);
        Assert.Equal("203.0.113.9", drop.SourceAddress);
        Assert.Equal(3389, drop.DestinationPort);
        Assert.True(drop.IsIncoming);
        Assert.Equal("203.0.113.9", drop.RemoteAddress);
        Assert.Equal(4, drop.ProcessId);

        var allow = entries[1];
        Assert.False(allow.IsIncoming);
        Assert.Equal("8.8.8.8", allow.RemoteAddress);
        Assert.Equal(1888, allow.ProcessId);

        Assert.Null(entries[2].SourcePort);
        Assert.Null(entries[2].ProcessId);
    }

    [Fact]
    public void Parses_logs_with_windows_line_endings()
    {
        var lines = Log.Replace("\r\n", "\n", StringComparison.Ordinal).Replace("\n", "\r\n", StringComparison.Ordinal).Split('\n');
        var entries = FirewallLogParser.Parse(lines, FirewallLogParser.ReadFields(lines));
        Assert.Equal(4, entries[0].ProcessId);
        Assert.Equal(1888, entries[1].ProcessId);
    }

    [Fact]
    public void Identical_rules_get_different_keys_and_keys_ignore_the_enabled_state()
    {
        var fingerprint = WfRuleKey.Fingerprint("@FirewallAPI.dll,-28502", 1, 1, 6, "445", "*", "*", "*", "System", "", "@FirewallAPI.dll,-28502", 0x7FFFFFFF, "");
        var counter = new WfRuleKey.Counter();
        var first = counter.Next(fingerprint);
        var second = counter.Next(fingerprint);
        Assert.NotEqual(first, second);

        // Listing again gives the same keys in the same order.
        var again = new WfRuleKey.Counter();
        Assert.Equal(first, again.Next(fingerprint));
        Assert.Equal(second, again.Next(fingerprint));

        var otherPort = WfRuleKey.Fingerprint("@FirewallAPI.dll,-28502", 1, 1, 6, "446", "*", "*", "*", "System", "", "@FirewallAPI.dll,-28502", 0x7FFFFFFF, "");
        Assert.NotEqual(fingerprint, otherPort);
    }

    [Fact]
    public void Rule_edits_are_validated()
    {
        Assert.Empty(new WfRuleEdit { Name = "Web", Protocol = WfProtocols.Tcp, LocalPorts = "80, 443, 8000-8100" }.Validate());
        Assert.Empty(new WfRuleEdit { Name = "RPC", Protocol = WfProtocols.Tcp, LocalPorts = "RPC-EPMap" }.Validate());
        Assert.Empty(new WfRuleEdit { Name = "Ping", Protocol = WfProtocols.IcmpV4 }.Validate());

        Assert.Contains("A name is required.", new WfRuleEdit { Protocol = WfProtocols.Tcp }.Validate());
        Assert.Contains(new WfRuleEdit { Name = "x", Protocol = WfProtocols.Any, LocalPorts = "80" }.Validate(), e => e.Contains("only be set for TCP or UDP", StringComparison.Ordinal));
        Assert.Contains(new WfRuleEdit { Name = "x", Protocol = WfProtocols.Tcp, RemotePorts = "RPC" }.Validate(), e => e.StartsWith("Remote ports", StringComparison.Ordinal));
        Assert.Contains(new WfRuleEdit { Name = "x", Protocol = WfProtocols.Tcp, LocalPorts = "99999" }.Validate(), e => e.StartsWith("Local ports", StringComparison.Ordinal));
        Assert.Contains("Choose at least one network type.", new WfRuleEdit { Name = "x", Profiles = WfProfile.None }.Validate());
    }

    [Fact]
    public void Profile_changes_that_only_touch_logging_need_no_backup()
    {
        Assert.True(new WfProfileChange { Profiles = WfProfile.All, LogDropped = true }.IsLoggingOnly);
        Assert.False(new WfProfileChange { Profiles = WfProfile.Public, Enabled = false, LogDropped = true }.IsLoggingOnly);
    }

    [Fact]
    public void Protocol_names() =>
        Assert.Equal(["Any", "TCP", "UDP", "ICMPv4", "ICMPv6", "GRE", "99"], new[] { 256, 6, 17, 1, 58, 47, 99 }.Select(WfProtocols.Name));
}
