using TheFirewall.Core.Ports;
using TheFirewall.Core.Security;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Core.Tests;

public sealed class SecurityChecklistTests
{
    private static readonly DateTimeOffset Now = new(2026, 11, 30, 9, 0, 0, TimeSpan.Zero);

    private static SecurityFacts Healthy() => new()
    {
        Os = new OsSecurityFacts
        {
            RdpEnabled = true,
            RdpPort = 50123,
            RdpNlaRequired = true,
            LockoutThreshold = 10,
            LockoutDurationMinutes = 15,
            MinPasswordLength = 14,
            AdminName = "srv-owner",
            AdminEnabled = true,
            GuestEnabled = false,
            Smb1Enabled = false,
            LogonFailureAudited = true,
        },
        FirewallProfiles =
        [
            new WfProfileStatus { Profile = WfProfile.Domain, Enabled = true },
            new WfProfileStatus { Profile = WfProfile.Private, Enabled = true },
            new WfProfileStatus { Profile = WfProfile.Public, Enabled = true },
        ],
        ProtectionEnabled = true,
        ListeningPorts =
        [
            new ListeningPort { Protocol = "TCP", Port = 50123, Exposure = PortExposure.OpenToSome, ExposureText = "Only Office can connect" },
            new ListeningPort { Protocol = "TCP", Port = 445, Exposure = PortExposure.OpenToSome },
        ],
    };

    private static SecurityCheck Check(SecurityReport report, string id) => Assert.Single(report.Checks, c => c.Id == id);

    [Fact]
    public void A_well_set_up_server_passes_everything()
    {
        var report = SecurityChecklist.Evaluate(Healthy(), Now);
        Assert.All(report.Checks, c => Assert.Equal(SecurityCheckState.Passed, c.State));
        Assert.All(report.Checks, c => Assert.Null(c.Fix));
        Assert.Equal(100, report.Score);
        Assert.Equal(0, report.Issues);
        Assert.Contains(report.Checks, c => c.Id == "exposed-services");
    }

    [Fact]
    public void Problems_fail_with_a_fix_and_lower_the_score()
    {
        var facts = Healthy();
        facts.FirewallProfiles![2].Enabled = false;
        facts.FirewallProfiles[1].DefaultInboundBlock = false;
        facts.ProtectionEnabled = false;
        facts.Os.RdpPort = 3389;
        facts.Os.RdpNlaRequired = false;
        facts.Os.LockoutThreshold = 0;
        facts.Os.MinPasswordLength = 0;
        facts.Os.AdminName = "Administrator";
        facts.Os.GuestEnabled = true;
        facts.Os.Smb1Enabled = true;
        facts.Os.LogonFailureAudited = false;
        facts.ListeningPorts =
        [
            new ListeningPort { Protocol = "TCP", Port = 3389, Exposure = PortExposure.Open },
            new ListeningPort { Protocol = "TCP", Port = 445, Exposure = PortExposure.Open },
            new ListeningPort { Protocol = "TCP", Port = 1433, Exposure = PortExposure.Open },
            new ListeningPort { Protocol = "TCP", Port = 80, Exposure = PortExposure.Open },
        ];

        var report = SecurityChecklist.Evaluate(facts, Now);
        Assert.Equal(0, report.Score);
        Assert.All(report.Checks, c => Assert.Equal(SecurityCheckState.Failed, c.State));
        Assert.All(report.Checks, c => Assert.NotNull(c.Fix));
        Assert.Equal("Off for: Public.", Check(report, "firewall-on").Finding);
        Assert.Contains("Private", Check(report, "firewall-inbound").Fix!.Description, StringComparison.Ordinal);
        Assert.Equal(["exposed-445", "exposed-1433"], report.Checks.Where(c => c.Id.StartsWith("exposed-", StringComparison.Ordinal)).Select(c => c.Id));

        // Risky fixes say what can go wrong; the port and name ask for a value.
        Assert.True(Check(report, "rdp-port").Fix!.IsRisky);
        Assert.NotNull(Check(report, "rdp-port").Fix!.InputLabel);
        Assert.True(Check(report, "admin-name").Fix!.IsRisky);
        Assert.NotNull(Check(report, "admin-name").Fix!.InputLabel);
        Assert.False(Check(report, "guest").Fix!.IsRisky);

        // Without temporary access, closing Remote Desktop first leads to setting it up.
        Assert.Equal("temporary-access", Check(report, "rdp-exposed").Fix!.OpensPage);
        facts.TemporaryAccessReady = true;
        Assert.Null(Check(SecurityChecklist.Evaluate(facts, Now), "rdp-exposed").Fix!.OpensPage);
    }

    [Fact]
    public void Remote_desktop_checks_do_not_apply_when_it_is_off_and_unknown_facts_do_not_count()
    {
        var facts = Healthy();
        facts.Os.RdpEnabled = false;
        facts.Os.RdpPort = 3389;
        facts.Os.Smb1Enabled = null;
        facts.Os.GuestEnabled = true;
        var report = SecurityChecklist.Evaluate(facts, Now);
        Assert.Equal(SecurityCheckState.NotApplicable, Check(report, "rdp-port").State);
        Assert.Equal(SecurityCheckState.NotApplicable, Check(report, "rdp-nla").State);
        Assert.Equal(SecurityCheckState.NotApplicable, Check(report, "rdp-exposed").State);
        Assert.Equal(SecurityCheckState.Unknown, Check(report, "smb1").State);
        Assert.Null(Check(report, "smb1").Fix);

        // Only the Guest account fails (Medium, weight 2) among the checks that count.
        int total = report.Checks.Where(c => c.State is SecurityCheckState.Passed or SecurityCheckState.Failed)
            .Sum(c => c.Severity switch { SecuritySeverity.High => 3, SecuritySeverity.Medium => 2, _ => 1 });
        Assert.Equal((int)Math.Round(100.0 * (total - 2) / total, MidpointRounding.AwayFromZero), report.Score);
        Assert.Equal(1, report.Issues);
    }

    [Fact]
    public void Account_checks_do_not_apply_on_domain_controllers()
    {
        var facts = Healthy();
        facts.Os.IsDomainController = true;
        facts.Os.AdminName = "Administrator";
        facts.Os.LockoutThreshold = 0;
        var report = SecurityChecklist.Evaluate(facts, Now);
        foreach (var id in new[] { "admin-name", "lockout", "password-length", "guest" })
        {
            Assert.Equal(SecurityCheckState.NotApplicable, Check(report, id).State);
        }
    }

    [Fact]
    public void A_disabled_or_renamed_administrator_passes()
    {
        var facts = Healthy();
        facts.Os.AdminName = "Administrateur";
        Assert.Equal(SecurityCheckState.Failed, Check(SecurityChecklist.Evaluate(facts, Now), "admin-name").State);
        facts.Os.AdminEnabled = false;
        Assert.Equal(SecurityCheckState.Passed, Check(SecurityChecklist.Evaluate(facts, Now), "admin-name").State);
    }

    [Theory]
    [InlineData("srv-owner", null)]
    [InlineData("ops_2026", null)]
    [InlineData("", "1 to 20")]
    [InlineData("a-name-that-is-far-too-long", "1 to 20")]
    [InlineData("bad name", "Use only")]
    [InlineData("admin.", "Use only")]
    [InlineData("administrator", "won't guess")]
    public void New_administrator_names_are_checked(string name, string? problem)
    {
        var result = SecurityChecklist.CheckAccountName(name);
        if (problem is null)
        {
            Assert.Null(result);
        }
        else
        {
            Assert.Contains(problem, result, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("50123", null)]
    [InlineData("80", "1025 to 65535")]
    [InlineData("70000", "1025 to 65535")]
    [InlineData("abc", "1025 to 65535")]
    [InlineData("3389", "already uses")]
    [InlineData("8443", "temporary access page")]
    [InlineData("1433", "sqlservr")]
    public void New_remote_desktop_ports_are_checked(string port, string? problem)
    {
        ListeningPort[] listening =
        [
            new() { Protocol = "TCP", Port = 1433, ProcessName = "sqlservr" },
            new() { Protocol = "TCP", Port = 3390, ProcessName = "svchost", ServiceNames = ["TermService"] },
        ];
        var result = SecurityChecklist.CheckRdpPort(port, 3389, listening, 8443);
        if (problem is null)
        {
            Assert.Null(result);
        }
        else
        {
            Assert.Contains(problem, result, StringComparison.Ordinal);
        }

        // Moving back to a port Remote Desktop itself still listens on is fine.
        Assert.Null(SecurityChecklist.CheckRdpPort("3390", 3389, listening, null));
    }
}
