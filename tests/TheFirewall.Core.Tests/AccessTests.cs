using System.Net;
using System.Text;
using TheFirewall.Core.Access;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Firewall;
using TheFirewall.Core.Monitoring;
using TheFirewall.Core.Networking;

namespace TheFirewall.Core.Tests;

public sealed class AccessTests : IDisposable
{
    private readonly TempDirectory dir = new();
    private readonly ManualTimeProvider time = new(new DateTimeOffset(2026, 11, 30, 9, 0, 0, TimeSpan.Zero));

    public void Dispose() => dir.Dispose();

    [Theory]
    [InlineData(59L, "287082")]
    [InlineData(1111111109L, "081804")]
    [InlineData(1234567890L, "005924")]
    [InlineData(2000000000L, "279037")]
    public void Totp_matches_the_rfc_6238_test_vectors(long unixSeconds, string expected)
    {
        var secret = Encoding.ASCII.GetBytes("12345678901234567890");
        Assert.Equal(expected, Totp.Code(secret, Totp.Counter(DateTimeOffset.FromUnixTimeSeconds(unixSeconds))));
    }

    [Fact]
    public void Totp_accepts_a_code_once_and_tolerates_a_little_clock_drift()
    {
        var secret = Totp.NewSecret();
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        var code = Totp.Code(secret, Totp.Counter(now));

        var used = Totp.Verify(secret, code, now, lastUsedCounter: 0);
        Assert.Equal(Totp.Counter(now), used);
        Assert.Null(Totp.Verify(secret, code, now, used!.Value));                      // replay
        Assert.NotNull(Totp.Verify(secret, Totp.Code(secret, Totp.Counter(now) - 1), now, 0));  // 30 s late
        Assert.Null(Totp.Verify(secret, Totp.Code(secret, Totp.Counter(now) - 3), now, 0));     // 90 s late
        Assert.Null(Totp.Verify(secret, "12345", now, 0));
        Assert.NotNull(Totp.Verify(secret, code[..3] + " " + code[3..], now, 0));       // "123 456"
    }

    [Fact]
    public void Base32_round_trip_and_otpauth_link()
    {
        var data = Enumerable.Range(0, 20).Select(i => (byte)(i * 13)).ToArray();
        Assert.Equal(data, Totp.FromBase32(Totp.ToBase32(data)));
        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", Totp.ToBase32(Encoding.ASCII.GetBytes("12345678901234567890")));
        Assert.StartsWith("otpauth://totp/TheFirewall%20SERVER:Kaizar?secret=ABC&issuer=TheFirewall%20SERVER", Totp.OtpAuthUri("TheFirewall SERVER", "Kaizar", "ABC"));
    }

    private sealed class Harness
    {
        public required FirewallSettings Settings { get; init; }

        public required AccessGate Gate { get; init; }

        public required AccessSecretStore Secrets { get; init; }

        public required AccessGrantStore Grants { get; init; }

        public List<LoginEvent> Failures { get; } = [];

        public List<AccessGrant> Opened { get; } = [];

        public List<AccessGrant> Closed { get; } = [];
    }

    private Harness Create()
    {
        var settings = new FirewallSettings();
        settings.Access.Enabled = true;
        settings.Access.MaxMinutes = 240;
        settings.Access.Users.Add(new AccessUser { Id = "kaizar", Name = "Kaizar" });
        settings.Access.Users.Add(new AccessUser { Id = "off", Name = "Former admin", Enabled = false });
        settings.Ports.Add(new PortRule { Id = "rdp", Name = "Remote Desktop", Protocol = RuleProtocol.Any, Ports = "3389", Access = PortAccess.Nobody, AllowTemporaryAccess = true });
        settings.Ports.Add(new PortRule { Id = "sql", Name = "SQL Server", Ports = "1433", Access = PortAccess.Nobody });
        var secrets = new AccessSecretStore(dir.File($"secrets-{Guid.NewGuid():N}.json"), Log.Null);
        var grants = new AccessGrantStore(dir.File($"grants-{Guid.NewGuid():N}.json"), Log.Null);
        Harness? h = null;
        var gate = new AccessGate(() => settings, secrets, grants, time, e => h!.Failures.Add(e), g => h!.Opened.Add(g), g => h!.Closed.Add(g));
        h = new Harness { Settings = settings, Gate = gate, Secrets = secrets, Grants = grants };
        return h;
    }

    private string CodeFor(AccessSecretStore secrets, string userId, string base32) =>
        Totp.Code(Totp.FromBase32(base32), Totp.Counter(time.GetUtcNow()));

    [Fact]
    public void Right_code_opens_only_allowed_ports_for_the_requesters_address()
    {
        var h = Create();
        var secret = h.Secrets.CreateSecret("kaizar");
        var client = IPAddress.Parse("203.0.113.9");

        var verified = h.Gate.Verify(" kaizar ", CodeFor(h.Secrets, "kaizar", secret), client);
        Assert.Equal(AccessVerifyOutcome.Ok, verified.Outcome);
        Assert.Equal(["rdp"], verified.Ports!.Select(p => p.Id));

        // Another address cannot use the page, and SQL Server does not allow temporary access.
        Assert.NotNull(h.Gate.Open(verified.Token, ["rdp"], 60, IPAddress.Parse("198.51.100.1")).Error);
        Assert.NotNull(h.Gate.Open(verified.Token, ["sql"], 60, client).Error);

        var opened = h.Gate.Open(verified.Token, ["rdp", "sql"], 9999, client);
        Assert.Null(opened.Error);
        var grant = opened.Grant!;
        Assert.Equal("203.0.113.9", grant.Address);
        Assert.Equal(["rdp"], grant.PortIds);
        Assert.Equal(time.GetUtcNow().AddMinutes(240), grant.ExpiresUtc);   // capped at the maximum
        Assert.Single(h.Opened);
        Assert.Single(h.Grants.Active(time.GetUtcNow()));

        // The confirmation page can close it again; the token cannot open twice.
        Assert.NotNull(h.Gate.Open(verified.Token, ["rdp"], 60, client).Error);
        Assert.Equal(grant.Id, h.Gate.Close(verified.Token, client)?.Id);
        Assert.Empty(h.Grants.Active(time.GetUtcNow()));
        Assert.Single(h.Closed);
    }

    [Fact]
    public void Wrong_codes_are_failed_logins_and_attempts_are_limited()
    {
        var h = Create();
        var secret = h.Secrets.CreateSecret("kaizar");
        h.Secrets.CreateSecret("off");
        var client = IPAddress.Parse("203.0.113.9");

        Assert.Equal(AccessVerifyOutcome.WrongCode, h.Gate.Verify("Kaizar", "000000", client).Outcome);
        Assert.Equal(AccessVerifyOutcome.WrongCode, h.Gate.Verify("Nobody", "123456", client).Outcome);
        Assert.Equal(AccessVerifyOutcome.WrongCode, h.Gate.Verify("Former admin", CodeFor(h.Secrets, "off", secret), client).Outcome);
        Assert.Equal(3, h.Failures.Count);
        Assert.All(h.Failures, f =>
        {
            Assert.Equal(AccessGate.SourceName, f.Source);
            Assert.Equal("203.0.113.9", f.IPAddress);
        });

        h.Gate.Verify("Kaizar", "111111", client);
        h.Gate.Verify("Kaizar", "222222", client);
        Assert.Equal(AccessVerifyOutcome.TooManyAttempts, h.Gate.Verify("Kaizar", CodeFor(h.Secrets, "kaizar", secret), client).Outcome);

        // A minute later the address may try again; the sign-in is reported as successful.
        time.Advance(TimeSpan.FromMinutes(2));
        Assert.Equal(AccessVerifyOutcome.Ok, h.Gate.Verify("Kaizar", CodeFor(h.Secrets, "kaizar", secret), client).Outcome);
        var signIn = h.Failures[^1];
        Assert.Equal((LoginEventKind.Successful, "Kaizar", AccessGate.SourceName), (signIn.Kind, signIn.UserName, signIn.Source));
    }

    [Fact]
    public void Disabled_feature_refuses_everything()
    {
        var h = Create();
        var secret = h.Secrets.CreateSecret("kaizar");
        h.Settings.Access.Enabled = false;
        Assert.Equal(AccessVerifyOutcome.Disabled, h.Gate.Verify("Kaizar", CodeFor(h.Secrets, "kaizar", secret), IPAddress.Loopback).Outcome);
    }

    [Fact]
    public void Secrets_and_grants_survive_a_restart()
    {
        var secretsFile = dir.File("s.json");
        var grantsFile = dir.File("g.json");
        var secrets = new AccessSecretStore(secretsFile, Log.Null);
        var secret = secrets.CreateSecret("kaizar");
        var grants = new AccessGrantStore(grantsFile, Log.Null);
        grants.Add(new AccessGrant { UserName = "Kaizar", Address = "203.0.113.9", PortIds = ["rdp"], ExpiresUtc = time.GetUtcNow().AddHours(1) });
        grants.Add(new AccessGrant { UserName = "Old", Address = "203.0.113.10", PortIds = ["rdp"], ExpiresUtc = time.GetUtcNow().AddHours(-1) });

        var reloadedSecrets = new AccessSecretStore(secretsFile, Log.Null);
        Assert.True(reloadedSecrets.Verify("kaizar", Totp.Code(Totp.FromBase32(secret), Totp.Counter(time.GetUtcNow())), time.GetUtcNow()));
        var reloadedGrants = new AccessGrantStore(grantsFile, Log.Null);
        Assert.Single(reloadedGrants.Active(time.GetUtcNow()));
        Assert.Equal("Old", Assert.Single(reloadedGrants.RemoveExpired(time.GetUtcNow())).UserName);

        reloadedSecrets.Prune([]);
        Assert.False(new AccessSecretStore(secretsFile, Log.Null).Has("kaizar"));
    }

    [Fact]
    public void Planner_opens_a_closed_port_for_the_grant_address_and_allows_the_access_page()
    {
        var settings = new FirewallSettings();
        settings.Access.Enabled = true;
        settings.Ports.Add(new PortRule { Id = "rdp", Name = "Remote Desktop", Protocol = RuleProtocol.Tcp, Ports = "3389", Access = PortAccess.Nobody, AllowTemporaryAccess = true });
        settings.Ports.Add(new PortRule { Id = "ssh", Name = "SSH", Protocol = RuleProtocol.Tcp, Ports = "22", Access = PortAccess.Restricted, AllowedAddresses = "198.51.100.7", AllowTemporaryAccess = true });
        var grant = new AccessGrant { Address = "203.0.113.9", PortIds = ["rdp", "ssh"], ExpiresUtc = DateTimeOffset.UtcNow.AddHours(1) };

        var plan = FirewallPlanner.Build(new FirewallPlanInput { Settings = settings, AccessGrants = [grant] });
        bool Covers(string prefix, RuleAction action, string address) => plan.Rules
            .Where(r => r.Name.StartsWith(prefix, StringComparison.Ordinal) && r.Action == action)
            .Any(r => r.RemoteAddresses.Split(',').Select(IPAddressRange.Parse).Any(x => x.Contains(IPAddress.Parse(address))));

        Assert.True(Covers("TheFirewall_Port_rdp", RuleAction.Allow, "203.0.113.9"));
        Assert.False(Covers("TheFirewall_Port_rdp", RuleAction.Block, "203.0.113.9"));
        Assert.True(Covers("TheFirewall_Port_rdp", RuleAction.Block, "8.8.8.8"));
        Assert.True(Covers("TheFirewall_Port_ssh", RuleAction.Allow, "203.0.113.9"));
        Assert.True(Covers("TheFirewall_Port_ssh", RuleAction.Allow, "198.51.100.7"));
        var page = plan.Rules.Single(r => r.Name == "TheFirewall_AccessPage");
        Assert.Equal(("8443", RuleAction.Allow, RuleProtocol.Tcp), (page.LocalPorts, page.Action, page.Protocol));

        // Without the grant the port is simply closed.
        var closed = FirewallPlanner.Build(new FirewallPlanInput { Settings = settings });
        Assert.DoesNotContain(closed.Rules, r => r.Name.StartsWith("TheFirewall_Port_rdp", StringComparison.Ordinal) && r.Action == RuleAction.Allow);
    }

    [Fact]
    public void Access_settings_are_validated()
    {
        var settings = new FirewallSettings { ThreatFeeds = [] };
        settings.Access.Enabled = true;
        settings.Access.Port = 3389;
        settings.Access.Users.Add(new AccessUser { Name = "Kaizar" });
        settings.Access.Users.Add(new AccessUser { Name = "kaizar" });
        settings.Ports.Add(new PortRule { Name = "Remote Desktop", Ports = "3389", AllowTemporaryAccess = true });
        SettingsStore.Normalize(settings);
        var errors = SettingsStore.Validate(settings);
        Assert.Contains(errors, e => e.Contains("used by the access page itself", StringComparison.Ordinal));
        Assert.Contains(errors, e => e.Contains("two people are called", StringComparison.Ordinal));
    }

    [Fact]
    public void Access_page_html_encodes_what_it_shows_and_has_no_scripts()
    {
        var result = new AccessVerifyResult(AccessVerifyOutcome.Ok, "tok\"en", "<b>Alex</b>",
            [new AccessPortChoice("rdp\"x", "Remote <Desktop>", "TCP 3389")], DefaultMinutes: 120, MaxMinutes: 480);
        var html = AccessPageHtml.Choose(result, "203.0.113.9");
        Assert.Contains("&lt;b&gt;Alex&lt;/b&gt;", html, StringComparison.Ordinal);
        Assert.Contains("Remote &lt;Desktop&gt;", html, StringComparison.Ordinal);
        Assert.Contains("value=\"tok&quot;en\"", html, StringComparison.Ordinal);
        Assert.Contains("value=\"rdp&quot;x\"", html, StringComparison.Ordinal);
        Assert.Contains("<option value=\"120\" selected>2 hours</option>", html, StringComparison.Ordinal);
        Assert.DoesNotContain("<script", html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("The name or code is not correct.", AccessPageHtml.SignIn("The name or code is not correct."), StringComparison.Ordinal);
        Assert.Contains("No port allows temporary access", AccessPageHtml.Choose(result with { Ports = [] }, "203.0.113.9"), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(480, "15,30,60,120,240,480")]
    [InlineData(90, "15,30,60,90")]
    [InlineData(5, "5")]
    public void Access_page_offers_durations_up_to_the_longest(int max, string expected) =>
        Assert.Equal(expected, string.Join(",", AccessPageHtml.Durations(max)));

    [Theory]
    [InlineData("669144")]
    [InlineData("669 144")]
    [InlineData(" 669144 ")]
    [InlineData("669-144")]
    [InlineData("669\u00a0144")]
    [InlineData("\u200b669144\u200b")]
    [InlineData("\u2066669144\u2069")]
    [InlineData("\uff16\uff16\uff19\uff11\uff14\uff14")]
    [InlineData("\u0666\u0666\u0669\u0661\u0664\u0664")]
    public void Pasted_codes_with_spaces_invisible_characters_or_other_digits_are_read(string pasted) =>
        Assert.Equal("669144", Totp.DigitsOf(pasted));

    [Fact]
    public void A_pasted_code_with_an_invisible_character_opens_the_access_page()
    {
        var h = Create();
        var secret = h.Secrets.CreateSecret("kaizar");
        var code = CodeFor(h.Secrets, "kaizar", secret);
        var pasted = "\u200b" + code[..3] + "\u00a0" + code[3..];
        var result = h.Gate.Verify("\u200bKaizar\u00a0", pasted, IPAddress.Parse("203.0.113.9"));
        Assert.Equal(AccessVerifyOutcome.Ok, result.Outcome);
        Assert.Equal("Kaizar", AccessGate.CleanName("\u200eKaizar\u200b "));
    }

    [Fact]
    public void Access_page_does_not_restrict_the_code_field_to_a_pattern()
    {
        var html = AccessPageHtml.SignIn();
        Assert.DoesNotContain("pattern=", html, StringComparison.Ordinal);
        Assert.Contains("inputmode=\"numeric\"", html, StringComparison.Ordinal);
    }

    private Harness CreateWithWhitelist(List<AddressEntry> added)
    {
        var h = Create();
        h.Settings.Access.AllowWhitelist = true;
        h.Settings.Access.WhitelistDays = 30;
        Harness? withWhitelist = null;
        var gate = new AccessGate(() => h.Settings, h.Secrets, h.Grants, time, e => withWhitelist!.Failures.Add(e), g => withWhitelist!.Opened.Add(g),
            g => withWhitelist!.Closed.Add(g), (entry, _) =>
            {
                added.Add(entry);
                return Task.FromResult(entry);
            });
        withWhitelist = new Harness { Settings = h.Settings, Gate = gate, Secrets = h.Secrets, Grants = h.Grants };
        return withWhitelist;
    }

    [Fact]
    public async Task People_can_whitelist_their_address_with_the_default_time_limit_or_none()
    {
        var added = new List<AddressEntry>();
        var h = CreateWithWhitelist(added);
        var secret = h.Secrets.CreateSecret("kaizar");
        var client = IPAddress.Parse("203.0.113.9");
        var verified = h.Gate.Verify("Kaizar", CodeFor(h.Secrets, "kaizar", secret), client);
        Assert.Equal(new AccessWhitelistOffer("203.0.113.9", 30, "Added by Kaizar"), verified.Whitelist);

        var own = await h.Gate.WhitelistAsync(verified.Token, "203.0.113.9", 30, "Home", client, TestContext.Current.CancellationToken);
        Assert.Null(own.Error);
        Assert.Equal(("203.0.113.9", "Home", "Kaizar (temporary access page)"), (own.Entry!.Value, own.Entry.Comment, own.Entry.AddedBy));
        Assert.Equal(time.GetUtcNow().AddDays(30), own.Entry.ExpiresUtc);

        // Another address, without a time limit, and an empty note gets the default one.
        var other = await h.Gate.WhitelistAsync(verified.Token, " 198.51.100.0/24 ", 0, "  ", client, TestContext.Current.CancellationToken);
        Assert.Null(other.Error);
        Assert.Equal(("198.51.100.0/24", "Added by Kaizar"), (other.Entry!.Value, other.Entry.Comment));
        Assert.Null(other.Entry.ExpiresUtc);
        Assert.Equal(2, added.Count);

        // The page to open ports is still there afterwards.
        Assert.NotNull(h.Gate.Resume(verified.Token, client, "Added"));

        // Only from the address that signed in.
        var elsewhere = await h.Gate.WhitelistAsync(verified.Token, "203.0.113.9", 30, null, IPAddress.Parse("198.51.100.5"), TestContext.Current.CancellationToken);
        Assert.NotNull(elsewhere.Error);
    }

    [Theory]
    [InlineData("203.0.113.0/16", "too large")]
    [InlineData("0.0.0.0/0", "too large")]
    [InlineData("127.0.0.1", "can't be added")]
    [InlineData("::1", "can't be added")]
    [InlineData("239.1.2.3", "can't be added")]
    [InlineData("my home", "Enter an IP address")]
    [InlineData("", "Enter an IP address")]
    public void Unsafe_or_invalid_whitelist_addresses_are_refused(string text, string expected) =>
        Assert.Contains(expected, AccessGate.CheckWhitelistAddress(text, out _), StringComparison.Ordinal);

    [Theory]
    [InlineData("203.0.113.7", "203.0.113.7")]
    [InlineData("203.0.113.0/24", "203.0.113.0/24")]
    [InlineData("2001:db8::/64", "2001:db8::/64")]
    [InlineData("\u200b203.0.113.7 ", "203.0.113.7")]
    public void Whitelist_addresses_are_accepted_in_their_usual_form(string text, string expected)
    {
        Assert.Null(AccessGate.CheckWhitelistAddress(text, out var normalized));
        Assert.Equal(expected, normalized);
    }

    [Fact]
    public async Task Whitelisting_from_the_page_is_off_unless_allowed()
    {
        var added = new List<AddressEntry>();
        var h = CreateWithWhitelist(added);
        h.Settings.Access.AllowWhitelist = false;
        var secret = h.Secrets.CreateSecret("kaizar");
        var client = IPAddress.Parse("203.0.113.9");
        var verified = h.Gate.Verify("Kaizar", CodeFor(h.Secrets, "kaizar", secret), client);
        Assert.Null(verified.Whitelist);
        Assert.DoesNotContain("/whitelist", AccessPageHtml.Choose(verified, "203.0.113.9"), StringComparison.Ordinal);
        var refused = await h.Gate.WhitelistAsync(verified.Token, "203.0.113.9", 30, null, client, TestContext.Current.CancellationToken);
        Assert.Contains("turned off", refused.Error, StringComparison.Ordinal);
        Assert.Empty(added);
    }

    [Fact]
    public void Access_page_offers_the_whitelist_form_with_the_address_filled_in()
    {
        var result = new AccessVerifyResult(AccessVerifyOutcome.Ok, "tok", "Sam", [], 60, 120,
            new AccessWhitelistOffer("203.0.113.45", 14, "Added by Sam"), "203.0.113.45 is on the whitelist.");
        var html = AccessPageHtml.Choose(result, "203.0.113.45");
        Assert.Contains("action=\"/whitelist\"", html, StringComparison.Ordinal);
        Assert.Contains("name=\"address\" value=\"203.0.113.45\"", html, StringComparison.Ordinal);
        Assert.Contains("<option value=\"14\" selected>14 days</option>", html, StringComparison.Ordinal);
        Assert.Contains("<option value=\"0\">No time limit</option>", html, StringComparison.Ordinal);
        Assert.Contains("value=\"Added by Sam\"", html, StringComparison.Ordinal);
        Assert.Contains("class=\"good\">203.0.113.45 is on the whitelist.", html, StringComparison.Ordinal);
        // Without ports to open, the whitelist form is still offered.
        Assert.Contains("No port allows temporary access", html, StringComparison.Ordinal);
    }
}
