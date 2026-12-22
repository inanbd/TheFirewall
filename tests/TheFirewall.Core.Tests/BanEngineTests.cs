using TheFirewall.Core.Configuration;
using TheFirewall.Core.Data;
using TheFirewall.Core.Engine;
using TheFirewall.Core.Monitoring;

namespace TheFirewall.Core.Tests;

public sealed class BanEngineTests : IDisposable
{
    private readonly TempDirectory dir = new();
    private readonly FirewallDatabase db;
    private readonly ManualTimeProvider time = new(new DateTimeOffset(2026, 11, 20, 12, 0, 0, TimeSpan.Zero));
    private readonly FirewallSettings settings = new();
    private readonly List<ActivityEntry> activity = [];
    private int bansChanged;

    public BanEngineTests()
    {
        db = new FirewallDatabase(dir.File("test.db"));
        settings.BanPolicy.FailedAttemptsBeforeBan = 3;
        settings.BanPolicy.MinimumTimeBetweenFailedAttempts = TimeSpan.Zero;
        settings.BanPolicy.BanDurations = [TimeSpan.FromHours(1), TimeSpan.FromDays(1), TimeSpan.Zero];
    }

    private BanEngine CreateEngine()
    {
        var engine = new BanEngine(db, settings, Log.Null, time, ip => ip.StartsWith("203.", StringComparison.Ordinal) ? "ZZ" : "US");
        engine.ActivityAdded += activity.Add;
        engine.BansChanged += () => bansChanged++;
        return engine;
    }

    private LoginEvent Failed(string ip, string? user = "admin", int threshold = 0, string sourceId = "rdp-logon", double secondsOffset = 0) => new()
    {
        IPAddress = ip,
        UserName = user,
        Source = "RDP",
        SourceId = sourceId,
        Timestamp = time.GetUtcNow().AddSeconds(secondsOffset),
        FailedAttemptsBeforeBan = threshold,
    };

    private LoginEvent SignedIn(string ip, string? user, double secondsOffset = 0) => new()
    {
        IPAddress = ip,
        UserName = user,
        Source = "RDP",
        SourceId = "rdp-success",
        Kind = LoginEventKind.Successful,
        Timestamp = time.GetUtcNow().AddSeconds(secondsOffset),
    };

    private List<ActivityEntry> StoredActivity(ActivityType type) =>
        db.QueryActivity(new ActivityQuery { Types = [type], Limit = 100 });

    [Fact]
    public void Bans_after_threshold()
    {
        var engine = CreateEngine();
        engine.Process(Failed("198.51.100.10"));
        engine.Process(Failed("198.51.100.10"));
        Assert.False(db.GetRecord("198.51.100.10")!.IsBanned);

        engine.Process(Failed("198.51.100.10"));
        var record = db.GetRecord("198.51.100.10")!;
        Assert.True(record.IsBanned);
        Assert.Equal(1, record.BanLevel);
        Assert.Equal(time.Now + TimeSpan.FromHours(1), record.BanEndUtc);
        Assert.Equal(1, bansChanged);
        Assert.Contains(activity, a => a.Type == ActivityType.Banned && a.IPAddress == "198.51.100.10");
        Assert.Equal(["198.51.100.10"], db.GetBannedAddresses());
    }

    [Fact]
    public void Source_threshold_overrides_global()
    {
        var engine = CreateEngine();
        engine.Process(Failed("198.51.100.11", threshold: 1));
        Assert.True(db.GetRecord("198.51.100.11")!.IsBanned);
    }

    [Fact]
    public void Ignores_internal_and_whitelisted_addresses()
    {
        settings.Whitelist.Add(new AddressEntry { Value = "198.51.100.0/24" });
        var engine = CreateEngine();
        for (int i = 0; i < 5; i++)
        {
            engine.Process(Failed("192.168.1.50"));
            engine.Process(Failed("198.51.100.99"));
        }

        Assert.Empty(db.GetBannedAddresses());
        Assert.Null(db.GetRecord("192.168.1.50"));
        Assert.All(activity, a => Assert.Equal(ActivityType.Ignored, a.Type));
    }

    [Fact]
    public void Escalates_ban_durations_for_repeat_offenders()
    {
        var engine = CreateEngine();
        void Attack()
        {
            for (int i = 0; i < 3; i++)
            {
                engine.Process(Failed("203.0.113.66"));
            }
        }

        Attack();
        Assert.Equal(time.Now + TimeSpan.FromHours(1), db.GetRecord("203.0.113.66")!.BanEndUtc);

        time.Advance(TimeSpan.FromHours(2));
        Assert.Equal(1, engine.RunHousekeeping());
        Assert.False(db.GetRecord("203.0.113.66")!.IsBanned);

        Attack();
        var second = db.GetRecord("203.0.113.66")!;
        Assert.Equal(2, second.BanLevel);
        Assert.Equal(time.Now + TimeSpan.FromDays(1), second.BanEndUtc);

        time.Advance(TimeSpan.FromDays(2));
        engine.RunHousekeeping();
        Attack();
        var third = db.GetRecord("203.0.113.66")!;
        Assert.True(third.IsBanned);
        Assert.Null(third.BanEndUtc); // permanent
        Assert.Equal("ZZ", third.Country);
    }

    [Fact]
    public void Failed_attempts_outside_window_are_forgotten()
    {
        settings.BanPolicy.FailedAttemptWindow = TimeSpan.FromMinutes(30);
        var engine = CreateEngine();
        engine.Process(Failed("198.51.100.20"));
        engine.Process(Failed("198.51.100.20"));
        time.Advance(TimeSpan.FromHours(1));
        engine.Process(Failed("198.51.100.20"));
        Assert.Equal(1, db.GetRecord("198.51.100.20")!.FailedCount);
        Assert.False(db.GetRecord("198.51.100.20")!.IsBanned);
    }

    [Fact]
    public void Throttles_attempts_that_arrive_too_fast()
    {
        settings.BanPolicy.MinimumTimeBetweenFailedAttempts = TimeSpan.FromSeconds(5);
        var engine = CreateEngine();
        for (int i = 0; i < 10; i++)
        {
            engine.Process(Failed("198.51.100.21"));
        }

        Assert.Equal(1, db.GetRecord("198.51.100.21")!.FailedCount);
    }

    [Fact]
    public void Instant_ban_user_names()
    {
        settings.UserNames.InstantBanUserNames = ["root", "test"];
        var engine = CreateEngine();
        engine.Process(Failed("198.51.100.30", "ROOT"));
        Assert.True(db.GetRecord("198.51.100.30")!.IsBanned);
    }

    [Fact]
    public void Allowed_user_names_get_a_higher_threshold_and_unknown_can_be_banned_immediately()
    {
        settings.UserNames.AllowedUserNames = ["alice"];
        settings.UserNames.FailedAttemptsBeforeBanForAllowedUserNames = 10;
        settings.UserNames.BanUnknownUserNamesImmediately = true;
        var engine = CreateEngine();

        for (int i = 0; i < 5; i++)
        {
            engine.Process(Failed("198.51.100.40", "alice@contoso.com"));
            engine.Process(Failed("198.51.100.41", "CONTOSO\\alicr")); // typo within edit distance
        }

        Assert.False(db.GetRecord("198.51.100.40")!.IsBanned);
        Assert.False(db.GetRecord("198.51.100.41")!.IsBanned);

        engine.Process(Failed("198.51.100.42", "mallory"));
        Assert.True(db.GetRecord("198.51.100.42")!.IsBanned);
    }

    [Fact]
    public void Paused_protection_records_but_does_not_ban()
    {
        settings.ProtectionEnabled = false;
        var engine = CreateEngine();
        for (int i = 0; i < 5; i++)
        {
            engine.Process(Failed("198.51.100.50"));
        }

        Assert.Empty(db.GetBannedAddresses());
        Assert.Contains(activity, a => a.Type == ActivityType.Ignored && a.Message!.Contains("paused", StringComparison.Ordinal));
    }

    [Fact]
    public void Manual_ban_and_unban()
    {
        var engine = CreateEngine();
        engine.BanManually("198.51.100.60", TimeSpan.Zero, "Scanner");
        var record = db.GetRecord("198.51.100.60")!;
        Assert.True(record.IsBanned);
        Assert.True(record.Manual);
        Assert.Null(record.BanEndUtc);

        Assert.Equal(1, engine.Unban(["198.51.100.60"], "test"));
        Assert.False(db.GetRecord("198.51.100.60")!.IsBanned);
        Assert.Equal(2, bansChanged);
    }

    [Fact]
    public void Whitelisting_a_banned_address_releases_it()
    {
        var engine = CreateEngine();
        engine.BanManually("198.51.100.70", null, null);
        settings.Whitelist.Add(new AddressEntry { Value = "198.51.100.70" });
        engine.UpdateSettings(settings);
        Assert.False(db.GetRecord("198.51.100.70")!.IsBanned);
    }

    [Fact]
    public void Successful_login_can_clear_counter()
    {
        settings.BanPolicy.ClearFailedAttemptsOnSuccessfulLogin = true;
        var engine = CreateEngine();
        engine.Process(Failed("198.51.100.80"));
        engine.Process(Failed("198.51.100.80", secondsOffset: 2));
        time.Advance(TimeSpan.FromMinutes(1)); // a real retry, not part of the same sign-in
        engine.Process(SignedIn("198.51.100.80", "admin"));
        Assert.Equal(0, db.GetRecord("198.51.100.80")!.FailedCount);
        Assert.Contains(activity, a => a.Type == ActivityType.SuccessfulLogin);
        Assert.Equal(2, StoredActivity(ActivityType.FailedLogin).Count); // the earlier typos stay visible
    }

    [Fact]
    public void One_attempt_reported_by_two_logs_counts_once_and_shows_one_row()
    {
        var engine = CreateEngine();
        var updated = new List<ActivityEntry>();
        engine.ActivityUpdated += updated.Add;

        engine.Process(Failed("198.51.100.81", user: null, sourceId: "rdp-rdpcorets"));            // RdpCoreTS 140, no user name
        engine.Process(Failed("198.51.100.81", user: "Administrator", sourceId: "rdp-logon", secondsOffset: 2)); // Security 4625

        Assert.Equal(1, db.GetRecord("198.51.100.81")!.FailedCount);
        var row = Assert.Single(StoredActivity(ActivityType.FailedLogin));
        Assert.Equal("Administrator", row.UserName);
        Assert.Equal(row.Id, Assert.Single(updated).Id);

        // The next attempt is a new one again (and is paired with its own second report).
        engine.Process(Failed("198.51.100.81", user: "Administrator", sourceId: "rdp-logon", secondsOffset: 3));
        engine.Process(Failed("198.51.100.81", user: null, sourceId: "rdp-rdpcorets", secondsOffset: 3.5));
        Assert.Equal(2, db.GetRecord("198.51.100.81")!.FailedCount);
        Assert.Equal(2, StoredActivity(ActivityType.FailedLogin).Count);
    }

    [Fact]
    public void Failed_steps_right_before_a_sign_in_are_part_of_it()
    {
        var engine = CreateEngine();
        var removed = new List<long>();
        engine.ActivityRemoved += ids => removed.AddRange(ids);

        // Network Level Authentication: a failed step (reported twice) and then the successful sign-in.
        engine.Process(Failed("198.51.100.82", user: null, sourceId: "rdp-rdpcorets"));
        engine.Process(Failed("198.51.100.82", user: "Administrator", sourceId: "rdp-logon", secondsOffset: 0.5));
        engine.Process(SignedIn("198.51.100.82", "Administrator", secondsOffset: 1));
        // Administrators get a second success event for the elevated token.
        engine.Process(SignedIn("198.51.100.82", "Administrator", secondsOffset: 1.2));

        Assert.Equal(0, db.GetRecord("198.51.100.82")!.FailedCount);
        Assert.Empty(StoredActivity(ActivityType.FailedLogin));
        Assert.Single(StoredActivity(ActivityType.SuccessfulLogin));
        Assert.Single(removed);
    }

    [Fact]
    public void Failed_step_reported_after_the_sign_in_is_ignored()
    {
        var engine = CreateEngine();
        engine.Process(Failed("198.51.100.84", user: "Administrator", sourceId: "rdp-logon"));
        engine.Process(SignedIn("198.51.100.84", "Administrator", secondsOffset: 1));
        engine.Process(Failed("198.51.100.84", user: null, sourceId: "rdp-rdpcorets", secondsOffset: 0.2)); // arrives late

        Assert.Equal(0, db.GetRecord("198.51.100.84")!.FailedCount);
        Assert.Empty(StoredActivity(ActivityType.FailedLogin));

        // A genuine failure a minute later is counted again.
        time.Advance(TimeSpan.FromMinutes(1));
        engine.Process(Failed("198.51.100.84", user: "Administrator", sourceId: "rdp-logon"));
        Assert.Equal(1, db.GetRecord("198.51.100.84")!.FailedCount);
    }

    private LoginEvent Sql(string? ip, string? user, bool success = false, double secondsOffset = 0, string? local = null, string? detail = null, bool counted = true) => new()
    {
        IPAddress = ip ?? string.Empty,
        LocalClient = local,
        UserName = user,
        Source = "MSSQL",
        SourceId = success ? "mssql-success" : "mssql",
        Kind = success ? LoginEventKind.Successful : LoginEventKind.Failed,
        Detail = detail,
        Counted = counted,
        Timestamp = time.GetUtcNow().AddSeconds(secondsOffset),
    };

    [Fact]
    public void Sql_server_failures_next_to_a_sign_in_stay_visible_and_count()
    {
        // A website and an attacker can share an address, and SQL Server only logs real failures.
        var engine = CreateEngine();
        engine.Process(Sql("198.51.100.90", "sa", detail: "Password did not match that for the login provided."));
        engine.Process(Sql("198.51.100.90", "webshop", success: true, secondsOffset: 1));
        engine.Process(Sql("198.51.100.90", "sa", secondsOffset: 2));

        Assert.Equal(2, db.GetRecord("198.51.100.90")!.FailedCount);
        var failures = StoredActivity(ActivityType.FailedLogin);
        Assert.Equal(2, failures.Count);
        Assert.Contains(failures, f => f.Message!.EndsWith(": Password did not match that for the login provided.", StringComparison.Ordinal));
        Assert.Single(StoredActivity(ActivityType.SuccessfulLogin));
    }

    [Fact]
    public void Repeated_sql_server_connections_are_shown_once_a_minute_per_user()
    {
        var engine = CreateEngine();
        for (int i = 0; i < 50; i++)
        {
            engine.Process(Sql("198.51.100.91", "webshop", success: true, secondsOffset: i));
            engine.Process(Sql("198.51.100.91", "reports", success: true, secondsOffset: i));
        }

        Assert.Equal(2, StoredActivity(ActivityType.SuccessfulLogin).Count);
        time.Advance(TimeSpan.FromMinutes(2));
        engine.Process(Sql("198.51.100.91", "webshop", success: true));
        Assert.Equal(3, StoredActivity(ActivityType.SuccessfulLogin).Count);
    }

    [Fact]
    public void Sql_server_logins_from_this_computer_are_shown_and_never_counted()
    {
        var engine = CreateEngine();
        engine.Process(Sql(null, @"SHOP\alex", success: true, local: "<local machine>"));
        engine.Process(Sql(null, @"NT SERVICE\SQLSERVERAGENT", success: true, local: "<local machine>")); // a Windows service, not a person
        engine.Process(Sql(null, "backup", success: true, local: "<named pipe>"));
        for (int i = 0; i < 20; i++)
        {
            engine.Process(Sql(null, "sa", local: "<local machine>", detail: "An error occurred while evaluating the password.", secondsOffset: i));
        }

        var signIns = StoredActivity(ActivityType.SuccessfulLogin);
        Assert.Equal(2, signIns.Count);
        Assert.All(signIns, a => Assert.Null(a.IPAddress));
        Assert.Contains(signIns, a => a.Message == "Successful sign-in from this computer");
        Assert.Contains(signIns, a => a.Message == "Successful sign-in over a named pipe (address not logged)");
        var failure = Assert.Single(StoredActivity(ActivityType.Ignored));
        Assert.Equal("Failed login from this computer (not counted): An error occurred while evaluating the password.", failure.Message);
        Assert.Equal(0, bansChanged);
    }

    [Fact]
    public void Failures_of_an_unavailable_database_are_shown_but_not_counted()
    {
        var engine = CreateEngine();
        for (int i = 0; i < 10; i++)
        {
            engine.Process(Sql("198.51.100.92", "webshop", detail: "Failed to open the explicitly specified database 'shop'.", counted: false, secondsOffset: i * 5));
        }

        Assert.Equal(0, db.GetRecord("198.51.100.92")?.FailedCount ?? 0);
        Assert.NotEmpty(StoredActivity(ActivityType.Ignored));
    }

    [Fact]
    public void Ban_forever_turns_an_existing_ban_permanent_without_escalating()
    {
        var engine = CreateEngine();
        engine.BanManually("198.51.100.83", null, "test");
        engine.BanManually("198.51.100.83", TimeSpan.Zero, "Banned forever by an administrator");

        var record = db.GetRecord("198.51.100.83")!;
        Assert.True(record.IsBanned);
        Assert.Null(record.BanEndUtc);
        Assert.Equal(1, record.BanLevel);
        Assert.Equal(1, db.GetDashboardStats(time.Now).TotalBansAllTime);
        Assert.Contains(activity, a => a.Type == ActivityType.Banned && a.Message!.StartsWith("Ban changed to forever", StringComparison.Ordinal));
    }

    [Fact]
    public void Dashboard_statistics()
    {
        var engine = CreateEngine();
        for (int i = 0; i < 3; i++)
        {
            engine.Process(Failed("198.51.100.90"));
        }

        var stats = db.GetDashboardStats(time.Now);
        Assert.Equal(3, stats.FailedLast24h);
        Assert.Equal(1, stats.BansLast24h);
        Assert.Equal(1, stats.ActiveBans);
        Assert.Equal(1, stats.TotalBansAllTime);
        Assert.Equal(24, stats.HourlyFailed.Count);
        Assert.Equal(3, stats.HourlyFailed[^1]);
        Assert.Equal("RDP", Assert.Single(stats.TopSources).Name);
        Assert.Equal("US", Assert.Single(stats.TopCountries).Name);
    }

    public void Dispose()
    {
        db.Dispose();
        dir.Dispose();
    }
}
