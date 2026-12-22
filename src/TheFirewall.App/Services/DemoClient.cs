using System.Windows.Threading;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Data;
using TheFirewall.Core.Feeds;
using TheFirewall.Core.Geo;
using TheFirewall.Core.Ipc;
using TheFirewall.Core.Monitoring;
using TheFirewall.Core.Service;

namespace TheFirewall.App.Services;

/// <summary>
/// Simulated service used with --demo: lets people explore the UI (and lets CI render screenshots)
/// without installing the Windows service. All data is made up.
/// </summary>
public sealed class DemoClient : IFirewallClient
{
    private static readonly string[] CountryPool = ["CN", "RU", "US", "BR", "IN", "VN", "NL", "DE", "KR", "ID", "IR", "UA", "TR", "FR", "SG"];
    private static readonly string[] UserPool = ["administrator", "admin", "user", "test", "sa", "guest", "backup", "scanner", "sqladmin", "support", "root", "office"];
    private static readonly (string Source, int Weight)[] SourcePool = [("RDP", 60), ("MSSQL", 15), ("SSH", 12), ("MSExchange", 6), ("FTP", 4), ("RDWeb", 3)];

    private readonly Dispatcher dispatcher;
    private readonly Random random;
    private readonly List<ActivityEntry> activity = [];
    private readonly Dictionary<string, IPRecord> records = new(StringComparer.OrdinalIgnoreCase);
    private readonly DateTimeOffset started = DateTimeOffset.UtcNow.AddDays(-3).AddHours(-4);
    private readonly bool live;
    private FirewallSettings settings;
    private DispatcherTimer? timer;
    private long nextId = 1;
    private long totalBans = 1873;

    public DemoClient(Dispatcher dispatcher, bool live = true, int seed = 42)
    {
        this.dispatcher = dispatcher;
        this.live = live;
        random = new Random(seed);
        settings = CreateSettings();
        Seed();
    }

    public bool IsConnected => true;

    public bool CanMakeChanges => true;

    public string? ServiceVersion => "1.0.0 (demo)";

    public ServiceStatusDto? LastStatus { get; private set; }

    public bool IsDemo => true;

    public event EventHandler? ConnectionChanged;

    public event EventHandler<ActivityEntry>? ActivityReceived;

    public event EventHandler<ServiceStatusDto>? StatusReceived;

    // The simulation never edits or removes entries.
    public event EventHandler<ActivityEntry>? ActivityUpdated
    {
        add { }
        remove { }
    }

    public event EventHandler<IReadOnlyList<long>>? ActivityRemoved
    {
        add { }
        remove { }
    }

    public void Start()
    {
        LastStatus = BuildStatus();
        dispatcher.InvokeAsync(() =>
        {
            ConnectionChanged?.Invoke(this, EventArgs.Empty);
            StatusReceived?.Invoke(this, LastStatus);
        });

        if (live)
        {
            timer = new DispatcherTimer(DispatcherPriority.Background, dispatcher) { Interval = TimeSpan.FromSeconds(2.5) };
            timer.Tick += (_, _) => SimulateAttack();
            timer.Start();
        }
    }

    public Task StopAsync()
    {
        timer?.Stop();
        return Task.CompletedTask;
    }

    // ------------------------------------------------------------------ Simulation

    private static FirewallSettings CreateSettings()
    {
        var s = new FirewallSettings();
        s.Whitelist.Add(new AddressEntry { Value = "203.0.113.0/24", Comment = "Head office", AddedUtc = DateTimeOffset.UtcNow.AddDays(-40) });
        s.Whitelist.Add(new AddressEntry { Value = "198.51.100.17", Comment = "Monitoring (uptime checks)", AddedUtc = DateTimeOffset.UtcNow.AddDays(-12) });
        s.Whitelist.Add(new AddressEntry
        {
            Value = "192.0.2.44",
            Comment = "Home",
            AddedBy = "Alex (temporary access page)",
            AddedUtc = DateTimeOffset.UtcNow.AddDays(-2),
            ExpiresUtc = DateTimeOffset.UtcNow.AddDays(28),
        });
        s.Blacklist.Add(new AddressEntry { Value = "45.141.84.0/24", Comment = "Known RDP brute-force network", AddedUtc = DateTimeOffset.UtcNow.AddDays(-5) });
        s.CustomRules.Add(new CustomFirewallRule
        {
            Id = "demo-rdp",
            Name = "Remote Desktop from office only",
            Description = "Only the office network may reach RDP.",
            Action = RuleAction.Allow,
            Protocol = RuleProtocol.Tcp,
            LocalPorts = "3389",
            RemoteAddresses = "203.0.113.0/24",
        });
        s.CustomRules.Add(new CustomFirewallRule
        {
            Id = "demo-smb",
            Name = "Block SMB from the internet",
            Action = RuleAction.Block,
            Protocol = RuleProtocol.Tcp,
            LocalPorts = "445",
            RemoteAddresses = "Internet",
        });
        s.CustomRules.Add(new CustomFirewallRule
        {
            Id = "demo-telnet",
            Name = "Block outbound Telnet",
            Enabled = false,
            Action = RuleAction.Block,
            Direction = RuleDirection.Outbound,
            Protocol = RuleProtocol.Tcp,
            RemotePorts = "23",
        });
        s.IpGroups.Add(new IpGroup
        {
            Id = "demo-group-office",
            Name = "Office",
            Description = "Head office and the VPN gateway.",
            Entries =
            [
                new IpGroupEntry { Name = "Head office", Value = "203.0.113.0/24" },
                new IpGroupEntry { Name = "VPN gateway", Value = "198.51.100.7" },
            ],
        });
        s.IpGroups.Add(new IpGroup
        {
            Id = "demo-group-admins",
            Name = "Admins at home",
            Description = "Home connections with changing addresses.",
            Entries =
            [
                new IpGroupEntry { Name = "Kaizar's home", Value = "kaizar-home.ddns.net" },
                new IpGroupEntry { Name = "Backup admin", Value = "backup-admin.example.net" },
                new IpGroupEntry { Name = "Monitoring", Value = "198.51.100.17" },
            ],
        });
        s.IpGroups.Add(new IpGroup
        {
            Id = "demo-group-partners",
            Name = "EU partners",
            Entries = [new IpGroupEntry { Name = "Partner NOC", Value = "192.0.2.128/25" }],
            Countries = ["DE", "FR", "NL"],
        });
        s.WhitelistGroups = ["demo-group-office"];
        s.Ports.Add(new PortRule
        {
            Id = "demo-port-rdp",
            Name = "Remote Desktop",
            Protocol = RuleProtocol.Any,
            Ports = "3389",
            Access = PortAccess.Restricted,
            AllowedGroups = ["demo-group-office", "demo-group-admins"],
            AllowedCountries = ["US"],
            AllowTemporaryAccess = true,
        });
        s.Ports.Add(new PortRule { Id = "demo-port-sql", Name = "SQL Server", Protocol = RuleProtocol.Tcp, Ports = "1433", Access = PortAccess.Nobody });
        s.Ports.Add(new PortRule
        {
            Id = "demo-port-ssh",
            Name = "SSH",
            Protocol = RuleProtocol.Tcp,
            Ports = "22",
            Access = PortAccess.Everyone,
            Schedule = new PortSchedule { Enabled = true, Days = WeekDays.Weekdays, From = "08:00", To = "18:00" },
        });
        s.Ports.Add(new PortRule
        {
            Id = "demo-port-winrm",
            Name = "Remote management (WinRM)",
            Protocol = RuleProtocol.Tcp,
            Ports = "5985-5986",
            Access = PortAccess.Nobody,
            OpenUntilUtc = DateTimeOffset.UtcNow.AddMinutes(95),
        });
        s.Ports.Add(new PortRule
        {
            Id = "demo-port-backup",
            Name = "Backup console",
            Protocol = RuleProtocol.Tcp,
            Ports = "9392",
            Access = PortAccess.Nobody,
            AllowTemporaryAccess = true,
        });
        s.Ports.Add(new PortRule { Id = "demo-port-web", Name = "Web server", Protocol = RuleProtocol.Tcp, Ports = "80,443", Access = PortAccess.Everyone });
        s.Access = new AccessSettings
        {
            Enabled = true,
            Port = 8443,
            MaxMinutes = 480,
            DefaultMinutes = 120,
            AllowWhitelist = true,
            WhitelistDays = 30,
            Users =
            [
                new AccessUser { Id = "demo-user-alex", Name = "Alex", CreatedUtc = DateTimeOffset.UtcNow.AddDays(-40) },
                new AccessUser { Id = "demo-user-sam", Name = "Sam (IT support)", CreatedUtc = DateTimeOffset.UtcNow.AddDays(-12) },
                new AccessUser { Id = "demo-user-night", Name = "Night shift", Enabled = false, CreatedUtc = DateTimeOffset.UtcNow.AddDays(-90) },
            ],
        };
        s.UserNames.InstantBanUserNames = ["root", "test", "guest"];
        s.CountryBlocking.Countries = ["KP", "RU"];
        s.ThreatFeeds[0].Enabled = true;
        return s;
    }

    private void Seed()
    {
        var now = DateTimeOffset.UtcNow;

        // Three days of history with a busier night.
        for (int i = 0; i < 900; i++)
        {
            var minutesAgo = Math.Pow(random.NextDouble(), 1.6) * 60 * 24 * 3;
            var time = now.AddMinutes(-minutesAgo);
            var ip = RandomIp();
            AddActivityInternal(new ActivityEntry
            {
                TimeUtc = time,
                Type = ActivityType.FailedLogin,
                IPAddress = ip,
                Country = CountryOf(ip),
                Source = RandomSource(),
                UserName = UserPool[random.Next(UserPool.Length)],
                Message = $"Failed login {random.Next(1, 6)}/5",
            }, raise: false);
        }

        for (int i = 0; i < 64; i++)
        {
            var ip = RandomIp();
            var bannedAt = now.AddMinutes(-Math.Pow(random.NextDouble(), 1.4) * 60 * 24 * 2);
            var level = random.Next(10) == 0 ? 2 : 1;
            var record = new IPRecord
            {
                IPAddress = ip,
                Country = CountryOf(ip),
                Source = RandomSource(),
                FailedCount = 5 + random.Next(0, 40),
                IsBanned = true,
                BanStartUtc = bannedAt,
                BanEndUtc = random.Next(15) == 0 ? null : bannedAt.AddDays(level == 1 ? 1 : 7),
                BanLevel = level,
                BanReason = "5 failed logins via RDP",
                LastActivityUtc = bannedAt,
                LastFailedUtc = bannedAt,
                FirstFailedUtc = bannedAt.AddMinutes(-random.Next(1, 30)),
            };
            record.AddUserName(UserPool[random.Next(UserPool.Length)]);
            record.AddUserName(UserPool[random.Next(UserPool.Length)]);
            records[ip] = record;
            AddActivityInternal(new ActivityEntry
            {
                TimeUtc = bannedAt,
                Type = ActivityType.Banned,
                IPAddress = ip,
                Country = record.Country,
                Source = record.Source,
                UserName = record.UserNames?.Split(',')[0],
                Message = $"Banned for {(level == 1 ? "1 day" : "7 days")}: 5 failed logins via {record.Source}",
            }, raise: false);
        }

        for (int i = 0; i < 18; i++)
        {
            var ip = RandomIp();
            var last = now.AddMinutes(-random.Next(1, 600));
            var record = new IPRecord
            {
                IPAddress = ip,
                Country = CountryOf(ip),
                Source = RandomSource(),
                FailedCount = random.Next(1, 5),
                LastFailedUtc = last,
                FirstFailedUtc = last.AddMinutes(-random.Next(1, 20)),
                LastActivityUtc = last,
            };
            record.AddUserName(UserPool[random.Next(UserPool.Length)]);
            records[ip] = record;
        }

        AddActivityInternal(new ActivityEntry { TimeUtc = now.AddMinutes(-42), Type = ActivityType.SuccessfulLogin, IPAddress = "203.0.113.24", Country = "US", Source = "RDP", UserName = "alice", Message = "Successful sign-in" }, false);
        AddActivityInternal(new ActivityEntry { TimeUtc = now.AddHours(-3), Type = ActivityType.SuccessfulLogin, IPAddress = "203.0.113.31", Country = "US", Source = "SSH", UserName = "deploy", Message = "Successful sign-in" }, false);
        AddActivityInternal(new ActivityEntry { TimeUtc = now.AddHours(-5), Type = ActivityType.Ignored, IPAddress = "192.168.1.40", Source = "RDP", UserName = "bob", Message = "Failed login from a local network address (not counted)" }, false);
        AddActivityInternal(new ActivityEntry { TimeUtc = now.AddMinutes(-1), Type = ActivityType.SuccessfulLogin, IPAddress = "203.0.113.90", Country = "US", Source = "MSSQL", UserName = "webshop", Message = "Successful sign-in" }, false);
        AddActivityInternal(new ActivityEntry { TimeUtc = now.AddMinutes(-2), Type = ActivityType.SuccessfulLogin, Source = "MSSQL", UserName = "reports", Message = "Successful sign-in from this computer" }, false);
        AddActivityInternal(new ActivityEntry { TimeUtc = now.AddMinutes(-3), Type = ActivityType.FailedLogin, IPAddress = "45.227.254.18", Country = "PA", Source = "MSSQL", UserName = "sa", Message = "Failed login 3/5: Password did not match that for the login provided." }, false);
        activity.Sort((a, b) => b.TimeUtc.CompareTo(a.TimeUtc));
    }

    private void SimulateAttack()
    {
        var now = DateTimeOffset.UtcNow;
        string ip;
        IPRecord? record = records.Values.Where(r => !r.IsBanned && r.FailedCount > 0).OrderBy(_ => random.Next()).FirstOrDefault();
        if (record is null || random.Next(3) == 0)
        {
            ip = RandomIp();
            record = new IPRecord { IPAddress = ip, Country = CountryOf(ip), Source = RandomSource(), LastActivityUtc = now };
            records[ip] = record;
        }

        ip = record.IPAddress;
        var user = UserPool[random.Next(UserPool.Length)];
        record.FailedCount++;
        record.LastFailedUtc = now;
        record.FirstFailedUtc ??= now;
        record.AddUserName(user);
        AddActivityInternal(new ActivityEntry
        {
            TimeUtc = now,
            Type = ActivityType.FailedLogin,
            IPAddress = ip,
            Country = record.Country,
            Source = record.Source,
            UserName = user,
            Message = $"Failed login {Math.Min(record.FailedCount, 5)}/5",
        }, raise: true);

        if (record.FailedCount >= 5)
        {
            Ban(record, $"5 failed logins via {record.Source}", TimeSpan.FromDays(1), user);
        }
    }

    private void Ban(IPRecord record, string reason, TimeSpan? duration, string? user)
    {
        var now = DateTimeOffset.UtcNow;
        record.IsBanned = true;
        record.BanLevel++;
        record.BanStartUtc = now;
        record.BanEndUtc = duration is { } d && d > TimeSpan.Zero ? now + d : null;
        record.BanReason = reason;
        totalBans++;
        AddActivityInternal(new ActivityEntry
        {
            TimeUtc = now,
            Type = ActivityType.Banned,
            IPAddress = record.IPAddress,
            Country = record.Country,
            Source = record.Source,
            UserName = user,
            Message = $"Banned {(record.BanEndUtc is null ? "permanently" : "for " + Core.Engine.TimeFormat.Duration(duration))}: {reason}",
        }, raise: true);
        PushStatus();
    }

    private void AddActivityInternal(ActivityEntry entry, bool raise)
    {
        entry.Id = nextId++;
        activity.Insert(0, entry);
        if (activity.Count > 5000)
        {
            activity.RemoveAt(activity.Count - 1);
        }

        if (raise)
        {
            ActivityReceived?.Invoke(this, entry);
        }
    }

    private void PushStatus()
    {
        LastStatus = BuildStatus();
        StatusReceived?.Invoke(this, LastStatus);
    }

    private string RandomIp()
    {
        int a;
        do
        {
            a = random.Next(1, 223);
        }
        while (a is 10 or 127 or 172 or 192 or 100 or 169 or 203 or 198);

        return $"{a}.{random.Next(0, 256)}.{random.Next(0, 256)}.{random.Next(1, 255)}";
    }

    private string CountryOf(string ip)
    {
        var hash = ip.Aggregate(17, (h, c) => (h * 31) + c);
        var weighted = Math.Abs(hash % 100);
        return weighted < 34 ? "CN" : weighted < 50 ? "RU" : weighted < 60 ? "US" : CountryPool[Math.Abs(hash / 7) % CountryPool.Length];
    }

    private string RandomSource()
    {
        int total = SourcePool.Sum(s => s.Weight);
        int pick = random.Next(total);
        foreach (var (source, weight) in SourcePool)
        {
            if (pick < weight)
            {
                return source;
            }

            pick -= weight;
        }

        return "RDP";
    }

    private ServiceStatusDto BuildStatus() => new()
    {
        Version = "1.0.0",
        MachineName = "DEMO-SERVER",
        StartedUtc = started,
        ProtectionEnabled = settings.ProtectionEnabled,
        ActiveBans = records.Values.Count(r => r.IsBanned),
        FirewallName = "Windows Defender Firewall",
        FirewallRuleCount = 9,
        BlockedEntryCount = records.Values.Count(r => r.IsBanned) + 1 + 4_812,
        LastFirewallSyncUtc = DateTimeOffset.UtcNow.AddSeconds(-20),
        GeoDatabaseAvailable = true,
        GeoDatabaseVersion = DateTimeOffset.UtcNow.ToString("yyyy-MM"),
        ActiveSources = 6,
        DataDirectory = @"C:\ProgramData\TheFirewall",
        Warnings = settings.ProtectionEnabled ? [] : ["Protection is paused. Failed logins are recorded but nothing is banned."],
    };

    // ------------------------------------------------------------------ IFirewallClient

    public Task<ServiceStatusDto> GetStatusAsync() => Task.FromResult(LastStatus = BuildStatus());

    public Task<DashboardStats> GetStatsAsync()
    {
        var now = DateTimeOffset.UtcNow;
        var dayAgo = now.AddDays(-1);
        var stats = new DashboardStats
        {
            FailedLast24h = activity.Count(a => a.Type == ActivityType.FailedLogin && a.TimeUtc >= dayAgo),
            BansLast24h = activity.Count(a => a.Type == ActivityType.Banned && a.TimeUtc >= dayAgo),
            SuccessfulLast24h = activity.Count(a => a.Type == ActivityType.SuccessfulLogin && a.TimeUtc >= dayAgo),
            ActiveBans = records.Values.Count(r => r.IsBanned),
            WatchedAddresses = records.Values.Count(r => !r.IsBanned && r.FailedCount > 0),
            TotalBansAllTime = totalBans,
        };

        var hourStart = new DateTimeOffset(now.Year, now.Month, now.Day, now.Hour, 0, 0, TimeSpan.Zero).AddHours(-23);
        for (int h = 0; h < 24; h++)
        {
            var from = hourStart.AddHours(h);
            var to = from.AddHours(1);
            stats.HourlyFailed.Add(activity.Count(a => a.Type == ActivityType.FailedLogin && a.TimeUtc >= from && a.TimeUtc < to));
            stats.HourlyBans.Add(activity.Count(a => a.Type == ActivityType.Banned && a.TimeUtc >= from && a.TimeUtc < to));
        }

        var dayStart = new DateTimeOffset(now.Year, now.Month, now.Day, 0, 0, 0, TimeSpan.Zero).AddDays(-29);
        for (int d = 0; d < 30; d++)
        {
            var from = dayStart.AddDays(d);
            stats.DailyFailed.Add(activity.Count(a => a.Type == ActivityType.FailedLogin && a.TimeUtc >= from && a.TimeUtc < from.AddDays(1)));
        }

        var recent = activity.Where(a => a.Type == ActivityType.FailedLogin && a.TimeUtc >= dayAgo).ToList();
        stats.TopCountries = Top(recent.Select(a => a.Country));
        stats.TopSources = Top(recent.Select(a => a.Source));
        stats.TopUserNames = Top(recent.Select(a => a.UserName));
        stats.TopAddresses = Top(recent.Select(a => a.IPAddress));
        return Task.FromResult(stats);

        static List<NamedCount> Top(IEnumerable<string?> values) => values.Where(v => !string.IsNullOrEmpty(v))
            .GroupBy(v => v!).Select(g => new NamedCount { Name = g.Key, Count = g.Count() }).OrderByDescending(n => n.Count).Take(8).ToList();
    }

    public Task<List<ActivityEntry>> QueryActivityAsync(ActivityQuery query)
    {
        IEnumerable<ActivityEntry> result = activity;
        if (query.SinceUtc is { } since)
        {
            result = result.Where(a => a.TimeUtc >= since);
        }

        if (query.BeforeId is { } before)
        {
            result = result.Where(a => a.Id < before);
        }

        if (query.Types is { Count: > 0 } types)
        {
            result = result.Where(a => types.Contains(a.Type));
        }

        if (!string.IsNullOrWhiteSpace(query.IPAddress))
        {
            result = result.Where(a => a.IPAddress == query.IPAddress);
        }

        if (!string.IsNullOrWhiteSpace(query.Search))
        {
            var s = query.Search.Trim();
            result = result.Where(a => (a.IPAddress?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
                                       (a.UserName?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
                                       (a.Source?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false) ||
                                       (a.Message?.Contains(s, StringComparison.OrdinalIgnoreCase) ?? false));
        }

        return Task.FromResult(result.Take(query.Limit).ToList());
    }

    public Task<List<IPRecord>> GetBansAsync() => Task.FromResult(records.Values.Where(r => r.IsBanned).OrderByDescending(r => r.BanStartUtc).ToList());

    public Task<List<IPRecord>> GetWatchedAsync(int limit = 1000) =>
        Task.FromResult(records.Values.Where(r => !r.IsBanned && r.FailedCount > 0).OrderByDescending(r => r.LastFailedUtc).Take(limit).ToList());

    public Task BanAsync(BanRequest request)
    {
        var ip = Core.Networking.IPUtility.NormalizeText(request.IPAddress) ?? throw new IpcException($"'{request.IPAddress}' is not a valid IP address.");
        if (!records.TryGetValue(ip, out var record))
        {
            record = new IPRecord { IPAddress = ip, Country = CountryOf(ip), Source = "Manual", LastActivityUtc = DateTimeOffset.UtcNow };
            records[ip] = record;
        }

        TimeSpan? duration = request.DurationMinutes switch { null => TimeSpan.FromDays(1), 0 => null, var m => TimeSpan.FromMinutes(m.Value) };
        Ban(record, string.IsNullOrWhiteSpace(request.Reason) ? "Banned manually" : request.Reason!, duration, null);
        record.Manual = true;
        return Task.CompletedTask;
    }

    public Task<int> UnbanAsync(UnbanRequest request)
    {
        int count = 0;
        foreach (var ip in request.IPAddresses)
        {
            if (records.TryGetValue(ip, out var record) && record.IsBanned)
            {
                record.IsBanned = false;
                record.FailedCount = 0;
                record.BanEndUtc = null;
                count++;
                AddActivityInternal(new ActivityEntry { TimeUtc = DateTimeOffset.UtcNow, Type = ActivityType.Unbanned, IPAddress = ip, Country = record.Country, Message = "Unbanned manually" }, true);
            }

            if (request.AddToWhitelist)
            {
                settings.Whitelist.Add(new AddressEntry { Value = ip, Comment = request.Comment ?? "Added from the ban list" });
            }
        }

        PushStatus();
        return Task.FromResult(count);
    }

    public Task<int> ClearBansAsync()
    {
        var banned = records.Values.Where(r => r.IsBanned).Select(r => r.IPAddress).ToList();
        return UnbanAsync(new UnbanRequest { IPAddresses = banned });
    }

    public Task<int> ImportBansAsync(ImportBansRequest request)
    {
        foreach (var record in request.Bans.Where(b => b.IsBanned))
        {
            records[record.IPAddress] = record;
        }

        PushStatus();
        return Task.FromResult(request.Bans.Count);
    }

    public Task<LookupResult> LookupAsync(string ip)
    {
        records.TryGetValue(ip, out var record);
        return Task.FromResult(new LookupResult
        {
            IPAddress = ip,
            Country = record?.Country ?? CountryOf(ip),
            Record = record,
            IsWhitelisted = settings.Whitelist.Any(w => w.Value == ip),
            RecentActivity = activity.Where(a => a.IPAddress == ip).Take(50).ToList(),
        });
    }

    public Task<FirewallSettings> GetSettingsAsync() => Task.FromResult(SettingsStore.Clone(settings));

    public Task<SaveSettingsResponse> SaveSettingsAsync(FirewallSettings newSettings)
    {
        SettingsStore.Normalize(newSettings);
        var errors = SettingsStore.Validate(newSettings);
        if (errors.Count > 0)
        {
            return Task.FromResult(new SaveSettingsResponse { Errors = errors });
        }

        bool protectionChanged = settings.ProtectionEnabled != newSettings.ProtectionEnabled;
        settings = SettingsStore.Clone(newSettings);
        accessGrants.RemoveAll(g => !settings.Access.Enabled || !settings.Access.Users.Any(u => u.Id == g.UserId && u.Enabled) ||
                                    !settings.Ports.Any(p => p.AllowTemporaryAccess && g.PortIds.Contains(p.Id)));
        if (protectionChanged)
        {
            AddActivityInternal(new ActivityEntry { TimeUtc = DateTimeOffset.UtcNow, Type = ActivityType.Info, Message = settings.ProtectionEnabled ? "Protection resumed." : "Protection paused." }, true);
        }

        PushStatus();
        return Task.FromResult(new SaveSettingsResponse { Saved = true });
    }

    public async Task<ServiceStatusDto> SetProtectionAsync(bool enabled)
    {
        var copy = SettingsStore.Clone(settings);
        copy.ProtectionEnabled = enabled;
        await SaveSettingsAsync(copy);
        return LastStatus!;
    }

    public Task<List<SourceInfoDto>> GetSourcesAsync()
    {
        var active = new HashSet<string>(["rdp-logon", "rdp-rdpcorets", "mssql", "ssh-openssh", "rdp-success", "ssh-success", "custom-eventlog", "custom-logfile", "exchange-protocol", "iis-ftp", "rdweb"]);
        var list = SourceCatalog.GetEffective(settings).Select(def => new SourceInfoDto
        {
            Definition = def,
            IsBuiltIn = def.IsBuiltIn,
            Status = new SourceStatus
            {
                SourceId = def.Id,
                State = !def.Enabled ? SourceState.Disabled : active.Contains(def.Id) ? SourceState.Active : SourceState.NotDetected,
                Message = def.Enabled && !active.Contains(def.Id) ? (def.Kind == LogSourceKind.EventLog ? $"The event log '{def.LogName}' does not exist on this computer." : "Log folder not found on this computer.") : null,
                EventsDetected = active.Contains(def.Id) ? random.Next(0, 4000) : 0,
                LastEventUtc = active.Contains(def.Id) ? DateTimeOffset.UtcNow.AddMinutes(-random.Next(1, 300)) : null,
            },
        }).ToList();
        return Task.FromResult(list);
    }

    public Task<SourceTestResult> TestSourceAsync(SourceTestRequest request) => Task.FromResult(FirewallCoordinator.TestSource(request));

    public Task<List<CountryDto>> GetCountriesAsync() =>
        Task.FromResult(Countries.All.Select(c => new CountryDto { Code = c.Code, Name = c.Name, Region = c.Region, RangeCount = ((c.Code[0] * 37) + (c.Code[1] * 11)) % 3000 + 5 }).ToList());

    public Task<ServiceStatusDto> UpdateGeoAsync() => GetStatusAsync();

    public Task<List<FeedInfoDto>> GetFeedsAsync() => Task.FromResult(settings.ThreatFeeds.Select(f => new FeedInfoDto
    {
        Feed = f,
        Status = new ThreatFeedStatus
        {
            FeedId = f.Id,
            EntryCount = f.Enabled ? 1_482 : 0,
            LastUpdatedUtc = f.Enabled ? DateTimeOffset.UtcNow.AddHours(-2) : null,
        },
    }).ToList());

    public Task<List<FeedInfoDto>> RefreshFeedsAsync() => GetFeedsAsync();

    public Task<List<TheFirewall.Core.Networking.HostNameState>> GetHostNamesAsync() => Task.FromResult(new List<TheFirewall.Core.Networking.HostNameState>
    {
        new() { Host = "kaizar-home.ddns.net", Addresses = ["192.0.2.44"], LastResolvedUtc = DateTimeOffset.UtcNow.AddMinutes(-3), LastAttemptUtc = DateTimeOffset.UtcNow.AddMinutes(-3) },
        new() { Host = "backup-admin.example.net", LastAttemptUtc = DateTimeOffset.UtcNow.AddMinutes(-3), Error = "The name was not found." },
    });

    public Task<IpGroupAddresses> ExpandIpGroupsAsync(IReadOnlyList<string> groupIds)
    {
        var expansion = IpGroups.Expand(IpGroups.Find(settings, groupIds),
            host => host == "kaizar-home.ddns.net" ? [System.Net.IPAddress.Parse("192.0.2.44")] : null);
        return Task.FromResult(new IpGroupAddresses
        {
            Addresses = [.. expansion.Ranges.Select(r => r.ToFirewallString())],
            UnresolvedHosts = expansion.UnresolvedHosts,
            CountriesMissing = expansion.Countries.Count > 0,
        });
    }

    // ---- Temporary access
    private readonly List<TheFirewall.Core.Access.AccessGrant> accessGrants =
    [
        new()
        {
            Id = "demo-grant-sam",
            UserId = "demo-user-sam",
            UserName = "Sam (IT support)",
            Address = "203.0.113.45",
            PortIds = ["demo-port-rdp"],
            PortNames = ["Remote Desktop"],
            CreatedUtc = DateTimeOffset.UtcNow.AddMinutes(-45),
            ExpiresUtc = DateTimeOffset.UtcNow.AddMinutes(75),
        },
    ];

    private readonly HashSet<string> accessSecrets = ["demo-user-alex", "demo-user-sam", "demo-user-night"];

    public Task<TheFirewall.Core.Access.AccessStatus> GetAccessStatusAsync()
    {
        accessGrants.RemoveAll(g => g.ExpiresUtc <= DateTimeOffset.UtcNow || !settings.Access.Enabled);
        var custom = string.IsNullOrEmpty(settings.Access.CertificateThumbprint)
            ? null
            : DemoCertificates.FirstOrDefault(c => c.Thumbprint == settings.Access.CertificateThumbprint);
        return Task.FromResult(new TheFirewall.Core.Access.AccessStatus
        {
            Enabled = settings.Access.Enabled,
            Port = settings.Access.Port,
            Running = settings.Access.Enabled,
            Certificate = settings.Access.Enabled ? custom ?? DemoSelfSigned : null,
            Urls = settings.Access.Enabled ? [$"https://DEMO-SERVER:{settings.Access.Port}", $"https://192.0.2.10:{settings.Access.Port}"] : [],
            Grants = [.. accessGrants.Select(g => g)],
            UsersWithSecret = [.. accessSecrets],
        });
    }

    private static readonly TheFirewall.Core.Access.AccessCertificateInfo DemoSelfSigned = new()
    {
        Thumbprint = "3F2A9C41D07B5E86A1C4F09E2B7D63A85C1E4F70",
        Subject = "DEMO-SERVER",
        Issuer = "DEMO-SERVER",
        Sha256 = "4E:1B:9A:72:C3:05:DD:8F:61:2A:B7:E4:90:3C:5F:18:A6:D2:7B:0E:C9:44:83:F1:2D:6A:B5:09:E7:3C:58:A1",
        NotAfter = DateTimeOffset.UtcNow.AddYears(4).AddDays(200),
        IsSelfSigned = true,
    };

    private static readonly List<TheFirewall.Core.Access.AccessCertificateInfo> DemoCertificates =
    [
        DemoSelfSigned,
        new()
        {
            Thumbprint = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678",
            Subject = "remote.example.com",
            Issuer = "R11",
            Sha256 = "9C:3E:57:A0:12:BD:44:F8:6E:01:C7:29:D3:85:7A:B6:0F:E2:54:9B:13:C8:6D:A4:F0:27:8E:B1:5D:03:C9:66",
            NotAfter = DateTimeOffset.UtcNow.AddDays(61),
        },
    ];

    public Task<List<TheFirewall.Core.Access.AccessCertificateInfo>> GetAccessCertificatesAsync() => Task.FromResult(DemoCertificates.ToList());

    public async Task<TheFirewall.Core.Access.AccessUserSecret> AddAccessUserAsync(string name)
    {
        var copy = SettingsStore.Clone(settings);
        var user = new AccessUser { Name = name.Trim() };
        copy.Access.Users.Add(user);
        var result = await SaveSettingsAsync(copy);
        if (!result.Saved)
        {
            throw new InvalidOperationException(string.Join(" ", result.Errors));
        }

        return DemoSecret(user);
    }

    public Task<TheFirewall.Core.Access.AccessUserSecret> ResetAccessUserAsync(string userId)
    {
        var user = settings.Access.Users.FirstOrDefault(u => u.Id == userId) ?? throw new InvalidOperationException("That person no longer exists.");
        return Task.FromResult(DemoSecret(user));
    }

    private TheFirewall.Core.Access.AccessUserSecret DemoSecret(AccessUser user)
    {
        accessSecrets.Add(user.Id);
        var secret = TheFirewall.Core.Access.Totp.ToBase32(TheFirewall.Core.Access.Totp.NewSecret());
        return new TheFirewall.Core.Access.AccessUserSecret
        {
            UserId = user.Id,
            Name = user.Name,
            Secret = secret,
            OtpAuthUri = TheFirewall.Core.Access.Totp.OtpAuthUri("TheFirewall DEMO-SERVER", user.Name, secret),
        };
    }

    public Task RevokeAccessAsync(string grantId)
    {
        var grant = accessGrants.FirstOrDefault(g => g.Id == grantId);
        if (grant is not null)
        {
            accessGrants.Remove(grant);
            AddActivityInternal(new ActivityEntry { TimeUtc = DateTimeOffset.UtcNow, Type = ActivityType.Info, Message = $"Temporary access for {grant.UserName} ({grant.Address}) was closed." }, true);
        }

        return Task.CompletedTask;
    }

    // ---- Security checklist
    private readonly TheFirewall.Core.Security.SecurityFacts securityFacts = new()
    {
        Os = new TheFirewall.Core.Security.OsSecurityFacts
        {
            RdpEnabled = true,
            RdpPort = 3389,
            RdpNlaRequired = true,
            LockoutThreshold = 0,
            MinPasswordLength = 8,
            AdminName = "Administrator",
            AdminEnabled = true,
            GuestEnabled = false,
            Smb1Enabled = false,
            LogonFailureAudited = true,
        },
        FirewallProfiles =
        [
            new TheFirewall.Core.WindowsFirewall.WfProfileStatus { Profile = TheFirewall.Core.WindowsFirewall.WfProfile.Domain, Enabled = true },
            new TheFirewall.Core.WindowsFirewall.WfProfileStatus { Profile = TheFirewall.Core.WindowsFirewall.WfProfile.Private, Enabled = true },
            new TheFirewall.Core.WindowsFirewall.WfProfileStatus { Profile = TheFirewall.Core.WindowsFirewall.WfProfile.Public, Enabled = true },
        ],
        ListeningPorts =
        [
            new TheFirewall.Core.Ports.ListeningPort { Protocol = "TCP", Port = 3389, Exposure = TheFirewall.Core.Ports.PortExposure.OpenToSome, ExposureText = "Only Office, Admins at home and United States can connect" },
            new TheFirewall.Core.Ports.ListeningPort { Protocol = "TCP", Port = 445, Exposure = TheFirewall.Core.Ports.PortExposure.LocalOnly },
            new TheFirewall.Core.Ports.ListeningPort { Protocol = "TCP", Port = 3306, ProcessName = "mysqld", Exposure = TheFirewall.Core.Ports.PortExposure.Open },
        ],
        TemporaryAccessReady = true,
    };

    public Task<TheFirewall.Core.Security.SecurityReport> GetSecurityReportAsync(bool refresh)
    {
        securityFacts.ProtectionEnabled = settings.ProtectionEnabled;
        return Task.FromResult(TheFirewall.Core.Security.SecurityChecklist.Evaluate(securityFacts, DateTimeOffset.UtcNow));
    }

    public async Task<TheFirewall.Core.Security.SecurityFixResult> FixSecurityAsync(string checkId, string? value)
    {
        var os = securityFacts.Os;
        string message;
        switch (checkId)
        {
            case "lockout":
                os.LockoutThreshold = TheFirewall.Core.Security.SecurityChecklist.RecommendedLockoutThreshold;
                os.LockoutDurationMinutes = TheFirewall.Core.Security.SecurityChecklist.RecommendedLockoutMinutes;
                message = "Accounts are now locked after 10 wrong passwords (demo).";
                break;
            case "password-length":
                os.MinPasswordLength = TheFirewall.Core.Security.SecurityChecklist.RecommendedPasswordLength;
                message = "New passwords now need at least 12 characters (demo).";
                break;
            case "admin-name":
                if (TheFirewall.Core.Security.SecurityChecklist.CheckAccountName(value) is { } problem)
                {
                    throw new InvalidOperationException(problem);
                }

                os.AdminName = value!.Trim();
                message = $"The Administrator account is now called \"{os.AdminName}\" (demo).";
                break;
            case "rdp-port":
                if (TheFirewall.Core.Security.SecurityChecklist.CheckRdpPort(value, os.RdpPort ?? 3389, securityFacts.ListeningPorts, 8443) is { } portProblem)
                {
                    throw new InvalidOperationException(portProblem);
                }

                os.RdpPort = int.Parse(value!, System.Globalization.CultureInfo.InvariantCulture);
                securityFacts.ListeningPorts[0].Port = os.RdpPort.Value;
                message = $"Remote Desktop moved to port {os.RdpPort} (demo).";
                break;
            case "exposed-3306":
                securityFacts.ListeningPorts[2].Exposure = TheFirewall.Core.Ports.PortExposure.LocalOnly;
                message = "MySQL / MariaDB closed (demo).";
                break;
            case "protection":
                await SetProtectionAsync(true);
                message = "Protection resumed.";
                break;
            default:
                message = "Fixed (demo).";
                break;
        }

        AddActivityInternal(new ActivityEntry { TimeUtc = DateTimeOffset.UtcNow, Type = ActivityType.Info, Message = "Security checklist: " + message }, true);
        return new TheFirewall.Core.Security.SecurityFixResult { Message = message, Report = await GetSecurityReportAsync(true) };
    }

    private DemoWindowsFirewall? windowsFirewall;

    private DemoWindowsFirewall WindowsFirewall => windowsFirewall ??= new DemoWindowsFirewall(new Random(7));

    public Task<TheFirewall.Core.WindowsFirewall.WfStatus> GetWindowsFirewallStatusAsync() => Task.FromResult(WindowsFirewall.Status());

    public Task<List<TheFirewall.Core.WindowsFirewall.WfRule>> GetWindowsFirewallRulesAsync() => Task.FromResult(WindowsFirewall.Rules());

    public Task<TheFirewall.Core.WindowsFirewall.WfLogResponse> GetWindowsFirewallLogAsync(int limit) => Task.FromResult(WindowsFirewall.Log(limit));

    public Task<List<TheFirewall.Core.WindowsFirewall.WfBackupInfo>> GetWindowsFirewallBackupsAsync() => Task.FromResult(WindowsFirewall.Backups());

    public Task<TheFirewall.Core.WindowsFirewall.WfChangeResult> SetWindowsFirewallProfilesAsync(TheFirewall.Core.WindowsFirewall.WfProfileChange change) =>
        Task.FromResult(WindowsFirewall.SetProfiles(change));

    public Task<TheFirewall.Core.WindowsFirewall.WfChangeResult> SaveWindowsFirewallRuleAsync(TheFirewall.Core.WindowsFirewall.WfRuleEdit edit) =>
        Task.FromResult(WindowsFirewall.Save(edit));

    public Task<TheFirewall.Core.WindowsFirewall.WfChangeResult> EnableWindowsFirewallRulesAsync(TheFirewall.Core.WindowsFirewall.WfRuleEnableRequest request) =>
        Task.FromResult(WindowsFirewall.Enable(request));

    public Task<TheFirewall.Core.WindowsFirewall.WfChangeResult> DeleteWindowsFirewallRulesAsync(TheFirewall.Core.WindowsFirewall.WfRuleDeleteRequest request) =>
        Task.FromResult(WindowsFirewall.Delete(request));

    public Task<TheFirewall.Core.WindowsFirewall.WfChangeResult> SetWindowsFirewallGroupAsync(TheFirewall.Core.WindowsFirewall.WfGroupRequest request) =>
        Task.FromResult(WindowsFirewall.SetGroup(request));

    public Task<TheFirewall.Core.WindowsFirewall.WfBackupInfo> CreateWindowsFirewallBackupAsync() => Task.FromResult(WindowsFirewall.Backup());

    public Task<TheFirewall.Core.WindowsFirewall.WfChangeResult> RestoreWindowsFirewallBackupAsync(string fileName) =>
        Task.FromResult(new TheFirewall.Core.WindowsFirewall.WfChangeResult { Changed = 1 });

    public Task DeleteWindowsFirewallBackupAsync(string fileName)
    {
        WindowsFirewall.DeleteBackup(fileName);
        return Task.CompletedTask;
    }

    private readonly TheFirewall.Core.Monitoring.SqlServerInstance sqlServer = new()
    {
        Name = "SQLEXPRESS",
        StartedUtc = DateTimeOffset.UtcNow.AddDays(-9),
        State = TheFirewall.Core.Monitoring.SqlAuditingState.NoSuccesses,
    };

    public Task<List<TheFirewall.Core.Monitoring.SqlServerInstance>> GetSqlServersAsync() =>
        Task.FromResult<List<TheFirewall.Core.Monitoring.SqlServerInstance>>([sqlServer]);

    public Task<List<TheFirewall.Core.Monitoring.SqlServerInstance>> ChangeSqlAuditingAsync(string instance, bool restart)
    {
        sqlServer.AuditLevel = TheFirewall.Core.Monitoring.SqlServerInstance.AuditEverything;
        sqlServer.State = restart ? TheFirewall.Core.Monitoring.SqlAuditingState.Fine : TheFirewall.Core.Monitoring.SqlAuditingState.RestartNeeded;
        return GetSqlServersAsync();
    }

    public Task<TheFirewall.Core.Ports.ListeningPortsResponse> GetListeningPortsAsync()
    {
        const string svchost = @"C:\Windows\System32\svchost.exe";
        static TheFirewall.Core.Ports.ListeningPort P(string protocol, int port, string process, string? path, string[] services, string[] serviceNames,
            params string[] addresses) => new()
        {
            Protocol = protocol,
            Port = port,
            ProcessName = process,
            ProcessPath = path,
            Services = [.. services],
            ServiceNames = [.. serviceNames],
            Addresses = addresses.Length == 0 ? ["0.0.0.0", "::"] : [.. addresses],
            ProcessId = 1000 + port,
        };

        var ports = new List<TheFirewall.Core.Ports.ListeningPort>
        {
            P("TCP", 22, "sshd", @"C:\Windows\System32\OpenSSH\sshd.exe", ["OpenSSH SSH Server"], ["sshd"]),
            P("TCP", 80, "System", "System", [], []),
            P("TCP", 135, "svchost", svchost, ["Remote Procedure Call (RPC)"], ["RpcSs"]),
            P("TCP", 443, "System", "System", [], []),
            P("TCP", 445, "System", "System", [], []),
            P("TCP", 1433, "sqlservr", @"C:\Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Binn\sqlservr.exe", ["SQL Server (MSSQLSERVER)"], ["MSSQLSERVER"]),
            P("TCP", 3306, "mysqld", @"C:\Program Files\MySQL\MySQL Server 8.0\bin\mysqld.exe", ["MySQL80"], ["MySQL80"], "127.0.0.1"),
            P("TCP", 3389, "svchost", svchost, ["Remote Desktop Services"], ["TermService"]),
            P("UDP", 3389, "svchost", svchost, ["Remote Desktop Services"], ["TermService"]),
            P("TCP", 5985, "System", "System", [], []),
            P("TCP", 8080, "node", @"C:\Program Files\nodejs\node.exe", [], []),
            P("UDP", 123, "svchost", svchost, ["Windows Time"], ["W32Time"]),
            P("UDP", 500, "svchost", svchost, ["IKE and AuthIP IPsec Keying Modules"], ["IKEEXT"]),
            P("UDP", 5353, "svchost", svchost, ["DNS Client"], ["Dnscache"]),
        };

        var rules = new List<TheFirewall.Core.Ports.FirewallRuleInfo>
        {
            new() { Name = "Remote Desktop - User Mode (TCP-In)", Enabled = true, Allow = true, Protocol = 6, LocalPorts = "3389", ApplicationName = svchost, ServiceName = "TermService" },
            new() { Name = "OpenSSH SSH Server (sshd)", Enabled = true, Allow = true, Protocol = 6, LocalPorts = "22", ApplicationName = @"C:\Windows\System32\OpenSSH\sshd.exe" },
            new() { Name = "World Wide Web Services (HTTP Traffic-In)", Enabled = true, Allow = true, Protocol = 6, LocalPorts = "80", ApplicationName = "System" },
            new() { Name = "World Wide Web Services (HTTPS Traffic-In)", Enabled = true, Allow = true, Protocol = 6, LocalPorts = "443", ApplicationName = "System" },
            new() { Name = "File and Printer Sharing (SMB-In)", Enabled = true, Allow = true, Protocol = 6, LocalPorts = "445", ApplicationName = "System", RemoteAddresses = "LocalSubnet" },
            new()
            {
                Name = "Old allow list", Enabled = true, Allow = true, Protocol = 17,
                RemoteAddresses = "203.0.113.7/255.255.255.255,203.0.113.40/255.255.255.255,198.51.100.0/255.255.255.0,192.0.2.15/255.255.255.255,192.0.2.88/255.255.255.255,2001:db8:12::/48",
            },
            new() { Name = "Node.js JavaScript Runtime", Enabled = true, Allow = true, Protocol = 6, ApplicationName = @"C:\Program Files\nodejs\node.exe" },
        };

        foreach (var port in ports)
        {
            port.KnownName = TheFirewall.Core.Ports.PortCatalog.GetName(port.Port);
            port.OutsideConnections = (port.Protocol, port.Port) switch
            {
                ("TCP", 443) => ["203.0.113.90", "198.51.100.23", "192.0.2.61", "192.0.2.77", "198.51.100.140"],
                ("TCP", 3389) => ["203.0.113.7"],
                _ => [],
            };
            TheFirewall.Core.Ports.PortReachability.Evaluate(port, rules, new TheFirewall.Core.Ports.FirewallPolicyInfo(), settings, DateTimeOffset.UtcNow, TimeZoneInfo.Local);
        }

        return Task.FromResult(new TheFirewall.Core.Ports.ListeningPortsResponse { Ports = [.. ports.OrderBy(p => p.Port).ThenBy(p => p.Protocol, StringComparer.Ordinal)] });
    }
}
