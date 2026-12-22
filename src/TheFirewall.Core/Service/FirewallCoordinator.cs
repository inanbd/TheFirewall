using System.Globalization;
using System.Net;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using TheFirewall.Core.Access;
using TheFirewall.Core.Actions;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Data;
using TheFirewall.Core.Engine;
using TheFirewall.Core.Feeds;
using TheFirewall.Core.Firewall;
using TheFirewall.Core.Geo;
using TheFirewall.Core.Ipc;
using TheFirewall.Core.Monitoring;
using TheFirewall.Core.Networking;
using TheFirewall.Core.Ports;
using TheFirewall.Core.WindowsFirewall;

namespace TheFirewall.Core.Service;

/// <summary>
/// The heart of the service: owns settings, storage, the ban engine, log monitors and firewall synchronisation.
/// Platform specific pieces (Windows Firewall, event log) are injected.
/// </summary>
public sealed class FirewallCoordinator : IAsyncDisposable
{
    private readonly FirewallPaths paths;
    private readonly IFirewallBackend backend;
    private readonly IReadOnlyList<Func<Action<LoginEvent>, ILoginMonitor>> monitorFactories;
    private readonly ILoggerFactory loggerFactory;
    private readonly ILogger logger;
    private readonly HttpClient http;
    private readonly TimeProvider time;
    private readonly SettingsStore settingsStore;
    private readonly Channel<LoginEvent> events = Channel.CreateBounded<LoginEvent>(new BoundedChannelOptions(100_000)
    {
        FullMode = BoundedChannelFullMode.DropOldest,
        SingleReader = true,
    });

    private readonly Channel<bool> syncRequests = Channel.CreateBounded<bool>(new BoundedChannelOptions(1) { FullMode = BoundedChannelFullMode.DropWrite });
    private readonly SemaphoreSlim firewallLock = new(1, 1);
    private readonly SemaphoreSlim settingsLock = new(1, 1);
    private readonly List<ILoginMonitor> monitors = [];
    private readonly List<string> startupWarnings = [];
    private readonly CancellationTokenSource shutdown = new();
    private readonly List<Task> loops = [];

    private FirewallSettings settings = new();
    private FirewallDatabase? db;
    private BanEngine? engine;
    private FirewallSynchronizer? synchronizer;
    private ThreatFeedService? feeds;
    private GeoIpDatabase? geo;
    private string? geoError;
    private ProcessLauncher? launcher;
    private Dictionary<string, List<string>>? lastBanChunks;
    private (string Key, List<IPAddressRange> Ranges)? countryCache;
    private readonly Dictionary<string, List<IPAddressRange>> portCountryCache = new(StringComparer.Ordinal);
    private HostNameResolver? hosts;
    private AccessSecretStore? accessSecrets;
    private AccessGrantStore? accessGrants;
    private string? lastPortStateKey;
    private int ruleCount;
    private int blockedEntries;
    private DateTimeOffset? lastSyncUtc;
    private string? firewallError;
    private FirewallProfileState profileState = new();
    private DateTimeOffset nextActivityPrune = DateTimeOffset.MinValue;

    public FirewallCoordinator(FirewallPaths paths, IFirewallBackend backend, IEnumerable<Func<Action<LoginEvent>, ILoginMonitor>> monitorFactories,
        ILoggerFactory loggerFactory, HttpClient http, string version, TimeProvider? time = null)
    {
        this.paths = paths;
        this.backend = backend;
        this.monitorFactories = monitorFactories.ToList();
        this.loggerFactory = loggerFactory;
        this.http = http;
        this.time = time ?? TimeProvider.System;
        Version = version;
        logger = loggerFactory.CreateLogger<FirewallCoordinator>();
        settingsStore = new SettingsStore(paths.SettingsFile, logger);
    }

    public string Version { get; }

    public DateTimeOffset StartedUtc { get; private set; }

    /// <summary>Raised for every new activity entry.</summary>
    public event Action<ActivityEntry>? ActivityPublished;

    /// <summary>Raised when an activity entry changed.</summary>
    public event Action<ActivityEntry>? ActivityChanged;

    /// <summary>Raised when activity entries were removed.</summary>
    public event Action<IReadOnlyList<long>>? ActivityDeleted;

    /// <summary>Raised when the overall status changes (protection toggled, firewall synchronised...).</summary>
    public event Action<ServiceStatusDto>? StatusChanged;

    public FirewallSettings Settings => settings;

    public BanEngine Engine => engine ?? throw new InvalidOperationException("The coordinator has not been started.");

    public FirewallDatabase Database => db ?? throw new InvalidOperationException("The coordinator has not been started.");

    /// <summary>Adds a warning that is shown in the app (e.g. auditing could not be enabled).</summary>
    public void AddStartupWarning(string warning)
    {
        lock (startupWarnings)
        {
            startupWarnings.Add(warning);
        }
    }

    public async Task StartAsync(CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(paths.DataDirectory);
        Directory.CreateDirectory(paths.CustomLogsDirectory);
        StartedUtc = time.GetUtcNow();
        settings = settingsStore.Load();
        db = new FirewallDatabase(paths.DatabaseFile);
        geo = GeoIpUpdater.TryLoadInstalled(paths.GeoDirectory, logger);
        launcher = new ProcessLauncher(loggerFactory.CreateLogger<ProcessLauncher>());
        engine = new BanEngine(db, settings, loggerFactory.CreateLogger<BanEngine>(), time, ip => geo?.Lookup(ip));
        synchronizer = new FirewallSynchronizer(backend, db, loggerFactory.CreateLogger<FirewallSynchronizer>());
        feeds = new ThreatFeedService(paths.FeedsDirectory, http, loggerFactory.CreateLogger<ThreatFeedService>(), time);
        feeds.LoadCache(settings.ThreatFeeds);
        hosts = new HostNameResolver(Path.Combine(paths.DataDirectory, "hostnames.json"), loggerFactory.CreateLogger<HostNameResolver>(), time);
        accessSecrets = new AccessSecretStore(Path.Combine(paths.DataDirectory, "secure", "access-secrets.json"),
            loggerFactory.CreateLogger<AccessSecretStore>(), SecureFile);
        accessGrants = new AccessGrantStore(Path.Combine(paths.DataDirectory, "access-grants.json"), loggerFactory.CreateLogger<AccessGrantStore>());
        accessSecrets.Prune(settings.Access.Users.Select(u => u.Id));
        Access = new AccessGate(() => settings, accessSecrets, accessGrants, time, Submit, OnAccessOpened, OnAccessClosed, AddAccessWhitelistAsync);
        ApplyWhitelistGroups();

        engine.ActivityAdded += entry => ActivityPublished?.Invoke(entry);
        engine.ActivityUpdated += entry => ActivityChanged?.Invoke(entry);
        engine.ActivityRemoved += ids => ActivityDeleted?.Invoke(ids);
        engine.BansChanged += RequestFirewallSync;
        engine.AddressBanned += OnBanned;
        engine.AddressUnbanned += OnUnbanned;
        engine.SuccessfulLogin += OnSuccessfulLogin;

        // Rules created with a previous prefix would otherwise linger forever.
        var prefix = FirewallPlanner.SanitizePrefix(settings.General.FirewallRulePrefix);
        var previousPrefix = db.GetMeta("rule_prefix");
        if (previousPrefix is not null && !string.Equals(previousPrefix, prefix, StringComparison.Ordinal))
        {
            TryRemoveRules(previousPrefix);
        }

        db.SetMeta("rule_prefix", prefix);

        if (settings.General.ClearBansOnStartup)
        {
            engine.ClearAllBans();
        }

        monitors.Add(new LogFileMonitor(Submit, db, loggerFactory.CreateLogger<LogFileMonitor>(), time));
        foreach (var factory in monitorFactories)
        {
            try
            {
                monitors.Add(factory(Submit));
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Unable to create a login monitor");
                AddStartupWarning("A login monitor could not be started: " + ex.Message);
            }
        }

        ConfigureMonitors();

        engine.RunHousekeeping();
        await SyncFirewallAsync(cancellationToken).ConfigureAwait(false);
        if (geo is not null)
        {
            _ = Task.Run(BackfillCountries, CancellationToken.None);
        }

        var token = shutdown.Token;
        loops.Add(Task.Run(() => ProcessEventsAsync(token), CancellationToken.None));
        loops.Add(Task.Run(() => CycleLoopAsync(token), CancellationToken.None));
        loops.Add(Task.Run(() => MaintenanceLoopAsync(token), CancellationToken.None));
        loops.Add(Task.Run(() => HostNameLoopAsync(token), CancellationToken.None));

        engine.Log(ActivityType.Info, $"TheFirewall service {Version} started.");
        logger.LogInformation("TheFirewall {Version} started; data directory {Directory}", Version, paths.DataDirectory);
    }

    /// <summary>Feeds a login event into the engine (thread-safe, non-blocking).</summary>
    public void Submit(LoginEvent evt) => events.Writer.TryWrite(evt);

    public void RequestFirewallSync() => syncRequests.Writer.TryWrite(true);

    // ------------------------------------------------------------------ Queries

    public ServiceStatusDto GetStatus()
    {
        var s = settings;
        var status = new ServiceStatusDto
        {
            Version = Version,
            MachineName = Environment.MachineName,
            StartedUtc = StartedUtc,
            ProtectionEnabled = s.ProtectionEnabled,
            ActiveBans = db?.GetBannedAddresses().Count ?? 0,
            FirewallName = backend.Name,
            FirewallProfiles = profileState,
            FirewallRuleCount = ruleCount,
            BlockedEntryCount = blockedEntries,
            LastFirewallSyncUtc = lastSyncUtc,
            FirewallError = firewallError,
            GeoDatabaseAvailable = geo is not null,
            GeoDatabaseVersion = GeoIpUpdater.GetInstalledVersion(paths.GeoDirectory),
            GeoDatabaseError = geoError,
            ActiveSources = monitors.SelectMany(m => m.GetStatuses()).Count(st => st.State == SourceState.Active),
            DataDirectory = paths.DataDirectory,
        };

        if (!s.ProtectionEnabled)
        {
            status.Warnings.Add("Protection is paused. Failed logins are recorded but nothing is banned.");
        }

        if (!profileState.Available)
        {
            status.Warnings.Add("Windows Defender Firewall is not available: " + (profileState.Error ?? "unknown error") +
                ". Bans cannot be enforced.");
        }
        else
        {
            var off = new List<string>();
            if (!profileState.DomainEnabled)
            {
                off.Add("Domain");
            }

            if (!profileState.PrivateEnabled)
            {
                off.Add("Private");
            }

            if (!profileState.PublicEnabled)
            {
                off.Add("Public");
            }

            if (off.Count > 0)
            {
                status.Warnings.Add($"Windows Defender Firewall is turned off for the {string.Join(", ", off)} profile{(off.Count > 1 ? "s" : string.Empty)}, so bans are not enforced there.");
            }
        }

        if (s.CountryBlocking.Mode != CountryBlockingMode.Off && geo is null)
        {
            status.Warnings.Add("Country blocking is on, but the country database has not been downloaded yet.");
        }

        if (hosts is not null)
        {
            foreach (var host in IpGroups.HostNames(s).Where(h => hosts.Lookup(h) is null))
            {
                status.Warnings.Add($"The host name {host} in an IP group has not been found yet, so it is left out until it can be looked up.");
            }
        }

        if (geo is null && (s.Ports.Any(PortNeedsCountries) || s.IpGroups.Any(g => g.Countries.Count > 0)))
        {
            status.Warnings.Add("Some ports allow only certain countries, but the country database has not been downloaded yet, so those ports are open to everyone for now.");
        }

        foreach (var sql in sqlServers.Where(i => i.State == SqlAuditingState.NoFailures))
        {
            status.Warnings.Add($"SQL Server ({sql.Name}) doesn't write failed logins to the Windows log, so attacks on it can't be seen or stopped. Turn it on from Live activity.");
        }

        if (firewallError is not null)
        {
            status.Warnings.Add("Some firewall rules could not be written: " + firewallError);
        }

        lock (startupWarnings)
        {
            status.Warnings.AddRange(startupWarnings);
        }

        return status;
    }

    public DashboardStats GetStats() => Database.GetDashboardStats(time.GetUtcNow());

    public List<ActivityEntry> QueryActivity(ActivityQuery query) => Database.QueryActivity(query);

    public List<IPRecord> GetBans() => Database.GetBannedRecords();

    public List<IPRecord> GetWatched(int limit) => Database.GetWatchedRecords(limit);

    public LookupResult Lookup(string ipText)
    {
        if (!IPUtility.TryParseAddress(ipText, out var address))
        {
            throw new IpcException($"'{ipText}' is not a valid IP address.");
        }

        var ip = address.ToString();
        var ctx = Engine.Context;
        return new LookupResult
        {
            IPAddress = ip,
            Country = geo?.Lookup(address),
            IsInternal = IPUtility.IsInternal(address),
            IsWhitelisted = ctx.IsWhitelisted(address, ip),
            IsBlacklisted = ctx.IsBlacklisted(address),
            Record = Database.GetRecord(ip),
            RecentActivity = Database.QueryActivity(new ActivityQuery { IPAddress = ip, Limit = 50 }),
        };
    }

    public List<SourceInfoDto> GetSources()
    {
        var statuses = monitors.SelectMany(m => m.GetStatuses()).ToDictionary(s => s.SourceId, StringComparer.OrdinalIgnoreCase);
        return SourceCatalog.GetEffective(settings).Select(def => new SourceInfoDto
        {
            Definition = def,
            IsBuiltIn = def.IsBuiltIn,
            Status = statuses.TryGetValue(def.Id, out var st) ? st : new SourceStatus
            {
                SourceId = def.Id,
                State = def.Enabled ? SourceState.NotDetected : SourceState.Disabled,
            },
        }).ToList();
    }

    public List<CountryDto> GetCountries()
    {
        var counts = geo?.CountRangesByCountry() ?? new Dictionary<string, int>();
        return Countries.All.Select(c => new CountryDto
        {
            Code = c.Code,
            Name = c.Name,
            Region = c.Region,
            RangeCount = counts.TryGetValue(c.Code, out var n) ? n : 0,
        }).ToList();
    }

    public List<FeedInfoDto> GetFeeds()
    {
        var statuses = feeds?.GetStatuses().ToDictionary(s => s.FeedId, StringComparer.OrdinalIgnoreCase) ?? [];
        return settings.ThreatFeeds.Select(f => new FeedInfoDto
        {
            Feed = f,
            Status = statuses.TryGetValue(f.Id, out var st) ? st : new ThreatFeedStatus { FeedId = f.Id },
        }).ToList();
    }

    public static SourceTestResult TestSource(SourceTestRequest request)
    {
        var result = new SourceTestResult();
        var def = request.Definition;
        var now = DateTimeOffset.UtcNow;
        try
        {
            if (def.Kind == LogSourceKind.TextFile)
            {
                var regex = LoginRegex.Create(def.Regex);
                var text = request.Sample.Replace("\r\n", "\n", StringComparison.Ordinal);
                foreach (var evt in LogFileMonitor.ParseText(def, regex, text.EndsWith('\n') ? text : text + "\n", now))
                {
                    result.Matches.Add(ToMatch(evt));
                }
            }
            else
            {
                foreach (var expression in def.Expressions)
                {
                    var error = LoginRegex.Validate(expression.Regex);
                    if (error is not null)
                    {
                        result.Error = $"Invalid regular expression for {expression.XPath}: {error}";
                        return result;
                    }
                }

                var navigator = EventXmlMatcher.CreateNavigator(request.Sample);
                if (navigator is null)
                {
                    result.Error = "The sample is not valid event XML. In Event Viewer open the event, choose the Details tab, select 'XML View' and copy the XML.";
                    return result;
                }

                var evt = EventXmlMatcher.Match(def, navigator, now);
                if (evt is not null)
                {
                    result.Matches.Add(ToMatch(evt));
                }
            }
        }
        catch (ArgumentException ex)
        {
            result.Error = "Invalid regular expression: " + ex.Message;
        }

        return result;

        static SourceTestMatch ToMatch(LoginEvent evt) => new()
        {
            IPAddress = evt.IPAddress,
            UserName = evt.UserName,
            Source = evt.Source,
            Log = evt.LogText,
            Timestamp = evt.Timestamp,
        };
    }

    // ------------------------------------------------------------------ Commands

    public void Ban(BanRequest request)
    {
        TimeSpan? duration = request.DurationMinutes switch
        {
            null => null,
            0 => TimeSpan.Zero,
            var m => TimeSpan.FromMinutes(Math.Max(1, m.Value)),
        };
        Engine.BanManually(request.IPAddress, duration, request.Reason);
    }

    public async Task<int> UnbanAsync(UnbanRequest request, CancellationToken cancellationToken)
    {
        int count = Engine.Unban(request.IPAddresses, request.AddToWhitelist ? "Unbanned and whitelisted" : "Unbanned manually");
        if (request.AddToWhitelist)
        {
            var updated = SettingsStore.Clone(settings);
            foreach (var ip in request.IPAddresses.Select(IPUtility.NormalizeText).OfType<string>())
            {
                if (!updated.Whitelist.Any(w => string.Equals(w.Value, ip, StringComparison.OrdinalIgnoreCase)))
                {
                    updated.Whitelist.Add(new AddressEntry { Value = ip, Comment = request.Comment ?? "Added from the ban list", AddedUtc = time.GetUtcNow() });
                }
            }

            await SaveSettingsAsync(updated, cancellationToken).ConfigureAwait(false);
        }

        return count;
    }

    public int ClearBans() => Engine.ClearAllBans();

    public int ImportBans(ImportBansRequest request)
    {
        int imported = 0;
        var now = time.GetUtcNow();
        foreach (var record in request.Bans.Where(b => b.IsBanned))
        {
            if (record.BanEndUtc is { } end && end <= now)
            {
                continue;
            }

            try
            {
                var remaining = record.BanEndUtc is { } e ? e - now : TimeSpan.Zero;
                Engine.BanManually(record.IPAddress, remaining, string.IsNullOrWhiteSpace(record.BanReason) ? "Imported" : "Imported: " + record.BanReason);
                imported++;
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
            {
                logger.LogInformation("Skipped importing {IP}: {Reason}", record.IPAddress, ex.Message);
            }
        }

        return imported;
    }

    public async Task<SaveSettingsResponse> SaveSettingsAsync(FirewallSettings newSettings, CancellationToken cancellationToken)
    {
        SettingsStore.Normalize(newSettings);
        var errors = SettingsStore.Validate(newSettings);
        if (errors.Count > 0)
        {
            return new SaveSettingsResponse { Saved = false, Errors = errors };
        }

        await settingsLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var previous = settings;
            settingsStore.Save(newSettings);
            settings = newSettings;
            Engine.UpdateSettings(newSettings);
            ApplyWhitelistGroups();
            ApplyAccessSettings(previous, newSettings);
            ConfigureMonitors();
            var newHosts = IpGroups.HostNames(newSettings).Except(IpGroups.HostNames(previous), StringComparer.OrdinalIgnoreCase).Any();
            if (newHosts)
            {
                // Look new host names up right away instead of waiting for the next round.
                _ = Task.Run(() => RefreshHostNamesAsync(shutdown.Token), CancellationToken.None);
            }

            var oldPrefix = FirewallPlanner.SanitizePrefix(previous.General.FirewallRulePrefix);
            var newPrefix = FirewallPlanner.SanitizePrefix(newSettings.General.FirewallRulePrefix);
            if (!string.Equals(oldPrefix, newPrefix, StringComparison.Ordinal))
            {
                TryRemoveRules(oldPrefix);
                Database.SetMeta("rule_prefix", newPrefix);
                lastBanChunks = null;
            }

            if (previous.ProtectionEnabled != newSettings.ProtectionEnabled)
            {
                Engine.Log(ActivityType.Info, newSettings.ProtectionEnabled ? "Protection resumed." : "Protection paused.");
            }

            bool geoNeeded = (newSettings.CountryBlocking.Mode != CountryBlockingMode.Off || newSettings.Ports.Any(PortNeedsCountries)) && geo is null;
            bool feedsChanged = !FeedsEqual(previous.ThreatFeeds, newSettings.ThreatFeeds);
            if (geoNeeded || feedsChanged)
            {
                _ = Task.Run(async () =>
                {
                    if (geoNeeded)
                    {
                        await UpdateGeoAsync(force: false, shutdown.Token).ConfigureAwait(false);
                    }

                    if (feedsChanged)
                    {
                        await RefreshFeedsAsync(force: false, shutdown.Token).ConfigureAwait(false);
                    }
                }, CancellationToken.None);
            }
        }
        finally
        {
            settingsLock.Release();
        }

        await SyncFirewallAsync(cancellationToken).ConfigureAwait(false);
        return new SaveSettingsResponse { Saved = true };
    }

    public async Task SetProtectionAsync(bool enabled, CancellationToken cancellationToken)
    {
        var updated = SettingsStore.Clone(settings);
        updated.ProtectionEnabled = enabled;
        await SaveSettingsAsync(updated, cancellationToken).ConfigureAwait(false);
    }

    public async Task<bool> UpdateGeoAsync(bool force, CancellationToken cancellationToken)
    {
        var updater = new GeoIpUpdater(http, loggerFactory.CreateLogger<GeoIpUpdater>(), time);
        if (!force && !updater.IsUpdateDue(paths.GeoDirectory))
        {
            return false;
        }

        var updated = await updater.UpdateAsync(paths.GeoDirectory, cancellationToken).ConfigureAwait(false);
        if (updated is null)
        {
            geoError = "The country database could not be downloaded from db-ip.com. It will be retried later.";
            return false;
        }

        geo = updated;
        geoError = null;
        countryCache = null;
        BackfillCountries();
        Engine.Log(ActivityType.Info, $"Country database updated ({GeoIpUpdater.GetInstalledVersion(paths.GeoDirectory)}).");
        await SyncFirewallAsync(cancellationToken).ConfigureAwait(false);
        return true;
    }

    public async Task RefreshFeedsAsync(bool force, CancellationToken cancellationToken)
    {
        if (feeds is null)
        {
            return;
        }

        if (await feeds.RefreshAsync(settings.ThreatFeeds, force, cancellationToken).ConfigureAwait(false))
        {
            await SyncFirewallAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task SyncFirewallAsync(CancellationToken cancellationToken)
    {
        if (synchronizer is null || db is null)
        {
            return;
        }

        await firewallLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var s = settings;
            try
            {
                profileState = backend.GetProfileState();
            }
            catch (Exception ex)
            {
                profileState = new FirewallProfileState { Available = false, Error = ex.Message };
            }

            var now = time.GetUtcNow();
            var plan = FirewallPlanner.Build(new FirewallPlanInput
            {
                Settings = s,
                BannedAddresses = db.GetBannedAddresses(),
                CountryRanges = GetCountryRanges(s),
                FeedRanges = feeds?.GetRanges(s.ThreatFeeds.Where(f => f.Enabled)) ?? new Dictionary<string, List<IPAddressRange>>(),
                PreviousBanChunks = lastBanChunks,
                Now = now,
                TimeZone = time.LocalTimeZone,
                AccessGrants = accessGrants?.Active(now) ?? [],
                CountryRangeLookup = GetPortCountryRanges,
                HostLookup = hosts is null ? null : hosts.Lookup,
            });
            lastPortStateKey = PortPolicy.StateKey(s.Ports, now, time.LocalTimeZone);

            var result = synchronizer.Apply(plan, FirewallPlanner.SanitizePrefix(s.General.FirewallRulePrefix));
            lastBanChunks = plan.BanChunks;
            ruleCount = plan.Rules.Count;
            blockedEntries = plan.BlockedEntryCount;
            lastSyncUtc = time.GetUtcNow();
            firewallError = result.Errors.Count == 0 ? null : string.Join("; ", result.Errors.Take(3));
        }
        catch (Exception ex)
        {
            firewallError = ex.Message;
            logger.LogError(ex, "Firewall synchronisation failed");
        }
        finally
        {
            firewallLock.Release();
        }

        StatusChanged?.Invoke(GetStatus());
    }

    /// <summary>
    /// Adds countries to history recorded while the country database was not available yet, so the dashboard's
    /// "Attacks by country" covers past activity too.
    /// </summary>
    public int BackfillCountries()
    {
        var database = geo;
        if (database is null || db is null)
        {
            return 0;
        }

        try
        {
            var countries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach (var ip in Database.GetAddressesWithoutCountry())
            {
                if (database.Lookup(ip) is { } country)
                {
                    countries[ip] = country;
                }
            }

            int updated = Database.SetCountries(countries);
            if (updated > 0)
            {
                logger.LogInformation("Added countries to {Count} earlier activity entries", updated);
            }

            return updated;
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Unable to add countries to earlier activity");
            return 0;
        }
    }

    /// <summary>Manages Windows Firewall itself (profiles, every rule, log, backups); set by the Windows service.</summary>
    public IWindowsFirewallManager? WindowsFirewall { get; set; }

    internal IWindowsFirewallManager Wf => WindowsFirewall ?? throw new IpcException("Windows Firewall cannot be managed on this system.");

    /// <summary>Recent Windows Firewall log entries, with the country of the remote address.</summary>
    public WfLogResponse ReadWindowsFirewallLog(int limit)
    {
        var response = Wf.ReadLog(Math.Clamp(limit, 1, 5000));
        var database = geo;
        if (database is not null)
        {
            foreach (var entry in response.Entries)
            {
                entry.Country ??= database.Lookup(entry.RemoteAddress);
            }
        }

        return response;
    }

    /// <summary>Records a Windows Firewall change in the activity feed and returns the result unchanged.</summary>
    public WfChangeResult WindowsFirewallChanged(WfChangeResult result, string what)
    {
        if (result.Changed > 0)
        {
            Engine.Log(ActivityType.Info, $"Windows Firewall: {what}.");
        }

        return result;
    }

    /// <summary>Restores a Windows Firewall backup, then writes TheFirewall's own rules again.</summary>
    public async Task<WfChangeResult> RestoreWindowsFirewallAsync(string fileName, CancellationToken cancellationToken)
    {
        var result = await Task.Run(() => Wf.RestoreBackup(fileName), cancellationToken).ConfigureAwait(false);
        if (result.Errors.Count == 0)
        {
            synchronizer?.Forget();
            await SyncFirewallAsync(cancellationToken).ConfigureAwait(false);
            Engine.Log(ActivityType.Info, $"Windows Firewall: configuration restored from the backup {fileName}.");
        }

        return result;
    }

    /// <summary>Reads listening ports and Windows Firewall rules; set by the Windows service.</summary>
    public IPortInspector? PortInspector { get; set; }

    /// <summary>Ports programs on this computer listen on, and whether each one can be reached from the network.</summary>
    public ListeningPortsResponse GetListeningPorts()
    {
        var inspector = PortInspector;
        if (inspector is null)
        {
            return new ListeningPortsResponse { Error = "Listing ports is not available on this system." };
        }

        try
        {
            var ports = inspector.GetListeningPorts().ToList();
            var rules = inspector.GetInboundRules();
            var policy = inspector.GetPolicy();
            var s = settings;
            var now = time.GetUtcNow();
            var connections = inspector.GetConnections().ToLookup(c => c.LocalPort, c => IPUtility.Normalize(c.RemoteAddress));
            foreach (var port in ports)
            {
                port.KnownName ??= PortCatalog.GetName(port.Port);
                PortReachability.Evaluate(port, rules, policy, s, now, time.LocalTimeZone);
                if (port.Protocol == "TCP" && port.Exposure != PortExposure.LocalOnly)
                {
                    var connected = connections[port.Port].ToList();
                    port.Connections = connected.Count;
                    port.OutsideConnections = [.. connected.Distinct().Where(a => !IsProtected(a, s)).Take(100).Select(a => a.ToString())];
                }
            }

            return new ListeningPortsResponse
            {
                Ports = [.. ports.OrderBy(p => p.Port).ThenBy(p => p.Protocol, StringComparer.Ordinal)],
            };
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Unable to list listening ports");
            return new ListeningPortsResponse { Error = "Unable to list listening ports: " + ex.Message };
        }
    }

    /// <summary>True for addresses that keep access to closed ports: this computer, the local network and the whitelist.</summary>
    private bool IsProtected(System.Net.IPAddress address, FirewallSettings s) =>
        System.Net.IPAddress.IsLoopback(address) || (!s.BanPolicy.ProcessInternalAddresses && IPUtility.IsInternal(address)) ||
        Engine.Context.IsWhitelisted(address, address.ToString());

    /// <summary>Deletes every firewall rule TheFirewall created (used on uninstall).</summary>
    public int RemoveAllRules() => synchronizer?.RemoveAll(FirewallPlanner.SanitizePrefix(settings.General.FirewallRulePrefix)) ?? 0;

    // ------------------------------------------------------------------ Internals

    private List<IPAddressRange>? GetCountryRanges(FirewallSettings s)
    {
        var country = s.CountryBlocking;
        if (country.Mode == CountryBlockingMode.Off || geo is null)
        {
            return null;
        }

        var key = string.Join(',', country.Countries.OrderBy(c => c, StringComparer.OrdinalIgnoreCase)) + "|" + geo.BuildDate.ToString("O", CultureInfo.InvariantCulture);
        if (countryCache is { } cache && cache.Key == key)
        {
            return cache.Ranges;
        }

        var ranges = geo.GetRanges(country.Countries);
        countryCache = (key, ranges);
        return ranges;
    }

    // ------------------------------------------------------------------ Security checklist

    /// <summary>Finds SQL Server instances and changes their login auditing (set by the Windows service).</summary>
    public ISqlServerInspector? SqlServers { get; set; }

    /// <summary>The instances as last read; the dashboard warns about those that don't log failed logins.</summary>
    private volatile IReadOnlyList<SqlServerInstance> sqlServers = [];

    /// <summary>SQL Server instances on this computer, and whether all of their logins reach the Windows log.</summary>
    public List<SqlServerInstance> GetSqlServers()
    {
        var instances = SqlServers?.GetInstances().ToList() ?? [];
        var sources = SourceCatalog.GetEffective(settings);
        bool watching = sources.Any(s => s is { Id: BuiltInSources.SqlServerFailedId, Enabled: true });
        bool wantSuccesses = sources.Any(s => s is { Id: BuiltInSources.SqlServerSuccessId, Enabled: true });
        foreach (var instance in instances)
        {
            instance.State = watching || wantSuccesses
                ? instance.Evaluate(wantSuccesses, DateTimeOffset.TryParse(Database.GetMeta(SqlAuditingKey(instance.Name)), CultureInfo.InvariantCulture, out var changed) ? changed : null)
                : SqlAuditingState.Fine;
        }

        sqlServers = instances;
        return instances;
    }

    /// <summary>Makes an instance log every login (from its next restart on), or restarts it so that this applies now.</summary>
    public async Task<List<SqlServerInstance>> ChangeSqlAuditingAsync(SqlAuditingRequest request, CancellationToken cancellationToken)
    {
        var inspector = SqlServers ?? throw new IpcException("SQL Server settings can't be changed on this system.");
        try
        {
            if (request.Restart)
            {
                await Task.Run(() => inspector.Restart(request.Instance), cancellationToken).ConfigureAwait(false);
                engine?.Log(ActivityType.Info, $"SQL Server ({request.Instance}) was restarted to start logging every login.");
            }
            else
            {
                inspector.SetAuditLevel(request.Instance, SqlServerInstance.AuditEverything);
                Database.SetMeta(SqlAuditingKey(request.Instance), time.GetUtcNow().ToString("O", CultureInfo.InvariantCulture));
                engine?.Log(ActivityType.Info, $"SQL Server ({request.Instance}) was set to log every login. This applies from its next restart on.");
            }
        }
        catch (Exception ex) when (ex is not (OperationCanceledException or IpcException))
        {
            logger.LogWarning(ex, "Unable to change login auditing of SQL Server instance {Instance}", request.Instance);
            throw new IpcException(request.Restart
                ? $"SQL Server ({request.Instance}) could not be restarted: {ex.Message} Check that it is running in the Windows Services app."
                : $"SQL Server ({request.Instance}) could not be changed: {ex.Message}");
        }

        var instances = GetSqlServers();
        StatusChanged?.Invoke(GetStatus());
        return instances;
    }

    private static string SqlAuditingKey(string instance) => "sql_auditing_changed:" + instance.ToUpperInvariant();

    /// <summary>Reads and changes Windows security settings (set by the Windows service).</summary>
    public Security.ISecurityInspector? SecurityInspector { get; set; }

    private Security.SecurityReport? lastSecurityReport;
    private readonly SemaphoreSlim securityLock = new(1, 1);

    /// <summary>The security checklist: the last result when it is less than 10 minutes old, unless asked to check again.</summary>
    public async Task<Security.SecurityReport> GetSecurityReportAsync(bool refresh, CancellationToken cancellationToken)
    {
        await securityLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!refresh && lastSecurityReport is { } last && time.GetUtcNow() - last.CheckedUtc < TimeSpan.FromMinutes(10))
            {
                return last;
            }

            var facts = await Task.Run(GatherSecurityFacts, cancellationToken).ConfigureAwait(false);
            lastSecurityReport = Security.SecurityChecklist.Evaluate(facts, time.GetUtcNow());
            return lastSecurityReport;
        }
        finally
        {
            securityLock.Release();
        }
    }

    private Security.SecurityFacts GatherSecurityFacts()
    {
        var os = SecurityInspector?.Gather() ?? new Security.OsSecurityFacts { Problems = ["Windows settings can only be checked on Windows."] };
        List<WfProfileStatus>? profiles = null;
        try
        {
            if (WindowsFirewall is { } wf && wf.GetStatus() is { Error: null } status)
            {
                profiles = status.Profiles;
            }
        }
        catch (Exception ex)
        {
            os.Problems.Add("Windows Firewall could not be read: " + ex.Message);
        }

        var listening = GetListeningPorts();
        if (listening.Error is { } error)
        {
            os.Problems.Add(error);
        }

        var s = settings;
        return new Security.SecurityFacts
        {
            Os = os,
            FirewallProfiles = profiles,
            ProtectionEnabled = s.ProtectionEnabled,
            ListeningPorts = listening.Ports,
            TemporaryAccessReady = s.Access.Enabled && accessSecrets is { } secrets &&
                                   s.Access.Users.Any(u => u.Enabled && secrets.UserIds.Contains(u.Id)),
        };
    }

    /// <summary>Applies the fix for one check, records it in the activity feed and checks everything again.</summary>
    public async Task<Security.SecurityFixResult> FixSecurityAsync(Security.SecurityFixRequest request, CancellationToken cancellationToken)
    {
        var report = await GetSecurityReportAsync(refresh: true, cancellationToken).ConfigureAwait(false);
        var check = report.Checks.FirstOrDefault(c => c.Id == request.CheckId)
                    ?? throw new IpcException("That check no longer exists. Check again.", IpcErrorCodes.NotFound);
        string message;
        try
        {
            message = await ApplySecurityFixAsync(check, request.Value, cancellationToken).ConfigureAwait(false);
        }
        catch (InvalidOperationException ex)
        {
            throw new IpcException(ex.Message);
        }

        Engine.Log(ActivityType.Info, $"Security checklist: {message}");
        var after = await GetSecurityReportAsync(refresh: true, cancellationToken).ConfigureAwait(false);
        return new Security.SecurityFixResult { Message = message, Report = after };
    }

    private async Task<string> ApplySecurityFixAsync(Security.SecurityCheck check, string? value, CancellationToken cancellationToken)
    {
        switch (check.Id)
        {
            case "firewall-on":
            case "firewall-inbound":
            {
                var status = await Task.Run(Wf.GetStatus, cancellationToken).ConfigureAwait(false);
                bool on = check.Id == "firewall-on";
                var profiles = status.Profiles.Where(p => on ? !p.Enabled : !p.DefaultInboundBlock)
                    .Aggregate(WfProfile.None, (all, p) => all | p.Profile);
                if (profiles == WfProfile.None)
                {
                    return on ? "Windows Firewall was already on." : "Incoming connections were already blocked by default.";
                }

                var change = on ? new WfProfileChange { Profiles = profiles, Enabled = true } : new WfProfileChange { Profiles = profiles, DefaultInboundBlock = true };
                var result = WindowsFirewallChanged(await Task.Run(() => Wf.SetProfiles(change), cancellationToken).ConfigureAwait(false),
                    on ? "turned on by the security checklist" : "incoming connections blocked by default by the security checklist");
                if (result.Errors.Count > 0)
                {
                    throw new InvalidOperationException(string.Join(" ", result.Errors));
                }

                return on ? $"Windows Firewall turned on for {profiles}." : $"Incoming connections are now blocked by default for {profiles}.";
            }

            case "protection":
                await SetProtectionAsync(true, cancellationToken).ConfigureAwait(false);
                return "Protection resumed.";

            case "rdp-exposed":
            {
                if (check.Fix?.OpensPage is not null)
                {
                    throw new InvalidOperationException("Set up temporary access first, so you can still get in once Remote Desktop is closed.");
                }

                var port = SecurityInspector?.Gather().RdpPort ?? Security.SecurityChecklist.DefaultRdpPort;
                await ClosePortAsync("Remote Desktop", RuleProtocol.Any, port, allowTemporaryAccess: true, cancellationToken).ConfigureAwait(false);
                return $"Remote Desktop (port {port}) closed; it can be opened from the temporary access page.";
            }

            case var id when id.StartsWith("exposed-", StringComparison.Ordinal) &&
                             int.TryParse(id["exposed-".Length..], NumberStyles.None, CultureInfo.InvariantCulture, out var exposedPort):
            {
                var service = Security.SecurityChecklist.RiskyServices.First(r => r.Port == exposedPort);
                await ClosePortAsync(service.Name, service.Protocol == "UDP" ? RuleProtocol.Udp : RuleProtocol.Tcp, exposedPort, allowTemporaryAccess: false, cancellationToken)
                    .ConfigureAwait(false);
                return $"{service.Name} (port {exposedPort}) closed to everyone but the local network and the whitelist.";
            }

            case "rdp-port":
                return await MoveRdpPortAsync(value, cancellationToken).ConfigureAwait(false);

            case "rdp-nla" or "lockout" or "password-length" or "admin-name" or "guest" or "smb1" or "audit-logon":
            {
                var inspector = SecurityInspector ?? throw new InvalidOperationException("This can only be changed on Windows.");
                return await Task.Run(() => inspector.Fix(check.Id, value), cancellationToken).ConfigureAwait(false);
            }

            default:
                throw new InvalidOperationException("There is nothing to fix for this check.");
        }
    }

    /// <summary>Sets a port on the Ports page to closed (adding it when it isn't there yet).</summary>
    private async Task ClosePortAsync(string name, RuleProtocol protocol, int port, bool allowTemporaryAccess, CancellationToken cancellationToken)
    {
        var copy = SettingsStore.Clone(settings);
        var text = port.ToString(CultureInfo.InvariantCulture);
        var existing = copy.Ports.FirstOrDefault(p => FirewallPlanner.NormalizePorts(p.Ports) == text &&
                                                      (protocol == RuleProtocol.Any || p.Protocol == protocol || p.Protocol == RuleProtocol.Any));
        if (existing is null)
        {
            existing = new PortRule { Name = name, Protocol = protocol, Ports = text };
            copy.Ports.Add(existing);
        }

        existing.Access = PortAccess.Nobody;
        existing.OpenUntilUtc = null;
        existing.Schedule.Enabled = false;
        existing.AllowTemporaryAccess |= allowTemporaryAccess;
        var saved = await SaveSettingsAsync(copy, cancellationToken).ConfigureAwait(false);
        if (!saved.Saved)
        {
            throw new InvalidOperationException(string.Join(" ", saved.Errors));
        }
    }

    /// <summary>
    /// Moves Remote Desktop to another port: allows the new port in Windows Firewall (with the address limits of the
    /// current Remote Desktop rule), moves the Ports page entries, then changes the port and restarts Remote Desktop.
    /// </summary>
    private async Task<string> MoveRdpPortAsync(string? value, CancellationToken cancellationToken)
    {
        var inspector = SecurityInspector ?? throw new InvalidOperationException("This can only be changed on Windows.");
        int current = inspector.Gather().RdpPort ?? Security.SecurityChecklist.DefaultRdpPort;
        var listening = GetListeningPorts().Ports;
        if (Security.SecurityChecklist.CheckRdpPort(value, current, listening, settings.Access.Enabled ? settings.Access.Port : null) is { } problem)
        {
            throw new InvalidOperationException(problem);
        }

        int port = int.Parse(value!.Trim(), CultureInfo.InvariantCulture);
        var text = port.ToString(CultureInfo.InvariantCulture);
        var currentText = current.ToString(CultureInfo.InvariantCulture);

        // Keep the same address limits as Windows' own Remote Desktop rule for the old port.
        var rules = await Task.Run(Wf.GetRules, cancellationToken).ConfigureAwait(false);
        var model = rules.FirstOrDefault(r => r.Enabled && r.Direction == RuleDirection.Inbound && r.Action == RuleAction.Allow &&
                                              r.Protocol == WfProtocols.Tcp && r.LocalPorts == currentText);
        foreach (var (protocol, label) in new[] { (WfProtocols.Tcp, "TCP"), (WfProtocols.Udp, "UDP") })
        {
            var result = await Task.Run(() => Wf.SaveRule(new WfRuleEdit
            {
                Name = $"Remote Desktop on port {text} ({label}-In)",
                Description = $"Added by TheFirewall's security checklist when Remote Desktop moved from port {currentText} to {text}.",
                Direction = RuleDirection.Inbound,
                Action = RuleAction.Allow,
                Protocol = protocol,
                LocalPorts = text,
                RemoteAddresses = model?.RemoteAddresses is { Length: > 0 } scope ? scope : "*",
                Profiles = model?.Profiles is { } profiles && profiles != WfProfile.None ? profiles : WfProfile.All,
                Enabled = true,
            }), cancellationToken).ConfigureAwait(false);
            if (result.Errors.Count > 0)
            {
                throw new InvalidOperationException("The new port could not be allowed in Windows Firewall: " + string.Join(" ", result.Errors));
            }
        }

        var copy = SettingsStore.Clone(settings);
        var moved = copy.Ports.Where(p => FirewallPlanner.NormalizePorts(p.Ports) == currentText).ToList();
        foreach (var entry in moved)
        {
            entry.Ports = text;
        }

        if (moved.Count > 0)
        {
            var saved = await SaveSettingsAsync(copy, cancellationToken).ConfigureAwait(false);
            if (!saved.Saved)
            {
                throw new InvalidOperationException(string.Join(" ", saved.Errors));
            }
        }

        var done = await Task.Run(() => inspector.Fix("rdp-port", text), cancellationToken).ConfigureAwait(false);
        return done + (moved.Count > 0 ? $" The Ports page entries for port {currentText} now use port {text}." : string.Empty);
    }

    // ------------------------------------------------------------------ Temporary access

    /// <summary>Checks codes on the access page and opens ports; set up by <see cref="StartAsync"/>.</summary>
    public AccessGate? Access { get; private set; }

    /// <summary>Restricts who may read a file with secrets (set by the Windows service before starting).</summary>
    public Action<string>? SecureFile { get; set; }

    /// <summary>The web server of the access page (set by the Windows service).</summary>
    public IAccessPageHost? AccessHost { get; set; }

    /// <summary>Raised after settings were saved, so the access page can restart when its settings changed.</summary>
    public event Action<FirewallSettings>? SettingsSaved;

    private AccessSecretStore Secrets => accessSecrets ?? throw new IpcException("The service is still starting.");

    public AccessStatus GetAccessStatus()
    {
        var s = settings;
        var host = AccessHost;
        return new AccessStatus
        {
            Enabled = s.Access.Enabled,
            Port = s.Access.Port,
            Running = host?.Running ?? false,
            Error = host?.Error ?? (host is null && s.Access.Enabled ? "The access page is only available on Windows." : null),
            Certificate = host?.Certificate,
            Urls = host?.Urls ?? [],
            Grants = accessGrants?.Active(time.GetUtcNow()) ?? [],
            UsersWithSecret = [.. Secrets.UserIds],
        };
    }

    public List<AccessCertificateInfo> GetAccessCertificates() => AccessHost?.ListCertificates() ?? [];

    /// <summary>Adds a person and creates their authenticator secret (shown once).</summary>
    public async Task<AccessUserSecret> AddAccessUserAsync(AccessUserRequest request, CancellationToken cancellationToken)
    {
        var name = request.Name.Trim();
        var copy = SettingsStore.Clone(settings);
        var user = new AccessUser { Name = name };
        copy.Access.Users.Add(user);
        var result = await SaveSettingsAsync(copy, cancellationToken).ConfigureAwait(false);
        if (!result.Saved)
        {
            throw new IpcException(string.Join(" ", result.Errors));
        }

        return CreateSecret(user);
    }

    /// <summary>Gives a person a new authenticator secret; the old one stops working.</summary>
    public AccessUserSecret ResetAccessUser(AccessUserRequest request)
    {
        var user = settings.Access.Users.FirstOrDefault(u => u.Id == request.UserId) ?? throw new IpcException("That person no longer exists.", IpcErrorCodes.NotFound);
        Engine.Log(ActivityType.Info, $"Temporary access: {user.Name} got a new authenticator code; the old one no longer works.");
        return CreateSecret(user);
    }

    private AccessUserSecret CreateSecret(AccessUser user)
    {
        var secret = Secrets.CreateSecret(user.Id);
        return new AccessUserSecret
        {
            UserId = user.Id,
            Name = user.Name,
            Secret = secret,
            OtpAuthUri = Totp.OtpAuthUri($"TheFirewall {Environment.MachineName}", user.Name, secret),
        };
    }

    public AccessGrant RevokeAccess(AccessGrantRequest request) =>
        Access?.Revoke(request.GrantId) ?? throw new IpcException("That access has already ended.", IpcErrorCodes.NotFound);

    /// <summary>
    /// Adds an address from the access page to the whitelist. An address the administrator already whitelisted without
    /// a time limit stays as it is; one with a time limit gets the later of the two.
    /// </summary>
    private async Task<AddressEntry> AddAccessWhitelistAsync(AddressEntry entry, CancellationToken cancellationToken)
    {
        var copy = SettingsStore.Clone(settings);
        var existing = copy.Whitelist.FirstOrDefault(w => string.Equals(w.Value, entry.Value, StringComparison.OrdinalIgnoreCase));
        AddressEntry result;
        if (existing is not null && existing.ExpiresUtc is null)
        {
            Engine.Log(ActivityType.Info, $"Temporary access: {entry.AddedBy} tried to whitelist {entry.Value}, which is already on the whitelist without a time limit.");
            return existing;
        }

        if (existing is not null)
        {
            existing.ExpiresUtc = entry.ExpiresUtc is null || entry.ExpiresUtc > existing.ExpiresUtc ? entry.ExpiresUtc : existing.ExpiresUtc;
            existing.Comment = entry.Comment;
            existing.AddedBy = entry.AddedBy;
            result = existing;
        }
        else
        {
            copy.Whitelist.Add(entry);
            result = entry;
        }

        var saved = await SaveSettingsAsync(copy, cancellationToken).ConfigureAwait(false);
        if (!saved.Saved)
        {
            throw new InvalidOperationException("The address could not be added: " + string.Join(" ", saved.Errors));
        }

        var until = result.ExpiresUtc is { } expires
            ? "until " + TimeZoneInfo.ConvertTime(expires, time.LocalTimeZone).ToString("g", CultureInfo.CurrentCulture)
            : "without a time limit";
        Engine.Log(ActivityType.Info, $"Temporary access: {result.AddedBy} added {result.Value} to the whitelist {until} ({result.Comment}).");
        if (IPUtility.TryParseAddress(result.Value, out var single))
        {
            Engine.Unban([single.ToString()], $"Whitelisted by {result.AddedBy}");
        }

        return result;
    }

    /// <summary>Removes whitelist entries whose time limit has passed.</summary>
    internal async Task<bool> RemoveExpiredWhitelistAsync(CancellationToken token)
    {
        var now = time.GetUtcNow();
        if (!settings.Whitelist.Any(w => w.ExpiresUtc <= now))
        {
            return false;
        }

        var copy = SettingsStore.Clone(settings);
        var expired = copy.Whitelist.Where(w => w.ExpiresUtc <= now).ToList();
        copy.Whitelist.RemoveAll(w => w.ExpiresUtc <= now);
        var saved = await SaveSettingsAsync(copy, token).ConfigureAwait(false);
        if (!saved.Saved)
        {
            logger.LogWarning("Could not remove expired whitelist entries: {Errors}", string.Join(" ", saved.Errors));
            return false;
        }

        foreach (var entry in expired)
        {
            Engine.Log(ActivityType.Info, $"Whitelist: {entry.Value}{(entry.Comment.Length > 0 ? $" ({entry.Comment})" : string.Empty)} reached its time limit and was removed.");
        }

        return true;
    }

    private void OnAccessOpened(AccessGrant grant)
    {
        var until = TimeZoneInfo.ConvertTime(grant.ExpiresUtc, time.LocalTimeZone).ToString("g", CultureInfo.CurrentCulture);
        Engine.Log(ActivityType.Info, $"Temporary access: {grant.UserName} opened {string.Join(", ", grant.PortNames)} for {grant.Address} until {until}.");

        // The person proved who they are, so an earlier ban of their address (e.g. mistyped passwords) is lifted.
        Engine.Unban([grant.Address], $"Temporary access by {grant.UserName}");
        _ = Task.Run(() => SyncFirewallAsync(shutdown.Token), CancellationToken.None);
    }

    private void OnAccessClosed(AccessGrant grant)
    {
        Engine.Log(ActivityType.Info, $"Temporary access for {grant.UserName} ({grant.Address}) was closed.");
        _ = Task.Run(() => SyncFirewallAsync(shutdown.Token), CancellationToken.None);
    }

    /// <summary>Closes accesses of people who were removed or turned off, or of everyone when the feature is turned off.</summary>
    private void ApplyAccessSettings(FirewallSettings previous, FirewallSettings next)
    {
        accessSecrets?.Prune(next.Access.Users.Select(u => u.Id));
        var allowedUsers = next.Access.Enabled ? next.Access.Users.Where(u => u.Enabled).Select(u => u.Id).ToHashSet() : [];
        var allowedPorts = next.Ports.Where(p => p.AllowTemporaryAccess).Select(p => p.Id).ToHashSet();
        foreach (var grant in accessGrants?.Active(time.GetUtcNow()) ?? [])
        {
            if (!allowedUsers.Contains(grant.UserId) || !grant.PortIds.Any(allowedPorts.Contains))
            {
                Access?.Revoke(grant.Id);
            }
        }

        SettingsSaved?.Invoke(next);
    }

    private static bool PortNeedsCountries(PortRule port) => port.Access == PortAccess.Restricted && port.AllowedCountries.Count > 0;

    /// <summary>Tells the ban engine which addresses and countries the whitelisted IP groups stand for right now.</summary>
    private void ApplyWhitelistGroups() =>
        engine?.SetWhitelistGroups(IpGroups.Expand(IpGroups.Find(settings, settings.WhitelistGroups), hosts is null ? null : hosts.Lookup));

    /// <summary>Looks up the host names in IP groups; rewrites the rules when an address changed.</summary>
    private async Task RefreshHostNamesAsync(CancellationToken token)
    {
        var resolver = hosts;
        if (resolver is null)
        {
            return;
        }

        try
        {
            if (await resolver.RefreshAsync(IpGroups.HostNames(settings), token).ConfigureAwait(false))
            {
                ApplyWhitelistGroups();
                await SyncFirewallAsync(token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (token.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Unable to look up the host names in IP groups");
        }
    }

    private async Task HostNameLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            await RefreshHostNamesAsync(token).ConfigureAwait(false);
            try
            {
                await Task.Delay(TimeSpan.FromMinutes(5), time, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
        }
    }

    /// <summary>Last lookups of the host names used in IP groups.</summary>
    public List<HostNameState> GetHostNames() => hosts?.GetStates(IpGroups.HostNames(settings)) ?? [];

    /// <summary>The addresses of IP groups right now, for writing them into a Windows Firewall rule.</summary>
    public IpGroupAddresses ExpandIpGroups(IpGroupExpandRequest request)
    {
        var s = settings;
        var expansion = IpGroups.Expand(IpGroups.Find(s, request.GroupIds), hosts is null ? null : hosts.Lookup);
        var ranges = new List<IPAddressRange>(expansion.Ranges);
        bool countriesMissing = false;
        if (expansion.Countries.Count > 0)
        {
            if (GetPortCountryRanges(expansion.Countries) is { } countryRanges)
            {
                ranges.AddRange(countryRanges);
            }
            else
            {
                countriesMissing = true;
            }
        }

        return new IpGroupAddresses
        {
            Addresses = [.. IPAddressRange.Merge(ranges).Select(r => r.ToFirewallString())],
            UnresolvedHosts = expansion.UnresolvedHosts,
            CountriesMissing = countriesMissing,
        };
    }

    /// <summary>Address ranges of the countries a port allows (cached per country list and database edition).</summary>
    private List<IPAddressRange>? GetPortCountryRanges(IReadOnlyCollection<string> codes)
    {
        var database = geo;
        if (database is null)
        {
            return null;
        }

        var key = string.Join(',', codes.Select(c => c.ToUpperInvariant()).Order(StringComparer.Ordinal)) + "|" +
                  database.BuildDate.ToString("O", CultureInfo.InvariantCulture);
        lock (portCountryCache)
        {
            if (!portCountryCache.TryGetValue(key, out var ranges))
            {
                if (portCountryCache.Count > 32)
                {
                    portCountryCache.Clear();
                }

                ranges = database.GetRanges(codes);
                portCountryCache[key] = ranges;
            }

            return ranges;
        }
    }

    private void ConfigureMonitors()
    {
        var sources = SourceCatalog.GetEffective(settings);
        foreach (var monitor in monitors)
        {
            try
            {
                monitor.Configure(sources);
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Unable to configure login monitor {Monitor}", monitor.GetType().Name);
            }
        }
    }

    private async Task ProcessEventsAsync(CancellationToken token)
    {
        try
        {
            await foreach (var evt in events.Reader.ReadAllAsync(token).ConfigureAwait(false))
            {
                try
                {
                    Engine.Process(evt);
                }
                catch (Exception ex)
                {
                    logger.LogError(ex, "Unable to process login event from {IP}", evt.IPAddress);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private async Task CycleLoopAsync(CancellationToken token)
    {
        while (!token.IsCancellationRequested)
        {
            try
            {
                using var delay = CancellationTokenSource.CreateLinkedTokenSource(token);
                var wait = Task.Delay(settings.General.CycleTime, time, delay.Token);
                var signal = syncRequests.Reader.WaitToReadAsync(delay.Token).AsTask();
                await Task.WhenAny(wait, signal).ConfigureAwait(false);
                await delay.CancelAsync().ConfigureAwait(false);
                token.ThrowIfCancellationRequested();

                bool requested = false;
                while (syncRequests.Reader.TryRead(out _))
                {
                    requested = true;
                }

                if (requested)
                {
                    // Give closely spaced bans a moment to arrive so they land in one firewall update.
                    await Task.Delay(TimeSpan.FromMilliseconds(750), time, token).ConfigureAwait(false);
                    while (syncRequests.Reader.TryRead(out _))
                    {
                    }
                }

                int expired = Engine.RunHousekeeping();
                // Saving the settings rewrites the firewall rules itself.
                await RemoveExpiredWhitelistAsync(token).ConfigureAwait(false);

                foreach (var ended in accessGrants?.RemoveExpired(time.GetUtcNow()) ?? [])
                {
                    Engine.Log(ActivityType.Info, $"Temporary access for {ended.UserName} ({ended.Address}) ended.");
                    expired++;
                }

                // Port schedules and temporary openings: re-apply the rules when a port opens or closes by itself.
                bool portsChanged = settings.Ports.Count > 0 &&
                                    PortPolicy.StateKey(settings.Ports, time.GetUtcNow(), time.LocalTimeZone) != lastPortStateKey;
                if (requested || expired > 0 || portsChanged)
                {
                    await SyncFirewallAsync(token).ConfigureAwait(false);
                }

                var now = time.GetUtcNow();
                if (now >= nextActivityPrune)
                {
                    nextActivityPrune = now.AddHours(1);
                    Database.PruneActivity(now.AddDays(-settings.General.ActivityRetentionDays));
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Housekeeping cycle failed");
                await Task.Delay(TimeSpan.FromSeconds(5), time, CancellationToken.None).ConfigureAwait(false);
            }
        }
    }

    private async Task MaintenanceLoopAsync(CancellationToken token)
    {
        // Let the service settle before hitting the network.
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(20), time, token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        while (!token.IsCancellationRequested)
        {
            try
            {
                // The country database also labels addresses in the activity feed, so it is fetched even
                // when country blocking is off; after that it follows the auto-update setting.
                if (geo is null || settings.CountryBlocking.AutoUpdateDatabase)
                {
                    await UpdateGeoAsync(force: false, token).ConfigureAwait(false);
                }

                await RefreshFeedsAsync(force: false, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Maintenance failed");
            }

            try
            {
                GetSqlServers();
            }
            catch (Exception ex)
            {
                logger.LogWarning(ex, "Unable to look for SQL Server instances");
            }

            try
            {
                await Task.Delay(TimeSpan.FromMinutes(15), time, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private void OnBanned(BanEventArgs args)
    {
        var actions = settings.Actions;
        if (string.IsNullOrWhiteSpace(actions.RunOnBan))
        {
            return;
        }

        launcher?.Run(actions.RunOnBan, new Dictionary<string, string?>
        {
            ["ip"] = args.Record.IPAddress,
            ["user"] = args.UserName,
            ["source"] = args.Source,
            ["country"] = args.Record.Country,
            ["count"] = args.Record.FailedCount.ToString(CultureInfo.InvariantCulture),
            ["reason"] = args.Reason,
            ["duration"] = TimeFormat.Duration(args.Duration),
            ["log"] = args.LogText,
        });
    }

    private void OnUnbanned(IPRecord record, string reason)
    {
        var actions = settings.Actions;
        if (!string.IsNullOrWhiteSpace(actions.RunOnUnban))
        {
            launcher?.Run(actions.RunOnUnban, new Dictionary<string, string?>
            {
                ["ip"] = record.IPAddress,
                ["source"] = record.Source,
                ["country"] = record.Country,
                ["reason"] = reason,
            });
        }
    }

    private void OnSuccessfulLogin(LoginEvent evt)
    {
        var actions = settings.Actions;
        if (!string.IsNullOrWhiteSpace(actions.RunOnSuccessfulLogin))
        {
            launcher?.Run(actions.RunOnSuccessfulLogin, new Dictionary<string, string?>
            {
                ["ip"] = evt.IPAddress,
                ["user"] = evt.UserName,
                ["source"] = evt.Source,
                ["country"] = geo?.Lookup(evt.IPAddress),
                ["log"] = evt.LogText,
            });
        }
    }

    private void TryRemoveRules(string prefix)
    {
        try
        {
            var removed = synchronizer?.RemoveAll(prefix) ?? 0;
            logger.LogInformation("Removed {Count} firewall rules with the old prefix {Prefix}", removed, prefix);
        }
        catch (Exception ex)
        {
            logger.LogWarning(ex, "Unable to remove rules with prefix {Prefix}", prefix);
        }
    }

    private static bool FeedsEqual(List<ThreatFeed> a, List<ThreatFeed> b) =>
        a.Count == b.Count && a.Zip(b).All(p => p.First.Id == p.Second.Id && p.First.Url == p.Second.Url && p.First.Enabled == p.Second.Enabled &&
                                                 p.First.MaxEntries == p.Second.MaxEntries);

    public async ValueTask DisposeAsync()
    {
        await shutdown.CancelAsync().ConfigureAwait(false);
        events.Writer.TryComplete();
        try
        {
            await Task.WhenAll(loops).WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
        }
        catch (Exception)
        {
            // Shutting down.
        }

        foreach (var monitor in monitors)
        {
            monitor.Dispose();
        }

        engine?.Log(ActivityType.Info, "TheFirewall service stopped.");
        db?.Dispose();
        shutdown.Dispose();
    }
}
