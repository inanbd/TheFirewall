using System.Text.Json;
using Microsoft.Extensions.Logging;
using TheFirewall.Core.Ipc;

namespace TheFirewall.Core.Access;

/// <summary>
/// Authenticator secrets of the people who may request access. Kept in their own file (readable by SYSTEM and
/// administrators only), never in the settings, so the settings can be exported or shown without revealing them.
/// </summary>
public sealed class AccessSecretStore
{
    private readonly string file;
    private readonly ILogger logger;
    private readonly Action<string>? secure;
    private readonly Dictionary<string, Entry> entries = new(StringComparer.Ordinal);

    /// <param name="file">Where the secrets are stored.</param>
    /// <param name="logger">Log.</param>
    /// <param name="secure">Restricts who may read the file (set by the Windows service).</param>
    public AccessSecretStore(string file, ILogger logger, Action<string>? secure = null)
    {
        this.file = file;
        this.logger = logger;
        this.secure = secure;
        Load();
    }

    private sealed class Entry
    {
        public string Secret { get; set; } = string.Empty;

        /// <summary>Last accepted time step: codes from it or earlier are refused (no replay).</summary>
        public long LastCounter { get; set; }
    }

    public bool Has(string userId)
    {
        lock (entries)
        {
            return entries.ContainsKey(userId);
        }
    }

    public IReadOnlyList<string> UserIds
    {
        get
        {
            lock (entries)
            {
                return [.. entries.Keys];
            }
        }
    }

    /// <summary>Creates (or replaces) a person's secret and returns it in Base32.</summary>
    public string CreateSecret(string userId)
    {
        var secret = Totp.ToBase32(Totp.NewSecret());
        lock (entries)
        {
            entries[userId] = new Entry { Secret = secret };
            Save();
        }

        return secret;
    }

    /// <summary>Checks a code; on success the code cannot be used again.</summary>
    public bool Verify(string userId, string? code, DateTimeOffset now)
    {
        lock (entries)
        {
            if (!entries.TryGetValue(userId, out var entry))
            {
                return false;
            }

            var counter = Totp.Verify(Totp.FromBase32(entry.Secret), code, now, entry.LastCounter);
            if (counter is null)
            {
                return false;
            }

            entry.LastCounter = counter.Value;
            Save();
            return true;
        }
    }

    /// <summary>Forgets secrets of people that no longer exist.</summary>
    public void Prune(IEnumerable<string> userIds)
    {
        var keep = new HashSet<string>(userIds, StringComparer.Ordinal);
        lock (entries)
        {
            var removed = entries.Keys.Where(k => !keep.Contains(k)).ToList();
            foreach (var id in removed)
            {
                entries.Remove(id);
            }

            if (removed.Count > 0)
            {
                Save();
            }
        }
    }

    private void Load()
    {
        try
        {
            if (File.Exists(file))
            {
                foreach (var (id, entry) in JsonSerializer.Deserialize<Dictionary<string, Entry>>(File.ReadAllText(file), IpcJson.SettingsOptions) ?? [])
                {
                    entries[id] = entry;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogError(ex, "Unable to read the temporary access secrets");
        }
    }

    private void Save()
    {
        Directory.CreateDirectory(Path.GetDirectoryName(file)!);
        var temp = file + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(entries, IpcJson.SettingsOptions));
        secure?.Invoke(temp);
        File.Move(temp, file, overwrite: true);
    }
}

/// <summary>Open temporary accesses; kept across restarts until they expire.</summary>
public sealed class AccessGrantStore
{
    private readonly string file;
    private readonly ILogger logger;
    private readonly List<AccessGrant> grants = [];

    public AccessGrantStore(string file, ILogger logger)
    {
        this.file = file;
        this.logger = logger;
        try
        {
            if (File.Exists(file))
            {
                grants.AddRange(JsonSerializer.Deserialize<List<AccessGrant>>(File.ReadAllText(file), IpcJson.SettingsOptions) ?? []);
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to read the open temporary accesses");
        }
    }

    public List<AccessGrant> Active(DateTimeOffset now)
    {
        lock (grants)
        {
            return [.. grants.Where(g => g.ExpiresUtc > now).OrderBy(g => g.ExpiresUtc)];
        }
    }

    public void Add(AccessGrant grant)
    {
        lock (grants)
        {
            grants.Add(grant);
            Save();
        }
    }

    public AccessGrant? Remove(string grantId)
    {
        lock (grants)
        {
            var grant = grants.FirstOrDefault(g => g.Id == grantId);
            if (grant is not null)
            {
                grants.Remove(grant);
                Save();
            }

            return grant;
        }
    }

    /// <summary>Removes expired grants; returns them.</summary>
    public List<AccessGrant> RemoveExpired(DateTimeOffset now)
    {
        lock (grants)
        {
            var expired = grants.Where(g => g.ExpiresUtc <= now).ToList();
            if (expired.Count > 0)
            {
                grants.RemoveAll(g => g.ExpiresUtc <= now);
                Save();
            }

            return expired;
        }
    }

    private void Save()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(file)!);
            File.WriteAllText(file, JsonSerializer.Serialize(grants, IpcJson.SettingsOptions));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to save the open temporary accesses");
        }
    }
}
