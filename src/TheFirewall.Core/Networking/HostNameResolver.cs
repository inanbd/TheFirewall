using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using TheFirewall.Core.Ipc;

namespace TheFirewall.Core.Networking;

/// <summary>The last lookup of a host name used in an IP group.</summary>
public sealed class HostNameState
{
    public string Host { get; set; } = string.Empty;

    /// <summary>Last known addresses (kept when a later lookup fails, so a DNS problem never locks anyone out).</summary>
    public List<string> Addresses { get; set; } = [];

    public DateTimeOffset? LastResolvedUtc { get; set; }

    public DateTimeOffset? LastAttemptUtc { get; set; }

    /// <summary>Why the last lookup failed, if it did.</summary>
    public string? Error { get; set; }
}

/// <summary>
/// Looks up the host names used in IP groups (e.g. a dynamic DNS name for a home connection) and remembers the
/// addresses, also across restarts.
/// </summary>
public sealed class HostNameResolver
{
    private readonly string stateFile;
    private readonly ILogger logger;
    private readonly TimeProvider time;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>> resolve;
    private readonly Dictionary<string, HostNameState> states = new(StringComparer.OrdinalIgnoreCase);

    public HostNameResolver(string stateFile, ILogger logger, TimeProvider? time = null,
        Func<string, CancellationToken, Task<IPAddress[]>>? resolve = null)
    {
        this.stateFile = stateFile;
        this.logger = logger;
        this.time = time ?? TimeProvider.System;
        this.resolve = resolve ?? Dns.GetHostAddressesAsync;
        Load();
    }

    /// <summary>Last known addresses of a host name, or null when it has never been found.</summary>
    public IReadOnlyList<IPAddress>? Lookup(string host)
    {
        lock (states)
        {
            return states.TryGetValue(host.Trim(), out var state) && state.Addresses.Count > 0
                ? state.Addresses.Select(IPAddress.Parse).ToList()
                : null;
        }
    }

    public List<HostNameState> GetStates(IEnumerable<string>? hosts = null)
    {
        lock (states)
        {
            var list = hosts is null
                ? states.Values.ToList()
                : hosts.Select(h => states.TryGetValue(h.Trim(), out var s) ? s : new HostNameState { Host = h.Trim() }).ToList();
            return [.. list.Select(Copy).OrderBy(s => s.Host, StringComparer.OrdinalIgnoreCase)];
        }
    }

    /// <summary>
    /// Looks up the given host names (and forgets ones no longer used). Returns true when the known addresses of any
    /// host changed, so the firewall rules must be rewritten.
    /// </summary>
    public async Task<bool> RefreshAsync(IEnumerable<string> hosts, CancellationToken cancellationToken)
    {
        var wanted = hosts.Select(h => h.Trim()).Where(h => h.Length > 0).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        bool changed = false;
        lock (states)
        {
            foreach (var stale in states.Keys.Where(k => !wanted.Contains(k, StringComparer.OrdinalIgnoreCase)).ToList())
            {
                states.Remove(stale);
            }
        }

        foreach (var host in wanted)
        {
            var now = time.GetUtcNow();
            List<string>? addresses = null;
            string? error = null;
            try
            {
                using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeout.CancelAfter(TimeSpan.FromSeconds(15));
                var found = await resolve(host, timeout.Token).ConfigureAwait(false);
                addresses = found.Where(a => a.AddressFamily is AddressFamily.InterNetwork or AddressFamily.InterNetworkV6)
                    .Select(a => IPUtility.Normalize(a).ToString()).Distinct().Order(StringComparer.Ordinal).ToList();
                if (addresses.Count == 0)
                {
                    error = "The name has no addresses.";
                    addresses = null;
                }
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                error = "The lookup timed out.";
            }
            catch (SocketException ex)
            {
                error = ex.SocketErrorCode == SocketError.HostNotFound ? "The name was not found." : ex.Message;
            }
            catch (ArgumentException ex)
            {
                error = ex.Message;
            }

            lock (states)
            {
                if (!states.TryGetValue(host, out var state))
                {
                    state = new HostNameState { Host = host };
                    states[host] = state;
                }

                state.LastAttemptUtc = now;
                state.Error = error;
                if (addresses is not null)
                {
                    if (!state.Addresses.SequenceEqual(addresses))
                    {
                        logger.LogInformation("{Host} now resolves to {Addresses}", host, string.Join(", ", addresses));
                        state.Addresses = addresses;
                        changed = true;
                    }

                    state.LastResolvedUtc = now;
                }
                else
                {
                    logger.LogWarning("Unable to look up {Host}: {Error}{Kept}", host, error,
                        state.Addresses.Count > 0 ? " (keeping the last known addresses)" : string.Empty);
                }
            }
        }

        Save();
        return changed;
    }

    private void Load()
    {
        try
        {
            if (!File.Exists(stateFile))
            {
                return;
            }

            foreach (var state in JsonSerializer.Deserialize<List<HostNameState>>(File.ReadAllText(stateFile), IpcJson.SettingsOptions) ?? [])
            {
                if (!string.IsNullOrWhiteSpace(state.Host))
                {
                    state.Addresses = [.. state.Addresses.Where(a => IPAddress.TryParse(a, out _))];
                    states[state.Host.Trim()] = state;
                }
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to read the remembered host name addresses");
        }
    }

    private void Save()
    {
        try
        {
            List<HostNameState> snapshot;
            lock (states)
            {
                snapshot = [.. states.Values.Select(Copy)];
            }

            Directory.CreateDirectory(Path.GetDirectoryName(stateFile)!);
            File.WriteAllText(stateFile, JsonSerializer.Serialize(snapshot, IpcJson.SettingsOptions));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            logger.LogWarning(ex, "Unable to remember host name addresses");
        }
    }

    private static HostNameState Copy(HostNameState s) => new()
    {
        Host = s.Host,
        Addresses = [.. s.Addresses],
        LastResolvedUtc = s.LastResolvedUtc,
        LastAttemptUtc = s.LastAttemptUtc,
        Error = s.Error,
    };
}
