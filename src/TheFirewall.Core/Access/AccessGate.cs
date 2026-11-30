using System.Net;
using System.Security.Cryptography;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Firewall;
using TheFirewall.Core.Monitoring;
using TheFirewall.Core.Networking;

namespace TheFirewall.Core.Access;

/// <summary>
/// The logic behind the access page: checks a person's name and authenticator code, then opens the chosen ports for the
/// address the request came from. Failed attempts are reported as failed logins, so guessers get banned like any other
/// attacker; on top of that each address may try only a few times per minute.
/// </summary>
public sealed class AccessGate(
    Func<FirewallSettings> settings,
    AccessSecretStore secrets,
    AccessGrantStore grants,
    TimeProvider time,
    Action<LoginEvent> reportFailure,
    Action<AccessGrant> opened,
    Action<AccessGrant> closed)
{
    public const string SourceName = "Access page";
    public const string SourceId = "access-page";
    public const int MinimumMinutes = 5;

    private static readonly TimeSpan SessionTime = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan AttemptWindow = TimeSpan.FromMinutes(1);
    private const int AttemptsPerWindow = 5;

    private readonly Dictionary<string, Session> sessions = new(StringComparer.Ordinal);
    private readonly Dictionary<string, Queue<DateTimeOffset>> attempts = new(StringComparer.Ordinal);

    private sealed class Session
    {
        public required string UserId { get; init; }

        public required string UserName { get; init; }

        public required string Address { get; init; }

        public DateTimeOffset ExpiresUtc { get; set; }

        public string? GrantId { get; set; }
    }

    /// <summary>The ports that may be opened from the access page.</summary>
    public static List<AccessPortChoice> PortChoices(FirewallSettings s) =>
        [.. s.Ports.Where(p => p.AllowTemporaryAccess)
            .Select(p => new AccessPortChoice(p.Id, p.Name, $"{FirewallPlanner.PortProtocolName(p.Protocol)} {p.Ports.Replace(",", ", ", StringComparison.Ordinal)}"))];

    /// <summary>The typed name without invisible characters (zero-width spaces, direction marks) or surrounding spaces.</summary>
    public static string CleanName(string? name) =>
        new string((name ?? string.Empty).Where(c => char.GetUnicodeCategory(c) != System.Globalization.UnicodeCategory.Format)
            .Select(c => char.IsWhiteSpace(c) ? ' ' : c).ToArray()).Trim();

    public AccessVerifyResult Verify(string? name, string? code, IPAddress client)
    {
        var s = settings();
        var now = time.GetUtcNow();
        var address = IPUtility.Normalize(client).ToString();
        if (!s.Access.Enabled)
        {
            return new AccessVerifyResult(AccessVerifyOutcome.Disabled);
        }

        if (!TryAttempt(address, now))
        {
            return new AccessVerifyResult(AccessVerifyOutcome.TooManyAttempts);
        }

        var trimmed = CleanName(name);
        var user = s.Access.Users.FirstOrDefault(u => u.Enabled && u.Name.Equals(trimmed, StringComparison.CurrentCultureIgnoreCase));
        if (user is null || !secrets.Verify(user.Id, code, now))
        {
            reportFailure(new LoginEvent
            {
                IPAddress = address,
                UserName = trimmed.Length == 0 ? null : trimmed[..Math.Min(trimmed.Length, 64)],
                Source = SourceName,
                SourceId = SourceId,
                Timestamp = now,
                LogText = "Wrong name or code on the temporary access page",
            });
            return new AccessVerifyResult(AccessVerifyOutcome.WrongCode);
        }

        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        lock (sessions)
        {
            Cleanup(now);
            sessions[token] = new Session { UserId = user.Id, UserName = user.Name, Address = address, ExpiresUtc = now + SessionTime };
        }

        return new AccessVerifyResult(AccessVerifyOutcome.Ok, token, user.Name, PortChoices(s), Math.Min(s.Access.DefaultMinutes, s.Access.MaxMinutes),
            s.Access.MaxMinutes);
    }

    public AccessOpenResult Open(string? token, IReadOnlyCollection<string> portIds, int minutes, IPAddress client)
    {
        var s = settings();
        var now = time.GetUtcNow();
        var address = IPUtility.Normalize(client).ToString();
        Session? session;
        lock (sessions)
        {
            Cleanup(now);
            if (token is null || !sessions.TryGetValue(token, out session) || session.Address != address || session.GrantId is not null)
            {
                return new AccessOpenResult(null, "This page has expired. Start again and enter a new code.");
            }
        }

        if (!s.Access.Enabled || !s.Access.Users.Any(u => u.Id == session.UserId && u.Enabled))
        {
            return new AccessOpenResult(null, "Temporary access is turned off.");
        }

        var choices = PortChoices(s).Where(p => portIds.Contains(p.Id)).ToList();
        if (choices.Count == 0)
        {
            return new AccessOpenResult(null, "Choose at least one port to open.");
        }

        var grant = new AccessGrant
        {
            UserId = session.UserId,
            UserName = session.UserName,
            Address = address,
            PortIds = [.. choices.Select(p => p.Id)],
            PortNames = [.. choices.Select(p => p.Name)],
            CreatedUtc = now,
            ExpiresUtc = now.AddMinutes(Math.Clamp(minutes, MinimumMinutes, Math.Max(MinimumMinutes, s.Access.MaxMinutes))),
        };
        grants.Add(grant);
        lock (sessions)
        {
            // The same page can close the access again until it ends.
            session.GrantId = grant.Id;
            session.ExpiresUtc = grant.ExpiresUtc;
        }

        opened(grant);
        return new AccessOpenResult(grant, null);
    }

    /// <summary>Closes the access opened with this page (the "Close now" button).</summary>
    public AccessGrant? Close(string? token, IPAddress client)
    {
        var address = IPUtility.Normalize(client).ToString();
        string? grantId;
        lock (sessions)
        {
            if (token is null || !sessions.TryGetValue(token, out var session) || session.Address != address || session.GrantId is null)
            {
                return null;
            }

            grantId = session.GrantId;
            sessions.Remove(token);
        }

        return Revoke(grantId);
    }

    /// <summary>Ends a temporary access (from the app, or the person's own "Close now").</summary>
    public AccessGrant? Revoke(string grantId)
    {
        var grant = grants.Remove(grantId);
        if (grant is not null)
        {
            closed(grant);
        }

        return grant;
    }

    private bool TryAttempt(string address, DateTimeOffset now)
    {
        lock (attempts)
        {
            if (!attempts.TryGetValue(address, out var queue))
            {
                if (attempts.Count > 10_000)
                {
                    attempts.Clear();
                }

                queue = new Queue<DateTimeOffset>();
                attempts[address] = queue;
            }

            while (queue.Count > 0 && now - queue.Peek() > AttemptWindow)
            {
                queue.Dequeue();
            }

            if (queue.Count >= AttemptsPerWindow)
            {
                return false;
            }

            queue.Enqueue(now);
            return true;
        }
    }

    private void Cleanup(DateTimeOffset now)
    {
        foreach (var expired in sessions.Where(s => s.Value.ExpiresUtc <= now).Select(s => s.Key).ToList())
        {
            sessions.Remove(expired);
        }
    }
}
