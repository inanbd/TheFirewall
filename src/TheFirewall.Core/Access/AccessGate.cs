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
    Action<LoginEvent> report,
    Action<AccessGrant> opened,
    Action<AccessGrant> closed,
    Func<AddressEntry, CancellationToken, Task<AddressEntry>>? addToWhitelist = null)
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
            report(new LoginEvent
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

        // A successful sign-in, shown in the activity feed like any other.
        report(new LoginEvent
        {
            Kind = LoginEventKind.Successful,
            IPAddress = address,
            UserName = user.Name,
            Source = SourceName,
            SourceId = SourceId,
            Timestamp = now,
            LogText = "Signed in on the temporary access page",
        });

        var token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).Replace('+', '-').Replace('/', '_').TrimEnd('=');
        lock (sessions)
        {
            Cleanup(now);
            sessions[token] = new Session { UserId = user.Id, UserName = user.Name, Address = address, ExpiresUtc = now + SessionTime };
        }

        return Page(s, token, user.Name, address);
    }

    private AccessVerifyResult Page(FirewallSettings s, string token, string userName, string address, string? notice = null, bool noticeIsError = false) =>
        new(AccessVerifyOutcome.Ok, token, userName, PortChoices(s), Math.Min(s.Access.DefaultMinutes, s.Access.MaxMinutes), s.Access.MaxMinutes,
            s.Access.AllowWhitelist && addToWhitelist is not null ? new AccessWhitelistOffer(address, s.Access.WhitelistDays, $"Added by {userName}") : null,
            notice, noticeIsError);

    /// <summary>The page to choose ports again (after adding to the whitelist), while the sign-in is still valid.</summary>
    public AccessVerifyResult? Resume(string? token, IPAddress client, string? notice = null, bool noticeIsError = false)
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
                return null;
            }
        }

        return s.Access.Enabled && s.Access.Users.Any(u => u.Id == session.UserId && u.Enabled)
            ? Page(s, token, session.UserName, address, notice, noticeIsError)
            : null;
    }

    /// <summary>
    /// Adds an address (the person's own, or one they typed) to the whitelist, for a number of days or (0) without a
    /// time limit. Only after a successful sign-in, and only when the administrator allowed it.
    /// </summary>
    public async Task<AccessWhitelistResult> WhitelistAsync(string? token, string? addressText, int days, string? note, IPAddress client,
        CancellationToken cancellationToken = default)
    {
        var s = settings();
        var now = time.GetUtcNow();
        var address = IPUtility.Normalize(client).ToString();
        Session? session;
        lock (sessions)
        {
            Cleanup(now);
            if (token is null || !sessions.TryGetValue(token, out session) || session.Address != address)
            {
                return new AccessWhitelistResult(null, "This page has expired. Start again and enter a new code.");
            }
        }

        if (!s.Access.Enabled || !s.Access.AllowWhitelist || addToWhitelist is null ||
            !s.Access.Users.Any(u => u.Id == session.UserId && u.Enabled))
        {
            return new AccessWhitelistResult(null, "Adding addresses to the whitelist is turned off.");
        }

        if (CheckWhitelistAddress(addressText, out var normalized) is { } problem)
        {
            return new AccessWhitelistResult(null, problem);
        }

        var cleanNote = CleanName(note);
        var entry = new AddressEntry
        {
            Value = normalized,
            Comment = cleanNote.Length == 0 ? $"Added by {session.UserName}" : cleanNote[..Math.Min(cleanNote.Length, MaxNoteLength)],
            AddedUtc = now,
            ExpiresUtc = days > 0 ? now.AddDays(Math.Min(days, MaxWhitelistDays)) : null,
            AddedBy = $"{session.UserName} (temporary access page)",
        };

        try
        {
            return new AccessWhitelistResult(await addToWhitelist(entry, cancellationToken).ConfigureAwait(false), null);
        }
        catch (InvalidOperationException ex)
        {
            return new AccessWhitelistResult(null, ex.Message);
        }
    }

    public const int MaxNoteLength = 200;

    public const int MaxWhitelistDays = 3650;

    private static readonly IPAddressRange[] NotWhitelistable =
    [
        IPAddressRange.FromCidr(IPAddress.Parse("0.0.0.0"), 8),
        IPAddressRange.FromCidr(IPAddress.Parse("127.0.0.0"), 8),
        IPAddressRange.FromCidr(IPAddress.Parse("224.0.0.0"), 3),
        IPAddressRange.FromCidr(IPAddress.IPv6Any, 127),
        IPAddressRange.FromCidr(IPAddress.Parse("ff00::"), 8),
    ];

    /// <summary>
    /// Checks an address typed on the access page: one address, or a block of at most 256 IPv4 addresses (/24) or an
    /// IPv6 /64. Returns why it can't be added, or null with the address in its usual form.
    /// </summary>
    public static string? CheckWhitelistAddress(string? text, out string normalized)
    {
        normalized = string.Empty;
        var cleaned = CleanName(text).Replace(" ", string.Empty, StringComparison.Ordinal);
        if (cleaned.Length == 0 || !IPAddressRange.TryParse(cleaned, out var range))
        {
            return "Enter an IP address such as 203.0.113.7, or a block such as 203.0.113.0/24.";
        }

        if (range.SizeMinusOne > (range.IsIPv4 ? 255 : ulong.MaxValue))
        {
            return "That block is too large. Add one address, or a block of at most 256 addresses (/24); for IPv6 at most a /64.";
        }

        if (NotWhitelistable.Any(r => r.Overlaps(range)))
        {
            return "That address can't be added to the whitelist.";
        }

        normalized = range.ToFirewallString();
        return null;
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
