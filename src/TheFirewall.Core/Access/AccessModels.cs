namespace TheFirewall.Core.Access;

/// <summary>Ports opened for one person's address until a time.</summary>
public sealed class AccessGrant
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..12];

    public string UserId { get; set; } = string.Empty;

    public string UserName { get; set; } = string.Empty;

    /// <summary>The address the request came from.</summary>
    public string Address { get; set; } = string.Empty;

    /// <summary>Ids of the Ports page entries that are open for the address.</summary>
    public List<string> PortIds { get; set; } = [];

    /// <summary>Their names, e.g. "Remote Desktop".</summary>
    public List<string> PortNames { get; set; } = [];

    public DateTimeOffset CreatedUtc { get; set; }

    public DateTimeOffset ExpiresUtc { get; set; }
}

/// <summary>State of temporary access, for the app.</summary>
public sealed class AccessStatus
{
    public bool Enabled { get; set; }

    public int Port { get; set; }

    /// <summary>True when the access page is accepting connections.</summary>
    public bool Running { get; set; }

    /// <summary>Why the access page is not running, if it should be.</summary>
    public string? Error { get; set; }

    public AccessCertificateInfo? Certificate { get; set; }

    /// <summary>Addresses to reach the page at, e.g. https://SERVER01:8443.</summary>
    public List<string> Urls { get; set; } = [];

    public List<AccessGrant> Grants { get; set; } = [];

    /// <summary>Ids of people that have an authenticator set up.</summary>
    public List<string> UsersWithSecret { get; set; } = [];
}

public sealed class AccessCertificateInfo
{
    public string Thumbprint { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    public string Issuer { get; set; } = string.Empty;

    /// <summary>SHA-256 fingerprint, for checking a self-signed certificate in the browser.</summary>
    public string Sha256 { get; set; } = string.Empty;

    public DateTimeOffset NotAfter { get; set; }

    public bool IsSelfSigned { get; set; }
}

/// <summary>A person's new authenticator secret; shown once.</summary>
public sealed class AccessUserSecret
{
    public string UserId { get; set; } = string.Empty;

    public string Name { get; set; } = string.Empty;

    /// <summary>Base32 secret to type into an authenticator app.</summary>
    public string Secret { get; set; } = string.Empty;

    /// <summary>otpauth:// link for the QR code.</summary>
    public string OtpAuthUri { get; set; } = string.Empty;
}

public sealed class AccessUserRequest
{
    /// <summary>The person to reset.</summary>
    public string UserId { get; set; } = string.Empty;

    /// <summary>The name of a new person.</summary>
    public string Name { get; set; } = string.Empty;
}

public sealed class AccessGrantRequest
{
    public string GrantId { get; set; } = string.Empty;
}

/// <summary>A port that may be opened from the access page.</summary>
public sealed record AccessPortChoice(string Id, string Name, string Ports);

public enum AccessVerifyOutcome
{
    Ok,
    WrongCode,
    TooManyAttempts,
    Disabled,
}

/// <param name="Whitelist">Set when the person may also add an address to the whitelist.</param>
/// <param name="Notice">A message shown at the top of the page, e.g. after adding to the whitelist.</param>
/// <param name="NoticeIsError">The message says why something did not work.</param>
public sealed record AccessVerifyResult(AccessVerifyOutcome Outcome, string? Token = null, string? UserName = null,
    IReadOnlyList<AccessPortChoice>? Ports = null, int DefaultMinutes = 0, int MaxMinutes = 0,
    AccessWhitelistOffer? Whitelist = null, string? Notice = null, bool NoticeIsError = false);

public sealed record AccessOpenResult(AccessGrant? Grant, string? Error);

/// <summary>What the whitelist form on the access page starts with.</summary>
/// <param name="Address">The address the person is on.</param>
/// <param name="DefaultDays">The time limit chosen for them (they may pick another one, or none).</param>
/// <param name="Note">The note filled in for them.</param>
public sealed record AccessWhitelistOffer(string Address, int DefaultDays, string Note);

/// <param name="Entry">The whitelist entry that was added or updated.</param>
/// <param name="Error">Why it was not added.</param>
public sealed record AccessWhitelistResult(Configuration.AddressEntry? Entry, string? Error);
