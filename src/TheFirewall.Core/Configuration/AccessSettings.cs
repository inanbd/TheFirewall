namespace TheFirewall.Core.Configuration;

/// <summary>
/// Temporary access: a web page where a known person enters a code from their authenticator app to open chosen ports
/// for the address they are on, for a limited time.
/// </summary>
public sealed class AccessSettings
{
    public bool Enabled { get; set; }

    /// <summary>TCP port of the HTTPS access page.</summary>
    public int Port { get; set; } = 8443;

    /// <summary>Longest time one request may open ports for.</summary>
    public int MaxMinutes { get; set; } = 480;

    /// <summary>Time offered by default on the access page.</summary>
    public int DefaultMinutes { get; set; } = 120;

    /// <summary>Thumbprint of a certificate in the computer's certificate store; empty to use a self-signed one TheFirewall makes.</summary>
    public string CertificateThumbprint { get; set; } = string.Empty;

    /// <summary>People who may request access. Their authenticator secrets are stored separately, never in the settings.</summary>
    public List<AccessUser> Users { get; set; } = [];

    /// <summary>
    /// People who signed in on the access page may also add an address to the whitelist (their own address is filled in;
    /// they may change it, and choose no time limit).
    /// </summary>
    public bool AllowWhitelist { get; set; }

    /// <summary>Time limit offered by default for such whitelist entries, in days.</summary>
    public int WhitelistDays { get; set; } = 30;
}

public sealed class AccessUser
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..10];

    /// <summary>The name the person types on the access page, e.g. "Kaizar".</summary>
    public string Name { get; set; } = string.Empty;

    public bool Enabled { get; set; } = true;

    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
}
