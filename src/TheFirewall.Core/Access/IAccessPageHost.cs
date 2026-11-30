namespace TheFirewall.Core.Access;

/// <summary>The web server that shows the access page (implemented by the Windows service).</summary>
public interface IAccessPageHost
{
    bool Running { get; }

    /// <summary>Why the page is not running when it should be.</summary>
    string? Error { get; }

    AccessCertificateInfo? Certificate { get; }

    /// <summary>Addresses to reach the page at.</summary>
    List<string> Urls { get; }

    /// <summary>Certificates in the computer's store that the page can use.</summary>
    List<AccessCertificateInfo> ListCertificates();
}
