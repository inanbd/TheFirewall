using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using TheFirewall.Core.Access;

namespace TheFirewall.Service.Windows;

/// <summary>Certificates for the access page: a self-signed one TheFirewall creates, or one from the computer's store.</summary>
[SupportedOSPlatform("windows")]
internal static class AccessCertificates
{
    public const string FriendlyName = "TheFirewall access page";
    private const string ServerAuthentication = "1.3.6.1.5.5.7.3.1";

    /// <summary>The certificate to use: the chosen one, or TheFirewall's self-signed one (created when needed).</summary>
    public static X509Certificate2 Get(string thumbprint)
    {
        if (!string.IsNullOrWhiteSpace(thumbprint))
        {
            using var store = OpenStore(OpenFlags.ReadOnly);
            var found = store.Certificates.Find(X509FindType.FindByThumbprint, thumbprint, validOnly: false).FirstOrDefault()
                        ?? throw new InvalidOperationException($"The certificate {thumbprint} was not found in the computer's certificate store (Local Computer\\Personal).");
            if (!found.HasPrivateKey)
            {
                throw new InvalidOperationException($"The certificate \"{found.GetNameInfo(X509NameType.SimpleName, false)}\" has no private key, so it cannot be used.");
            }

            return found;
        }

        return GetOrCreateSelfSigned();
    }

    /// <summary>Certificates in Local Computer\Personal that can secure a web page (not TheFirewall's own self-signed one).</summary>
    public static List<AccessCertificateInfo> List()
    {
        using var store = OpenStore(OpenFlags.ReadOnly);
        return [.. store.Certificates.Where(c => c.HasPrivateKey && c.NotAfter > DateTime.Now && IsServerCertificate(c) && c.FriendlyName != FriendlyName)
            .Select(Describe).OrderBy(c => c.Subject, StringComparer.OrdinalIgnoreCase)];
    }

    public static AccessCertificateInfo Describe(X509Certificate2 certificate) => new()
    {
        Thumbprint = certificate.Thumbprint,
        Subject = certificate.GetNameInfo(X509NameType.SimpleName, false) is { Length: > 0 } name ? name : certificate.Subject,
        Issuer = certificate.GetNameInfo(X509NameType.SimpleName, true),
        Sha256 = string.Join(':', certificate.GetCertHash(HashAlgorithmName.SHA256).Select(b => b.ToString("X2", System.Globalization.CultureInfo.InvariantCulture))),
        NotAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero),
        IsSelfSigned = certificate.SubjectName.RawData.AsSpan().SequenceEqual(certificate.IssuerName.RawData),
    };

    /// <summary>Addresses the page can be reached at (this computer's name and its network addresses).</summary>
    public static List<string> Urls(int port)
    {
        var urls = new List<string> { $"https://{Environment.MachineName}:{port}" };
        try
        {
            foreach (var address in NetworkInterface.GetAllNetworkInterfaces()
                         .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                         .SelectMany(n => n.GetIPProperties().UnicastAddresses).Select(a => a.Address)
                         .Where(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a)).Distinct())
            {
                urls.Add($"https://{address}:{port}");
            }
        }
        catch (NetworkInformationException)
        {
        }

        return urls;
    }

    private static X509Store OpenStore(OpenFlags flags)
    {
        var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(flags);
        return store;
    }

    private static bool IsServerCertificate(X509Certificate2 certificate)
    {
        var usage = certificate.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        return usage is null || usage.EnhancedKeyUsages.Cast<Oid>().Any(o => o.Value == ServerAuthentication);
    }

    private static X509Certificate2 GetOrCreateSelfSigned()
    {
        using (var store = OpenStore(OpenFlags.ReadOnly))
        {
            var existing = store.Certificates
                .Where(c => c.FriendlyName == FriendlyName && c.HasPrivateKey && c.NotAfter > DateTime.Now.AddDays(30))
                .OrderByDescending(c => c.NotAfter).FirstOrDefault();
            if (existing is not null)
            {
                return existing;
            }
        }

        using var rsa = RSA.Create(2048);
        var request = new CertificateRequest($"CN={Environment.MachineName}, O=TheFirewall", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(Environment.MachineName);
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(ServerAuthentication)], false));
        using var created = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(5));

        // Store it with a persisted machine key so the HTTPS stack can use it (ephemeral keys do not work for servers on Windows).
        var persisted = X509CertificateLoader.LoadPkcs12(created.Export(X509ContentType.Pkcs12), null,
            X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
        persisted.FriendlyName = FriendlyName;
        using var writable = OpenStore(OpenFlags.ReadWrite);
        writable.Add(persisted);
        return persisted;
    }
}
