using System.Globalization;
using System.Net;
using System.Runtime.Versioning;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using Microsoft.Extensions.Logging;
using TheFirewall.Core.Access;
using TheFirewall.Core.Configuration;
using TheFirewall.Core.Service;
using TheFirewall.Service.Windows;

namespace TheFirewall.Service.Access;

/// <summary>
/// The HTTPS access page (Kestrel), started and stopped as its settings change. Every request is limited in size and
/// time; the page has no scripts and no third-party content.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class AccessPageServer(FirewallCoordinator coordinator, ILogger logger) : IAccessPageHost, IAsyncDisposable
{
    private readonly SemaphoreSlim gate = new(1, 1);
    private WebApplication? app;
    private (bool Enabled, int Port, string Thumbprint)? current;

    public bool Running { get; private set; }

    public string? Error { get; private set; }

    public AccessCertificateInfo? Certificate { get; private set; }

    public List<string> Urls { get; private set; } = [];

    public List<AccessCertificateInfo> ListCertificates() => AccessCertificates.List();

    /// <summary>Starts, restarts or stops the page so it matches the settings.</summary>
    public async Task ApplyAsync(AccessSettings settings)
    {
        var wanted = (settings.Enabled, settings.Port, settings.CertificateThumbprint);
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            if (current == wanted && (Running || !settings.Enabled))
            {
                return;
            }

            await StopAsync().ConfigureAwait(false);
            current = wanted;
            if (!settings.Enabled)
            {
                Error = null;
                Certificate = null;
                Urls = [];
                return;
            }

            try
            {
                var certificate = AccessCertificates.Get(settings.CertificateThumbprint);
                Certificate = AccessCertificates.Describe(certificate);
                app = Build(settings.Port, certificate);
                await app.StartAsync().ConfigureAwait(false);
                Running = true;
                Error = null;
                Urls = AccessCertificates.Urls(settings.Port);
                logger.LogInformation("Temporary access page started on port {Port} (certificate {Subject}, SHA-256 {Fingerprint})",
                    settings.Port, Certificate.Subject, Certificate.Sha256);
            }
            catch (Exception ex)
            {
                Running = false;
                Error = ex is IOException && ex.Message.Contains("address already in use", StringComparison.OrdinalIgnoreCase)
                    ? $"Port {settings.Port} is already used by another program. Choose another port for the access page."
                    : "The access page could not be started: " + ex.Message;
                logger.LogError(ex, "Unable to start the temporary access page");
                await StopAsync().ConfigureAwait(false);
            }
        }
        finally
        {
            gate.Release();
        }
    }

    private WebApplication Build(int port, X509Certificate2 certificate)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { ContentRootPath = AppContext.BaseDirectory });
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(kestrel =>
        {
            kestrel.AddServerHeader = false;
            kestrel.Limits.MaxRequestBodySize = 8 * 1024;
            kestrel.Limits.MaxRequestHeadersTotalSize = 16 * 1024;
            kestrel.Limits.MaxRequestLineSize = 4 * 1024;
            kestrel.Limits.RequestHeadersTimeout = TimeSpan.FromSeconds(10);
            kestrel.Limits.KeepAliveTimeout = TimeSpan.FromSeconds(30);
            kestrel.Limits.MaxConcurrentConnections = 100;
            kestrel.Limits.MinRequestBodyDataRate = new MinDataRate(240, TimeSpan.FromSeconds(5));
            kestrel.ListenAnyIP(port, listen =>
            {
                listen.Protocols = HttpProtocols.Http1AndHttp2;
                listen.UseHttps(certificate, https => https.SslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13);
            });
        });

        var web = builder.Build();
        web.Use(async (context, next) =>
        {
            var headers = context.Response.Headers;
            headers.CacheControl = "no-store";
            headers["X-Frame-Options"] = "DENY";
            headers["X-Content-Type-Options"] = "nosniff";
            headers["Referrer-Policy"] = "no-referrer";
            headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
            await next(context).ConfigureAwait(false);
        });

        web.MapGet("/", () => Html(AccessPageHtml.SignIn()));
        web.MapPost("/verify", async context =>
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted).ConfigureAwait(false);
            var client = Client(context);
            var result = Gate.Verify(form["name"].ToString(), form["code"].ToString(), client);
            await Write(context, result.Outcome switch
            {
                AccessVerifyOutcome.Ok => AccessPageHtml.Choose(result, Normalize(client)),
                AccessVerifyOutcome.TooManyAttempts => AccessPageHtml.SignIn("Too many attempts. Wait a minute and try again."),
                AccessVerifyOutcome.Disabled => AccessPageHtml.Message("Temporary access is turned off", "Ask an administrator to turn it on in TheFirewall."),
                _ => AccessPageHtml.SignIn("The name or code is not correct."),
            }).ConfigureAwait(false);
        });
        web.MapPost("/open", async context =>
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted).ConfigureAwait(false);
            var token = form["token"].ToString();
            int.TryParse(form["minutes"].ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out int minutes);
            var result = Gate.Open(token, [.. form["port"].Select(p => p ?? string.Empty)], minutes, Client(context));
            await Write(context, result.Grant is { } grant ? AccessPageHtml.Opened(grant, token) : AccessPageHtml.Message("Not opened", result.Error ?? "Please start again."))
                .ConfigureAwait(false);
        });
        web.MapPost("/whitelist", async context =>
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted).ConfigureAwait(false);
            var token = form["token"].ToString();
            var client = Client(context);
            int.TryParse(form["days"].ToString(), NumberStyles.None, CultureInfo.InvariantCulture, out int days);
            var result = await Gate.WhitelistAsync(token, form["address"].ToString(), days, form["note"].ToString(), client, context.RequestAborted)
                .ConfigureAwait(false);
            var notice = result.Entry is { } entry ? AccessPageHtml.WhitelistedNotice(entry) : result.Error ?? "The address was not added.";
            var page = Gate.Resume(token, client, notice, noticeIsError: result.Entry is null);
            await Write(context, page is not null
                    ? AccessPageHtml.Choose(page, Normalize(client))
                    : AccessPageHtml.Message(result.Entry is null ? "Not added" : "Added to the whitelist", notice))
                .ConfigureAwait(false);
        });
        web.MapPost("/close", async context =>
        {
            var form = await context.Request.ReadFormAsync(context.RequestAborted).ConfigureAwait(false);
            var closed = Gate.Close(form["token"].ToString(), Client(context));
            await Write(context, closed is null ? AccessPageHtml.Message("Nothing to close", "This access has already ended.") : AccessPageHtml.Closed())
                .ConfigureAwait(false);
        });
        return web;
    }

    private AccessGate Gate => coordinator.Access ?? throw new InvalidOperationException("The service is still starting.");

    private static IPAddress Client(HttpContext context) => context.Connection.RemoteIpAddress ?? IPAddress.None;

    private static string Normalize(IPAddress address) => address.IsIPv4MappedToIPv6 ? address.MapToIPv4().ToString() : address.ToString();

    private static IResult Html(string html) => Results.Content(html, "text/html; charset=utf-8");

    private static Task Write(HttpContext context, string html)
    {
        context.Response.ContentType = "text/html; charset=utf-8";
        return context.Response.WriteAsync(html, context.RequestAborted);
    }

    private async Task StopAsync()
    {
        Running = false;
        if (app is not null)
        {
            try
            {
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
                await app.StopAsync(timeout.Token).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is OperationCanceledException or ObjectDisposedException)
            {
            }

            await app.DisposeAsync().ConfigureAwait(false);
            app = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await gate.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopAsync().ConfigureAwait(false);
        }
        finally
        {
            gate.Release();
        }
    }
}
