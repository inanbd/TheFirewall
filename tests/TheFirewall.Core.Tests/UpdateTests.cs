using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using TheFirewall.Core.Updates;

namespace TheFirewall.Core.Tests;

public sealed class UpdateTests : IDisposable
{
    private readonly TempDirectory dir = new();

    public void Dispose() => dir.Dispose();

    private const string Base = "https://github.com/inanbd/TheFirewall/releases/download/v1.0.8/";

    private static string ReleaseJson(string tag = "v1.0.8", bool draft = false, bool prerelease = false, string? otherRepoAsset = null) => $$"""
        {
          "tag_name": "{{tag}}", "name": "TheFirewall {{tag}}", "draft": {{(draft ? "true" : "false")}}, "prerelease": {{(prerelease ? "true" : "false")}},
          "published_at": "2026-12-01T10:00:00Z", "html_url": "https://github.com/inanbd/TheFirewall/releases/tag/{{tag}}",
          "body": "## New\n- **Security checklist**\n\n| File | What |\n| --- | --- |",
          "assets": [
            { "name": "TheFirewall-1.0.8-x64.msi", "size": 100, "browser_download_url": "{{Base}}TheFirewall-1.0.8-x64.msi" },
            { "name": "TheFirewall-1.0.8-x64-portable.zip", "size": 200, "browser_download_url": "{{otherRepoAsset ?? Base + "TheFirewall-1.0.8-x64-portable.zip"}}" },
            { "name": "SHA256SUMS.txt", "size": 10, "browser_download_url": "{{Base}}SHA256SUMS.txt" }
          ]
        }
        """;

    private sealed class FakeHandler(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        public List<HttpRequestMessage> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add(request);
            return Task.FromResult(respond(request));
        }
    }

    [Theory]
    [InlineData("v1.0.8", "1.0.8")]
    [InlineData("1.2.0", "1.2.0")]
    [InlineData("v1.2.0-rc.1", "1.2.0")]
    [InlineData("1.0.7+abc123", "1.0.7")]
    [InlineData("v2.1", "2.1.0")]
    public void Versions_are_read_from_tags(string tag, string expected) => Assert.Equal(Version.Parse(expected), UpdateChecker.ParseVersion(tag));

    [Theory]
    [InlineData("latest")]
    [InlineData("")]
    [InlineData(null)]
    public void Tags_that_are_not_versions_are_ignored(string? tag) => Assert.Null(UpdateChecker.ParseVersion(tag));

    [Theory]
    [InlineData("1.0.8", "1.0.7", true)]
    [InlineData("1.1.0", "1.0.99", true)]
    [InlineData("1.0.7", "1.0.7", false)]
    [InlineData("1.0.7", "1.0.53", false)]
    public void Newer_versions_are_recognised(string latest, string current, bool expected) =>
        Assert.Equal(expected, UpdateChecker.IsNewer(Version.Parse(latest), Version.Parse(current)));

    [Fact]
    public void Releases_are_read_with_their_files_and_notes()
    {
        var release = UpdateChecker.ParseRelease(JsonDocument.Parse(ReleaseJson()).RootElement)!;
        Assert.Equal(new Version(1, 0, 8), release.Version);
        Assert.Equal("TheFirewall-1.0.8-x64.msi", release.Installer!.Name);
        Assert.Equal("TheFirewall-1.0.8-x64-portable.zip", release.Portable!.Name);
        Assert.Equal("SHA256SUMS.txt", release.Checksums!.Name);
        Assert.Equal(new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero), release.PublishedUtc);
        Assert.Equal("New" + Environment.NewLine + "• Security checklist", ReleaseNotes.ToPlainText(release.Notes));
    }

    [Fact]
    public void Drafts_pre_releases_and_files_from_elsewhere_are_ignored()
    {
        Assert.Null(UpdateChecker.ParseRelease(JsonDocument.Parse(ReleaseJson(draft: true)).RootElement));
        Assert.Null(UpdateChecker.ParseRelease(JsonDocument.Parse(ReleaseJson(prerelease: true)).RootElement));
        var release = UpdateChecker.ParseRelease(JsonDocument.Parse(ReleaseJson(otherRepoAsset: "https://github.com/someone/else/releases/download/v1/x.zip")).RootElement)!;
        Assert.Null(release.Portable);
        Assert.False(UpdateChecker.IsTrustedDownload("http://github.com/inanbd/TheFirewall/releases/download/v1.0.8/x.msi"));
        Assert.False(UpdateChecker.IsTrustedDownload("https://evil.example/inanbd/TheFirewall/releases/download/v1.0.8/x.msi"));
    }

    [Fact]
    public void Checksum_files_are_read()
    {
        var sums = UpdateChecker.ParseChecksums(
            "94C797B73AD1C232779F54CAE0C95AEE6ACF4C91E638AD97321DBBBFBF261C2A  TheFirewall-1.0.7-x64.msi\r\n" +
            "b1b52342b6bf2a225054833dc9b8f6ac7851a1f6981d726dae15314e34ced543 *TheFirewall-1.0.7-x64-portable.zip\nnot a line\n");
        Assert.Equal("94c797b73ad1c232779f54cae0c95aee6acf4c91e638ad97321dbbbfbf261c2a", sums["TheFirewall-1.0.7-x64.msi"]);
        Assert.Equal("b1b52342b6bf2a225054833dc9b8f6ac7851a1f6981d726dae15314e34ced543", sums["thefirewall-1.0.7-x64-portable.zip"]);
        Assert.Equal(2, sums.Count);
    }

    [Fact]
    public async Task Check_reports_a_newer_release_or_that_this_one_is_current()
    {
        var handler = new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(ReleaseJson()) });
        using var http = new HttpClient(handler);
        var newer = await UpdateChecker.CheckAsync(http, new Version(1, 0, 7), TestContext.Current.CancellationToken);
        Assert.Equal(UpdateCheckOutcome.Available, newer.Outcome);
        Assert.Equal(new Version(1, 0, 8), newer.Release!.Version);
        Assert.Equal("https://api.github.com/repos/inanbd/TheFirewall/releases/latest", handler.Requests[0].RequestUri!.ToString());
        Assert.Contains("TheFirewall/1.0.7", handler.Requests[0].Headers.UserAgent.ToString(), StringComparison.Ordinal);

        var same = await UpdateChecker.CheckAsync(http, new Version(1, 0, 8), TestContext.Current.CancellationToken);
        Assert.Equal(UpdateCheckOutcome.UpToDate, same.Outcome);
    }

    [Fact]
    public async Task Check_explains_when_github_refuses()
    {
        using var http = new HttpClient(new FakeHandler(_ => new HttpResponseMessage(HttpStatusCode.Forbidden)));
        var result = await UpdateChecker.CheckAsync(http, new Version(1, 0, 7), TestContext.Current.CancellationToken);
        Assert.Equal(UpdateCheckOutcome.Failed, result.Outcome);
        Assert.Contains("limiting", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Downloads_are_kept_only_when_their_checksum_matches()
    {
        var file = Encoding.UTF8.GetBytes("pretend installer");
        var hash = Convert.ToHexStringLower(SHA256.HashData(file));
        string sums = $"{hash}  TheFirewall-1.0.8-x64.msi\n";
        using var http = new HttpClient(new FakeHandler(request => request.RequestUri!.AbsolutePath.EndsWith("SHA256SUMS.txt", StringComparison.Ordinal)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(sums) }
            : new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(file) }));
        var release = UpdateChecker.ParseRelease(JsonDocument.Parse(ReleaseJson()).RootElement)!;

        var progress = new List<double>();
        var path = await UpdateChecker.DownloadAsync(http, release, InstallKind.Installer, dir.File("ok"), new Version(1, 0, 7),
            new SyncProgress(progress), TestContext.Current.CancellationToken);
        Assert.Equal(file, await File.ReadAllBytesAsync(path, TestContext.Current.CancellationToken));
        Assert.Equal(1.0, progress[^1]);

        sums = new string('0', 64) + "  TheFirewall-1.0.8-x64.msi\n";
        var target = dir.File("bad");
        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            UpdateChecker.DownloadAsync(http, release, InstallKind.Installer, target, new Version(1, 0, 7), null, TestContext.Current.CancellationToken));
        Assert.Contains("checksum does not match", error.Message, StringComparison.Ordinal);
        Assert.False(File.Exists(Path.Combine(target, "TheFirewall-1.0.8-x64.msi")));

        sums = $"{hash}  something-else.msi\n";
        error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            UpdateChecker.DownloadAsync(http, release, InstallKind.Installer, dir.File("unlisted"), new Version(1, 0, 7), null, TestContext.Current.CancellationToken));
        Assert.Contains("not listed", error.Message, StringComparison.Ordinal);
    }

    private sealed class SyncProgress(List<double> values) : IProgress<double>
    {
        public void Report(double value) => values.Add(value);
    }

    [Fact]
    public void Update_script_installs_the_msi_or_replaces_the_portable_files()
    {
        var installer = UpdateScript.Build(new UpdatePlan
        {
            Kind = InstallKind.Installer,
            PackagePath = @"C:\ProgramData\TheFirewall\updates\1.0.8-x\TheFirewall-1.0.8-x64.msi",
            InstallDirectory = @"C:\Program Files\TheFirewall\",
            Version = "1.0.8",
            WaitForProcessIds = [1234, 99],
            ResultFile = @"C:\ProgramData\TheFirewall\updates\update-result.json",
            LogFile = @"C:\ProgramData\TheFirewall\updates\update.log",
        });
        Assert.Contains("$kind = 'Installer'", installer, StringComparison.Ordinal);
        Assert.Contains(@"$dir = 'C:\Program Files\TheFirewall'", installer, StringComparison.Ordinal);
        Assert.Contains("$waitFor = @(1234, 99)", installer, StringComparison.Ordinal);
        Assert.Contains("'/passive', '/norestart'", installer, StringComparison.Ordinal);
        Assert.Contains("$relaunch = $true", installer, StringComparison.Ordinal);

        var portable = UpdateScript.Build(new UpdatePlan
        {
            Kind = InstallKind.Portable,
            PackagePath = @"D:\Tools\Fire'wall\update.zip",
            InstallDirectory = @"D:\Tools\Fire’wall",
            Version = "1.0.8",
            ResultFile = "r.json",
            LogFile = "u.log",
            Relaunch = false,
        });
        Assert.Contains(@"$package = 'D:\Tools\Fire''wall\update.zip'", portable, StringComparison.Ordinal);
        Assert.Contains(@"$dir = 'D:\Tools\Fire’’wall'", portable, StringComparison.Ordinal);
        Assert.Contains("robocopy.exe", portable, StringComparison.Ordinal);
        Assert.Contains("Invoke-Tool $svc @('stop')", portable, StringComparison.Ordinal);
        Assert.Contains("$relaunch = $false", portable, StringComparison.Ordinal);
        Assert.Contains("$waitFor = @()", portable, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => UpdateScript.Build(new UpdatePlan
        {
            Kind = InstallKind.Portable, PackagePath = "x", InstallDirectory = "y", Version = "1.0.8'; Remove-Item C:\\", ResultFile = "r", LogFile = "l",
        }));

        var arguments = UpdateScript.PowerShellArguments("Write-Host 'hi'");
        Assert.StartsWith("-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand ", arguments, StringComparison.Ordinal);
        Assert.Equal("Write-Host 'hi'", Encoding.Unicode.GetString(Convert.FromBase64String(arguments.Split(' ')[^1])));
    }
}
