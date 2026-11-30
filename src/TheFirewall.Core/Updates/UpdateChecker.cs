using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;

namespace TheFirewall.Core.Updates;

/// <summary>A TheFirewall release on GitHub.</summary>
public sealed class ReleaseInfo
{
    public required Version Version { get; init; }

    /// <summary>The tag, e.g. "v1.0.8".</summary>
    public required string Tag { get; init; }

    public string Name { get; init; } = string.Empty;

    /// <summary>What's new (Markdown).</summary>
    public string Notes { get; init; } = string.Empty;

    public DateTimeOffset? PublishedUtc { get; init; }

    /// <summary>The release page.</summary>
    public string PageUrl { get; init; } = string.Empty;

    public ReleaseAsset? Installer { get; init; }

    public ReleaseAsset? Portable { get; init; }

    public ReleaseAsset? Checksums { get; init; }
}

public sealed record ReleaseAsset(string Name, string Url, long Size);

public enum UpdateCheckOutcome
{
    UpToDate,
    Available,
    Failed,
}

public sealed record UpdateCheckResult(UpdateCheckOutcome Outcome, ReleaseInfo? Release = null, string? Error = null);

/// <summary>How this copy of TheFirewall was installed, which decides how it is updated.</summary>
public enum InstallKind
{
    /// <summary>With the MSI installer: updated by running the new installer.</summary>
    Installer,

    /// <summary>Extracted from the zip: updated by replacing the files in its folder.</summary>
    Portable,
}

/// <summary>Checks GitHub for a newer release and downloads it, verifying its SHA-256 checksum.</summary>
public static class UpdateChecker
{
    public const string Repository = "inanbd/TheFirewall";

    public static Uri LatestReleaseUri => new($"https://api.github.com/repos/{Repository}/releases/latest");

    /// <summary>"v1.0.8", "1.0.8" or "v1.2.0-rc.1" → 1.0.8 / 1.2.0; null when it is not a version.</summary>
    public static Version? ParseVersion(string? text)
    {
        var trimmed = (text ?? string.Empty).Trim().TrimStart('v', 'V').Split('+', '-')[0];
        if (!Version.TryParse(trimmed, out var version))
        {
            return null;
        }

        return new Version(version.Major, version.Minor, Math.Max(0, version.Build));
    }

    /// <summary>True when <paramref name="latest"/> is newer than <paramref name="current"/> (major.minor.patch).</summary>
    public static bool IsNewer(Version latest, Version current) =>
        new Version(latest.Major, latest.Minor, Math.Max(0, latest.Build)) > new Version(current.Major, current.Minor, Math.Max(0, current.Build));

    /// <summary>Reads a release from the GitHub API's JSON; null for drafts, pre-releases and tags that are not versions.</summary>
    public static ReleaseInfo? ParseRelease(JsonElement json)
    {
        if (json.ValueKind != JsonValueKind.Object ||
            (json.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True) ||
            (json.TryGetProperty("prerelease", out var pre) && pre.ValueKind == JsonValueKind.True))
        {
            return null;
        }

        var tag = Text(json, "tag_name");
        var version = ParseVersion(tag);
        if (version is null)
        {
            return null;
        }

        var assets = new List<ReleaseAsset>();
        if (json.TryGetProperty("assets", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var asset in list.EnumerateArray())
            {
                var name = Text(asset, "name");
                var url = Text(asset, "browser_download_url");
                if (name.Length > 0 && IsTrustedDownload(url))
                {
                    assets.Add(new ReleaseAsset(name, url, asset.TryGetProperty("size", out var size) && size.TryGetInt64(out var bytes) ? bytes : 0));
                }
            }
        }

        DateTimeOffset? published = DateTimeOffset.TryParse(Text(json, "published_at"), CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var when)
            ? when
            : null;
        return new ReleaseInfo
        {
            Version = version,
            Tag = tag,
            Name = Text(json, "name"),
            Notes = Text(json, "body"),
            PublishedUtc = published,
            PageUrl = Text(json, "html_url"),
            Installer = assets.FirstOrDefault(a => a.Name.EndsWith("-x64.msi", StringComparison.OrdinalIgnoreCase)),
            Portable = assets.FirstOrDefault(a => a.Name.EndsWith("-x64-portable.zip", StringComparison.OrdinalIgnoreCase)),
            Checksums = assets.FirstOrDefault(a => a.Name.Equals("SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase)),
        };
    }

    /// <summary>Only files attached to this repository's releases are downloaded.</summary>
    public static bool IsTrustedDownload(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps &&
        uri.Host.Equals("github.com", StringComparison.OrdinalIgnoreCase) &&
        uri.AbsolutePath.StartsWith($"/{Repository}/releases/download/", StringComparison.OrdinalIgnoreCase);

    /// <summary>Reads "&lt;sha256&gt;  &lt;file name&gt;" lines (sha256sum format) into file name → lower-case hash.</summary>
    public static Dictionary<string, string> ParseChecksums(string text)
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var parts = line.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            if (parts.Length == 2 && parts[0].Length == 64 && parts[0].All(char.IsAsciiHexDigit))
            {
                result[parts[1].TrimStart('*')] = parts[0].ToLowerInvariant();
            }
        }

        return result;
    }

    /// <summary>Asks GitHub for the latest release and compares it with <paramref name="current"/>.</summary>
    public static async Task<UpdateCheckResult> CheckAsync(HttpClient http, Version current, CancellationToken cancellationToken)
    {
        try
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, LatestReleaseUri);
            AddHeaders(request, current);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));
            using var response = await http.SendAsync(request, cancellationToken).ConfigureAwait(false);
            if (response.StatusCode == HttpStatusCode.NotFound)
            {
                return new UpdateCheckResult(UpdateCheckOutcome.UpToDate);
            }

            if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.TooManyRequests)
            {
                return new UpdateCheckResult(UpdateCheckOutcome.Failed, Error: "GitHub is limiting requests from this network right now. Try again in an hour.");
            }

            if (!response.IsSuccessStatusCode)
            {
                return new UpdateCheckResult(UpdateCheckOutcome.Failed, Error: $"GitHub answered {(int)response.StatusCode} ({response.ReasonPhrase}).");
            }

            await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            using var json = await JsonDocument.ParseAsync(stream, cancellationToken: cancellationToken).ConfigureAwait(false);
            var release = ParseRelease(json.RootElement);
            if (release is null)
            {
                return new UpdateCheckResult(UpdateCheckOutcome.UpToDate);
            }

            return IsNewer(release.Version, current)
                ? new UpdateCheckResult(UpdateCheckOutcome.Available, release)
                : new UpdateCheckResult(UpdateCheckOutcome.UpToDate, release);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or JsonException)
        {
            return new UpdateCheckResult(UpdateCheckOutcome.Failed, Error: ex is TaskCanceledException && !cancellationToken.IsCancellationRequested
                ? "GitHub did not answer in time."
                : "GitHub could not be reached: " + ex.Message);
        }
    }

    /// <summary>
    /// Downloads the file for this kind of installation to <paramref name="directory"/> and checks it against the
    /// release's SHA256SUMS.txt. Returns the file's path; throws <see cref="InvalidOperationException"/> when the file is
    /// missing from the release or its checksum does not match (the file is then deleted).
    /// </summary>
    public static async Task<string> DownloadAsync(HttpClient http, ReleaseInfo release, InstallKind kind, string directory, Version current,
        IProgress<double>? progress, CancellationToken cancellationToken)
    {
        var asset = (kind == InstallKind.Installer ? release.Installer : release.Portable)
                    ?? throw new InvalidOperationException($"Release {release.Tag} has no {(kind == InstallKind.Installer ? "installer" : "portable zip")}.");
        var checksumAsset = release.Checksums ?? throw new InvalidOperationException($"Release {release.Tag} has no checksums, so it can't be verified.");

        using var checksumRequest = new HttpRequestMessage(HttpMethod.Get, checksumAsset.Url);
        AddHeaders(checksumRequest, current);
        using var checksumResponse = await http.SendAsync(checksumRequest, cancellationToken).ConfigureAwait(false);
        checksumResponse.EnsureSuccessStatusCode();
        var sums = ParseChecksums(await checksumResponse.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
        if (!sums.TryGetValue(asset.Name, out var expected))
        {
            throw new InvalidOperationException($"{asset.Name} is not listed in the release's checksums, so it can't be verified.");
        }

        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, Path.GetFileName(asset.Name));
        using (var request = new HttpRequestMessage(HttpMethod.Get, asset.Url))
        {
            AddHeaders(request, current);
            using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
            response.EnsureSuccessStatusCode();
            long total = response.Content.Headers.ContentLength ?? asset.Size;
            await using var input = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using var output = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true);
            var buffer = new byte[81920];
            long done = 0;
            int read;
            while ((read = await input.ReadAsync(buffer, cancellationToken).ConfigureAwait(false)) > 0)
            {
                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                done += read;
                if (total > 0)
                {
                    progress?.Report(Math.Min(1, (double)done / total));
                }
            }
        }

        var actual = await Sha256Async(path, cancellationToken).ConfigureAwait(false);
        if (!actual.Equals(expected, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(path);
            throw new InvalidOperationException($"The download of {asset.Name} is damaged or was changed (its SHA-256 checksum does not match). Nothing was installed.");
        }

        return path;
    }

    public static async Task<string> Sha256Async(string path, CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(path);
        return Convert.ToHexStringLower(await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false));
    }

    private static void AddHeaders(HttpRequestMessage request, Version current) =>
        request.Headers.UserAgent.Add(new ProductInfoHeaderValue("TheFirewall", current.ToString(3)));

    private static string Text(JsonElement json, string name) =>
        json.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() ?? string.Empty : string.Empty;
}

/// <summary>Turns a release's Markdown notes into plain text for the app.</summary>
public static class ReleaseNotes
{
    private static readonly System.Text.RegularExpressions.Regex Link = new(@"\[([^\]]+)\]\([^)]+\)", System.Text.RegularExpressions.RegexOptions.CultureInvariant);

    public static string ToPlainText(string? markdown)
    {
        var lines = new List<string>();
        foreach (var raw in (markdown ?? string.Empty).Replace("\r", string.Empty, StringComparison.Ordinal).Split('\n'))
        {
            var line = raw.TrimEnd();
            if (line.TrimStart().StartsWith('|'))
            {
                // Tables (the download list) don't read well as text.
                continue;
            }

            line = Link.Replace(line, "$1").Replace("**", string.Empty, StringComparison.Ordinal).Replace("`", string.Empty, StringComparison.Ordinal);
            var trimmed = line.TrimStart();
            var indent = line.Length - trimmed.Length;
            if (trimmed.StartsWith('#'))
            {
                if (lines.Count > 0 && lines[^1].Length > 0)
                {
                    lines.Add(string.Empty);
                }

                lines.Add(trimmed.TrimStart('#').Trim());
                continue;
            }

            if (trimmed.StartsWith("- ", StringComparison.Ordinal) || trimmed.StartsWith("* ", StringComparison.Ordinal))
            {
                line = new string(' ', indent) + "• " + trimmed[2..];
            }

            if (line.Length == 0 && (lines.Count == 0 || lines[^1].Length == 0))
            {
                continue;
            }

            lines.Add(line);
        }

        return string.Join(Environment.NewLine, lines).Trim();
    }
}
