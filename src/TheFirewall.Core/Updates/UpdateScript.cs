using System.Globalization;
using System.Text;

namespace TheFirewall.Core.Updates;

/// <summary>Everything the update script needs.</summary>
public sealed class UpdatePlan
{
    public required InstallKind Kind { get; init; }

    /// <summary>The verified installer (.msi) or portable zip.</summary>
    public required string PackagePath { get; init; }

    /// <summary>The folder TheFirewall runs from.</summary>
    public required string InstallDirectory { get; init; }

    /// <summary>The version being installed, e.g. "1.0.8".</summary>
    public required string Version { get; init; }

    /// <summary>Processes to wait for before files are replaced (the app that started the update).</summary>
    public IReadOnlyList<int> WaitForProcessIds { get; init; } = [];

    /// <summary>Where the script writes whether it worked (read by the app when it starts again).</summary>
    public required string ResultFile { get; init; }

    public required string LogFile { get; init; }

    /// <summary>Start TheFirewall again when done.</summary>
    public bool Relaunch { get; init; } = true;
}

/// <summary>
/// Builds the PowerShell script that applies an update once the app has closed: it runs the new installer, or for a
/// portable copy stops the service, replaces the files and starts it again. It then opens TheFirewall again and leaves
/// a result file the app shows when it starts. Windows PowerShell 5.1 runs it, so it uses nothing newer.
/// </summary>
public static class UpdateScript
{
    public const string ResultFileName = "update-result.json";

    public static string Build(UpdatePlan plan)
    {
        if (!System.Version.TryParse(plan.Version, out _))
        {
            throw new ArgumentException("The version must look like 1.2.3.", nameof(plan));
        }

        var waitFor = plan.WaitForProcessIds.Count == 0 ? "@()" : "@(" + string.Join(", ", plan.WaitForProcessIds.Select(p => p.ToString(CultureInfo.InvariantCulture))) + ")";
        var script = new StringBuilder();
        script.AppendLine("# Written by TheFirewall to install an update. It is safe to delete.");
        script.AppendLine("$ErrorActionPreference = 'Stop'");
        script.AppendLine(CultureInfo.InvariantCulture, $"$kind = {Quote(plan.Kind.ToString())}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$package = {Quote(plan.PackagePath)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$dir = {Quote(plan.InstallDirectory.TrimEnd('\\', '/'))}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$version = {Quote(plan.Version)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$resultFile = {Quote(plan.ResultFile)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$log = {Quote(plan.LogFile)}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$relaunch = {(plan.Relaunch ? "$true" : "$false")}");
        script.AppendLine(CultureInfo.InvariantCulture, $"$waitFor = {waitFor}");
        script.Append("""
            $svc = Join-Path $dir 'TheFirewall.Service.exe'
            function Write-Log([string]$message) { Add-Content -LiteralPath $log -Value ('{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $message) }
            function Write-Result([bool]$ok, [string]$message) {
              $json = '{"version":"' + $version + '","ok":' + $ok.ToString().ToLowerInvariant() + ',"message":' + (ConvertTo-Json $message) +
                      ',"timeUtc":"' + (Get-Date).ToUniversalTime().ToString('o') + '"}'
              Set-Content -LiteralPath $resultFile -Value $json -Encoding UTF8
            }
            function Invoke-Tool([string]$exe, [string[]]$arguments) {
              # Errors a program writes must not end the script (Windows PowerShell would stop on them).
              $previous = $ErrorActionPreference
              $ErrorActionPreference = 'Continue'
              try { & $exe @arguments 2>&1 | ForEach-Object { if ("$_".Trim()) { Write-Log "  $_" } } }
              finally { $ErrorActionPreference = $previous }
            }
            function Stop-FromFolder([string]$name) {
              Get-Process -Name $name -ErrorAction SilentlyContinue |
                Where-Object { $_.Path -and $_.Path.StartsWith($dir + '\', [StringComparison]::OrdinalIgnoreCase) } |
                Stop-Process -Force -ErrorAction SilentlyContinue
            }

            try {
              Write-Log "Updating TheFirewall in $dir to $version ($kind)."
              foreach ($id in $waitFor) { Wait-Process -Id $id -Timeout 60 -ErrorAction SilentlyContinue }
              # TheFirewall windows and tray icons of other signed-in users use the same files.
              Stop-FromFolder 'TheFirewall'

              if ($kind -eq 'Installer') {
                $msiLog = [IO.Path]::ChangeExtension($package, '.log')
                $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
                $process = Start-Process -FilePath $msiexec -ArgumentList @('/i', ('"' + $package + '"'), '/passive', '/norestart', '/l*v', ('"' + $msiLog + '"')) -Wait -PassThru
                Write-Log "The installer finished with code $($process.ExitCode)."
                if ($process.ExitCode -ne 0 -and $process.ExitCode -ne 3010) { throw "The installer stopped with code $($process.ExitCode). Its log is $msiLog." }
              }
              else {
                $staging = Join-Path (Split-Path -Parent $package) ('TheFirewall-' + $version)
                if (Test-Path -LiteralPath $staging) { Remove-Item -LiteralPath $staging -Recurse -Force }
                Add-Type -AssemblyName System.IO.Compression.FileSystem
                [IO.Compression.ZipFile]::ExtractToDirectory($package, $staging)
                if (-not (Test-Path -LiteralPath (Join-Path $staging 'TheFirewall.Service.exe'))) { throw 'The zip does not contain TheFirewall.' }

                Write-Log 'Stopping the protection service.'
                if (Test-Path -LiteralPath $svc) { Invoke-Tool $svc @('stop') }
                Stop-FromFolder 'TheFirewall.Service'
                Stop-FromFolder 'TheFirewall'
                Start-Sleep -Seconds 2

                Write-Log 'Replacing the files.'
                $copy = 0
                for ($attempt = 1; $attempt -le 5; $attempt++) {
                  Invoke-Tool 'robocopy.exe' @($staging, $dir, '/E', '/R:3', '/W:2', '/NP', '/NFL', '/NDL', '/NJH', '/NJS')
                  $copy = $LASTEXITCODE
                  if ($copy -lt 8) { break }
                  Start-Sleep -Seconds 3
                }
                if ($copy -ge 8) { throw "Some files could not be replaced (robocopy code $copy). The previous version is still in place." }
                Remove-Item -LiteralPath $staging -Recurse -Force -ErrorAction SilentlyContinue

                Write-Log 'Starting the protection service.'
                Invoke-Tool $svc @('start')
              }

              Write-Result $true "TheFirewall was updated to $version."
              Write-Log 'Done.'
            }
            catch {
              Write-Log "Failed: $_"
              Write-Result $false ("The update to $version did not finish: " + $_)
              if ($kind -ne 'Installer' -and (Test-Path -LiteralPath $svc)) { Invoke-Tool $svc @('start') }
            }
            finally {
              if ($relaunch) {
                $app = Join-Path $dir 'TheFirewall.exe'
                if (Test-Path -LiteralPath $app) { Start-Process -FilePath $app -ArgumentList '--after-update' }
              }
            }

            """);
        return script.ToString();
    }

    /// <summary>
    /// A PowerShell single-quoted string (nothing is expanded inside it). PowerShell also ends such strings at the
    /// typographic quotes ‘ ’ ‚ ‛, so those are doubled too.
    /// </summary>
    public static string Quote(string value)
    {
        var quoted = new StringBuilder("'");
        foreach (char c in value)
        {
            quoted.Append(c);
            if (c is '\'' or '\u2018' or '\u2019' or '\u201A' or '\u201B')
            {
                quoted.Append(c);
            }
        }

        return quoted.Append('\'').ToString();
    }

    /// <summary>The arguments that run a script with Windows PowerShell without a script file (so no execution policy applies).</summary>
    public static string PowerShellArguments(string script) =>
        "-NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand " + Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
}

/// <summary>What the update script left behind for the app to show.</summary>
public sealed class UpdateResult
{
    public string Version { get; set; } = string.Empty;

    public bool Ok { get; set; }

    public string Message { get; set; } = string.Empty;

    public DateTimeOffset TimeUtc { get; set; }
}
