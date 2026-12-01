using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;

namespace TheFirewall.Service.Windows;

/// <summary>Runs a Windows PowerShell command (passed on the command line, so no execution policy applies).</summary>
[SupportedOSPlatform("windows")]
internal static class PowerShell
{
    /// <summary>Returns the command's output; throws <see cref="InvalidOperationException"/> when it fails or takes too long.</summary>
    public static string Run(string command, TimeSpan timeout)
    {
        var powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        var script = "[Console]::OutputEncoding = [Text.Encoding]::UTF8; " + command;
        using var process = Process.Start(new ProcessStartInfo(powershell, Core.Updates.UpdateScript.PowerShellArguments(script))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        }) ?? throw new InvalidOperationException("Windows PowerShell could not be started.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit(timeout))
        {
            process.Kill();
            throw new InvalidOperationException("Windows PowerShell did not finish in time.");
        }

        if (process.ExitCode != 0)
        {
            var message = error.Result.Trim();
            throw new InvalidOperationException(message.Length > 0 ? message.Split('\n')[0].Trim() : $"Windows PowerShell ended with code {process.ExitCode}.");
        }

        return output.Result;
    }
}
