using System.Globalization;
using System.Net;
using System.Text;
using TheFirewall.Core.Access;

namespace TheFirewall.Service.Access;

/// <summary>The access page's HTML: plain forms, no scripts, works on phones.</summary>
internal static class AccessPageHtml
{
    private const string Style = """
        :root { color-scheme: light dark; --bg:#f3f3f3; --card:#fff; --text:#1b1b1b; --muted:#5f5f5f; --accent:#005fb8; --line:#d6d6d6; --bad:#c42b1c; --good:#0f7b0f; }
        @media (prefers-color-scheme: dark) { :root { --bg:#202020; --card:#2b2b2b; --text:#fff; --muted:#c5c5c5; --accent:#60cdff; --line:#3d3d3d; --bad:#ff99a4; --good:#6ccb5f; } }
        * { box-sizing: border-box; }
        body { margin:0; background:var(--bg); color:var(--text); font:16px/1.5 "Segoe UI", system-ui, sans-serif; }
        main { max-width:440px; margin:6vh auto; padding:0 16px; }
        .card { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:24px; }
        h1 { font-size:22px; margin:0 0 4px; }
        p { margin:8px 0; }
        .muted { color:var(--muted); font-size:14px; }
        label { display:block; font-weight:600; margin:16px 0 6px; }
        input[type=text], input[type=password], select { width:100%; padding:10px 12px; font-size:16px; border:1px solid var(--line); border-radius:6px; background:var(--bg); color:var(--text); }
        .code { letter-spacing:4px; font-size:22px; }
        .check { display:flex; gap:10px; align-items:center; font-weight:400; margin:8px 0; }
        button { width:100%; margin-top:20px; padding:11px; font-size:16px; font-weight:600; border:0; border-radius:6px; background:var(--accent); color:#fff; cursor:pointer; }
        @media (prefers-color-scheme: dark) { button { color:#000; } }
        button.secondary { background:transparent; color:var(--bad); border:1px solid var(--line); }
        .error { color:var(--bad); font-weight:600; }
        .good { color:var(--good); font-weight:600; }
        code { font-family:Consolas, monospace; }
        """;

    private static string E(string? text) => WebUtility.HtmlEncode(text ?? string.Empty);

    private static string Page(string body) => $"""
        <!doctype html>
        <html lang="en">
        <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="robots" content="noindex, nofollow">
        <title>Temporary access</title>
        <style>{Style}</style>
        </head>
        <body><main><div class="card">{body}</div>
        <p class="muted" style="text-align:center">Protected by TheFirewall</p></main></body>
        </html>
        """;

    /// <summary>Step 1: name and authenticator code.</summary>
    public static string SignIn(string? error = null) => Page($"""
        <h1>Temporary access</h1>
        <p class="muted">Enter your name and the 6-digit code from your authenticator app to open this server for the address you are on.</p>
        {(error is null ? string.Empty : $"<p class=\"error\">{E(error)}</p>")}
        <form method="post" action="/verify" autocomplete="off">
          <label for="name">Your name</label>
          <input type="text" id="name" name="name" required maxlength="64" autocapitalize="off" autofocus>
          <label for="code">Code</label>
          <input type="text" id="code" name="code" class="code" required inputmode="numeric" autocomplete="one-time-code" maxlength="7" pattern="[0-9 ]{6,7}">
          <button type="submit">Continue</button>
        </form>
        """);

    /// <summary>Step 2: choose ports and how long.</summary>
    public static string Choose(AccessVerifyResult result, string address)
    {
        var ports = new StringBuilder();
        foreach (var port in result.Ports ?? [])
        {
            ports.Append(CultureInfo.InvariantCulture, $"""<label class="check"><input type="checkbox" name="port" value="{E(port.Id)}" checked> {E(port.Name)} <span class="muted">({E(port.Ports)})</span></label>""");
        }

        var options = new StringBuilder();
        foreach (var minutes in Durations(result.MaxMinutes))
        {
            var selected = minutes == Nearest(result.DefaultMinutes, result.MaxMinutes) ? " selected" : string.Empty;
            options.Append(CultureInfo.InvariantCulture, $"<option value=\"{minutes}\"{selected}>{E(DurationText(minutes))}</option>");
        }

        if (ports.Length == 0)
        {
            return Page($"""
                <h1>Hello {E(result.UserName)}</h1>
                <p class="error">No port allows temporary access yet.</p>
                <p class="muted">An administrator can turn on "Allow temporary access" for a port on TheFirewall's Ports page.</p>
                """);
        }

        return Page($"""
            <h1>Hello {E(result.UserName)}</h1>
            <p class="muted">Your address: <code>{E(address)}</code>. Only this address will be let in.</p>
            <form method="post" action="/open">
              <input type="hidden" name="token" value="{E(result.Token)}">
              <label>Open</label>
              {ports}
              <label for="minutes">For</label>
              <select id="minutes" name="minutes">{options}</select>
              <button type="submit">Open for my address</button>
            </form>
            """);
    }

    /// <summary>Step 3: what is open now, with a button to close it.</summary>
    public static string Opened(AccessGrant grant, string token) => Page($"""
        <h1 class="good">Open</h1>
        <p><strong>{E(string.Join(", ", grant.PortNames))}</strong> {(grant.PortNames.Count == 1 ? "is" : "are")} open for <code>{E(grant.Address)}</code>
           until <strong>{E(LocalTime(grant.ExpiresUtc))}</strong> (this server's time).</p>
        <p class="muted">Connect now, for example with Remote Desktop to {E(Environment.MachineName)}. When the time is up, new connections from your address are blocked again.</p>
        <form method="post" action="/close">
          <input type="hidden" name="token" value="{E(token)}">
          <button type="submit" class="secondary">Close now</button>
        </form>
        """);

    public static string Closed() => Page("""
        <h1>Closed</h1>
        <p>Your temporary access has ended.</p>
        <p class="muted"><a href="/">Open it again</a></p>
        """);

    public static string Message(string title, string text) => Page($"""
        <h1>{E(title)}</h1>
        <p>{E(text)}</p>
        <p class="muted"><a href="/">Start again</a></p>
        """);

    public static IEnumerable<int> Durations(int max)
    {
        int[] steps = [15, 30, 60, 120, 240, 480, 720, 1440, 2880, 10080];
        var list = steps.Where(s => s <= max).ToList();
        if (!list.Contains(max))
        {
            list.Add(max);
        }

        return list.Where(m => m >= AccessGate.MinimumMinutes);
    }

    private static int Nearest(int wanted, int max) => Durations(max).OrderBy(d => Math.Abs(d - wanted)).First();

    public static string DurationText(int minutes) => minutes switch
    {
        < 60 => $"{minutes} minutes",
        60 => "1 hour",
        < 1440 when minutes % 60 == 0 => $"{minutes / 60} hours",
        1440 => "1 day",
        _ when minutes % 1440 == 0 => $"{minutes / 1440} days",
        _ => $"{minutes / 60} h {minutes % 60} min",
    };

    private static string LocalTime(DateTimeOffset utc)
    {
        var local = utc.ToLocalTime();
        return local.Date == DateTime.Today ? local.ToString("HH:mm", CultureInfo.InvariantCulture) : local.ToString("ddd d MMM HH:mm", CultureInfo.InvariantCulture);
    }
}
