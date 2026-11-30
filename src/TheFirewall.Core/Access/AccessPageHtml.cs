using System.Globalization;
using System.Net;
using System.Text;

namespace TheFirewall.Core.Access;

/// <summary>The access page's HTML: plain forms, no scripts, works on phones.</summary>
public static class AccessPageHtml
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
        button.outline { background:transparent; color:var(--accent); border:1px solid var(--accent); }
        hr { border:0; border-top:1px solid var(--line); margin:28px 0 8px; }
        h2 { font-size:18px; margin:16px 0 4px; }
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
          <input type="text" id="name" name="name" required maxlength="64" autocapitalize="off" spellcheck="false" autofocus>
          <label for="code">Code</label>
          <input type="text" id="code" name="code" class="code" required inputmode="numeric" autocomplete="one-time-code" maxlength="32" spellcheck="false">
          <button type="submit">Continue</button>
        </form>
        """);

    /// <summary>Step 2: choose ports and how long; and, when allowed, add an address to the whitelist.</summary>
    public static string Choose(AccessVerifyResult result, string address)
    {
        var notice = result.Notice is null ? string.Empty : $"<p class=\"{(result.NoticeIsError ? "error" : "good")}\">{E(result.Notice)}</p>";
        string open;
        if ((result.Ports ?? []).Count == 0)
        {
            open = """
                <p class="error">No port allows temporary access yet.</p>
                <p class="muted">An administrator can turn on "Allow temporary access" for a port on TheFirewall's Ports page.</p>
                """;
        }
        else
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

            open = $"""
                <form method="post" action="/open">
                  <input type="hidden" name="token" value="{E(result.Token)}">
                  <label>Open</label>
                  {ports}
                  <label for="minutes">For</label>
                  <select id="minutes" name="minutes">{options}</select>
                  <button type="submit">Open for my address</button>
                </form>
                """;
        }

        return Page($"""
            <h1>Hello {E(result.UserName)}</h1>
            {notice}
            <p class="muted">Your address: <code>{E(address)}</code>. Only this address will be let in.</p>
            {open}
            {WhitelistForm(result)}
            """);
    }

    private static string WhitelistForm(AccessVerifyResult result)
    {
        if (result.Whitelist is not { } offer)
        {
            return string.Empty;
        }

        var options = new StringBuilder();
        foreach (var days in WhitelistDurations(offer.DefaultDays))
        {
            var selected = days == offer.DefaultDays ? " selected" : string.Empty;
            options.Append(CultureInfo.InvariantCulture, $"<option value=\"{days}\"{selected}>{E(DaysText(days))}</option>");
        }

        options.Append("<option value=\"0\">No time limit</option>");
        return $"""
            <hr>
            <h2>Add to the whitelist</h2>
            <p class="muted">Whitelisted addresses are never banned and can always reach ports that are closed or limited, without a code.
              Use it for an address you'll come back from, such as your home or office.</p>
            <form method="post" action="/whitelist" autocomplete="off">
              <input type="hidden" name="token" value="{E(result.Token)}">
              <label for="address">Address</label>
              <input type="text" id="address" name="address" value="{E(offer.Address)}" required maxlength="64" spellcheck="false" autocapitalize="off">
              <p class="muted">Your address is filled in. You can enter another one, or a block of up to 256 addresses such as 203.0.113.0/24.</p>
              <label for="days">Keep for</label>
              <select id="days" name="days">{options}</select>
              <label for="note">Note</label>
              <input type="text" id="note" name="note" value="{E(offer.Note)}" maxlength="{AccessGate.MaxNoteLength}">
              <button type="submit" class="outline">Add to the whitelist</button>
            </form>
            """;
    }

    /// <summary>Choices for how long a whitelist entry lasts, in days, including the administrator's default.</summary>
    public static IEnumerable<int> WhitelistDurations(int defaultDays)
    {
        int[] steps = [1, 7, 30, 90, 365];
        return steps.Append(defaultDays).Where(d => d is > 0 and <= AccessGate.MaxWhitelistDays).Distinct().Order();
    }

    public static string DaysText(int days) => days switch
    {
        1 => "1 day",
        7 => "1 week",
        365 => "1 year",
        _ when days % 365 == 0 => $"{days / 365} years",
        _ => $"{days} days",
    };

    /// <summary>"Added": what was put on the whitelist, and until when.</summary>
    public static string WhitelistedNotice(Configuration.AddressEntry entry) =>
        entry.ExpiresUtc is { } until
            ? $"{entry.Value} is on the whitelist until {LocalTime(until)} (this server's time)."
            : $"{entry.Value} is on the whitelist without a time limit.";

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
        return local.Date == DateTime.Today ? local.ToString("HH:mm", CultureInfo.InvariantCulture)
            : local.Year == DateTime.Today.Year ? local.ToString("ddd d MMM HH:mm", CultureInfo.InvariantCulture)
            : local.ToString("d MMM yyyy HH:mm", CultureInfo.InvariantCulture);
    }
}
