<p align="center">
  <img src="src/TheFirewall.App/Assets/Logo.png" width="96" alt="TheFirewall logo" />
</p>

<h1 align="center">TheFirewall</h1>

<p align="center">
  Stops brute-force attacks on Windows servers and PCs.<br />
  Watches your logs for failed sign-ins and bans attackers with Windows Defender Firewall.<br />
  <b>.NET 10 · Windows service · Fluent WPF app with tray icon · MIT licensed</b>
</p>

---

TheFirewall is a modern, open-source take on [IPBan](https://github.com/DigitalRuby/IPBan): a background Windows
service that detects repeated failed logins (Remote Desktop, SSH, SQL Server, Exchange and other mail servers, FTP,
RD Web, VPN, VNC, MySQL, PostgreSQL and your own apps) and blocks the offending IP addresses. It comes with an
easy-to-use control panel and a tray icon that shows at a glance whether you are protected.

## Features

- **Automatic banning** – ban an address after *N* failed logins (default 5 within a day). Repeat offenders get
  longer bans (1 day → 7 days → 30 days by default, or permanent).
- **Everything IPBan detects on Windows**, plus IIS FTP and hMailServer:
  Windows logon / RDP (4625, 4768, 6273, 4653, RdpCoreTS), OpenSSH, Microsoft SQL Server, MySQL / MariaDB,
  PostgreSQL, phpMyAdmin, Exchange (event log and protocol logs), SmarterMail, MailEnable, hMailServer,
  RD Web Access, IIS FTP, Apache / Tomcat, VNC, RRAS / VPN, VisualSVN – and successful sign-ins for the activity feed.
  SQL Server only logs failed logins unless told otherwise; TheFirewall notices that and can turn on the rest.
- **Custom login monitors** – watch any event log (XPath + regex) or text log file (glob paths + regex), with a
  built-in tester. Your own apps can simply write `thefirewall failed login, ip address: 1.2.3.4, source: MyApp, user: bob`
  to a log file or the Application event log (IPBan's format works too).
- **Ports** – open or close a port with one click, let only certain addresses or countries reach it (for example
  Remote Desktop only from your office), open it only during set hours or for a while ("open RDP for 2 hours"), and
  see every port programs listen on, who can reach it and from which addresses, sorted or filtered by who can reach it.
  Each one says what it is for, whether it is safe to close and what stops working if you do. Your whitelist and local
  network can always connect, so closing a port never locks them out.
- **Temporary access ("open RDP for me now")** – keep Remote Desktop and other ports closed, and let the people you
  add open them for the address they are on, for a while. They sign in on a small HTTPS page with their name and a
  code from an authenticator app on their phone (Microsoft Authenticator, Google Authenticator, 1Password…), pick the
  ports you allowed and how long, and only their address gets in until the time is up. Wrong codes count as failed
  logins, so guessing gets an address banned. If you allow it in Settings, they can also put their address (or another
  one) on the whitelist, with a time limit or without.
- **Security checklist** – a score and a list of common Windows weaknesses, each with a button that fixes it:
  Windows Firewall off or allowing everything, Remote Desktop without Network Level Authentication, open to everyone or
  on its default port, file sharing, databases or remote management reachable from the internet, SMB1, no account
  lockout, short passwords, the built-in Administrator's well-known name and the Guest account. Fixes that could lock
  someone out explain exactly what happens and must be confirmed.
- **IP groups** – save addresses under a name ("Office", "Admins at home"): IP addresses, CIDR blocks, ranges, host
  names (looked up every 5 minutes, so a home connection with a changing address keeps working) and whole countries.
  Use the same group on several ports, on the whitelist and in firewall rules; change it once and everything follows.
- **Custom firewall rules** – allow or block ports, protocols, addresses and programs, inbound or outbound.
- **Windows Firewall control** – turn Windows Defender Firewall on or off and choose its defaults for each network type,
  browse, search, edit, turn on/off and delete every rule (Windows' own and other programs' too), switch whole rule
  groups such as Remote Desktop, and view the firewall log with country flags. Before every change TheFirewall saves
  a backup of the whole configuration that you can restore with one click.
- **Whitelist and blacklist** – addresses, CIDR blocks, ranges and wildcards; local networks are never banned by default.
- **Country blocking** – block selected countries, or allow only the countries you work from, on all or specific ports
  (free DB-IP database, updated monthly). Every address shows its country and flag, and a whole country can be
  blocked straight from the activity feed or the ban list.
- **Threat feeds** – optionally pre-block known attackers from public lists (Emerging Threats, Spamhaus DROP,
  blocklist.de, CINS Army, IPsum) or any URL.
- **User name rules** – instant-ban names such as `admin`/`root`, more forgiving limits for your real user names.
- **Live activity feed and dashboard** – charts, top attacking countries, user names tried, targeted services.
- **Tray icon** – green (protected), amber (paused), red (needs attention), grey (service not running), with
  notifications when addresses are banned and quick pause/resume. It appears by itself whenever protection is running
  and an administrator is signed in. **Exit and stop protection** stops the service and
  closes the app, so nothing of TheFirewall keeps running until you open it again or restart Windows.
- **Updates when you want them** – Settings → Check for updates shows the new version and what's new; Update now
  downloads it from GitHub, checks its SHA-256 checksum, installs it (MSI or portable) and opens TheFirewall again.
  TheFirewall never checks or updates by itself.
- **Import / export** settings and bans, run your own scripts on ban/unban/sign-in, CSV export.
- **Secure by design** – the service runs as LocalSystem; the app always runs as administrator and talks to it over
  an ACL-protected named pipe that only accepts changes from elevated administrators.

## Screenshots

| | |
| --- | --- |
| ![Dashboard](docs/screenshots/dashboard.png) | ![Dashboard in dark mode](docs/screenshots/dashboard-dark.png) |
| ![Live activity](docs/screenshots/live-activity.png) | ![Banned addresses](docs/screenshots/banned-addresses.png) |
| ![Ports: open, restrict or close ports, with schedules](docs/screenshots/ports.png) | ![Ports listening on this computer and who can reach them](docs/screenshots/ports-listening.png) |
| ![Windows Firewall: on/off and defaults for each network type](docs/screenshots/windows-firewall.png) | ![Windows Firewall: every rule, with search and filters](docs/screenshots/windows-firewall-rules.png) |
| ![Windows Firewall log with country flags](docs/screenshots/windows-firewall-log.png) | ![Editing any Windows Firewall rule](docs/screenshots/windows-firewall-rule-editor.png) |
| ![Temporary access: people, what is open now, and the access page](docs/screenshots/temporary-access.png) | ![Setting up a person's authenticator app with a QR code](docs/screenshots/temporary-access-code.png) |
| ![Security checklist with a score and a fix for every issue](docs/screenshots/security-checklist.png) | ![A risky fix explains what happens before it is applied](docs/screenshots/security-fix.png) |
| ![IP groups: named addresses, host names and countries](docs/screenshots/ip-groups.png) | ![Editing an IP group](docs/screenshots/ip-group-editor.png) |
| ![Login monitors](docs/screenshots/login-monitors.png) | ![Custom login monitor with tester](docs/screenshots/custom-monitor.png) |
| ![Check for updates and update with one click](docs/screenshots/updates.png) | ![Settings](docs/screenshots/settings.png) |
| ![Country blocking](docs/screenshots/countries.png) | ![Firewall rules](docs/screenshots/firewall-rules.png) |

The temporary access page as people see it on their phone:

![The temporary access page: sign in with a code, choose ports and time, open for this address only](docs/screenshots/access-page.png)

These are rendered by CI from the built-in demo mode (every page is rendered on each build as a UI smoke test).
You can explore the app without installing the service:

```bash
TheFirewall.exe --demo
```

## Install

1. Download `TheFirewall-<version>-x64.msi` from the [releases](../../releases) or the latest
   [build artifacts](../../actions/workflows/build.yml).
2. Run it. The installer adds the **TheFirewall** Windows service, a Start menu shortcut and the tray icon. The service
   starts with Windows, unless you turn that off in **Settings → This computer**.
3. Open TheFirewall from the Start menu or the shield in the notification area. The app always runs as administrator
   (Windows asks for permission when you open it; the tray icon started at sign-in needs no prompt).

Requirements: Windows 10 1809+ / Windows Server 2019+ (x64). Windows Defender Firewall must be on.

**Without the installer (portable)** – extract the zip anywhere and run `TheFirewall.exe`. The app always makes sure
the protection service is running:

- if the service is not installed, it installs it from the app folder and starts it (Windows asks for administrator
  permission once). From then on the service starts automatically with Windows;
- if the service is stopped, it starts it, without a UAC prompt;
- if the service still points to a copy you deleted or moved, it repairs it to use the current folder.

You can do the same from a script or an elevated prompt:

```powershell
.\TheFirewall.exe --ensure-service        # install/start the service and exit (exit code 0 = running)
.\TheFirewall.Service.exe install         # or install it directly
.\TheFirewall.Service.exe autostart off   # don't start the service with Windows ("on" is the default)
```

If the service ever crashes, Windows restarts it automatically. Double-clicking `TheFirewall.Service.exe` also installs
or starts the Windows service (it no longer runs as an ordinary program; use `--console` for troubleshooting).

Other useful commands: `TheFirewall.Service.exe check` shows whether the service is reachable and whether you may
change settings, `ports` lists the ports programs listen on and who can reach them, `export-settings` /
`import-settings <file>` copy the settings from one server to another, and `call <command> [json]` sends any command
to the service for scripting (for example `call wf.status` or `call wf.backup.create`).

## Updating

Open **Settings → Updates → Check for updates**. When a newer version is out, TheFirewall shows what's new; **Update
now** downloads the installer (or the portable zip for a portable copy) from this project's GitHub releases, checks it
against the release's `SHA256SUMS.txt`, closes, installs it, restarts the protection service and opens again. Settings,
bans and history are kept. Versions before 1.0.8 don't have the button yet, so update those once by hand.

## How it works

```
 Windows event logs ─┐                               ┌─► Windows Defender Firewall
 Text log files ─────┼─► TheFirewall service ─────────┤   (rules named TheFirewall_*)
 Threat feeds ───────┘   (ban engine + SQLite)        └─► activity history, statistics
                                 ▲
                     named pipe  │  (read-only unless elevated)
                                 ▼
                   TheFirewall app + tray icon (WPF, Fluent)
```

- Failed logins are counted per address. When an address reaches the limit it is banned by adding it to a block rule
  (`TheFirewall_Ban_0000`, `…_0001` – up to 1,000 addresses per rule).
- Expired bans are lifted automatically; addresses that stay quiet are forgotten.
- On Windows, failed RDP/SMB logons only appear in the Security log when *Audit Logon: Failure* is enabled.
  TheFirewall turns this on automatically (Settings → Advanced).

Data lives in `%ProgramData%\TheFirewall` (`settings.json`, `thefirewall.db`, logs, country database).

## Temporary access (open a port from your phone)

1. On the **Ports** page, edit the port (for example Remote Desktop), set it to *Nobody* or *Only some addresses*,
   and turn on **Allow temporary access**.
2. On the **Temporary access** page, turn it on. TheFirewall starts an HTTPS page on port 8443 (you can change it)
   and allows that port in Windows Firewall. It uses a self-signed certificate it creates, or one you pick from the
   computer's certificate store; the page shows the certificate's SHA-256 fingerprint so people can check it the
   first time their browser warns.
3. **Add a person** and scan the QR code with an authenticator app on their phone. The code is shown only once.
4. To connect, they open `https://your-server:8443`, enter their name and the current code, choose what to open and
   for how long (up to the longest time you set), and connect. **Close now** ends it early; you can also close any
   opening from the app, turn a person off or give them a new code.
5. Optional: in **Settings → Temporary access page**, turn on **Let people add addresses to the whitelist**. After
   signing in, people then also see their address with a time limit (the one you choose there) and a note, which they
   can change: another address or a block of up to 256 addresses, and no time limit. Entries with a time limit are
   removed when it is up; the Allow & block lists page shows who added each one.

Codes change every 30 seconds and each works only once; an address gets 5 tries a minute, and wrong codes count as
failed logins. Only the address the request came from is let in, only to the ports you allowed. The secrets are
stored in `%ProgramData%\TheFirewall\secure`, readable only by administrators and the service.

## Locked yourself out?

Sign in from another address (or the console) and:

- open TheFirewall → **Banned addresses**, select the address → **Unban and never ban again**, or
- run `TheFirewall.Service.exe stop` – bans stay in the firewall, so also run `TheFirewall.Service.exe remove-rules`.

Add your office/home addresses to the **whitelist** to avoid this.

## Build from source

Requires the .NET 10 SDK (Windows for the app, service and installer; the core library and tests build anywhere).

```bash
dotnet build TheFirewall.slnx
```

```bash
dotnet test tests/TheFirewall.Core.Tests
```

```powershell
./build/publish.ps1 -Version 1.0.0     # self-contained publish + MSI in ./artifacts
```

To publish a release, add release notes to `docs/releases/v<version>.md`. Then either push a `v<version>` tag, or run
the **Build** workflow by hand (Actions → Build → Run workflow) with *release_version* set. The workflow attaches the MSI,
a portable zip and SHA-256 checksums to the GitHub release.

Project layout:

| Folder | What |
| --- | --- |
| `src/TheFirewall.Core` | Ban engine, login sources, log/event matching, SQLite storage, firewall planner, GeoIP, feeds, IPC (cross-platform, unit tested) |
| `src/TheFirewall.Service` | Windows service: Windows Firewall (COM), event log monitor, named pipe server, CLI |
| `src/TheFirewall.App` | WPF Fluent control panel and tray icon |
| `installer/TheFirewall.Installer` | WiX 5 MSI |
| `tests/TheFirewall.Core.Tests` | xUnit tests |

## License

[MIT](LICENSE). See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) for credits (IPBan, DB-IP and libraries).
