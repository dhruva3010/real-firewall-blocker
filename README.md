# appwall

A small default-deny firewall for Windows 10 and 11. **Every program is blocked
from the network, in both directions, unless you have allowed it.** Each blocked
attempt is written to a log that keeps about a year of history. Everything can
be managed from a window (`appwall-gui.exe`) or from the command line
(`appwall.exe`).

appwall is written in Rust and uses the Windows Filtering Platform (WFP), the
filtering engine built into Windows. It doesn't depend on Windows Firewall or
any third-party firewall.

## How it works

- appwall adds its own WFP sublayer at the highest priority, with these filters
  for outgoing connections and incoming connections, over IPv4 and IPv6:
  1. allow loopback traffic (programs talking to each other on this PC)
  2. allow IPv6 neighbor discovery (IPv6 doesn't work without it)
  3. allow each program on your allowlist
  4. block everything else. This is a hard block, so lower-priority rules from
     other software cannot override it.
- The filters are **persistent**. Windows stores and enforces them itself, so
  they stay in force after a reboot and keep working even if appwall's own
  service is stopped or killed.
- Every change replaces the whole rule set in a single WFP transaction, so a
  half-applied rule set is never left behind.
- A small Windows service (`appwall`, running as LocalSystem) listens for WFP
  drop events from appwall's filters and writes them to monthly log files
  (`logs\blocked-YYYY-MM.log`). The last 12 months are kept.
- The programs, allowlist and logs are kept in `C:\Program Files\appwall`. Only
  administrators can write there.

## Install

1. Download **`appwall-setup-<version>.exe`** from the
   [latest release](https://github.com/dhruva3010/real-firewall-blocker/releases/latest).
2. Double-click it and approve the Windows admin prompt.
3. On a first install, setup asks **"Turn blocking on now?"**
   - **No** (the default) installs appwall with blocking off. Open appwall,
     allow your browser and the other programs you trust in the **Allowed
     programs** tab, then click **Turn blocking on**.
   - **Yes** blocks every program except core Windows networking straight
     away, including your web browser, until you allow it.
4. Leave **Open appwall now** ticked on the last page, or open **appwall**
   from the Start menu later.

Running a newer setup over an existing install upgrades it. Your allowed
programs and logs are kept, and blocking stays on or off as it was.

**Uninstall:** Windows **Settings > Apps > Installed apps > appwall >
Uninstall**. This removes all of appwall's rules and its service, so every
program can use the network again. You're asked whether to keep your allowlist
and logs.

**Check the download (optional):** the release has a `SHA256SUMS.txt` file. In
PowerShell, `Get-FileHash .\appwall-setup-<version>.exe` should print the same
value.

### Without the setup program

The release also has `appwall-<version>-portable.zip` with the two programs.
Unzip it, open **Terminal (Admin)** in that folder, and run:

```
.\appwall selftest      (optional: tests blocking with temporary rules)
.\appwall install       (installs and turns blocking on)
```

`appwall install --no-enable` installs with blocking off instead.

## The window

Open **appwall** from the Start menu. Windows asks for admin rights each time,
because the window can change your rules.

- **The header** shows whether blocking is on and whether the logger service is
  running. It has a **Turn blocking off / on** button, which asks before
  turning blocking off.
- **Blocked activity** is a live table of blocked attempts, newest first, in
  your local time. You can filter it to the last 24 hours, 7 days, 30 days or
  everything, by direction, and by searching for a program or address. Each row
  has an **Allow** button for that program.
- **Summary by program** shows how often each program was blocked, when it was
  first and last seen, and the addresses it tried most often.
- **Allowed programs** lists your allowlist. The **On** tick box switches a
  program off (blocked, but kept on the list) and back on, so you don't have
  to add it again each time. **Add program…** opens a file browser so you can
  pick an `.exe`, and **Remove** takes one off the list. Entries whose file is
  missing, or that sit outside Program Files and Windows, are flagged.

Allowing, removing and turning blocking off ask you to confirm first. The
**On** tick boxes take effect straight away. Every change does exactly what the
matching command line command does.

## Commands

| Command | What it does |
|---|---|
| `appwall install` | Install and turn blocking on (asks first; `--yes` skips the question; `--no-enable` installs without changing whether blocking is on) |
| `appwall allow <program.exe>` | Allow a program to use the network |
| `appwall pause <program.exe>` | Switch a program off: it stays on the allowlist but is blocked |
| `appwall resume <program.exe>` | Switch a paused program back on (`appwall allow` does this too) |
| `appwall remove <program.exe>` | Take a program off the allowlist |
| `appwall list` | Show the allowlist, with each program on or off |
| `appwall log [count]` | Show recent blocked attempts (default 50) |
| `appwall status` | Show whether blocking is on and whether the logger is running |
| `appwall disable` | **Emergency off switch.** Removes all rules and keeps your allowlist |
| `appwall enable` | Turn blocking back on |
| `appwall uninstall` | Remove the rules and the service |
| `appwall selftest` | Test blocking with temporary rules that Windows removes when the test ends |

Every command except `list` and `log` needs an administrator terminal.

Example log line:

```
2026-11-28 09:50:07 UTC  BLOCKED out tcp    C:\Users\me\Downloads\tool.exe  -> 93.184.216.34:443
```

If a program keeps retrying the same address, it is logged once a minute rather
than every time. Logs are stored one file per month in
`C:\Program Files\appwall\logs` and kept for 12 months. A month's file stops
growing at 200 MB, which is a safeguard against floods. Blocking itself is
unaffected.

## What it protects against, and what it doesn't

**It does protect against:** programs running with normal user rights (the
usual case for malware that arrives through a download, a browser or an email
attachment). They cannot reach the network unless they are on the allowlist,
and they cannot change appwall's rules, because WFP only lets administrators
add or remove filters.

**It does not protect against:**

- **Malware that already has administrator or SYSTEM rights.** It can remove
  any firewall's rules, including appwall's. No program running on Windows can
  prevent that. Keep UAC on and don't approve prompts you didn't expect.
- **Malware hiding inside an allowed program.** Rules match the program file.
  Code injected into an allowed program, or a malicious browser extension, uses
  that program's access. Allow as few programs as you can.
- **Allowed programs in folders your user account can write to**, for example
  `AppData` or `Downloads`. Malware running as you could replace the file.
  `appwall allow` and the window warn you about this. Prefer apps installed in
  `Program Files`. Apps that install per user, such as some chat and editor
  apps, also tend to move to a new versioned folder when they update. You then
  have to allow the new path, and the old entry shows "File not found".
- **The first seconds of boot.** Windows only enforces persistent filters once
  its filtering service (BFE) has started, which is before any user logs in.
- **`svchost.exe` is allowed as a whole**, because it runs DHCP, DNS, Windows
  Update and time sync. Services inside it run as system accounts, which normal
  programs cannot take over.

## Things you may notice

- Programs that were already connected keep their open connections until they
  reconnect. Restart a program after changing its access.
- File sharing, network discovery and remote desktop use the Windows kernel
  ("System"), so they are blocked unless you turn appwall off.
- Microsoft Defender's cloud lookups (`MsMpEng.exe`) are blocked. Its virus
  definition updates still arrive through Windows Update. To allow cloud
  lookups too, allow the current
  `C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\MsMpEng.exe`,
  and allow it again after a Defender platform update, because the folder name
  changes.

## FAQ

**Windows says "Windows protected your PC" or "Unknown publisher" when I run
setup.**
The setup program isn't code-signed, because signing certificates are paid.
Click **More info**, then **Run anyway**. To make sure the file is the one from
the release, compare `Get-FileHash` with `SHA256SUMS.txt` (see Install).

**A program stopped working or can't connect.**
It is probably blocked. Open appwall and look at **Blocked activity**. Click
**Allow** on the program's row, then restart the program. Programs that were
already running may need a restart before the change takes effect.

**How do I block an allowed program for a while without removing it?**
Untick its **On** box in the **Allowed programs** tab, or run
`appwall pause <program.exe>`. It stays on the list, shown as "Switched off".
Tick the box again, or run `appwall resume <program.exe>`, to allow it again.
In `allowlist.txt`, a switched-off program is written as `#off <path>`.

**Which file do I allow?**
The `.exe` that actually connects, which is the one shown in **Blocked
activity**. Some apps use more than one. For example, Steam needs `steam.exe`
and `steamwebhelper.exe`, and each game connects with its own `.exe`, so a game
launcher and its game are allowed separately. Common browser paths:

- Chrome: `C:\Program Files\Google\Chrome\Application\chrome.exe`
- Edge: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
- Firefox: `C:\Program Files\Mozilla Firefox\firefox.exe`
- Brave: `C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe`

**An allowed app stopped working after it updated.**
Some apps install each version into a new folder whose name includes the
version number (many apps in `AppData`, apps from the Microsoft Store in
`WindowsApps`, and Microsoft Defender). The allowlist entry still points to
the old folder, so the **Allowed programs** tab shows it as "File not found".
Allow the new path from **Blocked activity**, then remove the old entry.

**Why does appwall warn that a program is "outside Program Files and
Windows"?**
Folders such as `AppData`, `Downloads` or `C:\Games` can be changed by any
program running as you, so malware could replace an allowed file there and
inherit its access. You can still allow it. Just allow only what you need from
those folders.

**How do I turn blocking off quickly?**
Click **Turn blocking off** in the appwall window, or run `appwall disable` in
an admin terminal (`"C:\Program Files\appwall\appwall.exe" disable`). Your
allowlist is kept, and **Turn blocking on** or `appwall enable` brings it back.

**Is it still blocking when the window is closed, or after a restart?**
Yes. The rules are stored and enforced by Windows itself. The window is only
for viewing and changing them, and the background service only writes the log.

**Why does the window ask for admin rights every time?**
It can change your firewall rules, and Windows only lets administrators do
that. That is also why programs running as you can't turn appwall off.

**Why are Windows features, git, game launchers or my graphics driver's
overlay blocked?**
appwall blocks everything you haven't allowed. Core Windows networking
(`svchost.exe`: DHCP, DNS, Windows Update, time sync) is allowed from the
start. Everything else, including tools such as git, needs to be allowed once.
For git over HTTPS, allow
`C:\Program Files\Git\mingw64\libexec\git-core\git-remote-https.exe`.

**What are "System" or "(unknown program)" entries?**
Traffic handled by the Windows kernel rather than a program, such as file
sharing, network discovery and replies to ping. It is blocked while appwall
is on (see "Things you may notice").

**Where are the logs and how long are they kept?**
In `C:\Program Files\appwall\logs`, one tab-separated text file per month,
for 12 months. A month's file stops growing at 200 MB. Repeats of the same
attempt are logged once a minute.

**Will it slow down my PC or internet?**
No. The filtering is done inside Windows' own network stack, and appwall adds
only a few rules per allowed program.

**Does it replace Windows Firewall or my antivirus?**
No. It works alongside both. Keep Microsoft Defender and Windows Firewall on.

**Can malware turn it off?**
Malware running with normal rights can't. Malware with administrator rights
can, as it can with any firewall. Keep UAC on, and don't approve admin prompts
you didn't expect. For a password prompt on every admin action, use a
standard (non-admin) account for daily use.

**How do I upgrade?**
Download the new setup and run it. Your allowlist, logs and on/off state are
kept.

**I uninstalled appwall. Is everything back to normal?**
Yes. Uninstalling removes every appwall rule and its service. If you chose to
keep your data, the allowlist and logs stay in `C:\Program Files\appwall`,
and a later install picks them up.

## Build

Install Rust from <https://rustup.rs>, then:

```
cargo build --release
```

This builds `target\release\appwall.exe` and `target\release\appwall-gui.exe`.
The icon (`assets\appwall.ico`, drawn by `assets\make_icon.py`) is embedded
with the Windows SDK's resource compiler, which comes with the Visual Studio
Build Tools that Rust already needs on Windows.

To build the setup program, install [NSIS](https://nsis.sourceforge.io) and
run:

```
makensis /DVERSION=0.2.0 installer\appwall.nsi
```

It is written to `installer\appwall-setup-0.2.0.exe`. Pushing a tag such as
`v0.2.0` makes GitHub Actions build, test and publish a release
(`.github/workflows/release.yml`).

Unit tests run on any platform with `cargo test`. The tests that touch the
Windows Filtering Platform are in `appwall selftest`, which has to run on
Windows as administrator. GitHub Actions runs both on every push
(`.github/workflows/ci.yml`).
