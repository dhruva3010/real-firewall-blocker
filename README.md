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

1. Build it (see below), or download `appwall.exe` and `appwall-gui.exe` from a
   CI run. Keep the two files in the same folder.
2. Open **Terminal (Admin)** or **Command Prompt (Run as administrator)**.
3. (Optional) Test that blocking works on your PC without installing anything:
   ```
   appwall selftest
   ```
4. Install. This blocks every program except core Windows networking
   (`svchost.exe`) straight away:
   ```
   appwall install
   ```
5. Allow the programs you trust, then restart them:
   ```
   appwall allow "C:\Program Files\Google\Chrome\Application\chrome.exe"
   appwall allow "C:\Program Files\Mozilla Firefox\firefox.exe"
   ```

After installing, open **appwall** from the Start menu, or use
`C:\Program Files\appwall\appwall.exe` from an admin terminal (add that folder to
your PATH to type just `appwall`).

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
- **Allowed programs** lists your allowlist. **Add program…** opens a file
  browser so you can pick an `.exe`, and **Remove** takes one off. Entries whose
  file is missing, or that sit outside Program Files and Windows, are flagged.

Every change asks you to confirm first, and does exactly what the matching
command line command does.

## Commands

| Command | What it does |
|---|---|
| `appwall install` | Install and turn blocking on (asks first; `--yes` skips the question) |
| `appwall allow <program.exe>` | Allow a program to use the network |
| `appwall remove <program.exe>` | Take a program off the allowlist |
| `appwall list` | Show the allowlist |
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

## Build

Install Rust from <https://rustup.rs>, then:

```
cargo build --release
```

This builds `target\release\appwall.exe` and `target\release\appwall-gui.exe`.

Unit tests run on any platform with `cargo test`. The tests that touch the
Windows Filtering Platform are in `appwall selftest`, which has to run on
Windows as administrator. GitHub Actions runs both on every push
(`.github/workflows/ci.yml`).
