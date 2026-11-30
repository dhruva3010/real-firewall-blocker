//! Command line interface.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::ops::{self, need_admin};
use crate::{allowlist, logfmt, selftest, service, sys, wfp};

const HELP: &str = "\
appwall: blocks every program from the network unless you allow it.

Run these in a terminal opened with \"Run as administrator\".

  appwall install            Install appwall and turn blocking on
                               (--no-enable installs without changing
                               whether blocking is on)
  appwall allow <program>    Allow a program, e.g.
                               appwall allow \"C:\\Program Files\\Mozilla Firefox\\firefox.exe\"
  appwall pause <program>    Switch a program off: it stays on the allowlist
                               but is blocked
  appwall resume <program>   Switch a paused program back on
  appwall remove <program>   Take a program off the allowlist
  appwall list               Show the allowlist
  appwall log [count]        Show the most recent blocked attempts (default 50)
  appwall status             Show whether blocking is on
  appwall disable            Turn blocking off (keeps your allowlist)
  appwall enable             Turn blocking back on
  appwall uninstall          Remove appwall's rules and service completely
  appwall selftest           Test the blocking on this PC without installing

For a window with the same controls and a searchable log, open
\"appwall\" from the Start menu (appwall-gui.exe).
";

pub fn run(args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let result = match cmd {
        "install" => install(
            rest.iter().any(|a| a == "--yes"),
            rest.iter().any(|a| a == "--no-enable"),
        ),
        "uninstall" => uninstall(),
        "enable" => enable(),
        "disable" => disable(),
        "allow" => allow(&join_path(rest)),
        "remove" => remove(&join_path(rest)),
        "pause" => switch(&join_path(rest), false),
        "resume" => switch(&join_path(rest), true),
        "list" => list(),
        "status" => status(),
        "log" => show_log(rest.first().map(String::as_str)),
        "selftest" => {
            return match need_admin().and_then(|_| selftest::run()) {
                Ok(true) => 0,
                Ok(false) => 2,
                Err(e) => {
                    eprintln!("error: {e}");
                    1
                }
            }
        }
        "service" => service::run_dispatcher(),
        "help" | "-h" | "--help" | "/?" => {
            print!("{HELP}");
            Ok(())
        }
        other => Err(format!("unknown command \"{other}\". Run `appwall help`.")),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("error: {e}");
            1
        }
    }
}

/// Lets an unquoted path with spaces work: `appwall allow C:\Program Files\x.exe`.
fn join_path(parts: &[String]) -> String {
    parts.join(" ").trim().trim_matches('"').to_string()
}

fn print_report(report: &wfp::SyncReport) {
    println!(
        "Blocking is ON: {} program(s) allowed, {} filters active.",
        report.allowed, report.filters
    );
    for (path, why) in &report.skipped {
        println!("  warning: skipped {path}: {why}");
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => {
            allowlist::fold(&a.to_string_lossy()) == allowlist::fold(&b.to_string_lossy())
        }
        _ => false,
    }
}

fn copy_program(from: &Path, to: &Path) -> Result<(), String> {
    if same_file(from, to) {
        return Ok(());
    }
    fs::copy(from, to).map(|_| ()).map_err(|e| {
        format!(
            "Copying to {}: {e}. If appwall's window is open, close it and try again.",
            to.display()
        )
    })
}

fn confirm(question: &str) -> bool {
    print!("{question} [y/N] ");
    let _ = io::stdout().flush();
    let mut line = String::new();
    if io::stdin().lock().read_line(&mut line).is_err() {
        return false;
    }
    matches!(line.trim(), "y" | "Y" | "yes" | "YES" | "Yes")
}

/// `no_enable` installs or upgrades the files, service and shortcut without
/// adding or removing any rules. The setup program uses it for upgrades and
/// when the user chooses to turn blocking on later.
fn install(yes: bool, no_enable: bool) -> Result<(), String> {
    need_admin()?;
    if !no_enable {
        println!("appwall will block network access for every program that is not on its");
        println!("allowlist, including your web browser, until you allow it.");
        println!("Core Windows networking (svchost.exe) is allowed from the start.");
        if !yes && !confirm("Continue?") {
            return Err("cancelled".into());
        }
    }

    let dir = sys::install_dir()?;
    fs::create_dir_all(&dir).map_err(|e| format!("Creating {}: {e}", dir.display()))?;
    let current = std::env::current_exe().map_err(|e| format!("Finding appwall.exe: {e}"))?;
    let target = sys::installed_exe()?;
    if !same_file(&current, &target) {
        // The running service holds the old copy open.
        service::stop()?;
    }
    copy_program(&current, &target)?;

    // The GUI ships next to appwall.exe.
    let gui_source = current.with_file_name(sys::GUI_EXE_NAME);
    let gui_target = sys::installed_gui_exe()?;
    let have_gui = if gui_source.is_file() {
        copy_program(&gui_source, &gui_target)?;
        true
    } else {
        gui_target.is_file()
    };

    let list_path = sys::allowlist_path()?;
    if !list_path.is_file() {
        let system32 = sys::system32()?;
        fs::write(
            &list_path,
            allowlist::starter_text(&system32.to_string_lossy()),
        )
        .map_err(|e| format!("Writing {}: {e}", list_path.display()))?;
    }

    wfp::Engine::open(false)?.set_net_event_collection(true)?;
    if no_enable {
        if ops::is_enabled()? {
            println!("Blocking is ON (rules unchanged).");
        } else {
            println!("Blocking is OFF. Turn it on with `appwall enable` or from the window.");
        }
    } else {
        print_report(&ops::enable()?);
    }
    service::install_and_start(&target)?;

    println!();
    println!("Installed to {}", dir.display());
    println!(
        "Blocked attempts are logged in {}",
        sys::logs_dir()?.display()
    );
    if have_gui {
        match sys::create_start_menu_shortcut(&gui_target) {
            Ok(link) => println!("Start menu shortcut: {}", link.display()),
            Err(e) => println!("warning: could not create the Start menu shortcut: {e}"),
        }
    } else {
        println!(
            "note: {} was not found next to appwall.exe, so the window",
            sys::GUI_EXE_NAME
        );
        println!("      version was not installed.");
    }
    println!();
    println!("Next: allow the programs you trust, for example your browser:");
    println!("  appwall allow \"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe\"");
    println!("Then restart that program. If something goes wrong: appwall disable");
    Ok(())
}

fn uninstall() -> Result<(), String> {
    need_admin()?;
    let had_service = service::uninstall()?;
    wfp::remove_all()?;
    println!("Blocking is OFF and all appwall rules are removed.");
    if had_service {
        println!("The appwall service is removed.");
    }
    if let Err(e) = sys::remove_start_menu_shortcut() {
        println!("warning: could not remove the Start menu shortcut: {e}");
    }
    if let Ok(dir) = sys::install_dir() {
        if dir.exists() {
            println!(
                "Your allowlist and logs are still in {}. Delete that folder to remove them.",
                dir.display()
            );
        }
    }
    Ok(())
}

fn enable() -> Result<(), String> {
    print_report(&ops::enable()?);
    Ok(())
}

fn disable() -> Result<(), String> {
    ops::disable()?;
    println!("Blocking is OFF. Every program can use the network. Run `appwall enable` to turn it back on.");
    Ok(())
}

fn allow(input: &str) -> Result<(), String> {
    let out = ops::allow(input)?;
    if out.already_allowed {
        println!("Already allowed: {}", out.path);
        return Ok(());
    }
    println!("Allowed: {}", out.path);
    if out.unprotected_location {
        println!("  warning: this program is outside Program Files and Windows, so programs");
        println!("  running without admin rights may be able to replace it and inherit its");
        println!("  network access. Prefer apps installed to Program Files.");
    }
    match &out.applied {
        Some(report) => {
            print_report(report);
            println!("Restart the program if it was already running.");
        }
        None => println!("Blocking is off; this takes effect after `appwall enable`."),
    }
    Ok(())
}

fn remove(input: &str) -> Result<(), String> {
    let out = ops::remove(input)?;
    println!("Removed: {}", out.path);
    if let Some(report) = &out.applied {
        print_report(report);
    }
    Ok(())
}

fn switch(input: &str, enabled: bool) -> Result<(), String> {
    let out = ops::set_enabled(input, enabled)?;
    let state = if enabled { "on" } else { "off (paused)" };
    if !out.changed {
        println!("Already {state}: {}", out.path);
        return Ok(());
    }
    println!("Switched {state}: {}", out.path);
    match &out.applied {
        Some(report) => {
            print_report(report);
            println!("Restart the program if it was already running.");
        }
        None => println!("Blocking is off; this takes effect after `appwall enable`."),
    }
    Ok(())
}

fn list() -> Result<(), String> {
    ops::need_installed()?;
    let list = ops::load_list()?;
    if list.entries().is_empty() {
        println!("The allowlist is empty: every program is blocked.");
    }
    for entry in list.entries() {
        let state = if entry.enabled { "on " } else { "off" };
        let missing = if Path::new(&entry.path).is_file() {
            ""
        } else {
            "   (file not found)"
        };
        println!("{state}  {}{missing}", entry.path);
    }
    Ok(())
}

fn status() -> Result<(), String> {
    let s = ops::status()?;
    if s.filters > 0 {
        println!("Blocking:  ON ({} filters)", s.filters);
    } else {
        println!("Blocking:  OFF");
    }
    println!("Logger:    {}", s.logger);
    if let Ok(list) = ops::load_list() {
        let on = list.active().len();
        let off = list.entries().len() - on;
        if off > 0 {
            println!("Allowed:   {on} program(s), {off} paused");
        } else {
            println!("Allowed:   {on} program(s)");
        }
    }
    println!("Folder:    {}", sys::install_dir()?.display());
    Ok(())
}

fn show_log(count: Option<&str>) -> Result<(), String> {
    let n: usize = match count {
        None => 50,
        Some(c) => c.parse().map_err(|_| format!("\"{c}\" is not a number"))?,
    };
    let entries = ops::read_history()?;
    if entries.is_empty() {
        println!("Nothing has been blocked yet.");
        return Ok(());
    }
    for e in &entries[entries.len().saturating_sub(n)..] {
        println!("{}", logfmt::format_line(&e.to_blocked(), &[]));
    }
    Ok(())
}
