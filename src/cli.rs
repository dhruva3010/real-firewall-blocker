//! Command line interface.

use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

use crate::allowlist::{self, AllowList};
use crate::{selftest, service, sys, wfp};

const HELP: &str = "\
appwall: blocks every program from the network unless you allow it.

Run these in a terminal opened with \"Run as administrator\".

  appwall install            Install appwall and turn blocking on
  appwall allow <program>    Allow a program, e.g.
                               appwall allow \"C:\\Program Files\\Mozilla Firefox\\firefox.exe\"
  appwall remove <program>   Take a program off the allowlist
  appwall list               Show the allowlist
  appwall log [count]        Show the most recent blocked attempts (default 50)
  appwall status             Show whether blocking is on
  appwall disable            Turn blocking off (keeps your allowlist)
  appwall enable             Turn blocking back on
  appwall uninstall          Remove appwall's rules and service completely
  appwall selftest           Test the blocking on this PC without installing
";

pub fn run(args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    let rest = if args.len() > 1 { &args[1..] } else { &[] };
    let result = match cmd {
        "install" => install(rest.iter().any(|a| a == "--yes")),
        "uninstall" => uninstall(),
        "enable" => enable(),
        "disable" => disable(),
        "allow" => allow(&join_path(rest)),
        "remove" => remove(&join_path(rest)),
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

fn need_admin() -> Result<(), String> {
    if sys::is_admin() {
        Ok(())
    } else {
        Err(
            "this command needs administrator rights. Open the terminal with \
             \"Run as administrator\" and try again."
                .into(),
        )
    }
}

fn need_installed() -> Result<(), String> {
    if sys::allowlist_path()?.is_file() {
        Ok(())
    } else {
        Err("appwall is not installed. Run `appwall install` first.".into())
    }
}

fn load_list() -> Result<AllowList, String> {
    let path = sys::allowlist_path()?;
    let text = fs::read_to_string(&path).map_err(|e| format!("Reading {}: {e}", path.display()))?;
    Ok(AllowList::parse(&text))
}

/// Writes the allowlist so that a crash mid-write never leaves a broken file.
fn save_list(list: &AllowList) -> Result<(), String> {
    let path = sys::allowlist_path()?;
    let tmp = path.with_extension("txt.tmp");
    fs::write(&tmp, list.to_text()).map_err(|e| format!("Writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Saving {}: {e}", path.display()))
}

fn apply_list(list: &AllowList) -> Result<(), String> {
    let report = wfp::apply(list.entries())?;
    println!(
        "Blocking is ON: {} program(s) allowed, {} filters active.",
        report.allowed, report.filters
    );
    for (path, why) in &report.skipped {
        println!("  warning: skipped {path}: {why}");
    }
    Ok(())
}

fn is_enabled() -> Result<bool, String> {
    Ok(wfp::installed_filter_count()? > 0)
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => {
            allowlist::fold(&a.to_string_lossy()) == allowlist::fold(&b.to_string_lossy())
        }
        _ => false,
    }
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

fn install(yes: bool) -> Result<(), String> {
    need_admin()?;
    println!("appwall will block network access for every program that is not on its");
    println!("allowlist, including your web browser, until you allow it.");
    println!("Core Windows networking (svchost.exe) is allowed from the start.");
    if !yes && !confirm("Continue?") {
        return Err("cancelled".into());
    }

    let dir = sys::install_dir()?;
    fs::create_dir_all(&dir).map_err(|e| format!("Creating {}: {e}", dir.display()))?;
    let target = sys::installed_exe()?;
    let current = std::env::current_exe().map_err(|e| format!("Finding appwall.exe: {e}"))?;
    if !same_file(&current, &target) {
        // The running service holds the old copy open.
        service::stop()?;
        fs::copy(&current, &target).map_err(|e| format!("Copying to {}: {e}", target.display()))?;
    }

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
    apply_list(&load_list()?)?;
    service::install_and_start(&target)?;

    println!();
    println!("Installed to {}", dir.display());
    println!(
        "Blocked attempts are logged to {}",
        sys::log_path()?.display()
    );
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
    if let Ok(dir) = sys::install_dir() {
        if dir.exists() {
            println!(
                "Your allowlist and log are still in {}. Delete that folder to remove them.",
                dir.display()
            );
        }
    }
    Ok(())
}

fn enable() -> Result<(), String> {
    need_admin()?;
    need_installed()?;
    apply_list(&load_list()?)
}

fn disable() -> Result<(), String> {
    need_admin()?;
    wfp::remove_all()?;
    println!("Blocking is OFF. Every program can use the network. Run `appwall enable` to turn it back on.");
    Ok(())
}

fn allow(input: &str) -> Result<(), String> {
    need_admin()?;
    need_installed()?;
    if input.is_empty() {
        return Err("give the full path of the program, e.g. appwall allow \"C:\\Program Files\\App\\app.exe\"".into());
    }
    let canonical = fs::canonicalize(input).map_err(|e| format!("{input}: {e}"))?;
    if !canonical.is_file() {
        return Err(format!(
            "{input} is not a file. Give the path to the program's .exe file."
        ));
    }
    let path = allowlist::normalize(&canonical.to_string_lossy());
    // Check that WFP accepts it before saving.
    wfp::app_id(&path)?;

    let mut list = load_list()?;
    if !list.add(&path) {
        println!("Already allowed: {path}");
        return Ok(());
    }
    save_list(&list)?;
    println!("Allowed: {path}");
    if !allowlist::is_in_protected_folder(&path, &sys::protected_roots()) {
        println!("  warning: this program is outside Program Files and Windows, so programs");
        println!("  running without admin rights may be able to replace it and inherit its");
        println!("  network access. Prefer apps installed to Program Files.");
    }
    if is_enabled()? {
        apply_list(&list)?;
        println!("Restart the program if it was already running.");
    } else {
        println!("Blocking is off; this takes effect after `appwall enable`.");
    }
    Ok(())
}

fn remove(input: &str) -> Result<(), String> {
    need_admin()?;
    need_installed()?;
    if input.is_empty() {
        return Err("give the program path to remove (see `appwall list`)".into());
    }
    // The program may already be deleted, so fall back to the text given.
    let path = fs::canonicalize(input)
        .map(|p| allowlist::normalize(&p.to_string_lossy()))
        .unwrap_or_else(|_| input.to_string());
    let mut list = load_list()?;
    if !list.remove(&path) && !list.remove(input) {
        return Err(format!(
            "{input} is not on the allowlist (see `appwall list`)"
        ));
    }
    save_list(&list)?;
    println!("Removed: {path}");
    if is_enabled()? {
        apply_list(&list)?;
    }
    Ok(())
}

fn list() -> Result<(), String> {
    need_installed()?;
    let list = load_list()?;
    if list.entries().is_empty() {
        println!("The allowlist is empty: every program is blocked.");
    }
    for entry in list.entries() {
        let missing = if Path::new(entry).is_file() {
            ""
        } else {
            "   (file not found)"
        };
        println!("{entry}{missing}");
    }
    Ok(())
}

fn status() -> Result<(), String> {
    need_admin()?;
    let filters = wfp::installed_filter_count()?;
    if filters > 0 {
        println!("Blocking:  ON ({filters} filters)");
    } else {
        println!("Blocking:  OFF");
    }
    println!("Logger:    {}", service::state());
    if let Ok(list) = load_list() {
        println!("Allowed:   {} program(s)", list.entries().len());
    }
    println!("Folder:    {}", sys::install_dir()?.display());
    Ok(())
}

fn show_log(count: Option<&str>) -> Result<(), String> {
    let n: usize = match count {
        None => 50,
        Some(c) => c.parse().map_err(|_| format!("\"{c}\" is not a number"))?,
    };
    let path = sys::log_path()?;
    let text = match fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            println!("Nothing has been blocked yet.");
            return Ok(());
        }
        Err(e) => return Err(format!("Reading {}: {e}", path.display())),
    };
    let lines: Vec<&str> = text.lines().collect();
    for line in &lines[lines.len().saturating_sub(n)..] {
        println!("{line}");
    }
    Ok(())
}
