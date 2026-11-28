//! `appwall selftest`: checks the real blocking rules on this PC without
//! installing anything.
//!
//! The rules are added through a temporary ("dynamic") WFP session, so
//! Windows removes them as soon as this process ends, even if it crashes.
//! While the test runs (about 10 to 30 seconds), new connections from
//! programs other than svchost.exe are blocked; existing connections are
//! not affected.

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use crate::logfmt::{self, Blocked};
use crate::rules::Layer;
use crate::sys;
use crate::wfp::{self, Engine, RawDrop};

const TEST_URL: &str = "http://www.msftconnecttest.com/connecttest.txt";
const WATCHDOG: Duration = Duration::from_secs(120);

/// Runs curl and returns true if it fetched the page (HTTP 200).
fn fetch(curl: &Path) -> bool {
    let out = Command::new(curl)
        .args([
            "-s",
            "-o",
            "NUL",
            "-w",
            "%{http_code}",
            "--max-time",
            "10",
            TEST_URL,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output();
    matches!(out, Ok(o) if o.status.success() && o.stdout == b"200")
}

fn loopback_works() -> bool {
    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return false;
    };
    let Ok(addr) = listener.local_addr() else {
        return false;
    };
    let accept = std::thread::spawn(move || listener.accept().is_ok());
    let connected = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).is_ok();
    connected && accept.join().unwrap_or(false)
}

fn wait_for_drop(
    rx: &Receiver<RawDrop>,
    ids: &[(u64, Layer)],
    app_suffix: &str,
) -> Option<Blocked> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        let Ok(raw) = rx.recv_timeout(left) else {
            break;
        };
        let Some((_, layer)) = ids.iter().find(|(id, _)| *id == raw.filter_id) else {
            continue;
        };
        let matches_app = raw
            .event
            .app
            .as_deref()
            .is_some_and(|a| a.to_lowercase().ends_with(app_suffix));
        if matches_app {
            return Some(Blocked {
                direction: layer.direction(),
                ..raw.event
            });
        }
    }
    None
}

struct Results {
    failed: usize,
}

impl Results {
    fn check(&mut self, name: &str, ok: bool) {
        println!("  [{}] {name}", if ok { "PASS" } else { "FAIL" });
        if !ok {
            self.failed += 1;
        }
    }
}

pub fn run() -> Result<bool, String> {
    if wfp::installed_filter_count()? > 0 {
        return Err("appwall is currently on, which would affect the test. \
                    Run `appwall disable`, then `appwall selftest`, then `appwall enable`."
            .into());
    }

    // If anything hangs, exiting the process makes Windows drop the
    // temporary rules.
    std::thread::spawn(|| {
        std::thread::sleep(WATCHDOG);
        eprintln!("selftest took too long; exiting (temporary rules are removed automatically)");
        std::process::exit(2);
    });

    let system32 = sys::system32()?;
    let curl = system32.join("curl.exe");
    let svchost = system32.join("svchost.exe");
    if !curl.is_file() {
        return Err(format!(
            "{} not found; it ships with Windows 10 and 11",
            curl.display()
        ));
    }
    let dir = std::env::temp_dir().join(format!("appwall-selftest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).map_err(|e| format!("Creating {}: {e}", dir.display()))?;
    let allowed_curl = dir.join("allowed-curl.exe");
    std::fs::copy(&curl, &allowed_curl).map_err(|e| format!("Copying curl.exe: {e}"))?;

    // Drop events are only reported while WFP's event collection is on
    // (the Windows default). If it is off, turn it on for the test and put
    // it back afterwards. This is a machine-wide setting, so it has to be
    // changed through a normal (not dynamic) session.
    let settings = Engine::open(false)?;
    let was_collecting = settings.net_event_collection()?;
    if !was_collecting {
        settings.set_net_event_collection(true)?;
    }

    let result = run_checks(&curl, &allowed_curl, &svchost);

    if !was_collecting {
        if let Err(e) = settings.set_net_event_collection(false) {
            eprintln!("warning: could not turn WFP event collection back off: {e}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    result
}

fn run_checks(curl: &Path, allowed_curl: &Path, svchost: &Path) -> Result<bool, String> {
    println!("Checking internet access before the test...");
    if !fetch(allowed_curl) {
        return Err(format!(
            "Could not reach {TEST_URL} before adding any rules, so the test cannot run. \
             Check your internet connection."
        ));
    }

    let mut r = Results { failed: 0 };
    let (tx, rx) = channel();
    let subscription = wfp::subscribe(tx)?;

    let paths = [
        svchost.to_string_lossy().into_owned(),
        allowed_curl.to_string_lossy().into_owned(),
    ];
    let (apps, skipped) = wfp::resolve_apps(&paths);
    if !skipped.is_empty() {
        return Err(format!("Could not read program identity: {skipped:?}"));
    }

    // Dynamic session: Windows deletes everything added through it when it
    // closes or this process exits.
    let engine = Engine::open(true)?;
    println!("Adding temporary appwall rules (allowed: svchost.exe, allowed-curl.exe)...");
    let ids = wfp::apply_temporary(&engine, &apps)?;
    println!("  {} temporary filters added", ids.len());

    r.check(
        "an allowed program can reach the internet",
        fetch(allowed_curl),
    );
    r.check("a program not on the list is blocked", !fetch(curl));
    match wait_for_drop(&rx, &ids, "\\curl.exe") {
        Some(b) => {
            r.check(
                "the blocked attempt is reported for logging",
                b.direction == "out",
            );
            println!("    {}", logfmt::format_line(&b, &sys::dos_device_map()));
        }
        None => r.check("the blocked attempt is reported for logging", false),
    }
    r.check(
        "traffic that stays on this PC (loopback) still works",
        loopback_works(),
    );

    println!("Removing temporary rules...");
    drop(engine);
    drop(subscription);
    r.check(
        "after removal, the blocked program works again",
        fetch(curl),
    );

    if r.failed == 0 {
        println!("All checks passed.");
    } else {
        println!("{} check(s) failed.", r.failed);
    }
    Ok(r.failed == 0)
}
