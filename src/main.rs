//! appwall: a default-deny, per-program firewall for Windows 10 and 11.
//!
//! Every program is blocked from sending or receiving network traffic
//! unless it is on the allowlist. Blocked attempts are written to a log.

#![cfg_attr(not(windows), allow(dead_code))]

mod allowlist;
mod logfmt;
mod rules;

#[cfg(windows)]
mod cli;
#[cfg(windows)]
mod logger;
#[cfg(windows)]
mod selftest;
#[cfg(windows)]
mod service;
#[cfg(windows)]
mod sys;
#[cfg(windows)]
mod wfp;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(cli::run(&args));
}

#[cfg(not(windows))]
fn main() {
    eprintln!("appwall only runs on Windows.");
    std::process::exit(1);
}
