//! appwall: a default-deny, per-program firewall for Windows 10 and 11.
//!
//! Every program is blocked from sending or receiving network traffic
//! unless it is on the allowlist. Blocked attempts are written to monthly
//! log files. `appwall.exe` is the command line and the logging service;
//! `appwall-gui.exe` is the window.

#![cfg_attr(not(windows), allow(dead_code))]

pub mod allowlist;
pub mod history;
pub mod logfmt;
pub mod rules;

#[cfg(windows)]
pub mod cli;
#[cfg(windows)]
pub mod gui;
#[cfg(windows)]
pub mod logger;
#[cfg(windows)]
pub mod ops;
#[cfg(windows)]
pub mod selftest;
#[cfg(windows)]
pub mod service;
#[cfg(windows)]
pub mod sys;
#[cfg(windows)]
pub mod wfp;
