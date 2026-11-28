//! `appwall-gui.exe`: the appwall window.

// No console window behind the GUI.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
fn main() {
    if let Err(e) = appwall::gui::run() {
        appwall::sys::show_error("appwall", &format!("appwall could not start: {e}"));
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("appwall only runs on Windows.");
    std::process::exit(1);
}
