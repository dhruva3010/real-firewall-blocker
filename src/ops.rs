//! The operations behind both the command line and the GUI, so the two
//! always behave the same way.

use std::fs;
use std::path::PathBuf;

use crate::allowlist::{self, AllowList};
use crate::history::{self, Entry};
use crate::{service, sys, wfp};

pub type Result<T> = std::result::Result<T, String>;

pub fn need_admin() -> Result<()> {
    if sys::is_admin() {
        Ok(())
    } else {
        Err("this needs administrator rights. Open the terminal with \
             \"Run as administrator\" and try again."
            .into())
    }
}

pub fn is_installed() -> bool {
    sys::allowlist_path().map(|p| p.is_file()).unwrap_or(false)
}

pub fn need_installed() -> Result<()> {
    if is_installed() {
        Ok(())
    } else {
        Err("appwall is not installed. Run `appwall install` first.".into())
    }
}

pub fn load_list() -> Result<AllowList> {
    let path = sys::allowlist_path()?;
    let text = fs::read_to_string(&path).map_err(|e| format!("Reading {}: {e}", path.display()))?;
    Ok(AllowList::parse(&text))
}

/// Writes the allowlist so that a crash mid-write never leaves a broken file.
pub fn save_list(list: &AllowList) -> Result<()> {
    let path = sys::allowlist_path()?;
    let tmp = path.with_extension("txt.tmp");
    fs::write(&tmp, list.to_text()).map_err(|e| format!("Writing {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("Saving {}: {e}", path.display()))
}

pub fn is_enabled() -> Result<bool> {
    Ok(wfp::installed_filter_count()? > 0)
}

pub struct Status {
    pub installed: bool,
    pub filters: usize,
    pub logger: String,
}

pub fn status() -> Result<Status> {
    need_admin()?;
    Ok(Status {
        installed: is_installed(),
        filters: wfp::installed_filter_count()?,
        logger: service::state(),
    })
}

/// Turns blocking on (or re-applies the allowlist).
pub fn enable() -> Result<wfp::SyncReport> {
    need_admin()?;
    need_installed()?;
    wfp::apply(&load_list()?.active())
}

/// Emergency off switch: removes all rules, keeps the allowlist.
pub fn disable() -> Result<()> {
    need_admin()?;
    wfp::remove_all()
}

pub struct AllowOutcome {
    pub path: String,
    pub already_allowed: bool,
    /// The program is outside the folders only admins can change.
    pub unprotected_location: bool,
    /// Set when blocking is on and the rules were updated.
    pub applied: Option<wfp::SyncReport>,
}

pub fn allow(input: &str) -> Result<AllowOutcome> {
    need_admin()?;
    need_installed()?;
    let input = input.trim().trim_matches('"');
    if input.is_empty() {
        return Err("give the full path of the program's .exe file".into());
    }
    let canonical = fs::canonicalize(input).map_err(|e| format!("{input}: {e}"))?;
    if !canonical.is_file() {
        return Err(format!(
            "{input} is not a file. Choose the program's .exe file."
        ));
    }
    let path = allowlist::normalize(&canonical.to_string_lossy());
    // Check that WFP accepts it before saving.
    wfp::app_id(&path)?;
    let unprotected_location = !allowlist::is_in_protected_folder(&path, &sys::protected_roots());

    let mut list = load_list()?;
    match list.is_enabled(&path) {
        Some(true) => {
            return Ok(AllowOutcome {
                path,
                already_allowed: true,
                unprotected_location,
                applied: None,
            });
        }
        // On the list but switched off: switch it back on.
        Some(false) => {
            list.set_enabled(&path, true);
        }
        None => {
            list.add(&path);
        }
    }
    save_list(&list)?;
    let applied = if is_enabled()? {
        Some(wfp::apply(&list.active())?)
    } else {
        None
    };
    Ok(AllowOutcome {
        path,
        already_allowed: false,
        unprotected_location,
        applied,
    })
}

pub struct RemoveOutcome {
    pub path: String,
    pub applied: Option<wfp::SyncReport>,
}

pub fn remove(input: &str) -> Result<RemoveOutcome> {
    need_admin()?;
    need_installed()?;
    let input = input.trim().trim_matches('"');
    if input.is_empty() {
        return Err("give the program path to remove".into());
    }
    // The program may already be deleted, so fall back to the text given.
    let path = fs::canonicalize(input)
        .map(|p| allowlist::normalize(&p.to_string_lossy()))
        .unwrap_or_else(|_| input.to_string());
    let mut list = load_list()?;
    if !list.remove(&path) && !list.remove(input) {
        return Err(format!("{input} is not on the allowlist"));
    }
    save_list(&list)?;
    let applied = if is_enabled()? {
        Some(wfp::apply(&list.active())?)
    } else {
        None
    };
    Ok(RemoveOutcome { path, applied })
}

pub struct SwitchOutcome {
    /// The path as it is written on the allowlist.
    pub path: String,
    /// False if the entry was already switched that way.
    pub changed: bool,
    /// Set when blocking is on and the rules were updated.
    pub applied: Option<wfp::SyncReport>,
}

/// Switches an allowlist entry on or off without removing it. A program
/// that is switched off stays on the list but is blocked.
pub fn set_enabled(input: &str, enabled: bool) -> Result<SwitchOutcome> {
    need_admin()?;
    need_installed()?;
    let input = input.trim().trim_matches('"');
    if input.is_empty() {
        return Err("give the program path".into());
    }
    let mut list = load_list()?;
    // The program may have been deleted, so fall back to the text given.
    let canonical = fs::canonicalize(input)
        .map(|p| allowlist::normalize(&p.to_string_lossy()))
        .ok();
    let path = canonical
        .as_deref()
        .into_iter()
        .chain(std::iter::once(input))
        .find_map(|p| list.stored_path(p))
        .map(str::to_string)
        .ok_or_else(|| format!("{input} is not on the allowlist. Use allow to add it."))?;
    if list.is_enabled(&path) == Some(enabled) {
        return Ok(SwitchOutcome {
            path,
            changed: false,
            applied: None,
        });
    }
    list.set_enabled(&path, enabled);
    save_list(&list)?;
    let applied = if is_enabled()? {
        Some(wfp::apply(&list.active())?)
    } else {
        None
    };
    Ok(SwitchOutcome {
        path,
        changed: true,
        applied,
    })
}

/// Monthly log files, oldest first, as full paths.
pub fn log_files() -> Result<Vec<PathBuf>> {
    let dir = sys::logs_dir()?;
    let names: Vec<String> = match fs::read_dir(&dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(format!("Reading {}: {e}", dir.display())),
    };
    Ok(history::sorted_month_files(&names)
        .into_iter()
        .map(|n| dir.join(n))
        .collect())
}

/// All stored entries, oldest first.
pub fn read_history() -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    for path in log_files()? {
        let text = match fs::read(&path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => return Err(format!("Reading {}: {e}", path.display())),
        };
        out.extend(text.lines().filter_map(history::decode));
    }
    Ok(out)
}
