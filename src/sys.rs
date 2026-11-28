//! Windows system helpers: admin check and trusted folder locations.

use std::path::{Path, PathBuf};

use windows::core::{Interface, GUID, PCWSTR};
use windows::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows::Win32::UI::Shell::{
    FOLDERID_CommonPrograms, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_System,
    FOLDERID_Windows, IShellLinkW, IsUserAnAdmin, SHGetKnownFolderPath, ShellExecuteW, ShellLink,
    KF_FLAG_DEFAULT,
};
use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK, SW_SHOWNORMAL};

pub const GUI_EXE_NAME: &str = "appwall-gui.exe";
const SHORTCUT_NAME: &str = "appwall.lnk";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn is_admin() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

/// Looks up a system folder through the Known Folders API. Unlike
/// environment variables, which any program running as the user can
/// change, these machine-wide locations can only be changed by an
/// administrator.
fn known_folder(id: GUID) -> Result<PathBuf, String> {
    unsafe {
        let p = SHGetKnownFolderPath(&id, KF_FLAG_DEFAULT, None)
            .map_err(|e| format!("Looking up a system folder failed: {e}"))?;
        let s = p.to_string();
        CoTaskMemFree(Some(p.0 as *const _));
        s.map(PathBuf::from)
            .map_err(|e| format!("System folder path is not valid text: {e}"))
    }
}

pub fn system32() -> Result<PathBuf, String> {
    known_folder(FOLDERID_System)
}

/// `C:\Program Files\appwall`. Only administrators can create or change
/// anything under Program Files, so the program, its allowlist and its log
/// cannot be tampered with by malware running as a normal user.
pub fn install_dir() -> Result<PathBuf, String> {
    Ok(known_folder(FOLDERID_ProgramFiles)?.join("appwall"))
}

pub fn installed_exe() -> Result<PathBuf, String> {
    Ok(install_dir()?.join("appwall.exe"))
}

pub fn allowlist_path() -> Result<PathBuf, String> {
    Ok(install_dir()?.join("allowlist.txt"))
}

pub fn installed_gui_exe() -> Result<PathBuf, String> {
    Ok(install_dir()?.join(GUI_EXE_NAME))
}

/// Monthly blocked-attempt logs (see `history`).
pub fn logs_dir() -> Result<PathBuf, String> {
    Ok(install_dir()?.join("logs"))
}

/// Where service errors are written.
pub fn service_log_path() -> Result<PathBuf, String> {
    Ok(logs_dir()?.join("service.log"))
}

/// Folders only administrators can write to.
pub fn protected_roots() -> Vec<String> {
    [
        FOLDERID_Windows,
        FOLDERID_ProgramFiles,
        FOLDERID_ProgramFilesX86,
    ]
    .into_iter()
    .filter_map(|id| known_folder(id).ok())
    .map(|p| p.to_string_lossy().into_owned())
    .collect()
}

/// `(device path, drive)` pairs, e.g. `("\Device\HarddiskVolume3", "C:")`,
/// used to show log entries with normal drive letters.
pub fn dos_device_map() -> Vec<(String, String)> {
    let mut out = Vec::new();
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let name = wide(&drive);
        let mut buf = vec![0u16; 1024];
        let n = unsafe { QueryDosDeviceW(PCWSTR(name.as_ptr()), Some(&mut buf)) } as usize;
        if n == 0 || n > buf.len() {
            continue;
        }
        let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
        if end > 0 {
            out.push((String::from_utf16_lossy(&buf[..end]), drive));
        }
    }
    out
}

/// A FILETIME shown in this PC's time zone, e.g. `2026-11-28 15:20:07`.
/// Daylight saving time is applied as it was on that date.
pub fn local_time_string(filetime: u64) -> String {
    let ft = FILETIME {
        dwLowDateTime: filetime as u32,
        dwHighDateTime: (filetime >> 32) as u32,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    let ok = unsafe {
        FileTimeToSystemTime(&ft, &mut utc).is_ok()
            && SystemTimeToTzSpecificLocalTime(None, &utc, &mut local).is_ok()
    };
    if !ok {
        return crate::logfmt::format_filetime(filetime);
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
    )
}

/// Starts `exe` again with administrator rights (Windows shows its UAC
/// prompt). Returns false if that failed or the user said no.
pub fn relaunch_as_admin(exe: &Path) -> bool {
    let file = wide(&exe.to_string_lossy());
    let r = unsafe {
        ShellExecuteW(
            None,
            windows::core::w!("runas"),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    // ShellExecute reports success with a value greater than 32.
    r.0 as usize > 32
}

fn shortcut_path() -> Result<PathBuf, String> {
    Ok(known_folder(FOLDERID_CommonPrograms)?.join(SHORTCUT_NAME))
}

/// Adds "appwall" to the Start menu for all users. That folder is only
/// writable by administrators.
pub fn create_start_menu_shortcut(target: &Path) -> Result<PathBuf, String> {
    let link_path = shortcut_path()?;
    let target_w = wide(&target.to_string_lossy());
    let link_w = wide(&link_path.to_string_lossy());
    let desc_w = wide("appwall firewall: allowed programs and blocked activity");
    unsafe {
        // S_FALSE (already initialized on this thread) is fine too.
        let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| format!("creating shortcut: {e}"))?;
        link.SetPath(PCWSTR(target_w.as_ptr()))
            .map_err(|e| format!("creating shortcut: {e}"))?;
        link.SetDescription(PCWSTR(desc_w.as_ptr()))
            .map_err(|e| format!("creating shortcut: {e}"))?;
        let file: IPersistFile = link.cast().map_err(|e| format!("creating shortcut: {e}"))?;
        file.Save(PCWSTR(link_w.as_ptr()), true)
            .map_err(|e| format!("saving {}: {e}", link_path.display()))?;
    }
    Ok(link_path)
}

pub fn remove_start_menu_shortcut() -> Result<(), String> {
    let p = shortcut_path()?;
    match std::fs::remove_file(&p) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", p.display())),
    }
}

/// Shows an error dialog (used when the GUI has no console to print to).
pub fn show_error(title: &str, text: &str) {
    let title = wide(title);
    let text = wide(text);
    unsafe {
        MessageBoxW(
            None,
            PCWSTR(text.as_ptr()),
            PCWSTR(title.as_ptr()),
            MB_OK | MB_ICONERROR,
        );
    }
}
