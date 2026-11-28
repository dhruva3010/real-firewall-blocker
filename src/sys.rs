//! Windows system helpers: admin check and trusted folder locations.

use std::path::PathBuf;

use windows::core::{GUID, PCWSTR};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_System, FOLDERID_Windows,
    IsUserAnAdmin, SHGetKnownFolderPath, KF_FLAG_DEFAULT,
};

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

pub fn log_path() -> Result<PathBuf, String> {
    Ok(install_dir()?.join("blocked.log"))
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
        let name: Vec<u16> = drive.encode_utf16().chain(std::iter::once(0)).collect();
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
