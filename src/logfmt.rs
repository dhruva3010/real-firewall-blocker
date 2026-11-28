//! Formatting of blocked-connection log lines. Platform independent.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// The same program trying the same address again within this window is
/// logged once, so a program retrying every second doesn't flood the log.
pub const REPEAT_WINDOW: Duration = Duration::from_secs(60);

/// One blocked connection attempt, copied out of a WFP net event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Blocked {
    pub filetime: u64,
    pub direction: &'static str,
    pub protocol: Option<u8>,
    /// The program's path as WFP reports it, e.g. `\device\harddiskvolume3\...`.
    pub app: Option<String>,
    pub local: Option<(IpAddr, u16)>,
    pub remote: Option<(IpAddr, u16)>,
}

pub fn protocol_name(p: u8) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        58 => "icmpv6".into(),
        other => format!("proto{other}"),
    }
}

/// `1.2.3.4:443`, `[::1]:53`, or `?` when unknown.
pub fn endpoint(e: Option<(IpAddr, u16)>) -> String {
    match e {
        Some((IpAddr::V4(a), port)) => format!("{a}:{port}"),
        Some((IpAddr::V6(a), port)) => format!("[{a}]:{port}"),
        None => "?".into(),
    }
}

/// Formats a FILETIME (100 ns ticks since 1601-01-01 UTC) as
/// `YYYY-MM-DD HH:MM:SS UTC`.
pub fn format_filetime(ft: u64) -> String {
    let unix = filetime_to_unix(ft);
    let secs = unix.rem_euclid(86_400);
    let (y, m, d) = civil_from_filetime(ft);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC",
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Seconds since 1970-01-01 UTC.
pub fn filetime_to_unix(ft: u64) -> i64 {
    const TICKS_PER_SEC: u64 = 10_000_000;
    const SECS_1601_TO_1970: i64 = 11_644_473_600;
    (ft / TICKS_PER_SEC) as i64 - SECS_1601_TO_1970
}

/// (year, month, day) of a FILETIME, in UTC.
pub fn civil_from_filetime(ft: u64) -> (i64, u32, u32) {
    civil_from_days(filetime_to_unix(ft).div_euclid(86_400))
}

/// Days since 1970-01-01 to (year, month, day). Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Decodes the UTF-16LE bytes of a WFP app ID, dropping the trailing NULs.
pub fn decode_app_id(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

/// Rewrites `\device\harddiskvolume3\x.exe` to `C:\x.exe` using a list of
/// `(device path, drive)` pairs such as `("\Device\HarddiskVolume3", "C:")`.
pub fn device_to_dos(path: &str, devices: &[(String, String)]) -> String {
    let lower = path.to_lowercase();
    for (device, drive) in devices {
        let dev = device.to_lowercase();
        if dev.is_empty() {
            continue;
        }
        if lower.starts_with(&dev) && lower[dev.len()..].starts_with('\\') {
            // `dev` came from lowercasing a prefix of the same ASCII device
            // name, so slicing the original at that length is safe when the
            // prefix is ASCII. Fall back to the lowercase text otherwise.
            if path.is_char_boundary(dev.len()) && path[..dev.len()].eq_ignore_ascii_case(device) {
                return format!("{drive}{}", &path[dev.len()..]);
            }
            return format!("{drive}{}", &lower[dev.len()..]);
        }
    }
    path.to_string()
}

pub fn format_line(b: &Blocked, devices: &[(String, String)]) -> String {
    let app = match &b.app {
        Some(a) => device_to_dos(a, devices),
        None => "(unknown program)".into(),
    };
    let proto = b.protocol.map(protocol_name).unwrap_or_else(|| "?".into());
    let (arrow, peer) = if b.direction == "in" {
        ("<-", endpoint(b.remote))
    } else {
        ("->", endpoint(b.remote))
    };
    format!(
        "{}  BLOCKED {:<3} {:<6} {}  {} {}",
        format_filetime(b.filetime),
        b.direction,
        proto,
        app,
        arrow,
        peer
    )
}

/// Drops repeats of the same (program, direction, remote address) seen
/// within [`REPEAT_WINDOW`].
#[derive(Default)]
pub struct RepeatFilter {
    seen: HashMap<String, Instant>,
}

impl RepeatFilter {
    pub fn should_log(&mut self, b: &Blocked, now: Instant) -> bool {
        if self.seen.len() > 10_000 {
            self.seen
                .retain(|_, t| now.duration_since(*t) < REPEAT_WINDOW);
        }
        let key = format!(
            "{}|{}|{:?}|{}",
            b.app.as_deref().unwrap_or(""),
            b.direction,
            b.protocol,
            endpoint(b.remote)
        );
        match self.seen.get(&key) {
            Some(t) if now.duration_since(*t) < REPEAT_WINDOW => false,
            _ => {
                self.seen.insert(key, now);
                true
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const FT_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

    #[test]
    fn filetime_formats() {
        assert_eq!(format_filetime(FT_UNIX_EPOCH), "1970-01-01 00:00:00 UTC");
        // 2026-11-28 09:50:07 UTC = unix 1795859407
        let ft = FT_UNIX_EPOCH + 1_795_859_407 * 10_000_000;
        assert_eq!(format_filetime(ft), "2026-11-28 09:50:07 UTC");
        // Leap day: 2024-02-29 23:59:59 UTC = unix 1709251199
        let ft = FT_UNIX_EPOCH + 1_709_251_199 * 10_000_000;
        assert_eq!(format_filetime(ft), "2024-02-29 23:59:59 UTC");
    }

    #[test]
    fn app_id_decoding() {
        let mut bytes = Vec::new();
        for u in "\\device\\x\\a.exe".encode_utf16().chain([0u16]) {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode_app_id(&bytes), "\\device\\x\\a.exe");
        // Odd trailing byte is ignored rather than panicking.
        bytes.push(7);
        assert_eq!(decode_app_id(&bytes), "\\device\\x\\a.exe");
        assert_eq!(decode_app_id(&[]), "");
    }

    #[test]
    fn device_paths_map_to_drive_letters() {
        let devices = vec![
            ("\\Device\\HarddiskVolume1".to_string(), "D:".to_string()),
            ("\\Device\\HarddiskVolume3".to_string(), "C:".to_string()),
        ];
        assert_eq!(
            device_to_dos(
                "\\device\\harddiskvolume3\\windows\\system32\\curl.exe",
                &devices
            ),
            "C:\\windows\\system32\\curl.exe"
        );
        // Volume1 must not match Volume10.
        assert_eq!(
            device_to_dos("\\device\\harddiskvolume10\\a.exe", &devices),
            "\\device\\harddiskvolume10\\a.exe"
        );
        assert_eq!(device_to_dos("System", &devices), "System");
    }

    #[test]
    fn line_format() {
        let b = Blocked {
            filetime: FT_UNIX_EPOCH,
            direction: "out",
            protocol: Some(6),
            app: Some("C:\\a.exe".into()),
            local: None,
            remote: Some((IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), 443)),
        };
        assert_eq!(
            format_line(&b, &[]),
            "1970-01-01 00:00:00 UTC  BLOCKED out tcp    C:\\a.exe  -> 1.2.3.4:443"
        );
        let b = Blocked {
            direction: "in",
            protocol: Some(17),
            app: None,
            remote: Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            ..b
        };
        assert_eq!(
            format_line(&b, &[]),
            "1970-01-01 00:00:00 UTC  BLOCKED in  udp    (unknown program)  <- [::1]:53"
        );
    }

    #[test]
    fn repeats_are_suppressed_within_window() {
        let b = Blocked {
            filetime: 0,
            direction: "out",
            protocol: Some(6),
            app: Some("a".into()),
            local: None,
            remote: Some((IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443)),
        };
        let mut f = RepeatFilter::default();
        let t0 = Instant::now();
        assert!(f.should_log(&b, t0));
        assert!(!f.should_log(&b, t0 + Duration::from_secs(30)));
        assert!(f.should_log(&b, t0 + Duration::from_secs(61)));
        let other = Blocked {
            remote: Some((IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443)),
            ..b
        };
        assert!(f.should_log(&other, t0 + Duration::from_secs(62)));
    }
}
