//! Long-term storage of blocked attempts. Platform independent.
//!
//! Entries go into one file per calendar month (UTC),
//! `logs\blocked-YYYY-MM.log`, one tab-separated record per line:
//!
//! ```text
//! v1 <filetime> <in|out> <protocol> <program path> <remote ip> <remote port> <local ip> <local port>
//! ```
//!
//! Empty fields mean "not reported". Files older than [`KEEP_MONTHS`] are
//! deleted, so history covers about a year.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::logfmt::{self, Blocked};

/// Monthly files kept, including the current month.
pub const KEEP_MONTHS: u32 = 12;

/// A month's file stops growing at this size, so a flood of blocked
/// attempts can't fill the disk.
pub const MAX_MONTH_BYTES: u64 = 200 * 1024 * 1024;

const VERSION: &str = "v1";
const PREFIX: &str = "blocked-";
const SUFFIX: &str = ".log";

/// (year, month) of a FILETIME, in UTC.
pub fn year_month(filetime: u64) -> (i64, u32) {
    let (y, m, _) = logfmt::civil_from_filetime(filetime);
    (y, m)
}

pub fn month_file_name(year: i64, month: u32) -> String {
    format!("{PREFIX}{year:04}-{month:02}{SUFFIX}")
}

/// Parses `blocked-YYYY-MM.log` back into (year, month).
pub fn parse_month_file_name(name: &str) -> Option<(i64, u32)> {
    let core = name.strip_prefix(PREFIX)?.strip_suffix(SUFFIX)?;
    let (y, m) = core.split_once('-')?;
    if y.len() != 4 || m.len() != 2 {
        return None;
    }
    let y: i64 = y.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    (1..=12).contains(&m).then_some((y, m))
}

fn month_index(y: i64, m: u32) -> i64 {
    y * 12 + (m as i64 - 1)
}

/// Names from `names` that are monthly log files older than the newest
/// [`KEEP_MONTHS`] months counting back from `now`.
pub fn expired_files(names: &[String], now: (i64, u32)) -> Vec<String> {
    let oldest_kept = month_index(now.0, now.1) - (KEEP_MONTHS as i64 - 1);
    names
        .iter()
        .filter(
            |n| matches!(parse_month_file_name(n), Some((y, m)) if month_index(y, m) < oldest_kept),
        )
        .cloned()
        .collect()
}

/// Monthly log file names in chronological order (other names ignored).
pub fn sorted_month_files(names: &[String]) -> Vec<String> {
    let mut v: Vec<((i64, u32), String)> = names
        .iter()
        .filter_map(|n| parse_month_file_name(n).map(|ym| (ym, n.clone())))
        .collect();
    v.sort();
    v.into_iter().map(|(_, n)| n).collect()
}

/// One stored entry. `app` is the program path with a drive letter where
/// one could be found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub filetime: u64,
    pub direction: &'static str,
    pub protocol: Option<u8>,
    pub app: String,
    pub remote: Option<(IpAddr, u16)>,
    pub local: Option<(IpAddr, u16)>,
}

impl Entry {
    pub fn from_blocked(b: &Blocked, devices: &[(String, String)]) -> Self {
        Entry {
            filetime: b.filetime,
            direction: b.direction,
            protocol: b.protocol,
            app: b
                .app
                .as_deref()
                .map(|a| logfmt::device_to_dos(a, devices))
                .unwrap_or_default(),
            remote: b.remote,
            local: b.local,
        }
    }

    pub fn to_blocked(&self) -> Blocked {
        Blocked {
            filetime: self.filetime,
            direction: self.direction,
            protocol: self.protocol,
            app: (!self.app.is_empty()).then(|| self.app.clone()),
            local: self.local,
            remote: self.remote,
        }
    }

    /// The program name without its folder, e.g. `chrome.exe`.
    pub fn app_name(&self) -> &str {
        file_name(&self.app)
    }
}

pub fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

fn clean(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c == '\t' || c == '\n' || c == '\r' {
                ' '
            } else {
                c
            }
        })
        .collect()
}

fn split_endpoint(e: Option<(IpAddr, u16)>) -> (String, String) {
    match e {
        Some((ip, port)) => (ip.to_string(), port.to_string()),
        None => (String::new(), String::new()),
    }
}

/// One log line, without the trailing newline.
pub fn encode(e: &Entry) -> String {
    let (rip, rport) = split_endpoint(e.remote);
    let (lip, lport) = split_endpoint(e.local);
    format!(
        "{VERSION}\t{}\t{}\t{}\t{}\t{rip}\t{rport}\t{lip}\t{lport}",
        e.filetime,
        e.direction,
        e.protocol.map(|p| p.to_string()).unwrap_or_default(),
        clean(&e.app),
    )
}

/// Outer None: malformed. Inner None: not reported.
fn parse_endpoint(ip: &str, port: &str) -> Option<Option<(IpAddr, u16)>> {
    if ip.is_empty() {
        return port.is_empty().then_some(None);
    }
    Some(Some((ip.parse().ok()?, port.parse().ok()?)))
}

/// Parses one log line. Returns None for anything malformed, so a damaged
/// line never breaks reading the rest of the file.
pub fn decode(line: &str) -> Option<Entry> {
    let f: Vec<&str> = line.trim_end_matches(['\r', '\n']).split('\t').collect();
    if f.len() != 9 || f[0] != VERSION {
        return None;
    }
    let direction = match f[2] {
        "in" => "in",
        "out" => "out",
        _ => return None,
    };
    Some(Entry {
        filetime: f[1].parse().ok()?,
        direction,
        protocol: if f[3].is_empty() {
            None
        } else {
            Some(f[3].parse().ok()?)
        },
        app: f[4].to_string(),
        remote: parse_endpoint(f[5], f[6])?,
        local: parse_endpoint(f[7], f[8])?,
    })
}

/// Per-program totals for the summary view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSummary {
    pub app: String,
    pub count: usize,
    pub first: u64,
    pub last: u64,
    /// Most frequent remote addresses, most frequent first (up to 3).
    pub top_remotes: Vec<(String, usize)>,
}

/// Groups entries by program (case-insensitive), most-blocked first.
pub fn summarize<'a>(entries: impl IntoIterator<Item = &'a Entry>) -> Vec<AppSummary> {
    struct Acc {
        app: String,
        count: usize,
        first: u64,
        last: u64,
        remotes: HashMap<String, usize>,
    }
    let mut by_app: HashMap<String, Acc> = HashMap::new();
    for e in entries {
        let acc = by_app.entry(e.app.to_lowercase()).or_insert_with(|| Acc {
            app: e.app.clone(),
            count: 0,
            first: e.filetime,
            last: e.filetime,
            remotes: HashMap::new(),
        });
        acc.count += 1;
        acc.first = acc.first.min(e.filetime);
        acc.last = acc.last.max(e.filetime);
        if let Some((ip, _)) = e.remote {
            *acc.remotes.entry(ip.to_string()).or_default() += 1;
        }
    }
    let mut out: Vec<AppSummary> = by_app
        .into_values()
        .map(|a| {
            let mut remotes: Vec<(String, usize)> = a.remotes.into_iter().collect();
            remotes.sort_by(|x, y| y.1.cmp(&x.1).then_with(|| x.0.cmp(&y.0)));
            remotes.truncate(3);
            AppSummary {
                app: a.app,
                count: a.count,
                first: a.first,
                last: a.last,
                top_remotes: remotes,
            }
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.app.cmp(&b.app)));
    out
}

/// FILETIME ticks per second.
pub const TICKS_PER_SEC: u64 = 10_000_000;

/// FILETIME for a moment given as seconds since 1970-01-01 UTC.
pub fn unix_to_filetime(unix: u64) -> u64 {
    unix * TICKS_PER_SEC + 116_444_736_000_000_000
}

/// The current time as a FILETIME.
pub fn now_filetime() -> u64 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    unix_to_filetime(unix)
}

/// Filter used by the log view.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// Only entries at or after this FILETIME.
    pub since: Option<u64>,
    /// "in" or "out".
    pub direction: Option<&'static str>,
    /// Case-insensitive text to look for in the program path or address.
    pub text: String,
}

impl Filter {
    pub fn matches(&self, e: &Entry) -> bool {
        if self.since.is_some_and(|s| e.filetime < s) {
            return false;
        }
        if self.direction.is_some_and(|d| d != e.direction) {
            return false;
        }
        let needle = self.text.trim().to_lowercase();
        if needle.is_empty() {
            return true;
        }
        e.app.to_lowercase().contains(&needle)
            || logfmt::endpoint(e.remote).to_lowercase().contains(&needle)
    }
}

/// Reads the complete lines appended to `path` after byte `offset`.
/// Returns the entries and the offset to continue from next time. A line
/// still being written (no newline yet) is left for the next call. If the
/// file got shorter, it is read again from the start.
pub fn read_appended(path: &std::path::Path, offset: u64) -> std::io::Result<(Vec<Entry>, u64)> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let start = if len < offset { 0 } else { offset };
    if len == start {
        return Ok((Vec::new(), start));
    }
    f.seek(SeekFrom::Start(start))?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    f.take(len - start).read_to_end(&mut buf)?;
    let complete = match buf.iter().rposition(|&b| b == b'\n') {
        Some(i) => i + 1,
        None => return Ok((Vec::new(), start)),
    };
    let text = String::from_utf8_lossy(&buf[..complete]);
    let entries = text.lines().filter_map(decode).collect();
    Ok((entries, start + complete as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    const FT_UNIX_EPOCH: u64 = 116_444_736_000_000_000;

    fn ft(unix: u64) -> u64 {
        FT_UNIX_EPOCH + unix * TICKS_PER_SEC
    }

    fn entry(app: &str, unix: u64, ip: [u8; 4]) -> Entry {
        Entry {
            filetime: ft(unix),
            direction: "out",
            protocol: Some(6),
            app: app.into(),
            remote: Some((IpAddr::V4(Ipv4Addr::from(ip)), 443)),
            local: None,
        }
    }

    #[test]
    fn month_of_filetime() {
        // 2026-11-28 09:50:07 UTC
        assert_eq!(year_month(ft(1_795_859_407)), (2026, 11));
        // 2026-12-31 23:59:59 UTC and one second later
        assert_eq!(year_month(ft(1_798_761_599)), (2026, 12));
        assert_eq!(year_month(ft(1_798_761_600)), (2027, 1));
    }

    #[test]
    fn month_file_names_round_trip() {
        assert_eq!(month_file_name(2026, 3), "blocked-2026-03.log");
        assert_eq!(
            parse_month_file_name("blocked-2026-03.log"),
            Some((2026, 3))
        );
        assert_eq!(parse_month_file_name("blocked-2026-13.log"), None);
        assert_eq!(parse_month_file_name("blocked-2026-3.log"), None);
        assert_eq!(parse_month_file_name("blocked.log"), None);
        assert_eq!(parse_month_file_name("other-2026-03.log"), None);
    }

    #[test]
    fn retention_keeps_twelve_months() {
        let names: Vec<String> = [
            "blocked-2025-11.log",
            "blocked-2025-12.log",
            "blocked-2026-01.log",
            "blocked-2026-11.log",
            "notes.txt",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        // Now 2026-11: keep 2025-12 .. 2026-11.
        assert_eq!(
            expired_files(&names, (2026, 11)),
            vec!["blocked-2025-11.log".to_string()]
        );
        assert!(expired_files(&names, (2026, 10)).is_empty());
        assert_eq!(
            sorted_month_files(&names),
            vec![
                "blocked-2025-11.log",
                "blocked-2025-12.log",
                "blocked-2026-01.log",
                "blocked-2026-11.log"
            ]
        );
    }

    #[test]
    fn encode_decode_round_trip() {
        let e = Entry {
            filetime: 133_000_000_000_000_000,
            direction: "in",
            protocol: Some(17),
            app: "C:\\Program Files\\My App\\app.exe".into(),
            remote: Some((IpAddr::V6(Ipv6Addr::LOCALHOST), 53)),
            local: Some((IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5)), 50000)),
        };
        assert_eq!(decode(&encode(&e)), Some(e.clone()));
        let bare = Entry {
            protocol: None,
            app: String::new(),
            remote: None,
            local: None,
            ..e
        };
        assert_eq!(decode(&encode(&bare)), Some(bare));
    }

    #[test]
    fn tabs_in_paths_cannot_break_records() {
        let e = entry("C:\\we\tird\napp.exe", 0, [1, 1, 1, 1]);
        let decoded = decode(&encode(&e)).unwrap();
        assert_eq!(decoded.app, "C:\\we ird app.exe");
    }

    #[test]
    fn malformed_lines_are_skipped() {
        for bad in [
            "",
            "garbage",
            "v2\t1\tout\t6\ta\t\t\t\t",
            "v1\tx\tout\t6\ta\t\t\t\t",
            "v1\t1\tsideways\t6\ta\t\t\t\t",
            "v1\t1\tout\t999\ta\t\t\t\t",
            "v1\t1\tout\t6\ta\tnot-an-ip\t1\t\t",
            "v1\t1\tout\t6\ta\t1.2.3.4\tport\t\t",
            "v1\t1\tout\t6\ta\t\t80\t\t",
            "v1\t1\tout\t6\ta\t\t\t",
        ] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
        assert!(decode("v1\t1\tout\t6\ta\t\t\t\t\r\n").is_some());
    }

    #[test]
    fn summary_groups_and_sorts() {
        let entries = vec![
            entry("C:\\a.exe", 10, [1, 1, 1, 1]),
            entry("c:\\A.EXE", 30, [1, 1, 1, 1]),
            entry("C:\\a.exe", 20, [2, 2, 2, 2]),
            entry("C:\\b.exe", 5, [3, 3, 3, 3]),
        ];
        let s = summarize(&entries);
        assert_eq!(s.len(), 2);
        assert_eq!(s[0].count, 3);
        assert_eq!(s[0].first, ft(10));
        assert_eq!(s[0].last, ft(30));
        assert_eq!(s[0].top_remotes[0], ("1.1.1.1".to_string(), 2));
        assert_eq!(s[1].app, "C:\\b.exe");
    }

    #[test]
    fn filter_matches() {
        let e = entry("C:\\Tools\\Curl.exe", 100, [8, 8, 4, 4]);
        assert!(Filter::default().matches(&e));
        assert!(Filter {
            text: "curl".into(),
            ..Default::default()
        }
        .matches(&e));
        assert!(Filter {
            text: " 8.8.4 ".into(),
            ..Default::default()
        }
        .matches(&e));
        assert!(!Filter {
            text: "chrome".into(),
            ..Default::default()
        }
        .matches(&e));
        assert!(Filter {
            since: Some(ft(100)),
            ..Default::default()
        }
        .matches(&e));
        assert!(!Filter {
            since: Some(ft(101)),
            ..Default::default()
        }
        .matches(&e));
        assert!(Filter {
            direction: Some("out"),
            ..Default::default()
        }
        .matches(&e));
        assert!(!Filter {
            direction: Some("in"),
            ..Default::default()
        }
        .matches(&e));
    }

    #[test]
    fn appended_lines_are_read_incrementally() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!("appwall-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocked-2026-11.log");
        let a = entry("C:\\a.exe", 1, [1, 1, 1, 1]);
        let b = entry("C:\\b.exe", 2, [2, 2, 2, 2]);
        std::fs::write(&path, format!("{}\n{}", encode(&a), &encode(&b)[..10])).unwrap();

        let (got, off) = read_appended(&path, 0).unwrap();
        assert_eq!(got, vec![a.clone()]);
        // The half-written second line is not consumed yet.
        let (got, off2) = read_appended(&path, off).unwrap();
        assert!(got.is_empty());
        assert_eq!(off2, off);

        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(f, "{}", &encode(&b)[10..]).unwrap();
        drop(f);
        let (got, off3) = read_appended(&path, off).unwrap();
        assert_eq!(got, vec![b]);
        assert_eq!(off3, std::fs::metadata(&path).unwrap().len());

        // Shorter file than our offset: start again.
        std::fs::write(&path, format!("{}\n", encode(&a))).unwrap();
        let (got, _) = read_appended(&path, off3).unwrap();
        assert_eq!(got, vec![a]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn unix_filetime_conversion() {
        assert_eq!(unix_to_filetime(0), FT_UNIX_EPOCH);
        assert_eq!(
            crate::logfmt::filetime_to_unix(unix_to_filetime(1_795_859_407)),
            1_795_859_407
        );
    }

    #[test]
    fn app_name_strips_folder() {
        assert_eq!(
            entry("C:\\x\\y\\chrome.exe", 0, [1, 1, 1, 1]).app_name(),
            "chrome.exe"
        );
        assert_eq!(entry("System", 0, [1, 1, 1, 1]).app_name(), "System");
    }
}
