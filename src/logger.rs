//! Turns WFP drop events into entries in the monthly log files.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use windows::core::GUID;

use crate::history::{self, Entry};
use crate::logfmt::{Blocked, RepeatFilter};
use crate::sys;
use crate::wfp::{self, Engine, RawDrop};

/// Decides whether a dropped packet was dropped by one of our filters, and
/// in which direction. Lookups are cached by filter ID.
pub struct Classifier {
    engine: Engine,
    sublayer: GUID,
    cache: HashMap<u64, Option<&'static str>>,
}

impl Classifier {
    pub fn new(sublayer: GUID) -> wfp::Result<Self> {
        Ok(Classifier {
            engine: Engine::open(false)?,
            sublayer,
            cache: HashMap::new(),
        })
    }

    pub fn direction(&mut self, filter_id: u64) -> Option<&'static str> {
        if let Some(d) = self.cache.get(&filter_id) {
            return *d;
        }
        if self.cache.len() > 100_000 {
            self.cache.clear();
        }
        let d = match wfp::filter_location(&self.engine, filter_id) {
            Some((sub, layer)) if sub == self.sublayer => {
                wfp::layer_from_key(&layer).map(|l| l.direction())
            }
            _ => None,
        };
        self.cache.insert(filter_id, d);
        d
    }
}

/// Appends a line to a plain text file (used for service errors).
pub fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{line}")
}

/// Writes entries to `logs\blocked-YYYY-MM.log` and deletes months that are
/// older than the retention period.
struct MonthlyWriter {
    dir: PathBuf,
    current_month: Option<(i64, u32)>,
    full_warned: bool,
}

impl MonthlyWriter {
    fn write(&mut self, entry: &Entry) -> std::io::Result<()> {
        let month = history::year_month(entry.filetime);
        if self.current_month != Some(month) {
            fs::create_dir_all(&self.dir)?;
            self.current_month = Some(month);
            self.full_warned = false;
            self.delete_expired(month);
        }
        let path = self.dir.join(history::month_file_name(month.0, month.1));
        let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if size >= history::MAX_MONTH_BYTES {
            if !self.full_warned {
                self.full_warned = true;
                if let Ok(p) = sys::service_log_path() {
                    let _ = append_line(
                        &p,
                        &format!(
                            "{} is full ({} MB); further blocks this month are not logged \
                             (they are still blocked)",
                            path.display(),
                            history::MAX_MONTH_BYTES / (1024 * 1024)
                        ),
                    );
                }
            }
            return Ok(());
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&path)?;
        writeln!(f, "{}", history::encode(entry))
    }

    fn delete_expired(&self, now: (i64, u32)) {
        let Ok(rd) = fs::read_dir(&self.dir) else {
            return;
        };
        let names: Vec<String> = rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        for name in history::expired_files(&names, now) {
            let _ = fs::remove_file(self.dir.join(name));
        }
    }
}

/// Logs appwall's drops until `stop` receives a message or is closed.
pub fn run(stop: Receiver<()>) -> Result<(), String> {
    let mut writer = MonthlyWriter {
        dir: sys::logs_dir()?,
        current_month: None,
        full_warned: false,
    };
    let (tx, rx) = channel::<RawDrop>();
    let _subscription = wfp::subscribe(tx)?;
    let mut classifier = Classifier::new(wfp::SUBLAYER_KEY)?;
    let mut devices = sys::dos_device_map();
    let mut last_device_refresh = Instant::now();
    let mut repeats = RepeatFilter::default();
    loop {
        match stop.try_recv() {
            Ok(()) | Err(TryRecvError::Disconnected) => return Ok(()),
            Err(TryRecvError::Empty) => {}
        }
        let raw = match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(r) => r,
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => return Err("WFP event feed stopped".into()),
        };
        let Some(direction) = classifier.direction(raw.filter_id) else {
            continue;
        };
        let event = Blocked {
            direction,
            ..raw.event
        };
        if !repeats.should_log(&event, Instant::now()) {
            continue;
        }
        let mut entry = Entry::from_blocked(&event, &devices);
        // A newly attached drive: refresh the drive letter map (at most
        // once a minute) and try again.
        if entry.app.to_lowercase().starts_with("\\device\\")
            && last_device_refresh.elapsed() > Duration::from_secs(60)
        {
            devices = sys::dos_device_map();
            last_device_refresh = Instant::now();
            entry = Entry::from_blocked(&event, &devices);
        }
        // A failed write must not stop the service; the next one may work.
        let _ = writer.write(&entry);
    }
}
