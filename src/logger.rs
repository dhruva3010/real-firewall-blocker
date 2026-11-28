//! Turns WFP drop events into lines in `blocked.log`.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, TryRecvError};
use std::time::{Duration, Instant};

use windows::core::GUID;

use crate::logfmt::{self, Blocked, RepeatFilter};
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

pub fn append_line(path: &Path, line: &str) -> std::io::Result<()> {
    if let Ok(meta) = fs::metadata(path) {
        if meta.len() > logfmt::MAX_LOG_BYTES {
            let old = path.with_extension("log.1");
            let _ = fs::remove_file(&old);
            fs::rename(path, &old)?;
        }
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "{line}")
}

/// Logs appwall's drops until `stop` receives a message or is closed.
pub fn run(stop: Receiver<()>) -> Result<(), String> {
    let log = sys::log_path()?;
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
        // A newly attached drive: refresh the drive letter map (at most
        // once a minute).
        let unmapped = event
            .app
            .as_deref()
            .is_some_and(|a| a.starts_with("\\device\\"))
            && logfmt::device_to_dos(event.app.as_deref().unwrap_or(""), &devices)
                .starts_with("\\device\\");
        if unmapped && last_device_refresh.elapsed() > Duration::from_secs(60) {
            devices = sys::dos_device_map();
            last_device_refresh = Instant::now();
        }
        // A failed write must not stop the service; the next one may work.
        let _ = append_line(&log, &logfmt::format_line(&event, &devices));
    }
}
