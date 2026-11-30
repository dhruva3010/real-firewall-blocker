//! The appwall window (`appwall-gui.exe`).
//!
//! It runs with administrator rights (it asks for them when it opens) and
//! uses the same operations as the command line, so the rules it applies
//! are exactly the ones `appwall allow` / `remove` / `enable` / `disable`
//! apply.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Color32, Layout, RichText};
use egui_extras::{Column, TableBuilder};

use crate::history::{self, AppSummary, Entry, Filter, TICKS_PER_SEC};
use crate::logfmt;
use crate::{allowlist, ops, sys};

/// Most entries kept in memory; older ones are dropped from the view (they
/// stay in the log files).
const MAX_ENTRIES: usize = 1_000_000;
const STATUS_REFRESH: Duration = Duration::from_secs(10);
const TAIL_INTERVAL: Duration = Duration::from_secs(2);
const ROW_HEIGHT: f32 = 22.0;

const GREEN: Color32 = Color32::from_rgb(0x2e, 0x9e, 0x4f);
const RED: Color32 = Color32::from_rgb(0xd0, 0x3b, 0x3b);
const AMBER: Color32 = Color32::from_rgb(0xc8, 0x8a, 0x00);

pub fn run() -> Result<(), String> {
    if !sys::is_admin() {
        // Ask Windows to start us again with admin rights, then quit. If
        // the user says no, nothing opens.
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        sys::relaunch_as_admin(&exe);
        return Ok(());
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("appwall")
            .with_inner_size([1150.0, 720.0])
            .with_min_inner_size([760.0, 420.0])
            .with_icon(egui::IconData {
                // 64x64 RGBA pixels made by assets/make_icon.py.
                rgba: include_bytes!("../assets/appwall-64.rgba").to_vec(),
                width: 64,
                height: 64,
            }),
        ..Default::default()
    };
    eframe::run_native(
        "appwall",
        options,
        Box::new(|cc| Ok(Box::new(App::new(cc.egui_ctx.clone())))),
    )
    .map_err(|e| e.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Activity,
    Summary,
    Allowed,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Range {
    Day,
    Week,
    Month,
    All,
}

impl Range {
    fn label(self) -> &'static str {
        match self {
            Range::Day => "Last 24 hours",
            Range::Week => "Last 7 days",
            Range::Month => "Last 30 days",
            Range::All => "Everything",
        }
    }

    fn since(self, now: u64) -> Option<u64> {
        let days = match self {
            Range::Day => 1,
            Range::Week => 7,
            Range::Month => 30,
            Range::All => return None,
        };
        Some(now.saturating_sub(days * 86_400 * TICKS_PER_SEC))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    Both,
    Out,
    In,
}

/// Something the user clicked that needs a "are you sure?" first.
enum Confirm {
    Allow(String),
    Remove(String),
    Disable,
}

/// Messages from the background thread that reads the log files.
enum Feed {
    Entries(Vec<Entry>),
    InitialLoadDone,
    Error(String),
}

struct App {
    tab: Tab,
    installed: bool,
    status: Result<ops::Status, String>,
    status_at: Instant,
    allowlist: Result<Vec<allowlist::Entry>, String>,
    protected_roots: Vec<String>,

    feed: Receiver<Feed>,
    loading: bool,
    feed_error: Option<String>,
    entries: Vec<Entry>,

    range: Range,
    direction: Direction,
    search: String,
    /// Indices into `entries` matching the filter, newest first.
    visible: Vec<usize>,
    summary: Vec<AppSummary>,
    view_dirty: bool,
    view_at: Instant,
    /// Formatted local times, cached by FILETIME.
    time_cache: HashMap<u64, String>,

    message: Option<(bool, String)>,
    confirm: Option<Confirm>,
}

impl App {
    fn new(ctx: egui::Context) -> Self {
        let mut app = App {
            tab: Tab::Activity,
            installed: ops::is_installed(),
            status: Err("checking...".into()),
            status_at: Instant::now(),
            allowlist: Ok(Vec::new()),
            protected_roots: sys::protected_roots(),
            feed: start_feed(ctx),
            loading: true,
            feed_error: None,
            entries: Vec::new(),
            range: Range::Week,
            direction: Direction::Both,
            search: String::new(),
            visible: Vec::new(),
            summary: Vec::new(),
            view_dirty: true,
            view_at: Instant::now(),
            time_cache: HashMap::new(),
            message: None,
            confirm: None,
        };
        app.refresh_status();
        app.refresh_allowlist();
        app
    }

    fn refresh_status(&mut self) {
        self.installed = ops::is_installed();
        self.status = ops::status();
        self.status_at = Instant::now();
    }

    fn refresh_allowlist(&mut self) {
        self.allowlist = if ops::is_installed() {
            ops::load_list().map(|l| l.entries().to_vec())
        } else {
            Ok(Vec::new())
        };
    }

    fn set_message(&mut self, ok: bool, text: impl Into<String>) {
        self.message = Some((ok, text.into()));
    }

    fn drain_feed(&mut self) {
        while let Ok(msg) = self.feed.try_recv() {
            match msg {
                Feed::Entries(mut batch) => {
                    self.entries.append(&mut batch);
                    if self.entries.len() > MAX_ENTRIES {
                        let extra = self.entries.len() - MAX_ENTRIES;
                        self.entries.drain(..extra);
                    }
                    self.view_dirty = true;
                }
                Feed::InitialLoadDone => self.loading = false,
                Feed::Error(e) => {
                    self.loading = false;
                    self.feed_error = Some(e);
                }
            }
        }
    }

    fn filter(&self) -> Filter {
        Filter {
            since: self.range.since(history::now_filetime()),
            direction: match self.direction {
                Direction::Both => None,
                Direction::Out => Some("out"),
                Direction::In => Some("in"),
            },
            text: self.search.clone(),
        }
    }

    fn rebuild_view(&mut self) {
        // "Last 24 hours" moves with the clock, so rebuild now and then even
        // without new entries.
        if !self.view_dirty && self.view_at.elapsed() < Duration::from_secs(30) {
            return;
        }
        let filter = self.filter();
        self.visible = self
            .entries
            .iter()
            .enumerate()
            .filter(|(_, e)| filter.matches(e))
            .map(|(i, _)| i)
            .rev()
            .collect();
        self.summary = history::summarize(self.visible.iter().map(|&i| &self.entries[i]));
        self.view_dirty = false;
        self.view_at = Instant::now();
    }

    // ----- actions -----

    fn do_allow(&mut self, path: &str) {
        match ops::allow(path) {
            Ok(out) if out.already_allowed => {
                self.set_message(true, format!("Already allowed: {}", out.path))
            }
            Ok(out) => {
                let mut text = format!("Allowed {}.", history::file_name(&out.path));
                match &out.applied {
                    Some(r) if !r.skipped.is_empty() => text.push_str(&format!(
                        " Warning: {} allowlist entr{} could not be applied.",
                        r.skipped.len(),
                        if r.skipped.len() == 1 { "y" } else { "ies" }
                    )),
                    Some(_) => text.push_str(" Restart it if it was already running."),
                    None => text.push_str(" Blocking is off, so this applies once you turn it on."),
                }
                if out.unprotected_location {
                    text.push_str(
                        " Note: it is outside Program Files and Windows, so other programs \
                         may be able to replace it.",
                    );
                }
                self.set_message(true, text);
            }
            Err(e) => self.set_message(false, format!("Could not allow {path}: {e}")),
        }
        self.refresh_allowlist();
        self.refresh_status();
    }

    fn do_remove(&mut self, path: &str) {
        match ops::remove(path) {
            Ok(out) => self.set_message(
                true,
                format!(
                    "Removed {}. It can no longer use the network.",
                    history::file_name(&out.path)
                ),
            ),
            Err(e) => self.set_message(false, format!("Could not remove {path}: {e}")),
        }
        self.refresh_allowlist();
        self.refresh_status();
    }

    /// Switches an allowlist entry on or off. No "are you sure?": switching
    /// off only blocks more, and switching on restores access the user
    /// already approved when they added the program.
    fn do_switch(&mut self, path: &str, enabled: bool) {
        let name = history::file_name(path).to_string();
        match ops::set_enabled(path, enabled) {
            Ok(out) => {
                let mut text = if enabled {
                    format!("{name} is switched on and can use the network.")
                } else {
                    format!("{name} is switched off and blocked. It stays on the list.")
                };
                match &out.applied {
                    Some(r) if !r.skipped.is_empty() => text.push_str(&format!(
                        " Warning: {} allowlist entr{} could not be applied.",
                        r.skipped.len(),
                        if r.skipped.len() == 1 { "y" } else { "ies" }
                    )),
                    Some(_) => text.push_str(" Restart it if it is running."),
                    None => text.push_str(" Blocking is off, so this applies once you turn it on."),
                }
                self.set_message(true, text);
            }
            Err(e) => self.set_message(false, format!("Could not switch {name}: {e}")),
        }
        self.refresh_allowlist();
        self.refresh_status();
    }

    fn do_enable(&mut self) {
        match ops::enable() {
            Ok(r) if r.skipped.is_empty() => self.set_message(
                true,
                format!("Blocking is on. {} program(s) allowed.", r.allowed),
            ),
            Ok(r) => self.set_message(
                false,
                format!(
                    "Blocking is on, but {} allowlist entr{} could not be applied (file missing?).",
                    r.skipped.len(),
                    if r.skipped.len() == 1 { "y" } else { "ies" }
                ),
            ),
            Err(e) => self.set_message(false, format!("Could not turn blocking on: {e}")),
        }
        self.refresh_status();
    }

    fn do_disable(&mut self) {
        match ops::disable() {
            Ok(()) => self.set_message(
                true,
                "Blocking is off. Every program can use the network until you turn it back on.",
            ),
            Err(e) => self.set_message(false, format!("Could not turn blocking off: {e}")),
        }
        self.refresh_status();
    }

    fn browse_and_allow(&mut self) {
        let picked = rfd::FileDialog::new()
            .set_title("Choose a program to allow")
            .add_filter("Programs", &["exe"])
            .pick_file();
        if let Some(path) = picked {
            self.confirm = Some(Confirm::Allow(path.to_string_lossy().into_owned()));
        }
    }

    // ----- drawing -----

    fn header(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.heading("appwall");
            ui.add_space(16.0);
            match &self.status {
                Ok(s) if !s.installed => {
                    ui.label(RichText::new("Not installed").color(AMBER).strong());
                }
                Ok(s) if s.filters > 0 => {
                    ui.label(
                        RichText::new("● Blocking ON")
                            .color(GREEN)
                            .strong()
                            .size(16.0),
                    );
                    ui.weak(format!("({} filters)", s.filters));
                }
                Ok(_) => {
                    ui.label(
                        RichText::new("● Blocking OFF")
                            .color(RED)
                            .strong()
                            .size(16.0),
                    );
                    ui.weak("every program can use the network");
                }
                Err(e) => {
                    ui.label(RichText::new(format!("Status unknown: {e}")).color(AMBER));
                }
            }
            if let Ok(s) = &self.status {
                ui.add_space(12.0);
                let color = if s.logger == "running" { GREEN } else { AMBER };
                ui.label(RichText::new(format!("Logger: {}", s.logger)).color(color));
            }

            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let on = matches!(&self.status, Ok(s) if s.filters > 0);
                if self.installed {
                    if on {
                        if ui.button("Turn blocking off").clicked() {
                            self.confirm = Some(Confirm::Disable);
                        }
                    } else if ui.button("Turn blocking on").clicked() {
                        self.do_enable();
                    }
                }
                if ui.button("Refresh").clicked() {
                    self.refresh_status();
                    self.refresh_allowlist();
                }
            });
        });
        if !self.installed {
            ui.label(
                RichText::new(
                    "appwall is not installed yet, so nothing is being blocked. Open \
                     Terminal (Admin) and run:  appwall install",
                )
                .color(AMBER),
            );
        }
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.selectable_value(&mut self.tab, Tab::Activity, "Blocked activity");
            ui.selectable_value(&mut self.tab, Tab::Summary, "Summary by program");
            let (on, total) = self
                .allowlist
                .as_ref()
                .map(|l| (l.iter().filter(|e| e.enabled).count(), l.len()))
                .unwrap_or((0, 0));
            let label = if on == total {
                format!("Allowed programs ({on})")
            } else {
                format!("Allowed programs ({on} on, {} off)", total - on)
            };
            ui.selectable_value(&mut self.tab, Tab::Allowed, label);
        });
        ui.add_space(4.0);
    }

    fn filters_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            for r in [Range::Day, Range::Week, Range::Month, Range::All] {
                if ui.selectable_value(&mut self.range, r, r.label()).changed() {
                    self.view_dirty = true;
                }
            }
            ui.separator();
            for (d, label) in [
                (Direction::Both, "In and out"),
                (Direction::Out, "Outgoing"),
                (Direction::In, "Incoming"),
            ] {
                if ui.selectable_value(&mut self.direction, d, label).changed() {
                    self.view_dirty = true;
                }
            }
            ui.separator();
            let edit = egui::TextEdit::singleline(&mut self.search)
                .hint_text("Search program or address")
                .desired_width(240.0);
            if ui.add(edit).changed() {
                self.view_dirty = true;
            }
            if !self.search.is_empty() && ui.small_button("✕").clicked() {
                self.search.clear();
                self.view_dirty = true;
            }
        });
        ui.horizontal(|ui| {
            if self.loading {
                ui.spinner();
                ui.weak("Loading history...");
            } else {
                ui.weak(format!(
                    "{} blocked attempt(s) shown, {} in memory. Repeats of the same program and \
                     address within a minute are counted once.",
                    self.visible.len(),
                    self.entries.len()
                ));
            }
            if let Some(e) = &self.feed_error {
                ui.label(RichText::new(e).color(RED));
            }
        });
        ui.add_space(4.0);
    }

    fn activity_tab(&mut self, ui: &mut egui::Ui) {
        self.filters_bar(ui);
        if self.visible.is_empty() && !self.loading {
            ui.add_space(20.0);
            ui.label("Nothing blocked in this period.");
            return;
        }
        let mut allow_clicked: Option<String> = None;
        let allowed = self.allowed_set();
        let rows = self.visible.len();
        TableBuilder::new(ui)
            .id_salt("activity")
            .striped(true)
            .resizable(true)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(150.0))
            .column(Column::exact(44.0))
            .column(Column::exact(56.0))
            .column(Column::initial(430.0).at_least(160.0).clip(true))
            .column(Column::initial(200.0).at_least(120.0).clip(true))
            .column(Column::remainder().at_least(80.0))
            .header(24.0, |mut h| {
                for title in ["Time", "Dir", "Proto", "Program", "Remote address", ""] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows, |mut row| {
                    let e = &self.entries[self.visible[row.index()]];
                    let (filetime, app) = (e.filetime, e.app.clone());
                    let dir = if e.direction == "in" { "in" } else { "out" };
                    let proto = e.protocol.map(logfmt::protocol_name).unwrap_or_default();
                    let remote = logfmt::endpoint(e.remote);
                    let time = local_time_cached(&mut self.time_cache, filetime);
                    row.col(|ui| {
                        ui.label(time);
                    });
                    row.col(|ui| {
                        ui.label(dir);
                    });
                    row.col(|ui| {
                        ui.label(proto);
                    });
                    row.col(|ui| {
                        ui.label(if app.is_empty() {
                            "(unknown program)"
                        } else {
                            &app
                        })
                        .on_hover_text(&app);
                    });
                    row.col(|ui| {
                        ui.label(remote);
                    });
                    row.col(|ui| {
                        allow_button(ui, &app, &allowed, &mut allow_clicked);
                    });
                });
            });
        if let Some(p) = allow_clicked {
            self.confirm = Some(Confirm::Allow(p));
        }
    }

    fn summary_tab(&mut self, ui: &mut egui::Ui) {
        self.filters_bar(ui);
        if self.summary.is_empty() && !self.loading {
            ui.add_space(20.0);
            ui.label("Nothing blocked in this period.");
            return;
        }
        let mut allow_clicked: Option<String> = None;
        let allowed = self.allowed_set();
        let rows = self.summary.len();
        TableBuilder::new(ui)
            .id_salt("summary")
            .striped(true)
            .resizable(true)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(430.0).at_least(160.0).clip(true))
            .column(Column::exact(80.0))
            .column(Column::exact(150.0))
            .column(Column::exact(150.0))
            .column(Column::initial(260.0).at_least(120.0).clip(true))
            .column(Column::remainder().at_least(80.0))
            .header(24.0, |mut h| {
                for title in [
                    "Program",
                    "Blocked",
                    "First seen",
                    "Last seen",
                    "Top destinations",
                    "",
                ] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT, rows, |mut row| {
                    let s = &self.summary[row.index()];
                    let app = s.app.clone();
                    let count = s.count;
                    let (first, last) = (s.first, s.last);
                    let remotes = s
                        .top_remotes
                        .iter()
                        .map(|(ip, n)| format!("{ip} ({n})"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let first = local_time_cached(&mut self.time_cache, first);
                    let last = local_time_cached(&mut self.time_cache, last);
                    row.col(|ui| {
                        ui.label(if app.is_empty() {
                            "(unknown program)"
                        } else {
                            &app
                        })
                        .on_hover_text(&app);
                    });
                    row.col(|ui| {
                        ui.label(count.to_string());
                    });
                    row.col(|ui| {
                        ui.label(first);
                    });
                    row.col(|ui| {
                        ui.label(last);
                    });
                    row.col(|ui| {
                        ui.label(remotes);
                    });
                    row.col(|ui| {
                        allow_button(ui, &app, &allowed, &mut allow_clicked);
                    });
                });
            });
        if let Some(p) = allow_clicked {
            self.confirm = Some(Confirm::Allow(p));
        }
    }

    fn allowed_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            let can_edit = self.installed;
            if ui
                .add_enabled(can_edit, egui::Button::new("➕ Add program…"))
                .on_hover_text("Choose a program (.exe) that may use the network")
                .clicked()
            {
                self.browse_and_allow();
            }
            ui.weak(
                "Only the programs switched on here can send or receive network traffic. \
                 Everything else is blocked. Untick a program to block it without \
                 removing it.",
            );
        });
        ui.add_space(6.0);
        let list = match &self.allowlist {
            Ok(l) => l.clone(),
            Err(e) => {
                ui.label(RichText::new(format!("Could not read the allowlist: {e}")).color(RED));
                return;
            }
        };
        if list.is_empty() {
            ui.label("No programs are allowed: everything is blocked.");
            return;
        }
        let mut remove_clicked: Option<String> = None;
        let mut switch_clicked: Option<(String, bool)> = None;
        let roots = self.protected_roots.clone();
        TableBuilder::new(ui)
            .id_salt("allowed")
            .striped(true)
            .resizable(true)
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::exact(50.0))
            .column(Column::initial(600.0).at_least(200.0).clip(true))
            .column(Column::initial(300.0).at_least(120.0).clip(true))
            .column(Column::remainder().at_least(80.0))
            .header(24.0, |mut h| {
                for title in ["On", "Program", "Notes", ""] {
                    h.col(|ui| {
                        ui.strong(title);
                    });
                }
            })
            .body(|body| {
                body.rows(ROW_HEIGHT + 4.0, list.len(), |mut row| {
                    let entry = &list[row.index()];
                    let path = &entry.path;
                    row.col(|ui| {
                        let mut on = entry.enabled;
                        let hover = if on {
                            "Allowed. Untick to block it but keep it on the list."
                        } else {
                            "Switched off: blocked. Tick to allow it again."
                        };
                        if ui.checkbox(&mut on, "").on_hover_text(hover).changed() {
                            switch_clicked = Some((path.clone(), on));
                        }
                    });
                    row.col(|ui| {
                        if entry.enabled {
                            ui.label(path).on_hover_text(path);
                        } else {
                            ui.label(RichText::new(path).weak().strikethrough())
                                .on_hover_text(path);
                        }
                    });
                    row.col(|ui| {
                        if !entry.enabled {
                            ui.label(RichText::new("Switched off: blocked").color(AMBER));
                        } else if !Path::new(path).is_file() {
                            ui.label(RichText::new("File not found").color(RED));
                        } else if !allowlist::is_in_protected_folder(path, &roots) {
                            ui.label(RichText::new("Outside Program Files / Windows").color(AMBER))
                                .on_hover_text(
                                    "Programs running without admin rights may be able to \
                                     replace this file and inherit its network access.",
                                );
                        } else if is_core_windows(path) {
                            ui.weak("Core Windows networking (DNS, DHCP, updates)");
                        }
                    });
                    row.col(|ui| {
                        if ui.button("Remove").clicked() {
                            remove_clicked = Some(path.clone());
                        }
                    });
                });
            });
        if let Some(p) = remove_clicked {
            self.confirm = Some(Confirm::Remove(p));
        }
        if let Some((p, on)) = switch_clicked {
            self.do_switch(&p, on);
        }
    }

    fn allowed_set(&self) -> Vec<String> {
        self.allowlist
            .as_ref()
            .map(|l| {
                l.iter()
                    .filter(|e| e.enabled)
                    .map(|e| allowlist::fold(&e.path))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn confirm_window(&mut self, ctx: &egui::Context) {
        let Some(confirm) = &self.confirm else {
            return;
        };
        let (title, body, button, danger) = match confirm {
            Confirm::Allow(p) => (
                "Allow this program?",
                format!(
                    "{p}\n\nIt will be able to send and receive network traffic, in both \
                     directions, to any address."
                ),
                "Allow",
                false,
            ),
            Confirm::Remove(p) => (
                "Remove this program?",
                format!("{p}\n\nIt will be blocked from the network."),
                "Remove",
                false,
            ),
            Confirm::Disable => (
                "Turn blocking off?",
                "Every program on this PC will be able to use the network until you turn \
                 blocking back on. Your allowlist is kept."
                    .to_string(),
                "Turn blocking off",
                true,
            ),
        };
        let mut decision: Option<bool> = None;
        egui::Window::new(title)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.set_max_width(520.0);
                ui.label(body);
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    let text = if danger {
                        RichText::new(button).color(RED)
                    } else {
                        RichText::new(button)
                    };
                    if ui.button(text).clicked() {
                        decision = Some(true);
                    }
                    if ui.button("Cancel").clicked() {
                        decision = Some(false);
                    }
                });
            });
        match decision {
            Some(true) => match self.confirm.take() {
                Some(Confirm::Allow(p)) => self.do_allow(&p),
                Some(Confirm::Remove(p)) => self.do_remove(&p),
                Some(Confirm::Disable) => self.do_disable(),
                None => {}
            },
            Some(false) => self.confirm = None,
            None => {}
        }
    }

    fn message_bar(&mut self, ui: &mut egui::Ui) {
        let mut clear = false;
        ui.horizontal(|ui| match &self.message {
            Some((ok, text)) => {
                let color = if *ok { GREEN } else { RED };
                ui.label(RichText::new(text).color(color));
                if ui.small_button("✕").clicked() {
                    clear = true;
                }
            }
            None => {
                ui.weak(format!(
                    "Logs: {}   (kept for {} months)",
                    sys::logs_dir()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default(),
                    history::KEEP_MONTHS
                ));
            }
        });
        if clear {
            self.message = None;
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_feed();
        if self.status_at.elapsed() > STATUS_REFRESH {
            self.refresh_status();
        }
        self.rebuild_view();
        // Keep the window up to date even when nothing is happening.
        ui.ctx().request_repaint_after(TAIL_INTERVAL);

        egui::Panel::top("header").show(ui, |ui| self.header(ui));
        egui::Panel::bottom("messages").show(ui, |ui| {
            ui.add_space(2.0);
            self.message_bar(ui);
            ui.add_space(2.0);
        });
        egui::CentralPanel::default().show(ui, |ui| match self.tab {
            Tab::Activity => self.activity_tab(ui),
            Tab::Summary => self.summary_tab(ui),
            Tab::Allowed => self.allowed_tab(ui),
        });
        let ctx = ui.ctx().clone();
        self.confirm_window(&ctx);
    }
}

fn local_time_cached(cache: &mut HashMap<u64, String>, filetime: u64) -> String {
    if cache.len() > 50_000 {
        cache.clear();
    }
    cache
        .entry(filetime)
        .or_insert_with(|| sys::local_time_string(filetime))
        .clone()
}

fn allow_button(ui: &mut egui::Ui, app: &str, allowed: &[String], clicked: &mut Option<String>) {
    if app.is_empty() || app.to_lowercase().starts_with("\\device\\") || !app.contains('\\') {
        // Kernel traffic ("System") or a path without a drive letter can't
        // be allowed by file.
        return;
    }
    if allowed.contains(&allowlist::fold(app)) {
        ui.weak("allowed now");
    } else if ui.small_button("Allow").clicked() {
        *clicked = Some(app.to_string());
    }
}

fn is_core_windows(path: &str) -> bool {
    allowlist::fold(history::file_name(path)) == "svchost.exe"
}

/// Reads all log files, then keeps watching them for new entries.
fn start_feed(ctx: egui::Context) -> Receiver<Feed> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let mut offsets: HashMap<PathBuf, u64> = HashMap::new();
        let mut first = true;
        loop {
            let files = match ops::log_files() {
                Ok(f) => f,
                Err(e) => {
                    let _ = tx.send(Feed::Error(e));
                    return;
                }
            };
            for path in files {
                let offset = offsets.get(&path).copied().unwrap_or(0);
                match history::read_appended(&path, offset) {
                    Ok((entries, next)) => {
                        offsets.insert(path, next);
                        if !entries.is_empty() && tx.send(Feed::Entries(entries)).is_err() {
                            return; // window closed
                        }
                    }
                    // Deleted by retention, or not readable right now.
                    Err(_) => {
                        offsets.remove(&path);
                    }
                }
            }
            if first {
                first = false;
                if tx.send(Feed::InitialLoadDone).is_err() {
                    return;
                }
            }
            ctx.request_repaint();
            std::thread::sleep(TAIL_INTERVAL);
        }
    });
    rx
}
