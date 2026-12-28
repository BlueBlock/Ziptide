//! Application state machine, keyboard controller, and background worker dispatch.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::engine::{PolicyStatusReport, ZiptideEngine, DEFAULT_PREVIEW_MAX_BYTES};
use crate::model::{
    archive_stem, diff_archives, parent_dir, plan_smart_extract_dir, ArchiveModel, BrowserRow,
    DiffEntry, DiffKind,
};
use crate::preview::{PreviewDocument, PreviewMode};

/// Which primary screen is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScreenMode {
    LocalPicker,
    ArchiveBrowser,
    DiffView,
}

/// Which pane currently has keyboard focus in ArchiveBrowser mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FocusPane {
    List,
    Preview,
}

/// Status toast severity for the bottom status bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    Info,
    Ok,
    Warn,
    Error,
}

/// Modal or overlay drawer currently displayed on top of the main view.
#[derive(Debug, Clone)]
pub enum ActiveOverlay {
    None,
    Help,
    PolicyDrawer,
    SecurityDrawer { scroll: usize },
    ChecksumDrawer { target: String, rows: Vec<(String, String)>, loading: bool },
    PasswordPrompt { input: String, target_archive: PathBuf },
    ExtractModal(ExtractModalState),
    CreateModal(CreateModalState),
}

#[derive(Debug, Clone)]
pub struct ExtractModalState {
    pub dest_dir: String,
    pub smart_extract: bool,
    pub selected_only: bool,
    pub password: String,
    pub focused_field: usize, // 0=dest_dir, 1=smart, 2=scope, 3=password
}

#[derive(Debug, Clone)]
pub struct CreateModalState {
    pub source_path: String,
    pub output_path: String,
    pub format_index: usize,
    pub level: u8,
    pub password: String,
    pub encrypt_headers: bool,
    pub focused_field: usize, // 0=source, 1=output, 2=format, 3=level, 4=password, 5=mhe
}

pub const CREATE_FORMATS: &[(&str, &str)] = &[
    ("7z", "7z"),
    ("zip", "zip"),
    ("tar", "tar"),
    ("zstd", "zst"),
    ("xz", "xz"),
    ("gzip", "gz"),
    ("brotli", "br"),
];

/// Local directory entry displayed in `ScreenMode::LocalPicker`.
#[derive(Debug, Clone)]
pub struct LocalItem {
    pub name: String,
    pub path: PathBuf,
    pub is_dir: bool,
    pub is_parent: bool,
    pub is_archive: bool,
    pub size: u64,
}

/// Result messages delivered from background worker threads.
pub enum WorkerMsg {
    ArchiveLoaded {
        archive: PathBuf,
        password: Option<String>,
        result: Result<ArchiveModel, String>,
    },
    PreviewLoaded {
        entry_path: String,
        result: Result<PreviewDocument, String>,
    },
    OperationFinished {
        ok_prefix: String,
        result: Result<String, String>,
        refresh_local: bool,
    },
    HashesComputed {
        target: String,
        rows: Vec<(String, String)>,
    },
    PolicyLoaded(PolicyStatusReport),
}

pub struct App {
    pub engine: ZiptideEngine,
    pub screen: ScreenMode,
    pub focus: FocusPane,
    pub should_quit: bool,

    // Local picker state
    pub local_dir: PathBuf,
    pub local_items: Vec<LocalItem>,
    pub local_cursor: usize,

    // Archive browser state
    pub archive: Option<ArchiveModel>,
    pub archive_password: Option<String>,
    pub current_dir: String,
    pub rows: Vec<BrowserRow>,
    pub cursor: usize,
    pub selected_paths: BTreeSet<String>,
    pub filter_active: bool,
    pub filter_query: String,
    pub opened_from_picker: bool,

    // Preview state
    pub preview_mode: PreviewMode,
    pub preview_doc: Option<PreviewDocument>,
    pub preview_error: Option<String>,
    pub preview_loading_path: Option<String>,
    pub preview_scroll: usize,

    // Diff view state
    pub diff_left_name: String,
    pub diff_right_name: String,
    pub diff_entries: Vec<DiffEntry>,
    pub diff_hide_unchanged: bool,
    pub diff_cursor: usize,

    // Policy & overlays
    pub policy: Option<PolicyStatusReport>,
    pub overlay: ActiveOverlay,
    pub status_text: String,
    pub status_kind: StatusKind,
    pub busy_label: Option<String>,
    pub spinner_tick: usize,

    tx: Sender<WorkerMsg>,
    rx: Receiver<WorkerMsg>,
}

impl App {
    pub fn new(engine: ZiptideEngine) -> Self {
        let (tx, rx) = mpsc::channel();
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let mut app = Self {
            engine,
            screen: ScreenMode::LocalPicker,
            focus: FocusPane::List,
            should_quit: false,
            local_dir: cwd,
            local_items: Vec::new(),
            local_cursor: 0,
            archive: None,
            archive_password: None,
            current_dir: String::new(),
            rows: Vec::new(),
            cursor: 0,
            selected_paths: BTreeSet::new(),
            filter_active: false,
            filter_query: String::new(),
            opened_from_picker: false,
            preview_mode: PreviewMode::Auto,
            preview_doc: None,
            preview_error: None,
            preview_loading_path: None,
            preview_scroll: 0,
            diff_left_name: String::new(),
            diff_right_name: String::new(),
            diff_entries: Vec::new(),
            diff_hide_unchanged: false,
            diff_cursor: 0,
            policy: None,
            overlay: ActiveOverlay::None,
            status_text: "Ready — press ? for keybindings, p for policy status".to_string(),
            status_kind: StatusKind::Info,
            busy_label: None,
            spinner_tick: 0,
            tx,
            rx,
        };
        app.reload_local_dir();
        app.spawn_policy_probe();
        app
    }

    pub fn open_initial_path(&mut self, path: &Path) {
        if path.is_dir() {
            self.local_dir = path.to_path_buf();
            self.screen = ScreenMode::LocalPicker;
            self.reload_local_dir();
        } else {
            self.opened_from_picker = false;
            self.spawn_open_archive(path.to_path_buf(), None);
        }
    }

    pub fn open_diff(&mut self, left: &Path, right: &Path) -> Result<(), String> {
        let m1 = self.engine.list_archive(left, None)?;
        let m2 = self.engine.list_archive(right, None)?;
        self.diff_left_name = left
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("old")
            .to_string();
        self.diff_right_name = right
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("new")
            .to_string();
        self.diff_entries = diff_archives(&m1, &m2);
        self.diff_cursor = 0;
        self.screen = ScreenMode::DiffView;
        self.set_status(
            format!(
                "Diff loaded: {} entries compared (press f to toggle unchanged)",
                self.diff_entries.len()
            ),
            StatusKind::Ok,
        );
        Ok(())
    }

    pub fn set_status(&mut self, msg: impl Into<String>, kind: StatusKind) {
        self.status_text = msg.into();
        self.status_kind = kind;
    }

    pub fn tick(&mut self) {
        self.spinner_tick = self.spinner_tick.wrapping_add(1);
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                WorkerMsg::PolicyLoaded(report) => {
                    self.policy = Some(report);
                }
                WorkerMsg::ArchiveLoaded {
                    archive,
                    password,
                    result,
                } => {
                    self.busy_label = None;
                    match result {
                        Ok(model) => {
                            let file_count = model.total_file_count();
                            let risks = model.security.critical_count + model.security.warn_count;
                            self.archive = Some(model);
                            self.archive_password = password;
                            self.current_dir.clear();
                            self.selected_paths.clear();
                            self.filter_query.clear();
                            self.filter_active = false;
                            self.preview_doc = None;
                            self.preview_error = None;
                            self.preview_scroll = 0;
                            self.screen = ScreenMode::ArchiveBrowser;
                            self.focus = FocusPane::List;
                            self.refresh_archive_rows();
                            if risks > 0 {
                                self.set_status(
                                    format!(
                                        "Loaded {} ({file_count} files) — {risks} security finding(s); press S to inspect",
                                        archive.display()
                                    ),
                                    StatusKind::Warn,
                                );
                            } else {
                                self.set_status(
                                    format!("Loaded {} ({file_count} files, 0 security risks)", archive.display()),
                                    StatusKind::Ok,
                                );
                            }
                            self.trigger_auto_preview();
                        }
                        Err(err) => {
                            let lower = err.to_ascii_lowercase();
                            if lower.contains("wrong password") || lower.contains("encrypted") {
                                self.overlay = ActiveOverlay::PasswordPrompt {
                                    input: String::new(),
                                    target_archive: archive,
                                };
                                self.set_status("Archive requires a password", StatusKind::Warn);
                            } else {
                                self.set_status(err, StatusKind::Error);
                            }
                        }
                    }
                }
                WorkerMsg::PreviewLoaded { entry_path, result } => {
                    if self.preview_loading_path.as_deref() == Some(entry_path.as_str()) {
                        self.preview_loading_path = None;
                    }
                    match result {
                        Ok(doc) => {
                            self.preview_doc = Some(doc);
                            self.preview_error = None;
                            self.preview_scroll = 0;
                        }
                        Err(e) => {
                            self.preview_doc = None;
                            self.preview_error = Some(e);
                        }
                    }
                }
                WorkerMsg::OperationFinished {
                    ok_prefix,
                    result,
                    refresh_local,
                } => {
                    self.busy_label = None;
                    match result {
                        Ok(msg) => {
                            self.set_status(format!("{ok_prefix}: {msg}"), StatusKind::Ok);
                            if refresh_local && self.screen == ScreenMode::LocalPicker {
                                self.reload_local_dir();
                            }
                        }
                        Err(err) => self.set_status(err, StatusKind::Error),
                    }
                }
                WorkerMsg::HashesComputed { target, rows } => {
                    self.busy_label = None;
                    self.overlay = ActiveOverlay::ChecksumDrawer {
                        target,
                        rows,
                        loading: false,
                    };
                    self.set_status("Checksums computed", StatusKind::Ok);
                }
            }
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.should_quit = true;
            return;
        }

        // Handle active overlays/modals first
        match &self.overlay {
            ActiveOverlay::None => {}
            ActiveOverlay::Help | ActiveOverlay::PolicyDrawer => {
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('?') | KeyCode::Char('p') | KeyCode::Enter => {
                        self.overlay = ActiveOverlay::None;
                    }
                    _ => {}
                }
                return;
            }
            ActiveOverlay::ChecksumDrawer { .. } => {
                if matches!(key.code, KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('c') | KeyCode::Enter) {
                    self.overlay = ActiveOverlay::None;
                }
                return;
            }
            ActiveOverlay::SecurityDrawer { scroll } => {
                let mut s = *scroll;
                match key.code {
                    KeyCode::Esc | KeyCode::Char('q') | KeyCode::Char('S') => {
                        self.overlay = ActiveOverlay::None;
                    }
                    KeyCode::Char('j') | KeyCode::Down => {
                        s = s.saturating_add(1);
                        self.overlay = ActiveOverlay::SecurityDrawer { scroll: s };
                    }
                    KeyCode::Char('k') | KeyCode::Up => {
                        s = s.saturating_sub(1);
                        self.overlay = ActiveOverlay::SecurityDrawer { scroll: s };
                    }
                    _ => {}
                }
                return;
            }
            ActiveOverlay::PasswordPrompt { .. } => {
                self.handle_password_modal_key(key);
                return;
            }
            ActiveOverlay::ExtractModal(_) => {
                self.handle_extract_modal_key(key);
                return;
            }
            ActiveOverlay::CreateModal(_) => {
                self.handle_create_modal_key(key);
                return;
            }
        }

        // Live fuzzy filter bar input mode
        if self.filter_active {
            match key.code {
                KeyCode::Esc => {
                    self.filter_active = false;
                    self.filter_query.clear();
                    self.refresh_archive_rows();
                    self.trigger_auto_preview();
                }
                KeyCode::Enter => {
                    self.filter_active = false;
                }
                KeyCode::Backspace => {
                    self.filter_query.pop();
                    self.refresh_archive_rows();
                    self.trigger_auto_preview();
                }
                KeyCode::Char(c) => {
                    self.filter_query.push(c);
                    self.refresh_archive_rows();
                    self.trigger_auto_preview();
                }
                _ => {}
            }
            return;
        }

        // Global shortcuts across screens
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('?') => {
                self.overlay = ActiveOverlay::Help;
                return;
            }
            KeyCode::Char('p') => {
                self.overlay = ActiveOverlay::PolicyDrawer;
                return;
            }
            _ => {}
        }

        match self.screen {
            ScreenMode::LocalPicker => self.handle_local_picker_key(key),
            ScreenMode::ArchiveBrowser => self.handle_archive_browser_key(key),
            ScreenMode::DiffView => self.handle_diff_view_key(key),
        }
    }

    fn handle_local_picker_key(&mut self, key: KeyEvent) {
        let len = self.local_items.len();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if len > 0 && self.local_cursor + 1 < len {
                    self.local_cursor += 1;
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.local_cursor = self.local_cursor.saturating_sub(1);
            }
            KeyCode::Char('g') | KeyCode::Home => self.local_cursor = 0,
            KeyCode::Char('G') | KeyCode::End => {
                if len > 0 {
                    self.local_cursor = len - 1;
                }
            }
            KeyCode::Char('h') | KeyCode::Backspace | KeyCode::Left => {
                if let Some(parent) = self.local_dir.parent().map(Path::to_path_buf) {
                    self.local_dir = parent;
                    self.reload_local_dir();
                }
            }
            KeyCode::Char('l') | KeyCode::Enter | KeyCode::Right => {
                if let Some(item) = self.local_items.get(self.local_cursor).cloned() {
                    if item.is_dir {
                        self.local_dir = item.path;
                        self.reload_local_dir();
                    } else {
                        self.opened_from_picker = true;
                        self.spawn_open_archive(item.path, None);
                    }
                }
            }
            KeyCode::Char('a') => {
                if let Some(item) = self.local_items.get(self.local_cursor).cloned() {
                    if !item.is_parent {
                        self.open_create_modal(&item.path);
                    }
                }
            }
            KeyCode::Char('c') => {
                if let Some(item) = self.local_items.get(self.local_cursor).cloned() {
                    if !item.is_dir {
                        self.spawn_compute_hashes(item.path);
                    }
                }
            }
            _ => {}
        }
    }

    fn handle_archive_browser_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Tab {
            self.focus = match self.focus {
                FocusPane::List => FocusPane::Preview,
                FocusPane::Preview => FocusPane::List,
            };
            return;
        }

        if self.focus == FocusPane::Preview {
            match key.code {
                KeyCode::Char('j') | KeyCode::Down => {
                    self.preview_scroll = self.preview_scroll.saturating_add(1);
                    return;
                }
                KeyCode::Char('k') | KeyCode::Up => {
                    self.preview_scroll = self.preview_scroll.saturating_sub(1);
                    return;
                }
                KeyCode::PageDown => {
                    self.preview_scroll = self.preview_scroll.saturating_add(20);
                    return;
                }
                KeyCode::PageUp => {
                    self.preview_scroll = self.preview_scroll.saturating_sub(20);
                    return;
                }
                KeyCode::Char('g') | KeyCode::Home => {
                    self.preview_scroll = 0;
                    return;
                }
                KeyCode::Char('h') | KeyCode::Esc | KeyCode::Left => {
                    self.focus = FocusPane::List;
                    return;
                }
                _ => {}
            }
        }

        let len = self.rows.len();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if len > 0 && self.cursor + 1 < len {
                    self.cursor += 1;
                    self.trigger_auto_preview();
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.trigger_auto_preview();
                }
            }
            KeyCode::Char('g') | KeyCode::Home => {
                self.cursor = 0;
                self.trigger_auto_preview();
            }
            KeyCode::Char('G') | KeyCode::End => {
                if len > 0 {
                    self.cursor = len - 1;
                    self.trigger_auto_preview();
                }
            }
            KeyCode::PageDown => {
                if len > 0 {
                    self.cursor = (self.cursor + 20).min(len - 1);
                    self.trigger_auto_preview();
                }
            }
            KeyCode::PageUp => {
                self.cursor = self.cursor.saturating_sub(20);
                self.trigger_auto_preview();
            }
            KeyCode::Char('d') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                if len > 0 {
                    self.cursor = (self.cursor + 15).min(len - 1);
                    self.trigger_auto_preview();
                }
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.cursor = self.cursor.saturating_sub(15);
                self.trigger_auto_preview();
            }
            KeyCode::Char('l') | KeyCode::Enter | KeyCode::Right => {
                if let Some(row) = self.rows.get(self.cursor).cloned() {
                    if row.is_dir {
                        self.current_dir = row.full_path;
                        self.filter_query.clear();
                        self.refresh_archive_rows();
                        self.trigger_auto_preview();
                    } else {
                        self.trigger_auto_preview();
                        self.focus = FocusPane::Preview;
                    }
                }
            }
            KeyCode::Char('h') | KeyCode::Backspace | KeyCode::Left => {
                if !self.filter_query.is_empty() {
                    self.filter_query.clear();
                    self.refresh_archive_rows();
                    self.trigger_auto_preview();
                } else if !self.current_dir.is_empty() {
                    self.current_dir = parent_dir(&self.current_dir);
                    self.refresh_archive_rows();
                    self.trigger_auto_preview();
                } else if self.opened_from_picker {
                    self.screen = ScreenMode::LocalPicker;
                    self.set_status("Returned to local file picker", StatusKind::Info);
                }
            }
            KeyCode::Char(' ') => {
                if let Some(row) = self.rows.get(self.cursor).cloned() {
                    if !row.is_parent_link {
                        if self.selected_paths.contains(&row.raw_path) {
                            self.selected_paths.remove(&row.raw_path);
                        } else {
                            self.selected_paths.insert(row.raw_path);
                        }
                        if self.cursor + 1 < len {
                            self.cursor += 1;
                            self.trigger_auto_preview();
                        }
                    }
                }
            }
            KeyCode::Char('v') => {
                for row in &self.rows {
                    if !row.is_parent_link && !row.raw_path.is_empty() {
                        self.selected_paths.insert(row.raw_path.clone());
                    }
                }
                self.set_status(
                    format!("Selected {} item(s)", self.selected_paths.len()),
                    StatusKind::Info,
                );
            }
            KeyCode::Char('V') => {
                self.selected_paths.clear();
                self.set_status("Cleared selection", StatusKind::Info);
            }
            KeyCode::Char('/') => {
                self.filter_active = true;
            }
            KeyCode::Char('H') => {
                self.preview_mode = match self.preview_mode {
                    PreviewMode::Auto => PreviewMode::Hex,
                    PreviewMode::Hex => PreviewMode::Metadata,
                    PreviewMode::Metadata => PreviewMode::Auto,
                };
                self.preview_scroll = 0;
                self.set_status(
                    format!("Preview mode: {:?}", self.preview_mode),
                    StatusKind::Info,
                );
            }
            KeyCode::Char('S') => {
                self.overlay = ActiveOverlay::SecurityDrawer { scroll: 0 };
            }
            KeyCode::Char('x') => {
                self.open_extract_modal();
            }
            KeyCode::Char('a') => {
                let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
                self.open_create_modal(&cwd);
            }
            KeyCode::Char('t') => {
                self.spawn_test_archive();
            }
            KeyCode::Char('c') => {
                if let Some(arc) = &self.archive {
                    self.spawn_compute_hashes(arc.header.path.clone());
                }
            }
            KeyCode::Char('P') => {
                if let Some(arc) = &self.archive {
                    self.overlay = ActiveOverlay::PasswordPrompt {
                        input: self.archive_password.clone().unwrap_or_default(),
                        target_archive: arc.header.path.clone(),
                    };
                }
            }
            _ => {}
        }
    }

    fn handle_diff_view_key(&mut self, key: KeyEvent) {
        let count = self.visible_diff_entries().len();
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => {
                if count > 0 && self.diff_cursor + 1 < count {
                    self.diff_cursor += 1;
                }
            }
            KeyCode::Char('k') | KeyCode::Up => {
                self.diff_cursor = self.diff_cursor.saturating_sub(1);
            }
            KeyCode::Char('g') | KeyCode::Home => self.diff_cursor = 0,
            KeyCode::Char('G') | KeyCode::End => {
                if count > 0 {
                    self.diff_cursor = count - 1;
                }
            }
            KeyCode::Char('f') => {
                self.diff_hide_unchanged = !self.diff_hide_unchanged;
                self.diff_cursor = 0;
            }
            _ => {}
        }
    }

    fn handle_password_modal_key(&mut self, key: KeyEvent) {
        let mut next_open: Option<(PathBuf, String)> = None;
        let mut close = false;
        if let ActiveOverlay::PasswordPrompt {
            input,
            target_archive,
        } = &mut self.overlay
        {
            match key.code {
                KeyCode::Esc => close = true,
                KeyCode::Enter => {
                    next_open = Some((target_archive.clone(), input.clone()));
                    close = true;
                }
                KeyCode::Backspace => {
                    input.pop();
                }
                KeyCode::Char(c) => {
                    input.push(c);
                }
                _ => {}
            }
        }
        if close {
            self.overlay = ActiveOverlay::None;
        }
        if let Some((path, pw)) = next_open {
            self.spawn_open_archive(path, if pw.is_empty() { None } else { Some(pw) });
        }
    }

    fn handle_extract_modal_key(&mut self, key: KeyEvent) {
        let mut run_state: Option<ExtractModalState> = None;
        let mut close = false;
        if let ActiveOverlay::ExtractModal(st) = &mut self.overlay {
            match key.code {
                KeyCode::Esc => close = true,
                KeyCode::Tab | KeyCode::Down => st.focused_field = (st.focused_field + 1) % 4,
                KeyCode::BackTab | KeyCode::Up => st.focused_field = (st.focused_field + 3) % 4,
                KeyCode::Enter => {
                    run_state = Some(st.clone());
                    close = true;
                }
                KeyCode::Char(' ') if st.focused_field == 1 => {
                    st.smart_extract = !st.smart_extract;
                }
                KeyCode::Char(' ') if st.focused_field == 2 => {
                    st.selected_only = !st.selected_only;
                }
                KeyCode::Backspace => {
                    if st.focused_field == 0 {
                        st.dest_dir.pop();
                    } else if st.focused_field == 3 {
                        st.password.pop();
                    }
                }
                KeyCode::Char(c) => {
                    if st.focused_field == 0 {
                        st.dest_dir.push(c);
                    } else if st.focused_field == 3 {
                        st.password.push(c);
                    }
                }
                _ => {}
            }
        }
        if close {
            self.overlay = ActiveOverlay::None;
        }
        if let Some(st) = run_state {
            self.spawn_extract(st);
        }
    }

    fn handle_create_modal_key(&mut self, key: KeyEvent) {
        let mut run_state: Option<CreateModalState> = None;
        let mut close = false;
        if let ActiveOverlay::CreateModal(st) = &mut self.overlay {
            match key.code {
                KeyCode::Esc => close = true,
                KeyCode::Tab | KeyCode::Down => st.focused_field = (st.focused_field + 1) % 6,
                KeyCode::BackTab | KeyCode::Up => st.focused_field = (st.focused_field + 5) % 6,
                KeyCode::Enter => {
                    run_state = Some(st.clone());
                    close = true;
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if st.focused_field == 2 => {
                    if key.code == KeyCode::Left {
                        st.format_index = (st.format_index + CREATE_FORMATS.len() - 1) % CREATE_FORMATS.len();
                    } else {
                        st.format_index = (st.format_index + 1) % CREATE_FORMATS.len();
                    }
                    let ext = CREATE_FORMATS[st.format_index].1;
                    let src = PathBuf::from(&st.source_path);
                    let stem = archive_stem(&src);
                    let parent = src.parent().unwrap_or_else(|| Path::new("."));
                    st.output_path = parent.join(format!("{stem}.{ext}")).display().to_string();
                }
                KeyCode::Left | KeyCode::Right | KeyCode::Char(' ') if st.focused_field == 3 => {
                    st.level = if key.code == KeyCode::Left {
                        st.level.saturating_sub(1).max(1)
                    } else {
                        (st.level + 1).min(9)
                    };
                }
                KeyCode::Char(' ') if st.focused_field == 5 => {
                    st.encrypt_headers = !st.encrypt_headers;
                }
                KeyCode::Backspace => match st.focused_field {
                    0 => {
                        st.source_path.pop();
                    }
                    1 => {
                        st.output_path.pop();
                    }
                    4 => {
                        st.password.pop();
                    }
                    _ => {}
                },
                KeyCode::Char(c) => match st.focused_field {
                    0 => st.source_path.push(c),
                    1 => st.output_path.push(c),
                    4 => st.password.push(c),
                    _ => {}
                },
                _ => {}
            }
        }
        if close {
            self.overlay = ActiveOverlay::None;
        }
        if let Some(st) = run_state {
            self.spawn_create_archive(st);
        }
    }

    pub fn visible_diff_entries(&self) -> Vec<&DiffEntry> {
        self.diff_entries
            .iter()
            .filter(|e| !self.diff_hide_unchanged || e.kind != DiffKind::Unchanged)
            .collect()
    }

    pub fn reload_local_dir(&mut self) {
        let mut items = Vec::new();
        if let Some(parent) = self.local_dir.parent() {
            items.push(LocalItem {
                name: "..".to_string(),
                path: parent.to_path_buf(),
                is_dir: true,
                is_parent: true,
                is_archive: false,
                size: 0,
            });
        }

        let mut dirs = Vec::new();
        let mut archives = Vec::new();
        let mut others = Vec::new();

        if let Ok(rd) = std::fs::read_dir(&self.local_dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let meta = entry.metadata().ok();
                let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
                let is_archive = !is_dir && looks_like_archive(&name);
                let item = LocalItem {
                    name,
                    path,
                    is_dir,
                    is_parent: false,
                    is_archive,
                    size,
                };
                if is_dir {
                    dirs.push(item);
                } else if is_archive {
                    archives.push(item);
                } else {
                    others.push(item);
                }
            }
        }

        dirs.sort_by_key(|a| a.name.to_lowercase());
        archives.sort_by_key(|a| a.name.to_lowercase());
        others.sort_by_key(|a| a.name.to_lowercase());

        items.extend(dirs);
        items.extend(archives);
        items.extend(others);

        self.local_items = items;
        self.local_cursor = self.local_cursor.min(self.local_items.len().saturating_sub(1));
    }

    pub fn refresh_archive_rows(&mut self) {
        if let Some(arc) = &self.archive {
            self.rows = if !self.filter_query.is_empty() {
                arc.fuzzy_search(&self.filter_query)
            } else {
                arc.list_dir(&self.current_dir)
            };
            self.cursor = self.cursor.min(self.rows.len().saturating_sub(1));
        } else {
            self.rows.clear();
            self.cursor = 0;
        }
    }

    pub fn current_entry(&self) -> Option<&crate::model::ArchiveEntry> {
        let row = self.rows.get(self.cursor)?;
        let idx = row.entry_index?;
        self.archive.as_ref()?.entries.get(idx)
    }

    fn trigger_auto_preview(&mut self) {
        let Some(arc) = &self.archive else {
            return;
        };
        let Some(row) = self.rows.get(self.cursor) else {
            self.preview_doc = None;
            self.preview_error = None;
            return;
        };
        if row.is_dir || row.is_parent_link {
            self.preview_doc = None;
            self.preview_error = None;
            self.preview_loading_path = None;
            return;
        }
        let Some(idx) = row.entry_index else {
            return;
        };
        let Some(entry) = arc.entries.get(idx).cloned() else {
            return;
        };

        if self.preview_doc.as_ref().map(|d| d.entry_path.as_str())
            == Some(entry.normalized_path.as_str())
        {
            return;
        }

        let engine = self.engine.clone();
        let archive_path = arc.header.path.clone();
        let password = self.archive_password.clone();
        let entry_path = entry.normalized_path.clone();
        self.preview_loading_path = Some(entry_path.clone());
        self.preview_error = None;
        let tx = self.tx.clone();

        thread::spawn(move || {
            let result = engine.preview_entry(
                &archive_path,
                &entry,
                password.as_deref(),
                DEFAULT_PREVIEW_MAX_BYTES,
            );
            let _ = tx.send(WorkerMsg::PreviewLoaded { entry_path, result });
        });
    }

    fn open_extract_modal(&mut self) {
        let default_dest = self
            .archive
            .as_ref()
            .and_then(|a| a.header.path.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
        let has_selection = !self.selected_paths.is_empty();
        self.overlay = ActiveOverlay::ExtractModal(ExtractModalState {
            dest_dir: default_dest.display().to_string(),
            smart_extract: true,
            selected_only: has_selection,
            password: self.archive_password.clone().unwrap_or_default(),
            focused_field: 0,
        });
    }

    fn open_create_modal(&mut self, source: &Path) {
        let ext = CREATE_FORMATS[0].1;
        let stem = archive_stem(source);
        let parent = source.parent().unwrap_or_else(|| Path::new("."));
        let output = parent.join(format!("{stem}.{ext}"));
        self.overlay = ActiveOverlay::CreateModal(CreateModalState {
            source_path: source.display().to_string(),
            output_path: output.display().to_string(),
            format_index: 0,
            level: 5,
            password: String::new(),
            encrypt_headers: true,
            focused_field: 1,
        });
    }

    fn spawn_policy_probe(&self) {
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let report = engine.query_policy_status();
            let _ = tx.send(WorkerMsg::PolicyLoaded(report));
        });
    }

    fn spawn_open_archive(&mut self, path: PathBuf, password: Option<String>) {
        self.busy_label = Some(format!("Opening {}...", path.display()));
        self.set_status(format!("Loading {}...", path.display()), StatusKind::Info);
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let result = engine.list_archive(&path, password.as_deref());
            let _ = tx.send(WorkerMsg::ArchiveLoaded {
                archive: path,
                password,
                result,
            });
        });
    }

    fn spawn_extract(&mut self, st: ExtractModalState) {
        let Some(arc) = &self.archive else {
            return;
        };
        let base_dest = PathBuf::from(st.dest_dir.trim());
        let selected: Vec<String> = if st.selected_only && !self.selected_paths.is_empty() {
            self.selected_paths.iter().cloned().collect()
        } else {
            Vec::new()
        };
        let effective_dest = if selected.is_empty() {
            plan_smart_extract_dir(&arc.header.path, &arc.entries, &base_dest, st.smart_extract)
        } else {
            base_dest
        };
        let pw = if st.password.is_empty() {
            None
        } else {
            Some(st.password)
        };
        let archive_path = arc.header.path.clone();
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        self.busy_label = Some(format!("Extracting to {}...", effective_dest.display()));
        self.set_status(
            format!("Extracting to {}...", effective_dest.display()),
            StatusKind::Info,
        );
        thread::spawn(move || {
            let result = engine.extract(&archive_path, &effective_dest, &selected, pw.as_deref());
            let _ = tx.send(WorkerMsg::OperationFinished {
                ok_prefix: "Extract".to_string(),
                result,
                refresh_local: false,
            });
        });
    }

    fn spawn_create_archive(&mut self, st: CreateModalState) {
        let src = PathBuf::from(st.source_path.trim());
        let out = PathBuf::from(st.output_path.trim());
        let fmt = CREATE_FORMATS[st.format_index].0.to_string();
        let pw = if st.password.is_empty() {
            None
        } else {
            Some(st.password)
        };
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        self.busy_label = Some(format!("Creating {}...", out.display()));
        self.set_status(format!("Compressing to {}...", out.display()), StatusKind::Info);
        thread::spawn(move || {
            let result = engine.create_archive(
                &src,
                &out,
                &fmt,
                st.level,
                pw.as_deref(),
                st.encrypt_headers,
            );
            let _ = tx.send(WorkerMsg::OperationFinished {
                ok_prefix: "Compress".to_string(),
                result,
                refresh_local: true,
            });
        });
    }

    fn spawn_test_archive(&mut self) {
        let Some(arc) = &self.archive else {
            return;
        };
        let archive_path = arc.header.path.clone();
        let pw = self.archive_password.clone();
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        self.busy_label = Some("Testing archive integrity...".to_string());
        self.set_status("Testing archive integrity...", StatusKind::Info);
        thread::spawn(move || {
            let result = engine.test_archive(&archive_path, pw.as_deref());
            let _ = tx.send(WorkerMsg::OperationFinished {
                ok_prefix: "Verify".to_string(),
                result,
                refresh_local: false,
            });
        });
    }

    fn spawn_compute_hashes(&mut self, target: PathBuf) {
        let target_label = target.display().to_string();
        self.overlay = ActiveOverlay::ChecksumDrawer {
            target: target_label.clone(),
            rows: Vec::new(),
            loading: true,
        };
        self.busy_label = Some("Computing checksums...".to_string());
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let rows = engine.compute_hashes(&target);
            let _ = tx.send(WorkerMsg::HashesComputed {
                target: target_label,
                rows,
            });
        });
    }
}

fn looks_like_archive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".7z", ".zip", ".tar", ".gz", ".tgz", ".bz2", ".tbz2", ".xz", ".txz", ".zst", ".tzst",
        ".zstd", ".rar", ".iso", ".wim", ".cab", ".br", ".lz4", ".lz5", ".liz", ".lz", ".dmg",
        ".deb", ".rpm", ".cpio", ".squashfs", ".sfs", ".xar", ".cbz", ".cbr", ".jar", ".apk",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}
