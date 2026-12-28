//! Ratatui layout and widget rendering with Omarchy ANSI 16-color theme harmony.

use std::path::PathBuf;

use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{ActiveOverlay, App, FocusPane, ScreenMode, StatusKind, CREATE_FORMATS};
use crate::model::{plan_smart_extract_dir, DiffKind};
use crate::preview::PreviewMode;
use crate::security::{format_bytes, inspect_entry, RiskSeverity};
use crate::theme;

const SPINNER: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub fn draw(frame: &mut Frame, app: &App) {
    let root = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(frame.area());

    draw_header(frame, app, root[0]);

    match app.screen {
        ScreenMode::LocalPicker => draw_local_picker(frame, app, root[1]),
        ScreenMode::ArchiveBrowser => draw_archive_browser(frame, app, root[1]),
        ScreenMode::DiffView => draw_diff_view(frame, app, root[1]),
    }

    draw_footer(frame, app, root[2]);
    draw_overlay(frame, app, frame.area());
}

fn draw_header(frame: &mut Frame, app: &App, area: Rect) {
    let mut spans = vec![Span::styled(" ZIPTIDE ", theme::header_title())];

    match app.screen {
        ScreenMode::LocalPicker => {
            spans.push(Span::styled("│ Browse: ", theme::muted()));
            spans.push(Span::styled(
                app.local_dir.display().to_string(),
                theme::base(),
            ));
        }
        ScreenMode::ArchiveBrowser => {
            if let Some(arc) = &app.archive {
                let name = arc
                    .header
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("archive");
                spans.push(Span::styled("│ ", theme::muted()));
                spans.push(Span::styled(name.to_string(), theme::archive_item()));
                if !arc.header.archive_type.is_empty() {
                    spans.push(Span::styled(
                        format!(" [{}]", arc.header.archive_type),
                        theme::header_meta(),
                    ));
                }
                spans.push(Span::styled(
                    format!(
                        " │ {} files │ {} → {} ",
                        arc.total_file_count(),
                        format_bytes(arc.header.physical_size),
                        format_bytes(arc.total_unpacked_size())
                    ),
                    theme::header_meta(),
                ));

                let crit = arc.security.critical_count;
                let warn = arc.security.warn_count;
                if crit > 0 {
                    spans.push(Span::styled(format!("│ ! {crit} CRITICAL "), theme::danger()));
                } else if warn > 0 {
                    spans.push(Span::styled(format!("│ ! {warn} WARN "), theme::warn()));
                } else {
                    spans.push(Span::styled("│ OK 0 risks ", theme::ok()));
                }
                if arc.security.encrypted_count > 0 {
                    spans.push(Span::styled(
                        format!("│ ENC:{} ", arc.security.encrypted_count),
                        theme::warn(),
                    ));
                }
            }
        }
        ScreenMode::DiffView => {
            let added = app
                .diff_entries
                .iter()
                .filter(|d| d.kind == DiffKind::Added)
                .count();
            let removed = app
                .diff_entries
                .iter()
                .filter(|d| d.kind == DiffKind::Removed)
                .count();
            let modified = app
                .diff_entries
                .iter()
                .filter(|d| d.kind == DiffKind::Modified)
                .count();
            spans.push(Span::styled(
                format!("│ Diff: {} ↔ {} ", app.diff_left_name, app.diff_right_name),
                theme::archive_item(),
            ));
            spans.push(Span::styled(format!("+{added} "), theme::ok()));
            spans.push(Span::styled(format!("-{removed} "), theme::danger()));
            spans.push(Span::styled(format!("~{modified} "), theme::warn()));
        }
    }

    if let Some(busy) = &app.busy_label {
        let spin = SPINNER[app.spinner_tick % SPINNER.len()];
        spans.push(Span::styled(format!("│ {spin} {busy}"), theme::warn()));
    }

    let block = Block::default()
        .borders(Borders::ALL)
        .border_style(theme::border_inactive());
    let para = Paragraph::new(Line::from(spans)).block(block);
    frame.render_widget(para, area);
}

fn draw_local_picker(frame: &mut Frame, app: &App, area: Rect) {
    let items: Vec<ListItem> = app
        .local_items
        .iter()
        .map(|it| {
            let (tag, style) = if it.is_dir {
                ("DIR ", theme::dir_item())
            } else if it.is_archive {
                ("ARC ", theme::archive_item())
            } else {
                ("    ", theme::base())
            };
            let size_col = if it.is_dir {
                String::new()
            } else {
                format!("  {}", format_bytes(it.size))
            };
            ListItem::new(Line::from(vec![
                Span::styled(tag, style),
                Span::styled(it.name.clone(), style),
                Span::styled(size_col, theme::muted()),
            ]))
        })
        .collect();

    let block = Block::default()
        .title(" Select Archive or Directory (Enter: open, a: compress, c: checksums) ")
        .borders(Borders::ALL)
        .border_style(theme::border_focused());
    let list = List::new(items)
        .block(block)
        .highlight_style(theme::cursor_row());
    let mut state = ListState::default();
    if !app.local_items.is_empty() {
        state.select(Some(app.local_cursor));
    }
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_archive_browser(frame: &mut Frame, app: &App, area: Rect) {
    let wide = area.width >= 90;
    if wide {
        let panes = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(54), Constraint::Percentage(46)])
            .split(area);
        draw_archive_list_pane(frame, app, panes[0]);
        draw_preview_pane(frame, app, panes[1]);
    } else if app.focus == FocusPane::List {
        draw_archive_list_pane(frame, app, area);
    } else {
        draw_preview_pane(frame, app, area);
    }
}

fn draw_archive_list_pane(frame: &mut Frame, app: &App, area: Rect) {
    let title = if app.filter_active {
        format!(" Filter: /{}_ ", app.filter_query)
    } else if !app.filter_query.is_empty() {
        format!(" Search: '{}' ({} hits) ", app.filter_query, app.rows.len())
    } else if app.current_dir.is_empty() {
        format!(" / ({} items) ", app.rows.len())
    } else {
        format!(" /{} ({} items) ", app.current_dir, app.rows.len())
    };

    let items: Vec<ListItem> = app
        .rows
        .iter()
        .map(|row| {
            let selected = !row.is_parent_link && app.selected_paths.contains(&row.raw_path);
            let mut spans = Vec::new();
            if selected {
                spans.push(Span::styled("[*] ", theme::selected_mark()));
            } else {
                spans.push(Span::styled("    ", theme::muted()));
            }

            if let Some(sev) = row.max_risk {
                match sev {
                    RiskSeverity::Critical => spans.push(Span::styled("[!] ", theme::danger())),
                    RiskSeverity::Warn => spans.push(Span::styled("[~] ", theme::warn())),
                    RiskSeverity::Info => {}
                }
            }

            if row.is_dir {
                let label = if row.is_parent_link {
                    "..".to_string()
                } else {
                    format!("{}/", row.name)
                };
                spans.push(Span::styled(label, theme::dir_item()));
                if !row.is_parent_link && row.file_count > 0 {
                    spans.push(Span::styled(
                        format!("  ({} files, {})", row.file_count, format_bytes(row.size)),
                        theme::muted(),
                    ));
                }
            } else {
                spans.push(Span::styled(row.name.clone(), theme::base()));
                if let Some(target) = &row.symlink_target {
                    spans.push(Span::styled(format!(" -> {target}"), theme::warn()));
                }
                if row.encrypted {
                    spans.push(Span::styled(" [ENC]", theme::warn()));
                }
                spans.push(Span::styled(
                    format!("  {}", format_bytes(row.size)),
                    theme::muted(),
                ));
            }

            ListItem::new(Line::from(spans))
        })
        .collect();

    let border_style = if app.focus == FocusPane::List {
        theme::border_focused()
    } else {
        theme::border_inactive()
    };

    let list = List::new(items)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .highlight_style(theme::cursor_row());
    let mut state = ListState::default();
    if !app.rows.is_empty() {
        state.select(Some(app.cursor));
    }
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_preview_pane(frame: &mut Frame, app: &App, area: Rect) {
    let mode_tag = match app.preview_mode {
        PreviewMode::Auto => "Auto",
        PreviewMode::Hex => "Hex",
        PreviewMode::Metadata => "Meta",
    };
    let title = format!(" Preview [{mode_tag}] (H: mode, Tab: focus) ");
    let border_style = if app.focus == FocusPane::Preview {
        theme::border_focused()
    } else {
        theme::border_inactive()
    };

    let mut lines: Vec<Line> = Vec::new();

    if let Some(entry) = app.current_entry() {
        let findings = inspect_entry(entry);
        let warn_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.severity >= RiskSeverity::Warn)
            .collect();

        if !warn_findings.is_empty() {
            for f in warn_findings {
                let st = if f.severity == RiskSeverity::Critical {
                    theme::danger()
                } else {
                    theme::warn()
                };
                lines.push(Line::from(Span::styled(
                    format!("[{}] {}", f.code, f.detail),
                    st,
                )));
            }
            lines.push(Line::from(Span::styled("─".repeat(40), theme::muted())));
        }

        if app.preview_mode == PreviewMode::Metadata || entry.is_dir {
            lines.push(kv_line("Path", &entry.raw_path));
            lines.push(kv_line("Size", &format_bytes(entry.size)));
            if let Some(ps) = entry.packed_size {
                lines.push(kv_line("Packed", &format_bytes(ps)));
            }
            if !entry.modified.is_empty() {
                lines.push(kv_line("Modified", &entry.modified));
            }
            if !entry.method.is_empty() {
                lines.push(kv_line("Method", &entry.method));
            }
            if !entry.crc.is_empty() {
                lines.push(kv_line("CRC", &entry.crc));
            }
            if !entry.mode.is_empty() {
                lines.push(kv_line("Mode", &entry.mode));
            }
            if !entry.attributes.is_empty() {
                lines.push(kv_line("Attributes", &entry.attributes));
            }
            lines.push(kv_line("Encrypted", if entry.encrypted { "Yes" } else { "No" }));
            if let Some(sym) = &entry.symlink_target {
                lines.push(kv_line("Symlink", sym));
            }
        } else if let Some(err) = &app.preview_error {
            lines.push(Line::from(Span::styled(err.clone(), theme::danger())));
        } else if app.preview_loading_path.is_some() {
            let spin = SPINNER[app.spinner_tick % SPINNER.len()];
            lines.push(Line::from(Span::styled(
                format!("{spin} Streaming preview from engine..."),
                theme::muted(),
            )));
        } else if let Some(doc) = &app.preview_doc {
            if doc.truncated {
                lines.push(Line::from(Span::styled(
                    format!(
                        "Showing first {} of {} (memory-capped safe preview)",
                        format_bytes(doc.bytes.len() as u64),
                        format_bytes(doc.total_entry_size)
                    ),
                    theme::warn(),
                )));
            }
            for l in doc.format_lines(app.preview_mode) {
                lines.push(Line::from(Span::styled(l, theme::base())));
            }
        }
    } else if let Some(row) = app.rows.get(app.cursor) {
        if row.is_dir && !row.is_parent_link {
            lines.push(kv_line("Folder", &row.full_path));
            lines.push(kv_line("Files", &row.file_count.to_string()));
            lines.push(kv_line("Unpacked", &format_bytes(row.size)));
            lines.push(kv_line("Packed", &format_bytes(row.packed_size)));
        } else {
            lines.push(Line::from(Span::styled(
                "Select a file to preview safely in memory.",
                theme::muted(),
            )));
        }
    }

    let para = Paragraph::new(lines)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(border_style),
        )
        .scroll((app.preview_scroll as u16, 0))
        .wrap(Wrap { trim: false });
    frame.render_widget(para, area);
}

fn draw_diff_view(frame: &mut Frame, app: &App, area: Rect) {
    let entries = app.visible_diff_entries();
    let items: Vec<ListItem> = entries
        .iter()
        .map(|d| {
            let (badge, style) = match d.kind {
                DiffKind::Added => ("+ ", theme::ok()),
                DiffKind::Removed => ("- ", theme::danger()),
                DiffKind::Modified => ("~ ", theme::warn()),
                DiffKind::Unchanged => ("= ", theme::muted()),
            };
            let sizes = match (d.old_size, d.new_size) {
                (None, Some(n)) => format!("  (+{})", format_bytes(n)),
                (Some(o), None) => format!("  (-{})", format_bytes(o)),
                (Some(o), Some(n)) if o != n => {
                    format!("  ({} -> {})", format_bytes(o), format_bytes(n))
                }
                (Some(o), Some(_)) => format!("  ({})", format_bytes(o)),
                _ => String::new(),
            };
            ListItem::new(Line::from(vec![
                Span::styled(badge, style),
                Span::styled(d.path.clone(), style),
                Span::styled(sizes, theme::muted()),
            ]))
        })
        .collect();

    let title = format!(
        " Archive Diff ({} shown, f: {} unchanged) ",
        entries.len(),
        if app.diff_hide_unchanged { "show" } else { "hide" }
    );
    let list = List::new(items)
        .block(
            Block::default()
                .title(title)
                .borders(Borders::ALL)
                .border_style(theme::border_focused()),
        )
        .highlight_style(theme::cursor_row());
    let mut state = ListState::default();
    if !entries.is_empty() {
        state.select(Some(app.diff_cursor.min(entries.len() - 1)));
    }
    frame.render_stateful_widget(list, area, &mut state);
}

fn draw_footer(frame: &mut Frame, app: &App, area: Rect) {
    let status_style = match app.status_kind {
        StatusKind::Info => theme::header_meta(),
        StatusKind::Ok => theme::ok(),
        StatusKind::Warn => theme::warn(),
        StatusKind::Error => theme::danger(),
    };

    let hints = match app.screen {
        ScreenMode::LocalPicker => vec![
            hint("j/k", "move"),
            hint("Enter", "open"),
            hint("h", "up"),
            hint("a", "compress"),
            hint("c", "hash"),
            hint("p", "policy"),
            hint("?", "help"),
            hint("q", "quit"),
        ],
        ScreenMode::ArchiveBrowser => vec![
            hint("j/k", "move"),
            hint("l/h", "in/out"),
            hint("Space", "select"),
            hint("/", "fuzzy"),
            hint("x", "extract"),
            hint("a", "add"),
            hint("t", "test"),
            hint("c", "hash"),
            hint("S", "risks"),
            hint("p", "policy"),
            hint("?", "help"),
            hint("q", "quit"),
        ],
        ScreenMode::DiffView => vec![
            hint("j/k", "move"),
            hint("f", "toggle unchanged"),
            hint("p", "policy"),
            hint("?", "help"),
            hint("q", "quit"),
        ],
    };

    let mut hint_spans = Vec::new();
    for (k, d) in hints {
        hint_spans.push(Span::styled(format!(" {k}"), theme::key_hint()));
        hint_spans.push(Span::styled(format!(":{d} "), theme::muted()));
    }

    let lines = vec![
        Line::from(Span::styled(format!(" {}", app.status_text), status_style)),
        Line::from(hint_spans),
    ];
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_overlay(frame: &mut Frame, app: &App, area: Rect) {
    match &app.overlay {
        ActiveOverlay::None => {}
        ActiveOverlay::Help => {
            let popup = centered_rect(72, 74, area);
            frame.render_widget(Clear, popup);
            let text = vec![
                Line::from(Span::styled("Navigation & Selection", theme::header_title())),
                Line::from("  j / k / ↑ / ↓        Move cursor down / up"),
                Line::from("  l / Enter / →        Enter directory / focus preview / open archive"),
                Line::from("  h / Backspace / ←    Parent directory (or back to file picker)"),
                Line::from("  g / G                Jump to top / bottom"),
                Line::from("  Ctrl+d / Ctrl+u      Page down / up"),
                Line::from("  Tab                  Toggle focus between file list and preview"),
                Line::from("  Space / v / V        Toggle item / select all / clear selection"),
                Line::from("  /                    Live global fuzzy search across archive"),
                Line::from(""),
                Line::from(Span::styled("Actions & Inspection", theme::header_title())),
                Line::from("  x                    Extract modal (Smart single-root detection ON by default)"),
                Line::from("  a                    Create / compress archive modal (.7z, .zip, .tar, .zst, .xz, .gz, .br)"),
                Line::from("  t                    Test archive integrity"),
                Line::from("  c                    Compute cryptographic checksums (SHA-256, SHA-512, CRC32, BLAKE2sp)"),
                Line::from("  H                    Cycle preview mode (Auto text/hex -> Hex -> Metadata)"),
                Line::from("  S                    Open pre-extraction Security Inspector drawer"),
                Line::from("  p                    Open Enterprise Policy & Runtime Mitigations drawer"),
                Line::from("  P                    Enter password for encrypted archive"),
                Line::from("  q / Ctrl+c           Quit"),
            ];
            let para = Paragraph::new(text)
                .block(
                    Block::default()
                        .title(" Ziptide TUI Keybindings (Esc / ? to close) ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
        ActiveOverlay::PolicyDrawer => {
            let popup = centered_rect(74, 70, area);
            frame.render_widget(Clear, popup);
            let mut lines = Vec::new();
            lines.push(kv_line("Engine", &app.engine.executable.display().to_string()));
            if let Some(pol) = &app.policy {
                if !pol.dynamic_code_mitigation.is_empty() {
                    lines.push(kv_line("Policy Source", &pol.policy_source));
                    lines.push(kv_line("Dynamic Code", &pol.dynamic_code_mitigation));
                    lines.push(kv_line("Child Process", &pol.child_process_mitigation));
                    lines.push(kv_line("Origin/MOTW Mode", &pol.write_zone_id_extract.to_string()));
                    lines.push(kv_line(
                        "Block Symlinks",
                        if pol.block_symlinks_on_extract { "true" } else { "false" },
                    ));
                    lines.push(kv_line("Max Extract MB", &pol.max_extraction_size_mb.to_string()));
                    lines.push(kv_line("Max Ratio", &pol.max_expansion_ratio.to_string()));
                    lines.push(kv_line(
                        "Allowed Handlers",
                        &format_list(&pol.allowed_handlers, "(all)"),
                    ));
                    lines.push(kv_line(
                        "Blocked Handlers",
                        &format_list(&pol.blocked_handlers, "(none)"),
                    ));
                    lines.push(kv_line(
                        "Allowed Codecs",
                        &format_list(&pol.allowed_codecs, "(all)"),
                    ));
                    lines.push(kv_line(
                        "Blocked Codecs",
                        &format_list(&pol.blocked_codecs, "(none)"),
                    ));
                } else {
                    for l in pol.raw_summary.lines() {
                        lines.push(Line::from(l.to_string()));
                    }
                }
            } else {
                lines.push(Line::from(Span::styled(
                    "Probing policy status...",
                    theme::muted(),
                )));
            }
            let para = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Enterprise Policy & Runtime Mitigations (Esc / p to close) ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
        ActiveOverlay::SecurityDrawer { scroll } => {
            let popup = centered_rect(78, 72, area);
            frame.render_widget(Clear, popup);
            let mut lines = Vec::new();
            if let Some(arc) = &app.archive {
                let sec = &arc.security;
                lines.push(Line::from(vec![
                    Span::styled("Summary: ", theme::header_title()),
                    Span::styled(format!("{} critical  ", sec.critical_count), theme::danger()),
                    Span::styled(format!("{} warnings  ", sec.warn_count), theme::warn()),
                    Span::styled(format!("{} encrypted  ", sec.encrypted_count), theme::header_meta()),
                    Span::styled(
                        format!("Archive ratio: {:.1}x", sec.archive_expansion_ratio),
                        theme::header_meta(),
                    ),
                ]));
                lines.push(Line::from(""));
                if sec.flagged_entries.is_empty() {
                    lines.push(Line::from(Span::styled(
                        "No structural, traversal, symlink, BiDi, or zip-bomb risks detected.",
                        theme::ok(),
                    )));
                } else {
                    for item in &sec.flagged_entries {
                        let st = if item.max_severity == RiskSeverity::Critical {
                            theme::danger()
                        } else {
                            theme::warn()
                        };
                        lines.push(Line::from(Span::styled(item.path.clone(), st)));
                        for f in &item.findings {
                            lines.push(Line::from(Span::styled(
                                format!("   - [{}] {}", f.code, f.detail),
                                theme::base(),
                            )));
                        }
                    }
                }
            }
            let para = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Pre-Extraction Security Inspector (j/k scroll, Esc / S close) ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .scroll((*scroll as u16, 0))
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
        ActiveOverlay::ChecksumDrawer {
            target,
            rows,
            loading,
        } => {
            let popup = centered_rect(78, 52, area);
            frame.render_widget(Clear, popup);
            let mut lines = vec![kv_line("Target", target), Line::from("")];
            if *loading {
                let spin = SPINNER[app.spinner_tick % SPINNER.len()];
                lines.push(Line::from(Span::styled(
                    format!("{spin} Computing digests via local Ziptide engine..."),
                    theme::warn(),
                )));
            } else if rows.is_empty() {
                lines.push(Line::from(Span::styled(
                    "No digests returned by engine.",
                    theme::warn(),
                )));
            } else {
                for (alg, hex) in rows {
                    lines.push(kv_line(alg, hex));
                }
            }
            let para = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Cryptographic Checksums (Esc / c to close) ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
        ActiveOverlay::PasswordPrompt {
            input,
            target_archive,
        } => {
            let popup = centered_rect(60, 28, area);
            frame.render_widget(Clear, popup);
            let masked = "*".repeat(input.chars().count());
            let lines = vec![
                kv_line("Archive", &target_archive.display().to_string()),
                Line::from(""),
                Line::from(vec![
                    Span::styled("Password: ", theme::header_title()),
                    Span::styled(format!("{masked}_"), theme::input_active()),
                ]),
                Line::from(""),
                Line::from(Span::styled("Enter: unlock   Esc: cancel", theme::muted())),
            ];
            let para = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Encrypted Archive Password ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
        ActiveOverlay::ExtractModal(st) => {
            let popup = centered_rect(72, 52, area);
            frame.render_widget(Clear, popup);

            let resolved_preview = if let Some(arc) = &app.archive {
                let base = PathBuf::from(st.dest_dir.trim());
                if st.selected_only && !app.selected_paths.is_empty() {
                    base.display().to_string()
                } else {
                    plan_smart_extract_dir(&arc.header.path, &arc.entries, &base, st.smart_extract)
                        .display()
                        .to_string()
                }
            } else {
                st.dest_dir.clone()
            };

            let scope_label = if st.selected_only && !app.selected_paths.is_empty() {
                format!("Selected items only ({})", app.selected_paths.len())
            } else {
                "All archive entries".to_string()
            };

            let lines = vec![
                modal_field(0, st.focused_field, "Destination", &format!("{}_", st.dest_dir)),
                modal_field(
                    1,
                    st.focused_field,
                    "Smart Extract (Space)",
                    if st.smart_extract {
                        "[x] ON (auto single-root folder detection)"
                    } else {
                        "[ ] OFF (extract directly into destination)"
                    },
                ),
                modal_field(2, st.focused_field, "Scope (Space)", &scope_label),
                modal_field(
                    3,
                    st.focused_field,
                    "Password (optional)",
                    &"*".repeat(st.password.chars().count()),
                ),
                Line::from(""),
                kv_line("Resolved Output", &resolved_preview),
                Line::from(""),
                Line::from(Span::styled(
                    "Tab/↑/↓: field   Space: toggle   Enter: extract   Esc: cancel",
                    theme::muted(),
                )),
            ];
            let para = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Extract Archive ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
        ActiveOverlay::CreateModal(st) => {
            let popup = centered_rect(74, 58, area);
            frame.render_widget(Clear, popup);
            let fmt_name = CREATE_FORMATS[st.format_index].0;
            let lines = vec![
                modal_field(0, st.focused_field, "Source Path", &st.source_path),
                modal_field(1, st.focused_field, "Output Archive", &st.output_path),
                modal_field(
                    2,
                    st.focused_field,
                    "Format (←/→)",
                    &format!("< {fmt_name} >"),
                ),
                modal_field(
                    3,
                    st.focused_field,
                    "Level (←/→)",
                    &format!("< -mx={} >", st.level),
                ),
                modal_field(
                    4,
                    st.focused_field,
                    "Password (optional)",
                    &"*".repeat(st.password.chars().count()),
                ),
                modal_field(
                    5,
                    st.focused_field,
                    "Encrypt Headers (7z)",
                    if st.encrypt_headers { "[x] -mhe=on" } else { "[ ] off" },
                ),
                Line::from(""),
                Line::from(Span::styled(
                    "Tab/↑/↓: field   ←/→/Space: cycle   Enter: compress   Esc: cancel",
                    theme::muted(),
                )),
            ];
            let para = Paragraph::new(lines)
                .block(
                    Block::default()
                        .title(" Create Archive ")
                        .borders(Borders::ALL)
                        .border_style(theme::modal_border()),
                )
                .wrap(Wrap { trim: false });
            frame.render_widget(para, popup);
        }
    }
}

fn kv_line<'a>(label: &'a str, value: &str) -> Line<'a> {
    Line::from(vec![
        Span::styled(format!("{label:<18}: "), theme::header_title()),
        Span::styled(value.to_string(), theme::base()),
    ])
}

fn modal_field(idx: usize, focused: usize, label: &str, value: &str) -> Line<'static> {
    let is_focused = idx == focused;
    let marker = if is_focused { "▶ " } else { "  " };
    let val_style = if is_focused {
        theme::input_active()
    } else {
        theme::base()
    };
    Line::from(vec![
        Span::styled(format!("{marker}{label:<22}: "), theme::header_title()),
        Span::styled(value.to_string(), val_style),
    ])
}

fn hint(key: &'static str, desc: &'static str) -> (&'static str, &'static str) {
    (key, desc)
}

fn format_list(items: &[String], empty_label: &str) -> String {
    if items.is_empty() {
        empty_label.to_string()
    } else {
        items.join(", ")
    }
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vertical[1])[1]
}
