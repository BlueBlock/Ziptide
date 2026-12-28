//! Virtual archive directory tree, smart-extract planner, fuzzy filtering, and archive diffing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::security::{build_security_report, inspect_entry, ArchiveSecurityReport, RiskSeverity};

/// Archive-level metadata parsed from `ziptide l -slt` header section.
#[derive(Debug, Clone, Default)]
pub struct ArchiveHeader {
    pub path: PathBuf,
    pub archive_type: String,
    pub physical_size: u64,
    pub headers_size: Option<u64>,
    pub method: Option<String>,
    pub solid: Option<bool>,
    pub blocks: Option<u64>,
}

/// A single entry parsed from `ziptide l -slt`.
#[derive(Debug, Clone)]
pub struct ArchiveEntry {
    pub raw_path: String,
    pub normalized_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed_size: Option<u64>,
    pub modified: String,
    pub attributes: String,
    pub mode: String,
    pub encrypted: bool,
    pub method: String,
    pub crc: String,
    pub host_os: String,
    pub symlink_target: Option<String>,
    pub hardlink_target: Option<String>,
}

/// A row displayed inside the TUI file browser pane.
#[derive(Debug, Clone)]
pub struct BrowserRow {
    pub name: String,
    pub full_path: String,
    pub raw_path: String,
    pub is_dir: bool,
    pub is_parent_link: bool,
    pub size: u64,
    pub packed_size: u64,
    pub file_count: usize,
    pub modified: String,
    pub encrypted: bool,
    pub symlink_target: Option<String>,
    pub max_risk: Option<RiskSeverity>,
    pub entry_index: Option<usize>,
}

/// Complete loaded archive state with indexed entries and security report.
#[derive(Debug, Clone)]
pub struct ArchiveModel {
    pub header: ArchiveHeader,
    pub entries: Vec<ArchiveEntry>,
    pub security: ArchiveSecurityReport,
}

impl ArchiveModel {
    pub fn from_parsed(header: ArchiveHeader, entries: Vec<ArchiveEntry>) -> Self {
        let security = build_security_report(&entries, header.physical_size);
        Self {
            header,
            entries,
            security,
        }
    }

    /// Total uncompressed bytes across all file entries.
    pub fn total_unpacked_size(&self) -> u64 {
        self.entries
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.size)
            .fold(0u64, u64::saturating_add)
    }

    /// Total non-directory file count.
    pub fn total_file_count(&self) -> usize {
        self.entries.iter().filter(|e| !e.is_dir).count()
    }

    /// Lists direct children of `current_dir` (empty string `""` for archive root).
    /// Implicit parent folders are synthesized automatically when archives omit directory records.
    pub fn list_dir(&self, current_dir: &str) -> Vec<BrowserRow> {
        let prefix = if current_dir.is_empty() {
            String::new()
        } else {
            format!("{}/", current_dir.trim_end_matches('/'))
        };

        let mut dirs: BTreeMap<String, BrowserRow> = BTreeMap::new();
        let mut files: Vec<BrowserRow> = Vec::new();

        for (idx, entry) in self.entries.iter().enumerate() {
            let norm = entry.normalized_path.as_str();
            if norm.is_empty() {
                continue;
            }
            let rel = if prefix.is_empty() {
                norm
            } else if let Some(stripped) = norm.strip_prefix(&prefix) {
                stripped
            } else {
                continue;
            };
            if rel.is_empty() {
                continue;
            }

            let entry_risk = max_warn_risk(entry);

            if let Some(slash_pos) = rel.find('/') {
                let child_name = &rel[..slash_pos];
                let child_full = if prefix.is_empty() {
                    child_name.to_string()
                } else {
                    format!("{prefix}{child_name}")
                };
                let row = dirs.entry(child_name.to_string()).or_insert_with(|| BrowserRow {
                    name: child_name.to_string(),
                    full_path: child_full.clone(),
                    raw_path: child_full,
                    is_dir: true,
                    is_parent_link: false,
                    size: 0,
                    packed_size: 0,
                    file_count: 0,
                    modified: String::new(),
                    encrypted: false,
                    symlink_target: None,
                    max_risk: None,
                    entry_index: None,
                });
                if !entry.is_dir {
                    row.size = row.size.saturating_add(entry.size);
                    row.packed_size = row
                        .packed_size
                        .saturating_add(entry.packed_size.unwrap_or(0));
                    row.file_count += 1;
                }
                if entry.encrypted {
                    row.encrypted = true;
                }
                row.max_risk = merge_risk(row.max_risk, entry_risk);
            } else if entry.is_dir {
                let child_name = rel;
                let row = dirs.entry(child_name.to_string()).or_insert_with(|| BrowserRow {
                    name: child_name.to_string(),
                    full_path: entry.normalized_path.clone(),
                    raw_path: entry.raw_path.clone(),
                    is_dir: true,
                    is_parent_link: false,
                    size: 0,
                    packed_size: 0,
                    file_count: 0,
                    modified: entry.modified.clone(),
                    encrypted: entry.encrypted,
                    symlink_target: entry.symlink_target.clone(),
                    max_risk: entry_risk,
                    entry_index: Some(idx),
                });
                if row.modified.is_empty() {
                    row.modified = entry.modified.clone();
                }
                if row.entry_index.is_none() {
                    row.entry_index = Some(idx);
                }
                row.max_risk = merge_risk(row.max_risk, entry_risk);
            } else {
                files.push(BrowserRow {
                    name: rel.to_string(),
                    full_path: entry.normalized_path.clone(),
                    raw_path: entry.raw_path.clone(),
                    is_dir: false,
                    is_parent_link: false,
                    size: entry.size,
                    packed_size: entry.packed_size.unwrap_or(0),
                    file_count: 1,
                    modified: entry.modified.clone(),
                    encrypted: entry.encrypted,
                    symlink_target: entry.symlink_target.clone(),
                    max_risk: entry_risk,
                    entry_index: Some(idx),
                });
            }
        }

        files.sort_by_key(|a| a.name.to_lowercase());

        let mut rows = Vec::with_capacity(dirs.len() + files.len() + 1);
        if !current_dir.is_empty() {
            let parent = parent_dir(current_dir);
            rows.push(BrowserRow {
                name: "..".to_string(),
                full_path: parent,
                raw_path: String::new(),
                is_dir: true,
                is_parent_link: true,
                size: 0,
                packed_size: 0,
                file_count: 0,
                modified: String::new(),
                encrypted: false,
                symlink_target: None,
                max_risk: None,
                entry_index: None,
            });
        }
        rows.extend(dirs.into_values());
        rows.extend(files);
        rows
    }

    /// Global case-insensitive fuzzy search across all entries in the archive.
    pub fn fuzzy_search(&self, query: &str) -> Vec<BrowserRow> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return self.list_dir("");
        }

        let mut scored: Vec<(i32, BrowserRow)> = Vec::new();
        for (idx, entry) in self.entries.iter().enumerate() {
            if let Some(score) = fuzzy_score(&q, &entry.normalized_path) {
                scored.push((
                    score,
                    BrowserRow {
                        name: entry.normalized_path.clone(),
                        full_path: entry.normalized_path.clone(),
                        raw_path: entry.raw_path.clone(),
                        is_dir: entry.is_dir,
                        is_parent_link: false,
                        size: entry.size,
                        packed_size: entry.packed_size.unwrap_or(0),
                        file_count: if entry.is_dir { 0 } else { 1 },
                        modified: entry.modified.clone(),
                        encrypted: entry.encrypted,
                        symlink_target: entry.symlink_target.clone(),
                        max_risk: max_warn_risk(entry),
                        entry_index: Some(idx),
                    },
                ));
            }
        }

        scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.name.cmp(&b.1.name)));
        scored.into_iter().map(|(_, row)| row).collect()
    }
}

/// Normalizes an archive entry path for virtual tree display while preserving `raw_path`
/// for security inspection and engine extraction calls.
pub fn normalize_archive_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

pub fn parent_dir(dir: &str) -> String {
    match dir.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

/// Strips compound archive extensions (e.g. `.tar.zst`, `.tar.gz`, `.tar.xz`) to compute
/// a clean folder name for Smart Extract.
pub fn archive_stem(path: &Path) -> String {
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("extracted");
    let lower = filename.to_ascii_lowercase();
    for compound in [
        ".tar.zst",
        ".tar.zstd",
        ".tar.xz",
        ".tar.gz",
        ".tar.bz2",
        ".tar.lz4",
        ".tar.lz5",
        ".tar.br",
        ".tar.lz",
    ] {
        if lower.ends_with(compound) && filename.len() > compound.len() {
            return filename[..filename.len() - compound.len()].to_string();
        }
    }
    match path.file_stem().and_then(|s| s.to_str()) {
        Some(stem) if !stem.is_empty() => stem.to_string(),
        _ => "extracted".to_string(),
    }
}

/// Smart Extract destination planner:
/// - If the archive contains a single top-level directory (no loose root files), extract
///   directly into `base_dest` so we avoid `foo/foo/...` double-nesting.
/// - Otherwise (multiple top-level items or a single loose file), extract into
///   `base_dest/<archive_stem>/` so the target directory stays clean.
pub fn plan_smart_extract_dir(
    archive_path: &Path,
    entries: &[ArchiveEntry],
    base_dest: &Path,
    smart_enabled: bool,
) -> PathBuf {
    if !smart_enabled {
        return base_dest.to_path_buf();
    }

    let mut top_level_dirs: BTreeSet<String> = BTreeSet::new();
    let mut has_root_file = false;

    for entry in entries {
        let norm = entry.normalized_path.as_str();
        if norm.is_empty() {
            continue;
        }
        if let Some((first, _)) = norm.split_once('/') {
            top_level_dirs.insert(first.to_string());
        } else if entry.is_dir {
            top_level_dirs.insert(norm.to_string());
        } else {
            has_root_file = true;
        }
    }

    if !has_root_file && top_level_dirs.len() == 1 {
        base_dest.to_path_buf()
    } else {
        base_dest.join(archive_stem(archive_path))
    }
}

/// Subsequence + substring fuzzy match score (higher is better).
pub fn fuzzy_score(query_lower: &str, candidate: &str) -> Option<i32> {
    let cand_lower = candidate.to_ascii_lowercase();
    if let Some(pos) = cand_lower.find(query_lower) {
        let bonus = if pos == 0 {
            120
        } else if cand_lower.as_bytes()[pos - 1] == b'/' {
            100
        } else {
            60
        };
        return Some(bonus - (candidate.len() as i32).min(50));
    }

    // Subsequence match
    let mut score = 0i32;
    let mut q_chars = query_lower.chars().peekable();
    let mut prev_matched = false;
    for (i, c) in cand_lower.chars().enumerate() {
        if let Some(&qc) = q_chars.peek() {
            if c == qc {
                q_chars.next();
                score += if prev_matched { 12 } else { 5 };
                if i == 0 || candidate.as_bytes()[i - 1] == b'/' {
                    score += 8;
                }
                prev_matched = true;
                continue;
            }
        }
        prev_matched = false;
    }

    if q_chars.peek().is_none() {
        Some(score)
    } else {
        None
    }
}

/// Diff status between two archives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    Added,
    Removed,
    Modified,
    Unchanged,
}

/// One row of an archive-to-archive diff comparison.
#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub path: String,
    pub kind: DiffKind,
    pub old_size: Option<u64>,
    pub new_size: Option<u64>,
    pub old_crc: String,
    pub new_crc: String,
}

/// Compares `old_archive` against `new_archive` by normalized path, size, CRC, and encryption.
pub fn diff_archives(old_archive: &ArchiveModel, new_archive: &ArchiveModel) -> Vec<DiffEntry> {
    let mut old_map: BTreeMap<&str, &ArchiveEntry> = BTreeMap::new();
    let mut new_map: BTreeMap<&str, &ArchiveEntry> = BTreeMap::new();

    for e in &old_archive.entries {
        if !e.is_dir && !e.normalized_path.is_empty() {
            old_map.insert(e.normalized_path.as_str(), e);
        }
    }
    for e in &new_archive.entries {
        if !e.is_dir && !e.normalized_path.is_empty() {
            new_map.insert(e.normalized_path.as_str(), e);
        }
    }

    let mut all_paths: BTreeSet<&str> = BTreeSet::new();
    all_paths.extend(old_map.keys().copied());
    all_paths.extend(new_map.keys().copied());

    let mut rows = Vec::with_capacity(all_paths.len());
    for path in all_paths {
        match (old_map.get(path), new_map.get(path)) {
            (None, Some(new_e)) => rows.push(DiffEntry {
                path: path.to_string(),
                kind: DiffKind::Added,
                old_size: None,
                new_size: Some(new_e.size),
                old_crc: String::new(),
                new_crc: new_e.crc.clone(),
            }),
            (Some(old_e), None) => rows.push(DiffEntry {
                path: path.to_string(),
                kind: DiffKind::Removed,
                old_size: Some(old_e.size),
                new_size: None,
                old_crc: old_e.crc.clone(),
                new_crc: String::new(),
            }),
            (Some(old_e), Some(new_e)) => {
                let same = old_e.size == new_e.size
                    && old_e.encrypted == new_e.encrypted
                    && (old_e.crc.is_empty() || new_e.crc.is_empty() || old_e.crc == new_e.crc);
                rows.push(DiffEntry {
                    path: path.to_string(),
                    kind: if same {
                        DiffKind::Unchanged
                    } else {
                        DiffKind::Modified
                    },
                    old_size: Some(old_e.size),
                    new_size: Some(new_e.size),
                    old_crc: old_e.crc.clone(),
                    new_crc: new_e.crc.clone(),
                });
            }
            (None, None) => {}
        }
    }

    rows
}

fn max_warn_risk(entry: &ArchiveEntry) -> Option<RiskSeverity> {
    inspect_entry(entry)
        .into_iter()
        .filter(|f| f.severity >= RiskSeverity::Warn)
        .map(|f| f.severity)
        .max()
}

fn merge_risk(a: Option<RiskSeverity>, b: Option<RiskSeverity>) -> Option<RiskSeverity> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}
