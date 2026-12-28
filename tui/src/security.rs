//! Pre-extraction structural risk and anomaly inspector for archive entries.

use crate::model::ArchiveEntry;

/// Severity level for a detected archive entry security finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskSeverity {
    Info,
    Warn,
    Critical,
}

/// A single pre-extraction finding attached to an archive entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RiskFinding {
    pub severity: RiskSeverity,
    pub code: &'static str,
    pub detail: String,
}

/// Summary of all security findings across an archive.
#[derive(Debug, Clone, Default)]
pub struct ArchiveSecurityReport {
    pub critical_count: usize,
    pub warn_count: usize,
    pub encrypted_count: usize,
    pub symlink_count: usize,
    pub archive_expansion_ratio: f64,
    pub flagged_entries: Vec<FlaggedEntry>,
}

/// An archive entry paired with its detected risk findings.
#[derive(Debug, Clone)]
pub struct FlaggedEntry {
    pub path: String,
    pub max_severity: RiskSeverity,
    pub findings: Vec<RiskFinding>,
}

const DOUBLE_EXT_BAIT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "jpg", "jpeg", "png", "gif",
    "mp3", "mp4", "csv", "html", "htm", "odt", "ods",
];

const DOUBLE_EXT_DANGER: &[&str] = &[
    "exe", "scr", "com", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "hta", "msi", "lnk",
    "pif", "wsf", "sh", "bash", "zsh", "py", "pl", "rb", "command", "app", "desktop", "appimage",
    "run", "elf", "dll", "so", "dylib",
];

/// Inspects a single archive entry for structural, symlink, BiDi, double-extension,
/// and compression-ratio anomalies prior to extraction.
pub fn inspect_entry(entry: &ArchiveEntry) -> Vec<RiskFinding> {
    let mut findings = Vec::new();
    let raw = &entry.raw_path;

    // 1. Absolute path / Windows drive / UNC path
    if is_absolute_or_unc(raw) {
        findings.push(RiskFinding {
            severity: RiskSeverity::Critical,
            code: "ABS_PATH",
            detail: format!("Absolute or UNC path: {raw}"),
        });
    }

    // 2. Parent directory traversal (..)
    if has_parent_traversal(raw) {
        findings.push(RiskFinding {
            severity: RiskSeverity::Critical,
            code: "PATH_TRAVERSAL",
            detail: format!("Path traversal component '..' in: {raw}"),
        });
    }

    // 3. Unicode BiDi override / Trojan Source spoofing
    if contains_bidi_control(raw) {
        findings.push(RiskFinding {
            severity: RiskSeverity::Critical,
            code: "BIDI_SPOOF",
            detail: "Contains Unicode bidirectional control character".to_string(),
        });
    }

    // 4. Symbolic link or hard link
    if let Some(target) = &entry.symlink_target {
        if is_absolute_or_unc(target) || has_parent_traversal(target) {
            findings.push(RiskFinding {
                severity: RiskSeverity::Critical,
                code: "DANGEROUS_SYMLINK",
                detail: format!("Symlink escapes archive root -> {target}"),
            });
        } else {
            findings.push(RiskFinding {
                severity: RiskSeverity::Warn,
                code: "SYMLINK",
                detail: format!("Symbolic link -> {target}"),
            });
        }
    } else if let Some(target) = &entry.hardlink_target {
        findings.push(RiskFinding {
            severity: RiskSeverity::Warn,
            code: "HARDLINK",
            detail: format!("Hard link -> {target}"),
        });
    }

    // 5. Double-extension lure (e.g. invoice.pdf.exe or notes.txt.sh)
    if !entry.is_dir && is_double_extension_lure(raw) {
        findings.push(RiskFinding {
            severity: RiskSeverity::Warn,
            code: "DOUBLE_EXT",
            detail: "Suspicious double-extension filename lure".to_string(),
        });
    }

    // 6. Per-entry compression ratio anomaly (potential zip bomb)
    if !entry.is_dir && entry.size >= 1024 * 1024 {
        let denom = entry.packed_size.unwrap_or(0).max(4096);
        let ratio = entry.size as f64 / denom as f64;
        if ratio >= 500.0 {
            findings.push(RiskFinding {
                severity: RiskSeverity::Critical,
                code: "ZIP_BOMB_RATIO",
                detail: format!(
                    "Extreme expansion ratio ({ratio:.0}x, {} uncompressed)",
                    format_bytes(entry.size)
                ),
            });
        } else if ratio >= 100.0 {
            findings.push(RiskFinding {
                severity: RiskSeverity::Warn,
                code: "HIGH_RATIO",
                detail: format!(
                    "High expansion ratio ({ratio:.0}x, {} uncompressed)",
                    format_bytes(entry.size)
                ),
            });
        }
    }

    // 7. Encrypted item notice
    if entry.encrypted {
        findings.push(RiskFinding {
            severity: RiskSeverity::Info,
            code: "ENCRYPTED",
            detail: "Entry is encrypted".to_string(),
        });
    }

    findings
}

/// Builds a complete pre-extraction security report for an archive.
pub fn build_security_report(
    entries: &[ArchiveEntry],
    physical_archive_size: u64,
) -> ArchiveSecurityReport {
    let mut report = ArchiveSecurityReport::default();
    let mut total_unpacked: u64 = 0;

    for entry in entries {
        total_unpacked = total_unpacked.saturating_add(entry.size);
        if entry.encrypted {
            report.encrypted_count += 1;
        }
        if entry.symlink_target.is_some() || entry.hardlink_target.is_some() {
            report.symlink_count += 1;
        }

        let findings = inspect_entry(entry);
        let mut max_sev: Option<RiskSeverity> = None;
        for f in &findings {
            match f.severity {
                RiskSeverity::Critical => {
                    report.critical_count += 1;
                    max_sev = Some(RiskSeverity::Critical);
                }
                RiskSeverity::Warn => {
                    report.warn_count += 1;
                    if max_sev != Some(RiskSeverity::Critical) {
                        max_sev = Some(RiskSeverity::Warn);
                    }
                }
                RiskSeverity::Info => {}
            }
        }

        if let Some(sev) = max_sev {
            report.flagged_entries.push(FlaggedEntry {
                path: entry.normalized_path.clone(),
                max_severity: sev,
                findings: findings
                    .into_iter()
                    .filter(|f| f.severity >= RiskSeverity::Warn)
                    .collect(),
            });
        }
    }

    let denom = physical_archive_size.max(4096) as f64;
    report.archive_expansion_ratio = total_unpacked as f64 / denom;

    // Sort critical first, then by path
    report.flagged_entries.sort_by(|a, b| {
        b.max_severity
            .cmp(&a.max_severity)
            .then_with(|| a.path.cmp(&b.path))
    });

    report
}

pub fn is_absolute_or_unc(path: &str) -> bool {
    if path.starts_with('/') || path.starts_with('\\') {
        return true;
    }
    let bytes = path.as_bytes();
    bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

pub fn has_parent_traversal(path: &str) -> bool {
    path.split(['/', '\\']).any(|seg| seg == "..")
}

pub fn contains_bidi_control(s: &str) -> bool {
    s.chars().any(|c| {
        matches!(
            c as u32,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        )
    })
}

pub fn is_double_extension_lure(path: &str) -> bool {
    let filename = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let parts: Vec<&str> = filename.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = parts[parts.len() - 1].to_ascii_lowercase();
    let prev = parts[parts.len() - 2].to_ascii_lowercase();
    DOUBLE_EXT_DANGER.contains(&last.as_str()) && DOUBLE_EXT_BAIT.contains(&prev.as_str())
}

/// Human-friendly byte formatter (IEC KiB/MiB/GiB).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}
