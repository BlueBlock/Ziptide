//! Subprocess client driving the local `ziptide` / `ZiptideC.exe` archive engine.
//!
//! All calls pass explicit argv arrays (never a shell) and bound preview memory strictly.

use std::env;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;

use crate::model::{normalize_archive_path, ArchiveEntry, ArchiveHeader, ArchiveModel};
use crate::preview::PreviewDocument;

/// Default maximum bytes read into memory for in-archive file previews (256 KiB).
pub const DEFAULT_PREVIEW_MAX_BYTES: usize = 256 * 1024;

/// Active enterprise policy and mitigation status reported by the local Ziptide engine.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PolicyStatusReport {
    #[serde(default)]
    pub policy_source: String,
    #[serde(default)]
    pub dynamic_code_mitigation: String,
    #[serde(default)]
    pub child_process_mitigation: String,
    #[serde(default)]
    pub write_zone_id_extract: u32,
    #[serde(default)]
    pub block_symlinks_on_extract: bool,
    #[serde(default)]
    pub max_extraction_size_mb: u32,
    #[serde(default)]
    pub max_expansion_ratio: u32,
    #[serde(default)]
    pub allowed_handlers: Vec<String>,
    #[serde(default)]
    pub blocked_handlers: Vec<String>,
    #[serde(default)]
    pub allowed_codecs: Vec<String>,
    #[serde(default)]
    pub blocked_codecs: Vec<String>,
    #[serde(skip)]
    pub raw_summary: String,
}

/// Handle to the local Ziptide CLI engine binary.
#[derive(Debug, Clone)]
pub struct ZiptideEngine {
    pub executable: PathBuf,
}

impl ZiptideEngine {
    /// Discovers the local `ziptide` (POSIX) or `ZiptideC.exe` (Windows) engine binary.
    pub fn discover(explicit: Option<&Path>) -> Result<Self, String> {
        if let Some(p) = explicit {
            if p.is_file() {
                return Ok(Self {
                    executable: p.to_path_buf(),
                });
            }
            return Err(format!("Specified engine not found: {}", p.display()));
        }

        if let Ok(env_path) = env::var("ZIPTIDE_ENGINE") {
            let p = PathBuf::from(env_path);
            if p.is_file() {
                return Ok(Self { executable: p });
            }
        }

        #[cfg(windows)]
        let candidates = ["ZiptideC.exe", "ziptide.exe"];
        #[cfg(not(windows))]
        let candidates = ["ziptide"];

        if let Ok(exe) = env::current_exe() {
            if let Some(dir) = exe.parent() {
                for name in candidates {
                    let sibling = dir.join(name);
                    if sibling.is_file() {
                        return Ok(Self {
                            executable: sibling,
                        });
                    }
                }
                if let Some(parent) = dir.parent() {
                    for name in candidates {
                        let parent_sibling = parent.join(name);
                        if parent_sibling.is_file() {
                            return Ok(Self {
                                executable: parent_sibling,
                            });
                        }
                    }
                }
            }
        }

        for name in candidates {
            if let Some(found) = find_in_path(name) {
                return Ok(Self { executable: found });
            }
        }

        Err(format!(
            "Could not locate local Ziptide engine ({}). Pass --engine <path> or install ziptide on PATH.",
            candidates.join(" / ")
        ))
    }

    /// Lists archive metadata and all entries via `l -slt -sccUTF-8 -bd`.
    pub fn list_archive(
        &self,
        archive: &Path,
        password: Option<&str>,
    ) -> Result<ArchiveModel, String> {
        let mut cmd = Command::new(&self.executable);
        cmd.arg("l")
            .arg("-slt")
            .arg("-sccUTF-8")
            .arg("-bd")
            .arg("-y");
        if let Some(pw) = password {
            cmd.arg(format!("-p{pw}"));
        } else {
            // Prevent interactive password prompt hang on encrypted-header archives
            cmd.arg("-p");
        }
        cmd.arg("--").arg(archive);
        cmd.stdin(Stdio::null());

        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke {}: {e}", self.executable.display()))?;

        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            let msg = extract_error_line(&stdout, &stderr);
            return Err(format!("Failed to open {}: {msg}", archive.display()));
        }

        let (mut header, entries) = parse_slt_output(&stdout);
        header.path = archive.to_path_buf();
        if header.physical_size == 0 {
            if let Ok(meta) = std::fs::metadata(archive) {
                header.physical_size = meta.len();
            }
        }
        Ok(ArchiveModel::from_parsed(header, entries))
    }

    /// Streams up to `max_bytes` of a single archive entry into memory without writing to disk.
    /// Terminates and reaps the child engine immediately once `max_bytes` is reached.
    pub fn preview_entry(
        &self,
        archive: &Path,
        entry: &ArchiveEntry,
        password: Option<&str>,
        max_bytes: usize,
    ) -> Result<PreviewDocument, String> {
        let mut cmd = Command::new(&self.executable);
        cmd.arg("x")
            .arg("-so")
            .arg("-spd")
            .arg("-bd")
            .arg("-y");
        if let Some(pw) = password {
            cmd.arg(format!("-p{pw}"));
        } else {
            cmd.arg("-p");
        }
        cmd.arg("--").arg(archive).arg(&entry.raw_path);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd
            .spawn()
            .map_err(|e| format!("Failed to spawn preview: {e}"))?;

        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Preview stdout unavailable".to_string())?;

        let mut buf = Vec::with_capacity(max_bytes.min(65536));
        let mut truncated = false;
        let mut chunk = [0u8; 8192];

        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let remaining = max_bytes.saturating_sub(buf.len());
                    if n > remaining {
                        buf.extend_from_slice(&chunk[..remaining]);
                        truncated = true;
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("Preview read failed: {e}"));
                }
            }
        }

        if truncated {
            let _ = child.kill();
            let _ = child.wait();
        } else {
            let status = child
                .wait()
                .map_err(|e| format!("Preview wait failed: {e}"))?;
            if !status.success() && buf.is_empty() {
                let mut err_text = String::new();
                if let Some(mut se) = child.stderr.take() {
                    let _ = se.read_to_string(&mut err_text);
                }
                return Err(format!(
                    "Cannot preview {} ({})",
                    entry.normalized_path,
                    extract_error_line("", &err_text)
                ));
            }
        }

        Ok(PreviewDocument::from_bytes(
            entry.normalized_path.clone(),
            entry.size,
            buf,
            truncated,
        ))
    }

    /// Extracts either the selected entry paths or the entire archive into `dest_dir`.
    pub fn extract(
        &self,
        archive: &Path,
        dest_dir: &Path,
        selected_raw_paths: &[String],
        password: Option<&str>,
    ) -> Result<String, String> {
        std::fs::create_dir_all(dest_dir)
            .map_err(|e| format!("Cannot create output directory {}: {e}", dest_dir.display()))?;

        let mut cmd = Command::new(&self.executable);
        cmd.arg("x").arg("-bd").arg("-y");
        if !selected_raw_paths.is_empty() {
            cmd.arg("-spd");
        }
        if let Some(pw) = password {
            cmd.arg(format!("-p{pw}"));
        }
        cmd.arg(format!("-o{}", dest_dir.display()));
        cmd.arg("--").arg(archive);
        for p in selected_raw_paths {
            cmd.arg(p);
        }
        cmd.stdin(Stdio::null());

        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke extract: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            return Err(format!(
                "Extract failed: {}",
                extract_error_line(&stdout, &stderr)
            ));
        }

        Ok(format!("Extracted to {}", dest_dir.display()))
    }

    /// Tests archive integrity via `t -bd`.
    pub fn test_archive(&self, archive: &Path, password: Option<&str>) -> Result<String, String> {
        let mut cmd = Command::new(&self.executable);
        cmd.arg("t").arg("-bd").arg("-y");
        if let Some(pw) = password {
            cmd.arg(format!("-p{pw}"));
        } else {
            cmd.arg("-p");
        }
        cmd.arg("--").arg(archive);
        cmd.stdin(Stdio::null());

        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke archive test: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            return Err(format!(
                "Integrity test FAILED: {}",
                extract_error_line(&stdout, &stderr)
            ));
        }
        Ok("Integrity test PASSED: Everything is Ok".to_string())
    }

    /// Creates a new archive from `source_path` using the requested format and compression level.
    pub fn create_archive(
        &self,
        source_path: &Path,
        dest_archive: &Path,
        format: &str,
        level: u8,
        password: Option<&str>,
        encrypt_headers: bool,
    ) -> Result<String, String> {
        if !source_path.exists() {
            return Err(format!("Source path does not exist: {}", source_path.display()));
        }

        let mut cmd = Command::new(&self.executable);
        cmd.arg("a")
            .arg("-bd")
            .arg("-y")
            .arg(format!("-t{format}"))
            .arg(format!("-mx={}", level.min(9)));
        if let Some(pw) = password.filter(|s| !s.is_empty()) {
            cmd.arg(format!("-p{pw}"));
            if encrypt_headers && format.eq_ignore_ascii_case("7z") {
                cmd.arg("-mhe=on");
            }
        }
        cmd.arg("--").arg(dest_archive).arg(source_path);
        cmd.stdin(Stdio::null());

        let out = cmd
            .output()
            .map_err(|e| format!("Failed to invoke archive creation: {e}"))?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success() {
            return Err(format!(
                "Archive creation failed: {}",
                extract_error_line(&stdout, &stderr)
            ));
        }

        Ok(format!("Created {}", dest_archive.display()))
    }

    /// Computes cryptographic and checksum hashes via `h -bd -scrc<alg>`.
    pub fn compute_hashes(&self, target: &Path) -> Vec<(String, String)> {
        let algorithms = ["SHA256", "SHA512", "CRC32", "BLAKE2sp", "BLAKE3", "XXH64"];
        let mut results = Vec::new();
        for alg in algorithms {
            let out = Command::new(&self.executable)
                .arg("h")
                .arg("-bd")
                .arg(format!("-scrc{alg}"))
                .arg("--")
                .arg(target)
                .stdin(Stdio::null())
                .output();
            if let Ok(output) = out {
                if output.status.success() {
                    let text = String::from_utf8_lossy(&output.stdout);
                    if let Some(digest) = parse_hash_output(&text, alg) {
                        results.push((alg.to_string(), digest));
                    }
                }
            }
        }
        results
    }

    /// Queries active enterprise policy and runtime mitigations from the local engine.
    pub fn query_policy_status(&self) -> PolicyStatusReport {
        // POSIX ziptide supports `--policy-status --json` directly
        if let Ok(out) = Command::new(&self.executable)
            .arg("--policy-status")
            .arg("--json")
            .stdin(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                if let Ok(mut parsed) = serde_json::from_str::<PolicyStatusReport>(&text) {
                    parsed.raw_summary = text.into_owned();
                    return parsed;
                }
            }
        }

        // Fallback (e.g. Windows ZiptideC.exe): capture `i` output security section
        if let Ok(out) = Command::new(&self.executable)
            .arg("i")
            .stdin(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut report = PolicyStatusReport {
                    policy_source: "Engine info (`i`)".to_string(),
                    ..Default::default()
                };
                if let Some(idx) = text.find("Sandbox:").or_else(|| text.find("Security & Policy:"))
                {
                    report.raw_summary = text[idx..].trim().to_string();
                } else {
                    report.raw_summary = "Active engine did not emit policy metadata.".to_string();
                }
                return report;
            }
        }

        PolicyStatusReport {
            policy_source: "unavailable".to_string(),
            raw_summary: "Unable to query policy status from local engine.".to_string(),
            ..Default::default()
        }
    }
}

/// Parses 7-Zip / Ziptide `l -slt` structured technical listing output.
pub fn parse_slt_output(stdout: &str) -> (ArchiveHeader, Vec<ArchiveEntry>) {
    let mut header = ArchiveHeader::default();
    let mut entries = Vec::new();

    let mut in_entries = false;
    let mut current: Option<ArchiveEntry> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim_end_matches('\r');

        if line == "----------" {
            in_entries = true;
            continue;
        }

        if !in_entries {
            if let Some((k, v)) = line.split_once(" = ") {
                match k.trim() {
                    "Type" => header.archive_type = v.trim().to_string(),
                    "Physical Size" => {
                        if let Ok(n) = v.trim().parse::<u64>() {
                            header.physical_size = n;
                        }
                    }
                    "Headers Size" => header.headers_size = v.trim().parse::<u64>().ok(),
                    "Method" => header.method = Some(v.trim().to_string()),
                    "Solid" => header.solid = Some(v.trim() == "+"),
                    "Blocks" => header.blocks = v.trim().parse::<u64>().ok(),
                    _ => {}
                }
            }
            continue;
        }

        if line.trim().is_empty() {
            if let Some(e) = current.take() {
                if !e.raw_path.is_empty() {
                    entries.push(e);
                }
            }
            continue;
        }

        if let Some((k, v)) = line.split_once(" = ") {
            let key = k.trim();
            let val = v.trim();
            if key == "Path" {
                if let Some(prev) = current.take() {
                    if !prev.raw_path.is_empty() {
                        entries.push(prev);
                    }
                }
                current = Some(ArchiveEntry {
                    raw_path: val.to_string(),
                    normalized_path: normalize_archive_path(val),
                    is_dir: false,
                    size: 0,
                    packed_size: None,
                    modified: String::new(),
                    attributes: String::new(),
                    mode: String::new(),
                    encrypted: false,
                    method: String::new(),
                    crc: String::new(),
                    host_os: String::new(),
                    symlink_target: None,
                    hardlink_target: None,
                });
                continue;
            }

            if let Some(entry) = current.as_mut() {
                match key {
                    "Folder" => entry.is_dir = val == "+",
                    "Size" => {
                        if let Ok(n) = val.parse::<u64>() {
                            entry.size = n;
                        }
                    }
                    "Packed Size" => {
                        if let Ok(n) = val.parse::<u64>() {
                            entry.packed_size = Some(n);
                        }
                    }
                    "Modified" => entry.modified = val.to_string(),
                    "Attributes" => {
                        entry.attributes = val.to_string();
                        if val.starts_with('D') {
                            entry.is_dir = true;
                        }
                    }
                    "Mode" => entry.mode = val.to_string(),
                    "Encrypted" => entry.encrypted = val == "+",
                    "Method" => entry.method = val.to_string(),
                    "CRC" => entry.crc = val.to_string(),
                    "Host OS" => entry.host_os = val.to_string(),
                    "Symbolic Link" if !val.is_empty() => {
                        entry.symlink_target = Some(val.to_string());
                    }
                    "Hard Link" if !val.is_empty() => {
                        entry.hardlink_target = Some(val.to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(e) = current.take() {
        if !e.raw_path.is_empty() {
            entries.push(e);
        }
    }

    (header, entries)
}

fn parse_hash_output(stdout: &str, alg: &str) -> Option<String> {
    let prefix_upper = format!("{} FOR DATA:", alg.to_ascii_uppercase());
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.to_ascii_uppercase().starts_with(&prefix_upper) {
            if let Some((_, val)) = trimmed.split_once(':') {
                let hex = val.trim();
                if !hex.is_empty() {
                    return Some(hex.to_string());
                }
            }
        }
    }
    None
}

fn extract_error_line(stdout: &str, stderr: &str) -> String {
    for src in [stderr, stdout] {
        for line in src.lines() {
            let t = line.trim();
            if t.starts_with("ERROR:")
                || t.contains("Cannot open")
                || t.contains("blocked by enterprise policy")
                || t.contains("limit exceeded")
                || t.contains("Wrong password")
                || t.contains("K7BaseInitialize Failed")
            {
                return t.to_string();
            }
        }
    }
    let fallback = stderr.trim();
    if !fallback.is_empty() {
        fallback.lines().next().unwrap_or(fallback).to_string()
    } else {
        "engine returned non-zero exit status".to_string()
    }
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let paths = env::var_os("PATH")?;
    for dir in env::split_paths(&paths) {
        let full = dir.join(binary_name);
        if full.is_file() {
            return Some(full);
        }
    }
    None
}
