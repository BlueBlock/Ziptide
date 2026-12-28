//! Safe read-only content preview formatter (UTF-8 text sanitization + hex dump).

/// Preview rendering mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewMode {
    Auto,
    Hex,
    Metadata,
}

/// Prepared preview payload safe to render in a terminal without escape injection.
#[derive(Debug, Clone)]
pub struct PreviewDocument {
    pub entry_path: String,
    pub total_entry_size: u64,
    pub bytes: Vec<u8>,
    pub truncated: bool,
    pub is_binary: bool,
}

impl PreviewDocument {
    pub fn from_bytes(
        entry_path: String,
        total_entry_size: u64,
        bytes: Vec<u8>,
        truncated: bool,
    ) -> Self {
        let is_binary = detect_binary(&bytes);
        Self {
            entry_path,
            total_entry_size,
            bytes,
            truncated,
            is_binary,
        }
    }

    /// Formats the preview as sanitized lines according to the requested mode.
    pub fn format_lines(&self, mode: PreviewMode) -> Vec<String> {
        let use_hex = match mode {
            PreviewMode::Hex => true,
            PreviewMode::Auto => self.is_binary,
            PreviewMode::Metadata => false,
        };

        if use_hex {
            format_hex_dump(&self.bytes)
        } else {
            format_sanitized_text(&self.bytes)
        }
    }
}

/// Detects binary content by inspecting up to the first 8 KiB for NUL bytes or a
/// high proportion of non-printable control characters.
pub fn detect_binary(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(8192)];
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        return true;
    }
    let mut suspicious = 0usize;
    for &b in sample {
        if b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t' | 0x0C) {
            suspicious += 1;
        }
    }
    (suspicious * 100) / sample.len() >= 15
}

/// Sanitizes untrusted UTF-8 text so archive contents can never inject ANSI/OSC
/// escape sequences or control characters into the user's terminal.
pub fn format_sanitized_text(bytes: &[u8]) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    let mut lines = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let mut clean = String::with_capacity(raw_line.len());
        let mut chars = raw_line.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                // Strip ANSI CSI/OSC escape sequence if present, otherwise replace ESC
                if let Some(&'[') = chars.peek() {
                    chars.next();
                    for seq_ch in chars.by_ref() {
                        if ('@'..='~').contains(&seq_ch) {
                            break;
                        }
                    }
                    continue;
                }
                clean.push_str("\\x1b");
            } else if c == '\t' {
                clean.push_str("    ");
            } else if c.is_control() {
                clean.push('\u{FFFD}');
            } else {
                clean.push(c);
            }
        }
        lines.push(format!("{:>4} │ {}", idx + 1, clean));
    }
    if lines.is_empty() {
        lines.push("(empty file)".to_string());
    }
    lines
}

/// Renders a standard 16-byte-per-row canonical hex + ASCII dump.
pub fn format_hex_dump(bytes: &[u8]) -> Vec<String> {
    if bytes.is_empty() {
        return vec!["(empty file)".to_string()];
    }
    let mut lines = Vec::with_capacity(bytes.len().div_ceil(16));
    for (row_idx, chunk) in bytes.chunks(16).enumerate() {
        let offset = row_idx * 16;
        let mut hex_part = String::with_capacity(50);
        let mut ascii_part = String::with_capacity(16);
        for i in 0..16 {
            if i == 8 {
                hex_part.push(' ');
            }
            if let Some(&b) = chunk.get(i) {
                hex_part.push_str(&format!("{b:02x} "));
                let ch = if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                };
                ascii_part.push(ch);
            } else {
                hex_part.push_str("   ");
                ascii_part.push(' ');
            }
        }
        lines.push(format!("{offset:08x}  {hex_part} |{ascii_part}|"));
    }
    lines
}
