//! Keyboard-first, zero-network, Omarchy-themed terminal UI library for Ziptide.
//!
//! `ziptide-tui` drives the local `ziptide` (Linux/macOS) or `ZiptideC.exe` (Windows)
//! engine strictly via argv subprocess calls so 100% of enterprise policies, OS runtime
//! mitigations, and archive codecs remain enforced at the core boundary.

pub mod app;
pub mod engine;
pub mod model;
pub mod preview;
pub mod security;
pub mod theme;
pub mod ui;
