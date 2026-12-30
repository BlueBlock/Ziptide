use std::path::{Path, PathBuf};

use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ziptide_tui::app::{ActiveOverlay, App, CreateModalState, ExtractModalState, ScreenMode};
use ziptide_tui::engine::{parse_slt_output, ZiptideEngine};
use ziptide_tui::model::{
    archive_stem, diff_archives, normalize_archive_path, plan_smart_extract_dir, ArchiveEntry,
    ArchiveHeader, ArchiveModel, DiffKind,
};
use ziptide_tui::preview::{detect_binary, format_hex_dump, format_sanitized_text, PreviewDocument, PreviewMode};
use ziptide_tui::security::{build_security_report, inspect_entry, RiskSeverity};
use ziptide_tui::ui;

fn make_entry(raw: &str, is_dir: bool, size: u64, packed: Option<u64>, crc: &str) -> ArchiveEntry {
    ArchiveEntry {
        raw_path: raw.to_string(),
        normalized_path: normalize_archive_path(raw),
        is_dir,
        size,
        packed_size: packed,
        modified: "2026-12-28 12:00:00".to_string(),
        attributes: if is_dir { "D" } else { "A" }.to_string(),
        mode: String::new(),
        encrypted: false,
        method: "LZMA2".to_string(),
        crc: crc.to_string(),
        host_os: "Unix".to_string(),
        symlink_target: None,
        hardlink_target: None,
    }
}

#[test]
fn parses_slt_output_and_builds_virtual_tree() {
    let sample = "\
Ziptide 1.1.0 (x64)
--
Path = /tmp/demo.7z
Type = 7z
Physical Size = 1234
Headers Size = 140
Method = LZMA2:12
Solid = +
Blocks = 1

----------
Path = project/src/main.rs
Size = 512
Packed Size = 200
Modified = 2026-12-28 10:00:00
Attributes = A
CRC = DEADBEEF
Encrypted = -
Method = LZMA2:12

Path = project/README.md
Size = 100
Packed Size = 80
Modified = 2026-12-28 10:00:00
Attributes = A
CRC = 11223344
Encrypted = +
Method = LZMA2:12 7zAES

Path = project/link_out
Size = 0
Attributes = L
Symbolic Link = ../outside
";

    let (header, entries) = parse_slt_output(sample);
    assert_eq!(header.archive_type, "7z");
    assert_eq!(header.physical_size, 1234);
    assert_eq!(header.solid, Some(true));
    assert_eq!(entries.len(), 3);
    assert!(entries[1].encrypted);
    assert_eq!(entries[2].symlink_target.as_deref(), Some("../outside"));

    let model = ArchiveModel::from_parsed(header, entries);
    // Root synthesizes implicit `project/` folder with rolled-up counts & bubbled risk
    let root_rows = model.list_dir("");
    assert_eq!(root_rows.len(), 1);
    assert_eq!(root_rows[0].name, "project");
    assert!(root_rows[0].is_dir);
    assert_eq!(root_rows[0].file_count, 3);
    assert_eq!(root_rows[0].size, 612);
    assert!(root_rows[0].encrypted);
    assert_eq!(root_rows[0].max_risk, Some(RiskSeverity::Critical));

    // Inside `project/` we see `..`, `src/`, `link_out`, `README.md`
    let proj_rows = model.list_dir("project");
    assert_eq!(proj_rows[0].name, "..");
    assert!(proj_rows[0].is_parent_link);
    assert_eq!(proj_rows[1].name, "src");
    assert!(proj_rows[1].is_dir);

    // Fuzzy search finds deeply nested `main.rs`
    let hits = model.fuzzy_search("mrs");
    assert!(!hits.is_empty());
    assert_eq!(hits[0].full_path, "project/src/main.rs");
}

#[test]
fn smart_extract_detects_single_root_vs_loose_files() {
    let base = Path::new("/tmp/downloads");

    // Single top-level folder -> extract directly into base (no double-nesting)
    let single_root = vec![
        make_entry("myproj/a.txt", false, 10, Some(10), "1"),
        make_entry("myproj/sub/b.txt", false, 20, Some(20), "2"),
    ];
    assert_eq!(
        plan_smart_extract_dir(Path::new("/dl/myproj.tar.zst"), &single_root, base, true),
        PathBuf::from("/tmp/downloads")
    );

    // Multiple root files -> wrap in archive stem (stripping .tar.zst)
    let loose = vec![
        make_entry("a.txt", false, 10, Some(10), "1"),
        make_entry("b.txt", false, 20, Some(20), "2"),
    ];
    assert_eq!(
        plan_smart_extract_dir(Path::new("/dl/bundle.tar.zst"), &loose, base, true),
        PathBuf::from("/tmp/downloads/bundle")
    );

    // Smart extract disabled -> always direct
    assert_eq!(
        plan_smart_extract_dir(Path::new("/dl/bundle.tar.zst"), &loose, base, false),
        PathBuf::from("/tmp/downloads")
    );

    assert_eq!(archive_stem(Path::new("foo-1.2.tar.xz")), "foo-1.2");
    assert_eq!(archive_stem(Path::new("backup.7z")), "backup");
}

#[test]
fn security_inspector_flags_traversal_abs_bidi_symlinks_double_ext_and_zipbomb() {
    let mut e_trav = make_entry("../evil.txt", false, 5, Some(5), "1");
    e_trav.raw_path = "../evil.txt".to_string();
    assert!(inspect_entry(&e_trav)
        .iter()
        .any(|f| f.severity == RiskSeverity::Critical && f.code == "PATH_TRAVERSAL"));

    let e_abs = make_entry("/etc/passwd", false, 5, Some(5), "1");
    assert!(inspect_entry(&e_abs)
        .iter()
        .any(|f| f.severity == RiskSeverity::Critical && f.code == "ABS_PATH"));

    let e_win_abs = make_entry("C:\\Windows\\System32\\cmd.exe", false, 5, Some(5), "1");
    assert!(inspect_entry(&e_win_abs)
        .iter()
        .any(|f| f.severity == RiskSeverity::Critical && f.code == "ABS_PATH"));

    let e_bidi = make_entry("invoice_\u{202E}fdp.exe", false, 5, Some(5), "1");
    assert!(inspect_entry(&e_bidi)
        .iter()
        .any(|f| f.severity == RiskSeverity::Critical && f.code == "BIDI_SPOOF"));

    let mut e_sym = make_entry("docs/escape", false, 0, Some(0), "");
    e_sym.symlink_target = Some("/etc/shadow".to_string());
    assert!(inspect_entry(&e_sym)
        .iter()
        .any(|f| f.severity == RiskSeverity::Critical && f.code == "DANGEROUS_SYMLINK"));

    let e_lure = make_entry("quarterly_report.pdf.exe", false, 500, Some(200), "2");
    assert!(inspect_entry(&e_lure)
        .iter()
        .any(|f| f.severity == RiskSeverity::Warn && f.code == "DOUBLE_EXT"));

    let e_bomb = make_entry("zeros.bin", false, 50 * 1024 * 1024, Some(4096), "3");
    assert!(inspect_entry(&e_bomb)
        .iter()
        .any(|f| f.severity == RiskSeverity::Critical && f.code == "ZIP_BOMB_RATIO"));

    let e_safe = make_entry("docs/readme.md", false, 1200, Some(600), "4");
    assert!(inspect_entry(&e_safe).is_empty());

    let report = build_security_report(&[e_trav, e_lure, e_safe], 8192);
    assert_eq!(report.critical_count, 1);
    assert_eq!(report.warn_count, 1);
    assert_eq!(report.flagged_entries.len(), 2);
}

#[test]
fn preview_strips_ansi_escape_injection_and_formats_hex() {
    let malicious = b"hello \x1b[31mRED\x1b[0m\tworld\nsecond";
    assert!(!detect_binary(malicious));
    let lines = format_sanitized_text(malicious);
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("hello RED    world"));
    assert!(!lines[0].contains('\x1b'));

    let bin = b"\x7fELF\x02\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00";
    assert!(detect_binary(bin));
    let doc = PreviewDocument::from_bytes("a.out".to_string(), 16, bin.to_vec(), false);
    let hex_lines = doc.format_lines(PreviewMode::Auto);
    assert_eq!(hex_lines.len(), 1);
    assert!(hex_lines[0].starts_with("00000000  7f 45 4c 46"));
    assert!(hex_lines[0].contains("|.ELF............|"));
    assert_eq!(format_hex_dump(b""), vec!["(empty file)".to_string()]);
}

#[test]
fn diff_archives_classifies_added_removed_modified_and_unchanged() {
    let old_m = ArchiveModel::from_parsed(
        ArchiveHeader::default(),
        vec![
            make_entry("same.txt", false, 10, Some(10), "AAAA"),
            make_entry("changed.txt", false, 10, Some(10), "BBBB"),
            make_entry("deleted.txt", false, 5, Some(5), "CCCC"),
        ],
    );
    let new_m = ArchiveModel::from_parsed(
        ArchiveHeader::default(),
        vec![
            make_entry("same.txt", false, 10, Some(10), "AAAA"),
            make_entry("changed.txt", false, 12, Some(11), "DDDD"),
            make_entry("added.txt", false, 20, Some(15), "EEEE"),
        ],
    );

    let diff = diff_archives(&old_m, &new_m);
    assert_eq!(diff.len(), 4);
    assert_eq!(diff[0].path, "added.txt");
    assert_eq!(diff[0].kind, DiffKind::Added);
    assert_eq!(diff[1].path, "changed.txt");
    assert_eq!(diff[1].kind, DiffKind::Modified);
    assert_eq!(diff[2].path, "deleted.txt");
    assert_eq!(diff[2].kind, DiffKind::Removed);
    assert_eq!(diff[3].path, "same.txt");
    assert_eq!(diff[3].kind, DiffKind::Unchanged);
}

#[test]
fn headless_ratatui_renders_all_screens_and_modals_without_panic() {
    let engine = ZiptideEngine {
        executable: PathBuf::from("__ziptide_nonexistent_test_engine__"),
    };
    let mut app = App::new(engine);
    app.archive = Some(ArchiveModel::from_parsed(
        ArchiveHeader {
            path: PathBuf::from("sample.7z"),
            archive_type: "7z".to_string(),
            physical_size: 4096,
            ..Default::default()
        },
        vec![
            make_entry("src/lib.rs", false, 2048, Some(900), "1111"),
            make_entry("../escape.txt", false, 10, Some(10), "2222"),
        ],
    ));
    app.refresh_archive_rows();

    for (w, h) in [(120, 34), (72, 24)] {
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).unwrap();

        app.screen = ScreenMode::LocalPicker;
        app.overlay = ActiveOverlay::None;
        terminal.draw(|f| ui::draw(f, &app)).unwrap();

        app.screen = ScreenMode::ArchiveBrowser;
        for overlay in [
            ActiveOverlay::None,
            ActiveOverlay::Help,
            ActiveOverlay::PolicyDrawer,
            ActiveOverlay::SecurityDrawer { scroll: 0 },
            ActiveOverlay::ChecksumDrawer {
                target: "sample.7z".to_string(),
                rows: vec![("SHA256".to_string(), "deadbeef".to_string())],
                loading: false,
            },
            ActiveOverlay::ExtractModal(ExtractModalState {
                dest_dir: "/tmp/out".to_string(),
                smart_extract: true,
                selected_only: false,
                password: String::new(),
                focused_field: 0,
            }),
            ActiveOverlay::CreateModal(CreateModalState {
                source_path: "/tmp/src".to_string(),
                output_path: "/tmp/out.7z".to_string(),
                format_index: 0,
                level: 5,
                password: String::new(),
                encrypt_headers: true,
                focused_field: 1,
            }),
        ] {
            app.overlay = overlay;
            terminal.draw(|f| ui::draw(f, &app)).unwrap();
        }

        app.screen = ScreenMode::DiffView;
        app.overlay = ActiveOverlay::None;
        terminal.draw(|f| ui::draw(f, &app)).unwrap();
    }
}

#[test]
fn live_engine_roundtrip_preview_extract_test_hash_and_diff() {
    let explicit = std::env::var_os("ZIPTIDE_TEST_ENGINE").map(PathBuf::from);
    let engine = match explicit {
        Some(p) if p.is_file() => ZiptideEngine { executable: p },
        _ => {
            // Try local Windows Release build output if present; otherwise skip cleanly
            let repo_win = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../Output/Binaries/Release/x64/NanaZip.Universal.Console.exe");
            if repo_win.is_file() {
                ZiptideEngine {
                    executable: repo_win,
                }
            } else if let Ok(found) = ZiptideEngine::discover(None) {
                found
            } else {
                return;
            }
        }
    };

    let tmp = std::env::temp_dir().join(format!("ziptide_tui_it_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let src_dir = tmp.join("payload");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(
        src_dir.join("hello.txt"),
        "Hello from Ziptide TUI integration test!\nLine 2\n",
    )
    .unwrap();
    std::fs::write(src_dir.join("big.txt"), "A".repeat(4096)).unwrap();

    let arc1 = tmp.join("v1.7z");
    engine
        .create_archive(&src_dir, &arc1, "7z", 5, None, false)
        .expect("create v1.7z");

    let model1 = engine.list_archive(&arc1, None).expect("list v1.7z");
    assert_eq!(model1.header.archive_type, "7z");
    assert_eq!(model1.total_file_count(), 2);

    // Bounded preview truncation check (read strictly 32 bytes from 4096-byte entry)
    let big_entry = model1
        .entries
        .iter()
        .find(|e| e.normalized_path.ends_with("big.txt"))
        .expect("big.txt entry");
    let preview = engine
        .preview_entry(&arc1, big_entry, None, 32)
        .expect("preview big.txt");
    assert_eq!(preview.bytes.len(), 32);
    assert!(preview.truncated);

    // Test integrity
    let test_msg = engine.test_archive(&arc1, None).expect("test archive");
    assert!(test_msg.contains("PASSED"));

    // Extract with Smart Extract
    let out_dir = tmp.join("extracted");
    let effective = plan_smart_extract_dir(&arc1, &model1.entries, &out_dir, true);
    engine
        .extract(&arc1, &effective, &[], None)
        .expect("extract");
    assert!(effective.join("payload").join("hello.txt").is_file());

    // Hash check
    let hashes = engine.compute_hashes(&arc1);
    assert!(
        hashes.iter().any(|(alg, _)| alg == "SHA256"),
        "Expected SHA256 digest in {hashes:?}"
    );

    // Diff v1 vs v2
    std::fs::write(src_dir.join("added.txt"), "new file").unwrap();
    let arc2 = tmp.join("v2.7z");
    engine
        .create_archive(&src_dir, &arc2, "7z", 5, None, false)
        .expect("create v2.7z");
    let model2 = engine.list_archive(&arc2, None).expect("list v2.7z");
    let diff = diff_archives(&model1, &model2);
    assert!(diff
        .iter()
        .any(|d| d.path.ends_with("added.txt") && d.kind == DiffKind::Added));

    let _ = std::fs::remove_dir_all(&tmp);
}
