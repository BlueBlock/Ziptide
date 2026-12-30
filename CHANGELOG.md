# Changelog

All notable changes to **Ziptide** are documented in this file.

## [1.3.0] - 2026-12-30

### Native macOS SwiftUI App (`Ziptide.app`), Quick Look & Finder Actions
- **Universal2 SwiftUI Desktop App (`macos/`, `arm64` + `x86_64`, ~17 MiB):** Lightweight zero-telemetry macOS archive manager (zero Electron/WebView bloat, native Dark/Light Mode) bundling the zero-network Universal2 `ziptide` engine and `ziptide-tui` via argv-only `Process` pipelines. Supports drag-and-drop archive browsing & compression, smart single-root extraction (including transparent two-layer `.tar.zst`/`.tar.gz`/`.tar.xz`/`.tar.bz2` streaming), `.tar.zst`/`.7z`/`.zip` creation with optional `-mhe=on` header encryption, 256 KiB ANSI-sanitized in-memory text/hex preview, pre-extraction security inspector, checksum inspector, and live Enterprise MDM policy viewer.
- **Native UTI File Associations & Finder Right-Click Actions:** Registers UTIs for `.7z`, `.zip`, `.rar`, `.tar.*`, `.zst`, `.lz4`, `.br`, `.iso`, `.cab`, `.wim`, `.deb`, `.rpm`, `.squashfs`, and `.cpio` alongside native `NSServices` (*Extract Here (Smart)*, *Extract to Folder*, *Compress to .tar.zst / .7z / .zip*, *Verify Checksum*), plus a zero-sudo Finder Quick Actions installer (`packaging/macos/quick-actions/install-quick-actions.sh`).
- **Quick Look Preview Extension (`ZiptideQuickLook.appex`):** Universal2 sandboxed zero-network data-based `QLPreviewProvider` rendering an offline, Dark/Light-aware HTML archive tree, sizes, compression ratio, encryption flags, and security findings when pressing `Space` in Finder without extracting to disk.
- **Enterprise MDM, Homebrew & Universal2 `.dmg` / `.pkg` Releases:** Ships an Apple Configuration Profile (`packaging/macos/io.github.blueblock.ziptide.mobileconfig`, domain `io.github.blueblock.ziptide` for Jamf Pro, Kandji, Mosyle, and Microsoft Intune), Homebrew Formula (`Formula/ziptide.rb`) & Cask (`Casks/ziptide-app.rb`), drag-to-Applications `.dmg`, and silent MDM `.pkg` (`sudo installer -pkg ... -target /`) with SHA-256 checksums and SLSA build provenance attestations.

### Arch Linux / Omarchy AUR Packaging
- Populated verified `v1.2.0` release SHA-256 checksums in `packaging/linux/arch/ziptide/PKGBUILD` and `ziptide-bin/PKGBUILD`.

## [1.2.0] - 2026-12-29

### Automatic App Reopen After Windows MSI Updates (`Ziptide.App`)
- **External Updates (`winget upgrade`, `ZiptideCtl update --install`, manual `.msi`):** Registers `Ziptide.App` with Win32 `RegisterApplicationRestart` (`RESTART_NO_CRASH | RESTART_NO_HANG`) on launch, archive open, and archive close so Windows Restart Manager automatically reopens `Ziptide.App` (and restores the open archive via `-open`) **only if it was already open** during the update. Silent/unattended GPO installs when closed never open the UI.
- **In-App Self-Update Relaunch:** Clicking *Check for Updates → Install Update* spawns an injection-proof, env-var-only non-elevated (Medium-IL) helper that waits for `Ziptide.App` to close, runs `msiexec` with properly quoted arguments, and reopens `Ziptide.App` (restoring the open archive if present) only on exit code `0` or `3010`.

### Cross-Platform POSIX Core Engine (`ziptide` CLI — Linux & macOS)
- **Monolithic Zero-Network POSIX Engine (`posix/`):** Builds native `ziptide` binaries for Linux (`x86_64`, `aarch64`) and macOS (Universal2 `arm64` + `x86_64`) directly from `NanaZip.Core`, `NanaZip.ZS.Codecs`, and `NanaZip.Universal` Console — supporting 70+ archive formats (`7z`, `zip`, `tar`, `zstd`, `lz4`, `brotli`, `xz`, `rar`/`rar5`, `iso`, `wim`, `squashfs`, `cab`, `deb`, `rpm`) with zero network imports (enforced by static `audit_zero_network.sh` checks in CI).
- **Enterprise Governance & Runtime Hardening:** Enforces fail-closed root-owned `/etc/ziptide/policy.toml` (`O_NOFOLLOW` + `fstat` ownership/mode verification) on Linux and MDM Managed Preferences (`io.github.blueblock.ziptide`) on macOS, enables Linux `PR_SET_MDWE` + `NO_NEW_PRIVS` + seccomp-bpf child-process blocking, enforces zip-bomb/symlink gates, and propagates `user.xdg.origin.url` / `com.apple.quarantine` xattrs onto extracted files.
- **Completions & Man Page:** Ships `bash`, `zsh`, and `fish` completions plus `ziptide(1)`.

### Cross-Platform Keyboard-First TUI (`ziptide browse` / `ziptide-tui`)
- **Pure-Rust Zero-Network Terminal UI (`tui/`):** ~810 KiB binary for Linux (`x86_64`, `aarch64`), macOS (Universal2), and Windows Terminal (`x64`, `arm64`), launched seamlessly via `ziptide browse [archive|--diff a b]` or `ziptide` with no arguments on an interactive TTY.
- **Omarchy Theme Harmony & Safe Inspection:** Inherits terminal ANSI 16-color palettes (`Color::Reset` backgrounds), provides Vim navigation (`j`/`k`/`h`/`l`), live `/` fuzzy search, ANSI-sanitized 256 KiB memory-capped previews and hex dumps, smart single-root extraction, archive diffing, multi-algorithm checksums, and a pre-extraction security inspector while delegating every operation to the local `ziptide`/`ZiptideC.exe` engine so enterprise policies always remain enforced.

### Linux / Omarchy Desktop Integration & Native Packaging (`.deb`, `.rpm`, AUR)
- **Freedesktop `.desktop`, MIME & Icons:** Ships `io.github.blueblock.ziptide.desktop` (`Exec=ziptide browse %f`, `StartupWMClass=ziptide-tui`) with full archive `MimeType=` registrations and `48x48`, `128x128`, and `256x256` hicolor PNG icons.
- **Omarchy / Hyprland & File Manager Actions:** Adds unified zero-network `ziptide-menu` (`walker --dmenu`, `fuzzel`, `rofi`, `wofi`, `fzf` + transparent two-layer `.tar.zst`/`.tar.gz`/`.tar.xz`/`.tar.bz2` smart extraction/compression), `hyprland-ziptide.conf` floating window rules, Nautilus (`python-nautilus`), Dolphin KIO ServiceMenu, Thunar `uca.xml`, Nemo `.nemo_action` definitions, and a zero-sudo `install-user-integrations.sh` helper.
- **Native Distro Packages:** Adds Arch/Omarchy AUR `PKGBUILD`s (`ziptide` and `ziptide-bin`) and CI-built reproducible Debian/Ubuntu `.deb` and Fedora/RHEL `.rpm` packages (`x86_64` & `aarch64`) with SHA-256 checksums and SLSA build provenance attestations.

## [1.1.0] - 2026-12-28

### Modern WinUI 3 Desktop UI (.NET 11)
- **Native Windows 11 Fluent 2 / Mica Archive Manager (`Ziptide.App.exe`):** Ships self-contained inside both the WiX v5 MSI (`App\Ziptide.App.exe`) and the Full `.msixbundle`, with a labeled Fluent 2 command bar, breadcrumb navigation, sortable archive browser, live LPAC/Pure-Rust Security Inspector, safe read-only LPAC text preview, and modern Extract/Create/Hash/Policies dialogs.

### Opt-In SHA-256 Verified MSI Updater & Enterprise Update GPOs
- **Privacy-Respecting Update Check & Self-Updater (`WinHTTP` + Windows CNG):** Passive 24-hour cached update check in `Ziptide.App` (with in-app toggle and titlebar update pill) plus opt-in **Install Update** / `ZiptideCtl update --install` that downloads the matching `x64`/`arm64` `.msi`, verifies its SHA-256 digest strictly against `SHA256SUMS.txt` (or an Enterprise manifest `msi_sha256`), and launches `msiexec.exe /i <msi> /qb /norestart`.
- **Zero-Network Archive Engine Guarantee Preserved:** All native/Rust archive-parsing, LPAC sandbox, Pure-Rust codec, shell-extension, and CLI (`ZiptideC.exe` / `ZiptideG.exe` / `Ziptide.exe`) binaries remain strictly network-free, enforced by Tier 1 PE import audits in CI.
- **New Update GPO Policies (`HKLM\Software\Policies\BlueBlock\Ziptide`):** Added `DisableUpdateCheck`, `DisableSelfUpdate`, and `UpdateFeedUrl` (internal corporate JSON manifest over OS proxy & AD CS Trusted Roots) to `Documents/PolicyDefinitions/Ziptide.admx` and `en-US/Ziptide.adml`.

### Zero-SDK Windows 11 Top-Level Context Menu & Companion Admin CLI
- **Native Sparse MSIX Packing & Signing (Zero Windows SDK Required):** Built OS-native `AppxPackaging.dll` (`IAppxFactory`) + `mssign32.dll::SignerSignEx2` (`AppxSip.dll`) Sparse MSIX registration (`BlueBlock.Ziptide.Shell`, dedicated CLSID `8B6D2E41-5C9A-4F18-93E7-2A1D6F8C4E39`) directly into `Ziptide.App` Settings and `ZiptideCtl` — supporting `--self-sign` (auto-creates local cert + 1-time UAC trust), `--cert-thumbprint` (SHA-256 or SHA-1 for Enterprise AD CS / BYOC), and `--dev-mode`.
- **Companion Admin CLI (`ZiptideCtl.exe`):** Installed alongside `Ziptide.App.exe` on machine `PATH` (sharing the `.NET 11` runtime) with `--json`, `--dry-run`, and deterministic exit codes (`0`/`1`/`2`) for `update`, `shell-menu`, `policy`, and `doctor`.
- **Pre-Built Sparse MSIX Artifacts & Upgraded Signing Script:** CI now publishes unsigned `Ziptide-<ver>-x64-sparse.msix` and `arm64-sparse.msix` alongside the Full `.msixbundle` and MSIs; `scripts/Sign-ZiptideMsix.ps1` now supports both `.msixbundle` and single `.msix` packages, SHA-256/SHA-1 thumbprints, and `-SelfSign`.

## [1.0.0] - 2026-12-27

Initial Windows Enterprise release of **Ziptide** — an independently maintained, zero-telemetry, build-from-source file archiver forked from [NanaZip](https://github.com/M2Team/NanaZip) and [7-Zip](https://7-zip.org/).

### Out-of-Process LPAC Sandbox, Structural Risk Gate & Pure-Rust Codecs
- **Windows LPAC / AppContainer Archive Parser Sandbox (`Ziptide.Sandbox.Broker.dll` + `Ziptide.Sandbox.Worker.exe`):** Isolates untrusted `IInArchive` parsing in a zero-capability LPAC/AppContainer worker process with Win32k system-call lockdown, Arbitrary Code Guard (ACG), child-process restriction, and Job Object memory/process caps (`SandboxMode = Auto` by default; fail-closed `Enforce` available via GPO).
- **Memory-Safe Pure-Rust Everyday Codecs (`Ziptide.RustCodecs.dll`):** Pure-Rust (zero C dependencies) `IInArchive` / `IInArchiveGetStream` handlers for `zip`, `tar`, `gzip`, and `zstd` (including NTFS `0x000A`, Extended Timestamp `0x5455`, and Info-ZIP Unix timestamps), controlled via `RustParsersMode` GPO (`Prefer` default with transparent LPAC 7-Zip fallback for encrypted/Deflate64/exotic archives, `StrictOnly` fail-closed, or `Disabled`).
- **Pre-Extraction Structural Risk Analyzer:** Blocks critical archive attacks before extraction by default (`RiskPolicyMode = BlockCritical`): path traversal (`..`), absolute drive/UNC/NT device paths, NUL/control characters, reserved Windows DOS device names, and Unicode BiDi override spoofing. Additional GPO-controlled defenses (`RiskPolicyMode = BlockSuspicious`, `BlockSymlinks`, `BlockAltStreams`, `MaxWorkerMemoryMB`, `MaxExtractionSizeMB`, `MaxExpansionRatio`) guard against symlinks, NTFS Alternate Data Streams, polyglot archive offsets, filename collisions, double-extension lures, and zip bombs.
- **Expanded Enterprise GPO & Hardening Baseline:** Updated `Documents/PolicyDefinitions/Ziptide.admx`, `en-US/Ziptide.adml`, `Documents/Policies.md`, `packaging/windows/Hardened-Workstation-Baseline.reg`, and `Set-ZiptideHardenedBaseline.ps1` with all sandbox, structural risk, zip-bomb, and pure-Rust parser policies.

### Core Engine & Upstream Sync
- Synchronized with upstream **7-Zip 26.06**, **7-Zip-zstd**, **RHash v1.4.7**, **BLAKE3 1.8.7**, **Brotli v1.2.1**, **Zstandard v1.6.0**, **LZ4 v1.11.1**, **xxHash v0.8.4**, and upstream CVE fixes (including CVE-2025-0411, CVE-2025-11001, CVE-2025-11002, and CVE-2026-58052).
- Preserved all inherited security mitigations: Control Flow Guard (CFG), CET Shadow Stack, strict handle checks, Arbitrary Code Guard (ACG / disabled dynamic code generation in Release builds), child-process creation blocking on CLI and SFX components, and Mark-of-the-Web (`Zone.Identifier`) ADS propagation.

### Zero Telemetry & Store Removal
- Completely removed Microsoft Store Licensing API (`Windows.Services.Store` / `StoreContext`), Sponsor Edition UI (`SponsorPage`), toolbar triggers, and Store product IDs.
- Guaranteed zero outbound background network requests, zero analytics, and zero automatic update checks — verified automatically in CI via PE binary import and string hygiene checks.

### Independent Identity & Side-by-Side Isolation
- Assigned independent MSIX package identities (`BlueBlock.Ziptide` / `BlueBlock.ZiptidePreview`) and fresh File Explorer Shell Extension COM CLSIDs so Ziptide coexists cleanly alongside NanaZip or 7-Zip.
- Isolated enterprise Group Policy settings under `HKLM\Software\Policies\BlueBlock\Ziptide` with dedicated ADMX/ADML templates (`Documents/PolicyDefinitions/Ziptide.admx` and `en-US/Ziptide.adml`).
- Isolated per-user application settings under `HKCU\Software\BlueBlock\Ziptide`.
- Rebranded UI dialogs, CLI usage/banners (`ZiptideC`), and PE `VERSIONINFO` metadata to Ziptide / BlueBlock.

### Enterprise Packaging & Deployment
- **WiX v5 Per-Machine MSI (`x64` & `arm64`):**
  - Installs `Ziptide.exe`, `ZiptideC.exe`, and `ZiptideG.exe` to `C:\Program Files\Ziptide\` and registers the install directory on system `PATH`.
  - Enforces Windows 10 version 2004 (Build 19041) / Windows 11 / Windows Server 2022+ (`x64` and `arm64`).
  - Registers archive file associations (opt-out via `REGISTER_FILE_ASSOCIATIONS=0`) and cascading File Explorer `IExplorerCommand` context menus (opt-out via `REGISTER_CONTEXT_MENU=0`).
  - Fixed GUI progress invocation so `Ziptide.exe` reliably launches `ZiptideG.exe` in MSI deployments.
- **Turnkey AD CS MSIX Repacking & Signing (`scripts/Sign-ZiptideMsix.ps1`):**
  - Automatically extracts the `.msixbundle` and inner `.msix` packages, patches `<Identity Publisher="..." />` to match the organization's AD CS code-signing certificate Subject DN, repacks, signs with SHA-256 (plus optional RFC 3161 timestamping), and verifies the signed bundle.
- **Enterprise Governance & Hardening Kit:**
  - Added `Documents/EnterpriseDeployment.md` and the opt-in Hardened Workstation GPO Baseline (`packaging/windows/Hardened-Workstation-Baseline.reg`).

### Original Artwork, Build Hygiene & Supply-Chain Security
- Replaced all upstream CC BY-ND 4.0 artwork with 100% original MIT-licensed Ziptide icons generated from `Assets/ZiptideSources/` and removed dead upstream docs, screenshots, website files, and `NanaZip.ExtensionPackage/`.
- Removed the checked-in precompiled `NanaZip.Build.Tasks.dll`; CI compiles `NanaZip.Build.Tasks` from source prior to building native binaries.
- Hardened GitHub Actions CI with least-privilege permissions, SHA-pinned actions, automated zero-network/zero-Store binary hygiene audits, Windows MSI + GPO end-to-end tests, Windows Defender archive scanning across all release formats, SHA-256 checksums, SLSA build provenance attestations, and SSH-signed commits and release tags.
