# Changelog

All notable changes to **Ziptide** are documented in this file.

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
