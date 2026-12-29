# Ziptide — Master Design, Architecture & Implementation Roadmap

> **Status:** Active Master Plan (`v1.0` Windows Enterprise -> `v1.1` Linux/Omarchy & macOS Core -> `v1.2` TUI & Omarchy Desktop -> `v1.3` Native macOS App & Finder/Quick Look)
> **Repository:** `BlueBlock/Ziptide`
> **Targets:** Windows (`x64`, `arm64`), Linux / Omarchy (`x86_64`, `aarch64`), macOS (`arm64` Apple Silicon + `x86_64` Universal2)

---

## 1. Vision & Non-Negotiable Principles

**Ziptide** is an independently maintained, zero-telemetry, source-audited, security-hardened file archiver derived from [NanaZip](https://github.com/M2Team/NanaZip) (M2-Team) and [7-Zip](https://7-zip.org/) (Igor Pavlov), engineered to be the single trusted archive suite across **Windows Enterprise/AD**, **Linux / Omarchy**, and **macOS**.

### Core Invariants (All Platforms)
1. **Zero Telemetry & Zero Network:** No Microsoft Store APIs, no Sponsor prompts, no automatic update checks, no analytics, no crash reporters, no third-party CDNs, and no background network sockets. Verified automatically in CI via binary import/string audits.
2. **Build-From-Source & Verifiable Provenance:** Zero checked-in precompiled build tools or opaque blobs. Every release artifact is compiled from source in CI with SHA-256 checksums, SLSA build provenance attestations, malware scanning, and SSH-signed git commits/tags.
3. **Enterprise-Grade Hardening Everywhere:** Consistent process mitigations (W^X / anti-JIT, child-process blocking), Mark-of-the-Web / origin propagation, Zip-Slip & symlink protections, and administrator-enforced archive handler/codec allowlists and blocklists across Windows, Linux, and macOS.
4. **Native Feel, Zero Bloat:** No Electron, no bundled Chromium, no heavy runtimes. Native Win32/XAML on Windows, native CLI + keyboard-first TUI + XDG/Hyprland integration on Linux/Omarchy, native CLI/TUI + Swift/SwiftUI/Finder/Quick Look on macOS.
5. **Upstream Sync Hygiene:** Inherited `NanaZip.*` / `SevenZip` paths remain structurally aligned with `M2Team/NanaZip` so 7-Zip / codec CVE patches cherry-pick cleanly. All cross-platform build, TUI, and packaging layers live in isolated top-level directories (`posix/`, `tui/`, `macos/`, `packaging/`) to minimize merge conflicts.

---

## 2. Current Baseline Audit (2026-12-26)

| Area | Current State | Verified Gaps to Close |
|---|---|---|
| **Git & Upstream** | `main` at `6a362abd` (6 commits over `upstream/main` `208fb5b6`), zero releases yet | 18 dirty files from UTF-8 BOM stripping; upstream is 23 commits ahead (`7-Zip-zstd`, `RHash v1.4.7`); local repo SSH signing not yet configured |
| **Windows Core & UI** | Store toolbar/handler removed; fresh MSIX ID & CLSIDs; original MIT icons | `SponsorPage.cpp` (`StoreContext`, ID `9N9DNPT6D6Z9`) still compiled into `NanaZip.Modern.dll`; user settings collide on `HKCU\Software\NanaZip`; Classic `AboutDialog.cpp`, `Legacy.resw`, CLI `Usage: NanaZipC`, and PE `VERSIONINFO` still show `NanaZip` / `M2-Team` |
| **Windows MSI** | WiX v5 builds `x64` & `arm64` `.msi` cleanly in CI | **Blocker:** `Package.wxs` renames `NanaZip.Universal.Windows.exe` to `ZiptideG.exe`, breaking `CompressCall.cpp` (`k7zGui`); zero file associations; zero Explorer context menu; `VersionNT >= 603` doesn't enforce Build 19041; ships unused Modern DLL/PRI files with Classic exe |
| **Windows MSIX** | Unsigned `.msixbundle` builds green; tiles < 200 KB | `Sign-ZiptideMsix.ps1` does not patch `Publisher="CN=BlueBlock"` to match org AD CS cert Subject DN; ~110 MB CI artifact includes `.msixupload`/test extras |
| **Docs & Licensing** | `ReadMe.md` & `Privacy.md` updated; `Ziptide.admx`/`.adml` created | `Documents/Website/` & upstream screenshots still carry CC BY-ND 4.0 assets; `License.md` still embeds CC BY-ND text; `Security.md`, `.github/` templates, and `Documents/Policies.md` are still upstream NanaZip |
| **CI & Testing** | Green `BuildZiptide.yml` + x64 `K7Tests` Pester suite | No MSI install/extract/GPO/uninstall E2E test; no zero-network binary gate; top-level `contents: write`; unpinned actions & `K7Tests`; Defender only scans MSI; no SLSA provenance; GPO templates not attached to GitHub Releases |
| **Linux / Omarchy** | Not yet started | Needs `posix/` CMake engine, `k7base_posix`, `ziptide` CLI, keyboard-first TUI, XDG/file-manager/Hyprland actions, AUR `PKGBUILD` + `.deb`/`.rpm` |
| **macOS** | Not yet started | Needs Universal2 CLI/engine, `com.apple.quarantine` + MDM plist policy, TUI, Homebrew tap, native Swift/SwiftUI `Ziptide.app` with Finder & Quick Look extensions |

---

## 3. Target Cross-Platform Architecture

```mermaid
flowchart TD
    subgraph Core["Shared Native C/C++ Engine (Zero Network, Audited Upstream Core)"]
        SZ["7-Zip 26.06+ Core + 7-Zip-zstd (NanaZip.Core + NanaZip.ZS.Codecs)"]
        NC["Extended Codecs & Hashers (Zstd, Brotli, LZ4/LZ5, BLAKE3, xxHash, RHash, GGUF, ZFS, exFAT...)"]
        CLI["Universal Console Engine (ZiptideC.exe / ziptide)"]
    end

    subgraph PAL["Platform Abstraction & Hardening Layer (Unified Policy Contract)"]
        K7W["Windows: K7Base.dll — HKLM GPO | ACG/CET/ChildBlock | Zone.Identifier ADS"]
        K7L["Linux / Omarchy: posix/k7base_posix — /etc/ziptide/policy.toml | MDWE/Seccomp | user.xdg.origin.url"]
        K7M["macOS: posix/k7base_posix — MDM Managed Prefs .plist | Hardened Runtime | com.apple.quarantine"]
    end

    subgraph UX["Native Platform Experiences"]
        WIN["Windows — MSI (File Assoc + IExplorerCommand) + AD CS MSIX (Win11 Top-Level Menu)"]
        TUI["Cross-Platform TUI (tui/) — Keyboard-First Archive Browser (Omarchy / macOS / Windows Terminal)"]
        LNX["Linux / Omarchy Desktop — .desktop MIME + Nautilus/Dolphin/Thunar/Nemo + Walker/Hyprland + AUR"]
        MAC["macOS Native App (macos/) — SwiftUI Ziptide.app + Finder Quick Actions + Quick Look + Homebrew/MDM"]
    end

    SZ --> CLI
    NC --> CLI
    K7W --> SZ
    K7L --> SZ
    K7M --> SZ
    CLI --> WIN
    CLI --> TUI
    CLI --> LNX
    CLI --> MAC
```

### Planned Repository Layout (Upstream-Safe Isolation)

```text
Ziptide/
├── NanaZip.Core/                 # Inherited 7-Zip 26.06+ core (minimal Ziptide patches)
├── NanaZip.Codecs/               # Inherited extended parsers & hashers
├── NanaZip.ZS.Codecs/            # Inherited Zstd/Brotli/LZ4/LZ5/Lizard/Kanzi
├── NanaZip.Universal/            # Universal CLI (ZiptideC) & Progress GUI (ZiptideG)
├── NanaZip.UI.Classic/           # Classic Win32 File Manager (MSI)
├── NanaZip.UI.Modern/            # Modern XAML File Manager + IExplorerCommand Shell Extension
├── NanaZip.Modern/               # XAML Islands UI library (SponsorPage completely stripped)
├── NanaZipPackage/               # Windows MSIX manifest & localized resources
├── K7Base/ & K7User/             # Windows security, policy, dark mode libraries
├── ZiptideInstaller/             # Windows WiX v5 MSI (x64 & arm64)
├── posix/                        # NEW: CMake + Ninja build for Linux & macOS (zero .vcxproj churn)
│   ├── CMakeLists.txt
│   ├── compat/                   # Minimal 7-Zip POSIX shims (myWindows equivalents)
│   ├── k7base_posix/             # TOML/plist policy engine, MDWE/seccomp, xattr MOTW/quarantine
│   └── tests/                    # POSIX unit, policy enforcement, and xattr propagation tests
├── tui/                          # NEW: Cross-platform keyboard-first TUI (ziptide browse)
├── macos/                        # NEW: Native Swift/SwiftUI Ziptide.app + Finder + Quick Look
├── packaging/                    # NEW: Platform packaging & enterprise templates
│   ├── windows/                  # Hardened GPO baselines, Winget manifest, Intune recipes
│   ├── linux/                    # AUR PKGBUILD, .desktop, MIME, Nautilus/Dolphin/Thunar/Nemo, Omarchy/Walker
│   └── macos/                    # Homebrew formula/cask, MDM .mobileconfig, pkg/dmg scripts
├── scripts/                      # Build, asset generation, AD CS MSIX repack/sign, upstream sync, audit
└── Documents/                    # DESIGN_AND_ROADMAP.md, Policies.md, EnterpriseDeployment.md, Privacy.md
```

---

## 4. Unified Security & Enterprise Policy Matrix

All three platforms enforce the **exact same 7 policy controls** through each OS's native enterprise management plane:

| Policy Key | Type | Windows (AD GPO) | Linux / Omarchy | macOS (MDM) |
|---|---|---|---|---|
| **Config Store** | — | `HKLM\Software\Policies\BlueBlock\Ziptide` | `/etc/ziptide/policy.toml` (`root:root 0644`) | `/Library/Managed Preferences/io.github.blueblock.ziptide.plist` (fallback `/etc/ziptide/policy.toml`) |
| `AllowDynamicCodeGeneration` | bool (`0`/`1`, default `0`) | `ProcessDynamicCodePolicy` (ACG) | `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` (Linux 6.3+) | Hardened Runtime (`allow-jit = false`, no `MAP_JIT`) |
| `AllowChildProcessCreation` | bool (`0`/`1`, default `0`) | `ProcessChildProcessPolicy` (CLI/SFX) | `PR_SET_NO_NEW_PRIVS` + seccomp-bpf filter denying `execve`/`fork`/`clone3` (CLI) | App Sandbox / `sandbox_init` child-exec restriction (CLI) |
| `AllowedHandlers` | string list (case-sensitive) | `REG_MULTI_SZ` | `allowed_handlers = [...]` | `<array><string>...</string></array>` |
| `BlockedHandlers` | string list (takes precedence) | `REG_MULTI_SZ` | `blocked_handlers = [...]` | `<array><string>...</string></array>` |
| `AllowedCodecs` | string list | `REG_MULTI_SZ` | `allowed_codecs = [...]` | `<array><string>...</string></array>` |
| `BlockedCodecs` | string list (takes precedence) | `REG_MULTI_SZ` | `blocked_codecs = [...]` | `<array><string>...</string></array>` |
| `WriteZoneIdExtract` | enum (`0`=off, `1`=all, `2`=unsafe) | NTFS `Zone.Identifier` ADS propagation | `user.xdg.origin.url` & `user.xdg.referrer.url` xattr propagation | `com.apple.quarantine` xattr propagation |

### Hardened Enterprise Baseline Preset (Shipped in `packaging/`)
Provide an opt-in **"High-Security Workstation"** preset (Windows `.reg`/GPO guide, Linux `policy.toml`, macOS `.mobileconfig`) that restricts parsing to mainstream archive formats (`zip`, `7z`, `tar`, `gzip`, `bzip2`, `xz`, `zstd`, `cab`) — blocking exotic filesystem/executable/firmware parsers (`PE`, `ELF`, `NTFS`, `VMDK`, `NSIS`, `CHM`, `RegistryHive`, etc.) on non-developer endpoints — and locks origin/MOTW propagation to `1` (all extracted files).

---

## 5. Cross-Platform Feature Matrix

| Capability | Windows (MSI / MSIX) | Linux / Omarchy | macOS |
|---|---|---|---|
| **CLI (`ZiptideC` / `ziptide`)** | Full 7-Zip + ZS + NanaZip codecs | Native ELF (`x86_64`, `aarch64`), shell completions (`bash`/`zsh`/`fish`), man page | Native Universal2 (`arm64` + `x86_64`), completions, man page |
| **Interactive GUI / TUI** | Win32 Classic FM (MSI) & Modern XAML FM (MSIX) + Cross-platform TUI | Keyboard-first native **TUI** (`ziptide browse`) with auto-inherited Omarchy ANSI theme + Vim bindings | Native **SwiftUI `Ziptide.app`** + keyboard-first **TUI** |
| **File Manager Context Menu** | MSI: `IExplorerCommand` registry menu; MSIX: Win11 top-level Fluent menu | Nautilus, Dolphin, Thunar, Nemo actions + Omarchy Hyprland/Walker quick menu | Finder Sync / Quick Actions (`Extract Here`, `Extract to Folder`, `Compress`, `SHA-256`) |
| **File Associations** | MSI: HKLM `ProgId` + `RegisteredApplications` (opt-out flag); MSIX: manifest | `.desktop` + `xdg-mime` for all archive MIME types (Nautilus, Folio, Flea, Strata, Dolphin, Thunar) | Native UTIs in `Ziptide.app` `Info.plist` |
| **Archive Preview** | File Manager browser | TUI instant split-pane tree + text/hex/metadata preview | **macOS Quick Look** extension (`Space` in Finder) + TUI preview |
| **Zero-Network / Zero-Store** | Verified by CI static PE import/string gate | Verified by CI `nm`/`readelf`/`strings` gate | Verified by CI `otool`/`nm`/`strings` gate |
| **Distribution** | GitHub Releases (`.msi`, `.msixbundle`, portable `.zip`), AD GPO, Intune, Winget | AUR `PKGBUILD` (Omarchy `omarchy pkg add`), `.deb`, `.rpm`, static tarballs | Homebrew Tap (`brew install --cask ziptide`), `.dmg`, MDM `.pkg` |

---

## 6. Phased Implementation Plan & Task Checklist

### Phase 0 — Repo Hygiene, Upstream Sync & Governance Foundation
*Goal: Clean working tree, verified licensing/ownership docs, signed commits, and synced upstream core.*

- [x] **0.1 Clean working tree & configure SSH signing:** Revert the 18 stray UTF-8 BOM diffs; configure repo-local SSH signing (`gpg.format=ssh`, `user.signingkey=~/.ssh/id_ed25519_blueblock_signing`, `commit.gpgsign=true`, `tag.gpgsign=true`) so all new commits and tags verify as `Verified` on GitHub.
- [x] **0.2 Audit & sync upstream `M2Team/NanaZip` (23 commits):** Fetch `upstream/main`, review all 23 commits (`7-Zip-zstd` sync, `RHash v1.4.7`, codec simplifications), cherry-pick/merge cleanly, and confirm zero Store/Sponsor regressions.
- [x] **0.3 Remove residual upstream CC BY-ND 4.0 artwork & dead upstream docs:**
  - Remove `Documents/Website/`, `Documents/ContextMenu.png`, `Documents/MainWindowDarkMode.png`, `Documents/MainWindowLightMode.png`, `Documents/Section508/`, `Documents/SponsorEdition.md`, `Documents/ChannelSwitchNote.md`, `Documents/DevelopmentRoadmapArchived.md`, and `NanaZip.ExtensionPackage/` (or convert if kept).
  - Remove the unused CC BY-ND 4.0 license block from [License.md](file:///c:/source/Ziptide/License.md) while preserving full MIT, 7-Zip/LGPL/unRAR, BSD 3-Clause, and third-party attributions.
  - Update [BuildAllTargets.proj](file:///c:/source/Ziptide/BuildAllTargets.proj#L98-L103) `<DocumentFile>` list so portable zips bundle Ziptide docs (`License.md`, `ReadMe.md`, `Documents\Policies.md`, `Documents\Privacy.md`, `CHANGELOG.md`) instead of upstream NanaZip release notes.
- [x] **0.4 Rewrite [Security.md](file:///c:/source/Ziptide/Security.md) & Governance Templates:**
  - Replace upstream NanaZip policy with Ziptide’s own vulnerability reporting policy, security architecture overview, and first-person `## Ownership & Supply-Chain Stewardship` commitment (not for sale, public advance notice, archive cleanly over unvetted handover, CI-built verifiable releases + SSH-signed commits/tags).
  - Add pointer bullet in [ReadMe.md](file:///c:/source/Ziptide/ReadMe.md) linking to `Security.md#ownership--supply-chain-stewardship`.
  - Update `.github/ISSUE_TEMPLATE/*`, `.github/PULL_REQUEST_TEMPLATE.md`, and `CONTRIBUTING.md` to reference `BlueBlock/Ziptide` (removing Microsoft Store / upstream links).
  - Rewrite [Documents/Policies.md](file:///c:/source/Ziptide/Documents/Policies.md) for `HKLM\Software\Policies\BlueBlock\Ziptide`, `ZiptideC --version`, and remove NanaZip 6.0 Preview 1 legacy notes.

---

### Phase 1 — Windows `v1.0` Correctness, Zero-Store Purity & Complete Branding
*Goal: Eliminate every runtime bug, dead Store symbol, registry collision, and leftover `NanaZip`/`M2-Team` UI/PE label.*

- [x] **1.1 Fix MSI `Ziptide.exe` -> `ZiptideG.exe` invocation bug (CRITICAL):**
  - Update `Call7zGui()` in [NanaZip.UI.Classic/SevenZip/CPP/7zip/UI/Common/CompressCall.cpp](file:///c:/source/Ziptide/NanaZip.UI.Classic/SevenZip/CPP/7zip/UI/Common/CompressCall.cpp#L34) and `NanaZip.UI.Modern/SevenZip/CPP/7zip/UI/Common/CompressCall.cpp` to resolve `ZiptideG.exe` in the module directory first, falling back to `NanaZip.Universal.Windows.exe` (works cleanly for both MSI and MSIX).
  - Update `GetNanaZipPath()` in [NanaZip.ShellExtension.cpp](file:///c:/source/Ziptide/NanaZip.UI.Modern/NanaZip.ShellExtension.cpp#L168) to resolve `NanaZip.Modern.FileManager.exe` first and fall back to `Ziptide.exe` (so the exact same shell extension DLL works in both MSIX and MSI installs!).
- [x] **1.2 Purge dead `SponsorPage` / `StoreContext` from `NanaZip.Modern.dll`:**
  - Remove `SponsorPage.cpp/.h/.idl/.xaml`, `Strings/*/SponsorPage.resw`, `K7ModernShowSponsorDialog` from `NanaZip.Modern.cpp`, `NanaZip.Modern.h`, `NanaZip.Modern.def`, `NanaZip.Modern.Wrapper.cpp`, and `NanaZip.Modern.vcxproj` (+ `SponsorButton.*` from `MainWindowToolBarPage.resw`).
  - Verify `NanaZip.Modern.dll` no longer imports `Windows.Services.Store` or embeds `9N9DNPT6D6Z9`.
- [x] **1.3 Isolate user settings Registry key (`HKCU\Software\BlueBlock\Ziptide`):**
  - Update `kCuPrefix`, `kRegistryPath`, `REG_PATH_7Z`, and `REG_PATH_FM` across `NanaZip.Core`, `NanaZip.UI.Classic`, `NanaZip.UI.Modern`, and `NanaZip.Universal` from `Software\NanaZip` to `Software\BlueBlock\Ziptide` so side-by-side NanaZip installs never overwrite each other's preferences.
- [x] **1.4 Complete UI, CLI & PE `VERSIONINFO` rebranding:**
  - Rebrand Classic [AboutDialog.cpp](file:///c:/source/Ziptide/NanaZip.UI.Classic/AboutDialog.cpp#L64-L89) (`About Ziptide`, `https://github.com/BlueBlock/Ziptide`, MIT/7-Zip attribution).
  - Rebrand user-visible strings in `NanaZipPackage/Strings/en/Legacy.resw`, `BrowseDialog.rc`, `MessagesDialog.rc`, `MenuPage2.rc`, `MessageBoxW(..., L"Ziptide", ...)`, `SFXCon.cpp` banner, and `Usage: ZiptideC` in [Main.cpp](file:///c:/source/Ziptide/NanaZip.Universal/SevenZip/CPP/7zip/UI/Console/Main.cpp#L142).
  - Update `MileProjectCompanyName` (`BlueBlock`), `MileProjectLegalCopyright`, and `MileProjectFileDescription` across all `.vcxproj` files so Windows File Properties, Intune, SCCM, and EDR accurately identify Ziptide binaries.
- [x] **1.5 Fix `NanaZip.Build.Tasks` compiler warnings:** Resolve the 3 CS8604 nullable warnings reported in CI annotations (`RefreshAppxManifestVersion.cs`, `RefreshAppxManifestResourceIdentifies.cs`, `RefreshProjectBuildNumberDate.cs`).

---

### Phase 2 — Windows Enterprise MSI & AD CS MSIX Excellence (`v1.0.0` Release)
*Goal: Make both MSI and MSIX production-ready for individual Windows power users and AD/Intune enterprises.*

- [x] **2.1 Upgrade WiX v5 MSI ([Package.wxs](file:///c:/source/Ziptide/ZiptideInstaller/Package.wxs)):**
  - Fix launch condition to `VersionNT64 AND (WindowsBuild >= 19041)` so Windows 10 2004+ / 11 / Server 2022+ is genuinely enforced.
  - Remove dead Modern-only payload (`NanaZip.Modern.dll`, `Mile.Xaml.Styles.SunValley.xbf`, `resources.pri`) from Classic MSI unless needed.
  - **File Associations (opt-out capable):** Register `HKLM\Software\BlueBlock\Ziptide\Capabilities\FileAssociations`, `HKLM\Software\RegisteredApplications`, and `Ziptide.Archive` `ProgId` (open command `"Ziptide.exe" "%1"`) for archive extensions (`.7z`, `.zip`, `.rar`, `.tar`, `.gz`, `.bz2`, `.xz`, `.zst`, `.lz4`, `.br`, `.iso`, `.wim`, `.cab`, `.deb`, `.rpm`, `.cbz`, `.cbr`, etc.), gated by MSI property `REGISTER_FILE_ASSOCIATIONS=1` (allowing `msiexec /i ... REGISTER_FILE_ASSOCIATIONS=0` for GPO/Intune admins).
  - **Explorer Context Menu in MSI:** Ship `NanaZip.ShellExtension.dll` in the MSI and register a dedicated MSI COM CLSID (`InProcServer32`) + `HKLM\Software\Classes\*\shell\Ziptide`, `Directory\shell\Ziptide`, and `Drive\shell\Ziptide` via `ExplorerCommandHandler` (gated by `REGISTER_CONTEXT_MENU=1`). Gives MSI-only installs cascading right-click Extract/Compress/Hash menus on Windows 10, Server 2022/2025, and Windows 11 (*Show more options*) with zero signing cert friction!
  - **Optional `7z` CLI alias feature:** Keep `Ziptide.exe`, `ZiptideC.exe`, `ZiptideG.exe` on `PATH` by default, with clean Start Menu shortcut and ARP metadata.
- [x] **2.2 Turnkey AD CS Repacking in [Sign-ZiptideMsix.ps1](file:///c:/source/Ziptide/scripts/Sign-ZiptideMsix.ps1):**
  - Read the target certificate's exact `Subject` DN (from `-Thumbprint` in `LocalMachine\My` or `CurrentUser\My`, or from `-PfxPath`).
  - Automatically unpack `.msixbundle` via `makeappx unbundle`, unpack each inner `.msix` via `makeappx unpack`, patch `<Identity Publisher="..." />` in each `AppxManifest.xml` (and bundle manifest if needed) to match the cert Subject DN, repack each `.msix`, rebundle via `makeappx bundle`, and sign with `signtool sign /fd SHA256` (+ optional RFC 3161 `/tr` timestamp).
  - Add `-Verify` post-sign check using `signtool verify /pa` (or Authenticode signature check).
- [x] **2.3 Enterprise Deployment Kit (`packaging/windows/` & `Documents/EnterpriseDeployment.md`):**
  - Document AD GPO Software Installation (`.msi`), Intune Win32 packaging, AD CS MSIX repacking + `DISM /Add-ProvisionedAppxPackage`, and GPO ADMX/ADML deployment.
  - Ship `packaging/windows/Hardened-Workstation-Baseline.reg` (and PowerShell helper) implementing the High-Security Workstation handler allowlist + MOTW `WriteZoneIdExtract=1`.
- [ ] **2.4 Cut `v1.0.0` Signed Tag & GitHub Release!**

---

### Phase 3 — CI Hardening, E2E Verification & Supply-Chain Provenance
*Goal: Lock down release automation and mechanically prove every security and functional claim on every push.*

- [x] **3.1 Least-privilege & SHA-pinned GitHub Actions ([BuildZiptide.yml](file:///c:/source/Ziptide/.github/workflows/BuildZiptide.yml)):**
  - Set top-level `permissions: contents: read`; scope `contents: write`, `id-token: write`, and `attestations: write` strictly to the release job.
  - Pin all GitHub Actions (`checkout`, `setup-msbuild`, `setup-dotnet`, `upload-artifact`, `download-artifact`, `attest-build-provenance`) to full commit SHAs with version comments.
  - Pin `M2Team/K7Tests` checkout to a specific audited commit SHA.
- [x] **3.2 Automated Zero-Network & Zero-Store Binary Audit Gate (`scripts/Test-BinaryHygiene.ps1`):**
  - Inspect PE import tables and UTF-8/UTF-16 strings of every built `.exe` and `.dll`.
  - Fail CI if any binary references `Windows.Services.Store`, `StoreContext`, `9N9DNPT6D6Z9`, `K7ModernShowSponsorDialog`, `winhttp.dll`, `wininet.dll`, `urlmon.dll`, `ws2_32.dll`, or `M2Team/NanaZip` links.
- [x] **3.3 Automated Windows MSI + GPO E2E Test Job (`test-msi-x64`):**
  - Install `Ziptide-*-x64.msi` silently (`msiexec /i ... /qn /l*v install.log`).
  - Verify `ZiptideC.exe i` from fresh `PATH`, compress/extract `.zip`/`.7z`/`.tar.zst`, verify `ZiptideG.exe` invocation, verify registry `ProgId` and `ExplorerCommandHandler` keys.
  - Write test GPO policy (`HKLM\Software\Policies\BlueBlock\Ziptide` -> `BlockedHandlers = ["zip"]` + `WriteZoneIdExtract = 1`), confirm `ZiptideC.exe` refuses to open a `.zip` test archive while allowing `.7z`, and propagates `Zone.Identifier` ADS onto extracted files.
  - Run silent uninstall (`msiexec /x ... /qn`) and verify zero leftover files or registry keys.
- [x] **3.4 Release Artifact Cleanup & Provenance:**
  - Expand Windows Defender scan to cover MSI, portable `.zip`, AND `.msixbundle`.
  - Disable `GenerateTestArtifacts` (or filter upload to `.msixbundle` + `.cer`-free clean outputs) to eliminate ~90 MB of `.msixupload`/`.msixsym` bloat.
  - Attach `Ziptide_<ver>_GPO_PolicyDefinitions.zip` (ADMX/ADML + hardened baseline + `Sign-ZiptideMsix.ps1`) and `Ziptide_<ver>_DebugSymbols.zip` to GitHub Releases.
  - Add `actions/attest-build-provenance` for all released binaries/installers.
  - Prepare initial Winget community manifest (`BlueBlock.Ziptide`) after `v1.0.0` ships.

---

### Phase 4 — Cross-Platform Core Engine & CLI: Linux / Omarchy & macOS (`v1.2.0` — Implemented)
*Goal: Native, zero-dependency, security-hardened `ziptide` CLI on Linux (`x86_64`, `aarch64`) and macOS (`arm64` + `x86_64` Universal2).*

> **Codebase Verification:** `NanaZip.Core/SevenZip/CPP/Windows/` and `NanaZip.Universal/SevenZip/CPP/Windows/` retain 7-Zip's `#ifndef _WIN32` POSIX implementations (`FileIO`, `FileDir`, `FileFind`, `Synchronization`, `System`, `TimeUtils`, `C/Threads.c`). The POSIX build is isolated cleanly in `posix/` with zero Visual Studio `.vcxproj` modifications.

- [x] **4.1 Isolated CMake + Ninja Build System (`posix/CMakeLists.txt`):**
  - Builds monolithic single-binary `ziptide` directly from `NanaZip.Core/SevenZip`, `NanaZip.Core/Extensions/ZSCodecs`, `NanaZip.ZS.Codecs`, vendored `Zstandard`/`LZ4`/`xxHash`/`Brotli`/`Lizard`/`LZ5`, and `NanaZip.Universal/SevenZip/CPP/7zip/UI/Console` with zero modifications to Visual Studio `.vcxproj` files.
  - Compiles with strict hardening flags: `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=3`, `-fPIE -pie`, `-Wl,-z,relro,-z,now`, `-Wl,-z,noexecstack` (Linux), Mach-O PIE (macOS), LTO in Release, and runtime hardware AES/SHA/CRC32 dispatch (`x86_64` + `arm64`).
- [x] **4.2 Minimal POSIX Compat Shim (`posix/compat/`):**
  - Provides clean MIT-licensed POSIX shims (`K7Base.h`, `MyGuidDef.h`, `MyWindows.cpp`, `Windows.h`, `intrin.h`, `Mile.Helpers.Base.h`) so `NanaZip.Core`, `NanaZip.ZS.Codecs`, and `NanaZip.Universal` Console compile cleanly with GCC and Clang on Linux & macOS.
  - Implements OS-native `K7BaseHash*` (`MD5`, `SHA1`, `SHA256`, `SHA384`, `SHA512`, HMAC) via OpenSSL `libcrypto` EVP on Linux (zero `libssl`) and Apple `CommonCrypto` on macOS.
- [x] **4.3 POSIX Security & Enterprise Policy Library (`posix/k7base_posix/`):**
  - Implements the exact `K7Base` C ABI (`K7BaseInitialize`, `K7BaseGetAllowedHandlerPolicy`, `K7BaseGetAllowedCodecPolicy`, `K7BaseGetWriteZoneIdExtractPolicy`, `K7BaseGetBlockSymlinksOnExtractPolicy`, `K7BaseGetMaxExtractionSizeMBPolicy`, `K7BaseGetMaxExpansionRatioPolicy`, `K7BaseDisableDynamicCodeGeneration`, `K7BaseDisableChildProcessCreation`, `K7BaseHash*`) with a construct-on-first-use singleton immune to C++ static initialization order issues.
  - **Linux policy loader:** Strictly parses `/etc/ziptide/policy.toml` via `open(O_RDONLY | O_NOFOLLOW | O_CLOEXEC)` + `fstat(fd)` requiring `S_ISREG`, `st_uid == 0`, and `(st_mode & 0022) == 0`; fails closed on untrusted permissions, symlinks, unknown/duplicate keys, or malformed TOML.
  - **macOS policy loader:** Reads MDM Managed Preferences via `CFPreferencesCopyAppValue` (`io.github.blueblock.ziptide`), falling back to `/etc/ziptide/policy.toml`.
  - **Linux runtime hardening:** Enforces `prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN)` (graceful fallback on kernels < 6.3), `prctl(PR_SET_NO_NEW_PRIVS, 1)`, and a minimal seccomp-bpf filter denying `execve`/`execveat`/`fork`/`vfork` with `EPERM` while permitting multithreaded codecs.
  - **Origin / MOTW propagation:**
    - **Linux:** Propagates `user.xdg.origin.url` and `user.xdg.referrer.url` xattrs onto extracted regular files per `write_zone_id_extract` policy (`0`/`1`/`2`), emitting a single non-fatal warning on filesystems without xattr support.
    - **macOS:** Propagates `com.apple.quarantine` xattr onto extracted regular files per `write_zone_id_extract` policy.
- [x] **4.4 CLI Polish, Completions & Docs:**
  - Supports 100% 7-Zip command compatibility (`ziptide a/x/l/t/h/i`) plus `--version`, `--policy-status [--json]`, shell completions (`posix/completions/` for `bash`, `zsh`, `fish`), `ziptide(1)` man page (`posix/docs/ziptide.1`), and `packaging/linux/policy.toml.example`.
- [x] **4.5 Linux & macOS CI Matrix (`.github/workflows/BuildPosix.yml`):**
  - Builds & tests on `ubuntu-latest` (`x86_64`), `ubuntu-24.04-arm` (`aarch64`), and `macos-15` (Universal2 `arm64` + `x86_64` via `lipo`).
  - Runs CTest unit suite (`k7base_unit_tests`), full codec round-trips (`.7z`, `.zip`, `.tar`, `.zst`, `.xz`, `.gz`, `.bz2`, `.br`, `.lz4`, `.lz5`, `.liz`, encrypted `-mhe=on`), Zip-Slip/symlink traversal tests, `/etc/ziptide/policy.toml` allow/block/symlink/zip-bomb/fail-closed tests, xattr origin/quarantine tests, and static zero-network symbol/hardening audits (`posix/tests/audit_zero_network.sh`).

---

### Phase 5 — Cross-Platform Keyboard-First TUI (`ziptide browse` — Omarchy Signature Experience, `v1.2.0` — Implemented)
*Goal: An ultra-fast, native terminal UI that feels tailor-made for Omarchy (Hyprland + Wayland) while working identically on macOS and Windows Terminal.*

- [x] **5.1 TUI Architecture (`tui/` — Rust + `ratatui` + `crossterm`):**
  - Single ~810 KiB native binary (`ziptide-tui`, invoked seamlessly via `ziptide browse <archive>` or `ziptide` with no args on an interactive TTY; zero runtime dependencies, zero telemetry, zero network).
  - Drives the local `ziptide` / `ZiptideC.exe` engine strictly via argv subprocess calls (`l -slt`, bounded `x -so`, `x`, `a`, `t`, `h`, `--policy-status --json`) so **100% of enterprise policies, mitigations, and 70+ archive formats remain enforced at the core boundary**.
- [x] **5.2 Omarchy-First UX & Theme Harmony:**
  - **Automatic Omarchy Theme Inheritance (`tui/src/theme.rs`):** Uses terminal ANSI 16-color palette with `Color::Reset` backgrounds (zero hardcoded clashing RGB backgrounds), so switching Omarchy themes (Tokyo Night, Catppuccin, Gruvbox, Rose Pine, Nord, Matte Black, Kanagawa, etc.) instantly restyles Ziptide TUI to match.
  - **Keyboard-First Vim Controls (`tui/src/app.rs`, `tui/src/ui.rs`):** `j`/`k` navigate, `l`/`Enter` descend/preview, `h`/`Backspace` parent, `Space`/`v`/`V` multi-select, `/` live global fuzzy filter, `x` extract modal (with smart single-root folder detection ON by default), `a` add/compress modal (format/level/password/`-mhe=on`), `t` test integrity, `c` checksums drawer (`SHA256`, `SHA512`, `CRC32`, `BLAKE2sp`, `BLAKE3`, `XXH64`), `p` policy/security status drawer, `S` pre-extraction security inspector drawer, `H` preview mode cycle, `P` password unlock, `?` help overlay, `q` quit.
  - **Safe Read-Only Preview Pane (`tui/src/preview.rs`):** Streams at most 256 KiB from the engine into memory without writing to disk, detects binary vs UTF-8 text, strips ANSI escape sequences to prevent terminal escape injection, and supports canonical hex dumps and metadata view.
  - **Archive Diff & Security Inspector (`tui/src/model.rs`, `tui/src/security.rs`):** Supports `ziptide browse --diff <old> <new>` (`+`/`-`/`~`/`=`) and pre-extraction inspection flagging Zip-Slip (`..`), absolute/UNC paths, Unicode BiDi spoofing, escaping symlinks/hardlinks, double-extension lures, encrypted items, and zip-bomb compression ratios.
- [x] **5.3 Cross-Platform TUI Release & CI (`.github/workflows/BuildPosix.yml`):** Builds, lints (`clippy -D warnings`, `rustdoc -D warnings`), tests (unit + headless `TestBackend` render + live engine integration + `ziptide browse` handoff), and statically audits zero-network binaries across Linux (`x86_64`, `aarch64`), macOS (`arm64` + `x86_64` Universal2), and Windows (`x64`, `arm64`).

---

### Phase 6 — Linux / Omarchy Desktop Integration & Native Packaging (`v1.2.0` — Implemented)
*Goal: First-class Arch/Omarchy integration across terminal, Hyprland launcher, and every major Linux file manager.*

- [x] **6.1 Freedesktop MIME & `.desktop` Integration (`packaging/linux/desktop/`):**
  - `io.github.blueblock.ziptide.desktop` launching `ziptide browse %f` inside the user's preferred terminal (`Terminal=true`, `StartupWMClass=ziptide-tui`), plus full `MimeType=` declarations for `.7z`, `.zip`, `.rar`, `.tar.*`, `.zst`, `.lz4`, `.br`, `.iso`, `.cab`, `.wim`, `.deb`, `.rpm`, `.cbz`, `.cbr`, `.cpio`, `.squashfs` and hicolor PNG icons (`48x48`, `128x128`, `256x256`) sourced from `Assets/`.
- [x] **6.2 Omarchy & File Manager Actions (`packaging/linux/integrations/`):**
  - **Omarchy / Hyprland / Walker Helper (`ziptide-menu`):** Unified zero-network launcher (`walker --dmenu` / `fuzzel` / `rofi` / `wofi` / `fzf` auto-detected) and action CLI (`--browse`, `--smart-extract` with transparent two-layer `.tar.zst`/`.tar.gz`/`.tar.xz`/`.tar.bz2` streaming, `--extract-here`, `--extract-to-folder`, `--compress tar.zst|7z|zip`, `--test`, `--checksum`), plus `hyprland-ziptide.conf` floating window rules (`windowrulev2 = float, class:^(ziptide-tui)$`) and zero-sudo `install-user-integrations.sh`.
  - **Nautilus** (`nautilus/ziptide-nautilus.py`), **Dolphin** (`dolphin/ziptide-dolphin.desktop`), **Thunar** (`thunar/ziptide-thunar-uca.xml`), and **Nemo** (`nemo/*.nemo_action`) right-click integrations delegating cleanly to `ziptide-menu`, plus `xdg-open` / `xdg-mime` compatibility for Omarchy's Folio, Flea, and Strata.
- [x] **6.3 Linux Distribution Packaging (`packaging/linux/`):**
  - **Arch Linux / Omarchy:** Source `PKGBUILD` (`packaging/linux/arch/ziptide/PKGBUILD`) and prebuilt `PKGBUILD` (`packaging/linux/arch/ziptide-bin/PKGBUILD`) ready for AUR.
  - **Debian / Ubuntu (`.deb`) & Fedora / RHEL (`.rpm`):** Built in `.github/workflows/BuildPosix.yml` via SHA-256-pinned `nfpm` (`packaging/linux/nfpm/nfpm.yaml`) for `x86_64` (`amd64`) and `aarch64` (`arm64`) with automated `dpkg-deb`/`rpm` inspection, `packaging/linux/tests/test_linux_integrations.sh` E2E verification, SHA-256 checksums, and SLSA build provenance attestations.

---

### Phase 7 — Native macOS App, Finder & Quick Look Integration (`v1.3.0` — Implemented)
*Goal: A crisp, lightweight native macOS citizen — replacing Archive Utility and The Unarchiver with zero telemetry and full MDM governance.*

- [x] **7.1 Homebrew Tap & CLI/TUI Distribution (`packaging/macos/homebrew/`):**
  - Homebrew formula ([Formula/ziptide.rb](packaging/macos/homebrew/Formula/ziptide.rb)) for CLI + TUI (`arm64` + `x86_64` + Linux) and cask ([Casks/ziptide-app.rb](packaging/macos/homebrew/Casks/ziptide-app.rb)) for `Ziptide.app`.
- [x] **7.2 Native Swift / SwiftUI `Ziptide.app` (`macos/`):**
  - Lightweight Universal2 SwiftUI desktop app (`ZiptideKit` + `ZiptideApp` + `ZiptideKitTests`, < 25 MiB bundle budget verified in CI) driving the bundled zero-network `ziptide` engine with native Dark/Light Mode, drag-and-drop archive browsing & compression, smart single-root extraction (including transparent two-layer `.tar.*` streaming), `.zip`/`.7z`/`.tar.zst` compression presets (with `-mhe=on` header encryption), 256 KiB bounded text/hex preview, pre-extraction security inspector, checksum inspector, and MDM policy viewer.
  - Native **UTI File Associations** in `macos/Resources/Info.plist.template` for `.7z`, `.zip`, `.rar`, `.tar.*`, `.zst`, `.lz4`, `.br`, `.iso`, `.cab`, `.wim`, `.deb`, `.rpm`, `.squashfs`, `.cpio`.
- [x] **7.3 Finder & Quick Look Extensions:**
  - **Finder Context Menu / Quick Actions:** Native `NSServices` registered in `Ziptide.app` (`Info.plist`) plus zero-sudo `packaging/macos/quick-actions/install-quick-actions.sh` for *Extract Here (Smart)*, *Extract to Folder*, *Compress to .tar.zst / .7z / .zip*, and *Verify SHA-256 Checksum*.
  - **Quick Look Preview Extension (`macos/QuickLookExtension/` -> `ZiptideQuickLook.appex`):** Universal2 data-based `QLPreviewProvider` rendering an offline, Dark/Light-aware HTML tree with file sizes, compression ratio, encryption flags, and security findings when pressing `Space` in Finder.
- [x] **7.4 macOS Enterprise MDM & Packaging:**
  - [packaging/macos/io.github.blueblock.ziptide.mobileconfig](packaging/macos/io.github.blueblock.ziptide.mobileconfig) sample MDM configuration profile (`io.github.blueblock.ziptide` for Jamf Pro / Kandji / Mosyle / Intune) matching the Windows ADMX policy schema.
  - `macos/scripts/build_macos_bundle.sh` builds Universal2 `.dmg` (drag-to-Applications) and `.pkg` (silent MDM `installer -pkg ... -target /` installing `/Applications/Ziptide.app`, `/usr/local/bin/ziptide` + `ziptide-tui` symlinks, man page, and completions) in `.github/workflows/BuildPosix.yml` with optional Developer ID signing & `notarytool` notarization hooks and clean ad-hoc fallback.

---

## 7. Code-Grounded Edge-Case Checklist (Verify During Implementation)

1. **Create vs. Extract & Interactive vs. CLI Parity:** Policy enforcement (`AllowedHandlers`, `BlockedHandlers`, `AllowedCodecs`, `BlockedCodecs`, `WriteZoneIdExtract`) happens inside `K7Base` / `NanaZip.Core`, so CLI, Classic FM, Modern FM, TUI, and macOS app must all invoke `K7BaseInitialize()` before loading codecs — never bypass core policy checks in UI wrappers.
2. **Side-by-Side Coexistence:**
   - Windows: Distinct MSIX identity (`BlueBlock.Ziptide`), distinct COM CLSIDs (MSIX vs MSI vs upstream NanaZip), distinct GPO key (`HKLM\Software\Policies\BlueBlock\Ziptide`), and distinct user key (`HKCU\Software\BlueBlock\Ziptide`).
   - Linux/macOS: Binary named `ziptide` (never clobbering system `7z` or `unzip` unless user explicitly opts into an alias).
3. **Filesystem Limits on Origin / MOTW Propagation:** Extracting onto FAT32, exFAT, tmpfs, or certain SMB/NFS mounts may fail `setxattr` (`EOPNOTSUPP`) or NTFS ADS writes — log a non-fatal warning and respect `WriteZoneIdExtract` without aborting valid extractions.
4. **Symlink & Zip-Slip Defense:** Retain and test 7-Zip 26.06+ absolute-path stripping, `..` traversal rejection, and symlink-outside-destination blocking across all three OSes (including macOS case-insensitive APFS edge cases).
5. **Same-Day CI Rebuild Versioning:** MSI `MajorUpgrade` ignores the 4th version field and currently computes `1.0.<days-since-2026-01-01>`. Keep official release tags monotonic (or map SemVer `Major.Minor.Patch` directly to MSI `ProductVersion` on tagged releases) so upgrades never silently collide on same-day hotfixes.
6. **File-Ownership Safety on Linux Policy File:** `/etc/ziptide/policy.toml` must be verified via `fstat()` (`st_uid == 0 && (st_mode & 0022) == 0`) before parsing so an unprivileged user can never tamper with or symlink-spoof machine policy.

---

## 8. Decisions, Deferred & Won't-Do Log

| Item | Status | Why | Chosen Alternative | Revisit Trigger |
|---|---|---|---|---|
| **Electron / Tauri / WebView GUI for Linux & macOS** | **Won't Do** | Violates zero-bloat & native-feel goals; bundles massive Chromium/WebView attack surface for an archive utility | Native Win32/XAML (Windows), Rust `ratatui` TUI + XDG/Hyprland (Linux/Omarchy), native Swift/SwiftUI (macOS) | Never — core product identity |
| **Built-in Auto-Updater / Telemetry / Store Licensing** | **Won't Do** | Violates zero-network / zero-telemetry / enterprise air-gap guarantees | Native OS distribution channels (AD GPO/Intune/Winget, pacman/AUR/apt/dnf, Homebrew/MDM) | Only if user explicitly requests an opt-in offline mirror feed |
| **Rewriting 7-Zip Core in Rust** | **Deferred / Won't Do** | High bug risk, loses decades of 7-Zip format compatibility and instant upstream CVE cherry-picks | Keep hardened C/C++ `NanaZip.Core` + OS sandboxing (`ACG`/`CET`/`MDWE`/`seccomp`/Hardened Runtime); use Rust only for the isolated `tui/` frontend | Only if a specific parser needs an isolated out-of-process sandbox |
| **32-bit (`x86`) Windows or Linux Builds** | **Won't Do** | Modern security mitigations (CET, full ASLR, Win10 2004+/Win11) target 64-bit; adds CI cost for negligible enterprise demand | `x64`/`x86_64` and `arm64`/`aarch64` only across all 3 platforms | Explicit enterprise request with real legacy fleet requirement |
| **Windows 11 Top-Level Context Menu via Unsigned MSI** | **Deferred** | Windows 11 requires Package Identity (signed MSIX or signed Sparse Package) for top-level modern menu | MSI registers `IExplorerCommand` classically (works everywhere + Win11 *Show more options*); AD CS-signed MSIX (via turnkey `Sign-ZiptideMsix.ps1`) gives Win11 top-level menu | Add optional Sparse MSIX helper in Phase 2/3 if AD CS admins want MSI + top-level Win11 menu together |
| **Linux GTK4 / Qt Desktop GUI App** | **Deferred** | Omarchy & Linux power users overwhelmingly prefer fast TUI + file manager right-click integration over another heavyweight archive GUI | Keyboard-first TUI (`ziptide browse` inheriting Omarchy theme) + Nautilus/Dolphin/Thunar/Nemo/Walker actions | Strong community demand after `v1.2` TUI ships |
| **Apple Developer ID Paid Notarization in Public CI** | **Deferred** | Requires paid Apple Developer Program account & signing secrets in GitHub Actions | Support automated signing/notarization hooks when secrets exist; default to clean Universal2 ad-hoc/source builds + Homebrew source formula | When an Apple Developer ID certificate is provisioned for `BlueBlock` |

---

## 9. Recommended Implementation Order

1. **Immediate (Phases 0–3 → Ship Windows `v1.0.0`):** Fix the `ZiptideG.exe` MSI blocker, strip `SponsorPage`/`StoreContext`, isolate `HKCU\Software\BlueBlock\Ziptide`, add MSI file associations + `IExplorerCommand` context menu, upgrade `Sign-ZiptideMsix.ps1` for real AD CS certs, clean up CC BY-ND artwork/docs, add `Security.md` stewardship & CI E2E/hygiene gates, sync upstream's 23 commits, and cut `v1.0.0`.
2. **Next (Phase 4 → Ship Linux/Omarchy & macOS Core `v1.1.0`):** Stand up `posix/` CMake build + `k7base_posix` (TOML/plist policy, MDWE/seccomp, `user.xdg.origin.url` & `com.apple.quarantine` propagation) + multi-OS CI.
3. **Then (Phases 5–6 → Ship Omarchy TUI & Linux Packaging `v1.2.0`):** Build `tui/` (`ziptide browse`), Omarchy/Hyprland/Walker + file-manager actions, AUR `PKGBUILD`, `.deb`, and `.rpm`.
4. **Finally (Phase 7 → Ship Native macOS `Ziptide.app` `v1.3.0`):** Build SwiftUI `Ziptide.app`, Finder Quick Actions, Quick Look preview extension, Homebrew tap, and Jamf/Kandji MDM `.mobileconfig`.
