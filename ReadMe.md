# ![Ziptide](Assets/Ziptide.png) Ziptide

**Ziptide** is an independently maintained, zero-telemetry, build-from-source file archiver for Windows and Active Directory environments — forked from [NanaZip](https://github.com/M2Team/NanaZip) (M2-Team) and [7-Zip](https://7-zip.org/) (Igor Pavlov).

## Key Differences from Upstream NanaZip

- **Zero Telemetry & Zero Store Calls (Engine Strictly Offline):** Removed Microsoft Store Licensing API (`StoreContext`) checks, Sponsor Edition UI/prompts (`SponsorPage`), and all Store checkout code paths. All native archive engine, LPAC sandbox, Pure-Rust codec, shell-extension, and CLI (`ZiptideC.exe` / `ZiptideG.exe` / `Ziptide.exe`) binaries make **zero outbound network requests** (verified automatically via PE import audits in CI). The interactive WinUI 3 app (`Ziptide.App`) and companion admin CLI (`ZiptideCtl`) include an optional 24h cached update check + opt-in SHA-256 verified MSI updater, fully controllable via Group Policy (`DisableUpdateCheck=1`, `DisableSelfUpdate=1`, or internal `UpdateFeedUrl`); see [Documents/Privacy.md](Documents/Privacy.md).
- **Independent Identity & Side-by-Side Safety:**
  - Distinct MSIX identity (`BlueBlock.Ziptide` / `BlueBlock.ZiptidePreview`) — never overwritten or auto-updated by Microsoft Store.
  - Distinct File Explorer Shell Extension COM CLSIDs — can coexist cleanly with NanaZip or 7-Zip.
  - Isolated per-user registry settings (`HKCU\Software\BlueBlock\Ziptide`) and dedicated Enterprise GPO policy namespace (`HKLM\Software\Policies\BlueBlock\Ziptide` with [Ziptide.admx](Documents/PolicyDefinitions/Ziptide.admx) and [Ziptide.adml](Documents/PolicyDefinitions/en-US/Ziptide.adml)).
- **Original Artwork:** 100% original Ziptide icons (MIT-licensed; all upstream CC BY-ND 4.0 artwork removed).
- **Build-From-Source Hygiene:** Removed the checked-in precompiled `NanaZip.Build.Tasks.dll` binary; all build tasks are compiled from source during CI before building native binaries.
- **Native Enterprise MSI Installers (`x64` & `arm64`) + Zero-SDK Win11 Sparse MSIX:** Built with WiX Toolset v5 (`ZiptideInstaller/`) for direct offline installs and Active Directory GPO Software Installation with zero certificate friction. MSI users can unlock the **Windows 11 top-level Fluent context menu** with 1 click inside `Ziptide.App` Settings or via `ZiptideCtl shell-menu install --mode sparse --self-sign|--cert-thumbprint|--dev-mode` (packs and signs Sparse MSIX natively using OS-bundled `AppxPackaging.dll` + `SignerSignEx2` — **zero Windows SDK required**), alongside pre-built unsigned `*-sparse.msix` and full `.msixbundle` releases with turnkey AD CS signing (`scripts/Sign-ZiptideMsix.ps1`).
- **LPAC / AppContainer Parser Sandbox & Structural Risk Gate:** Untrusted archive parsing runs in a zero-capability out-of-process Windows LPAC/AppContainer worker (`Ziptide.Sandbox.Worker.exe`) with Win32k lockdown, ACG, child-process restriction, and Job Object limits. An in-broker risk gate blocks path traversal, drive/UNC/NT paths, DOS device names, and Unicode BiDi spoofing by default, with GPO controls for symlink/ADS blocking, polyglot/double-extension checks, and zip-bomb caps.
- **Memory-Safe Pure-Rust Codecs (`zip`, `tar`, `gzip`, `zstd`):** Everyday formats are parsed by a zero-C-dependency pure-Rust DLL (`Ziptide.RustCodecs.dll`) before 7-Zip touches untrusted bytes, with transparent LPAC 7-Zip fallback for encrypted or exotic archives (`RustParsersMode = Prefer` default; `StrictOnly` fail-closed via GPO).
- **Security Mitigations Retained:** Keeps all hardened binary mitigations — Control Flow Guard (CFG), CET Shadow Stack, strict handle checks, Arbitrary Code Guard (disabled dynamic code generation), Mark-of-the-Web (MOTW) propagation, child-process blocking for CLI/SFX, and GPO handler/codec allow/block lists.
- **Ownership & Supply-Chain Stewardship:** Never quietly sold or handed off; official releases are CI-built with SHA-256 checksums, SLSA build provenance attestations, and SSH-signed commits/tags — see [Security.md#ownership--supply-chain-stewardship](Security.md#ownership--supply-chain-stewardship).

## Deployment Options

See [Documents/EnterpriseDeployment.md](Documents/EnterpriseDeployment.md) for complete AD GPO, Intune, AD CS MSIX, and hardened baseline instructions.

### 1. Windows Installer `.msi` (Interactive, Silent, or AD GPO — Zero Cert Needed)
- Double-click `Ziptide-<ver>-x64.msi` or `Ziptide-<ver>-arm64.msi`, or assign via **Active Directory GPO** (*Computer Configuration -> Policies -> Software Settings -> Software installation*).
- Installs `Ziptide.App.exe` (WinUI 3 desktop app), `ZiptideCtl.exe` (companion admin/update/shell-menu CLI), `Ziptide.exe` (Classic File Manager), `ZiptideC.exe` (7-Zip CLI), and `ZiptideG.exe` (progress GUI) under `C:\Program Files\Ziptide\` and registers both `C:\Program Files\Ziptide` and `C:\Program Files\Ziptide\App` on the system `PATH`.
- Registers archive file associations and a cascading File Explorer `IExplorerCommand` context menu by default. Both can be opted out during silent enterprise deployments:
  ```powershell
  msiexec /i Ziptide-<ver>-x64.msi /qn REGISTER_FILE_ASSOCIATIONS=0 REGISTER_CONTEXT_MENU=0
  ```
- **Windows 11 Top-Level Context Menu on MSI Installs (Zero Windows SDK Required):**
  Enable directly from **Settings → Windows 11 Context Menu** in `Ziptide.App`, or via `ZiptideCtl`:
  ```powershell
  # Personal workstation: create/reuse local self-signed cert, trust once, pack & sign natively
  ZiptideCtl shell-menu install --mode sparse --self-sign

  # Enterprise PKI / AD CS Code Signing cert (SHA-256 or SHA-1 thumbprint)
  ZiptideCtl shell-menu install --mode sparse --cert-thumbprint <SHA256_OR_SHA1_THUMBPRINT>

  # Developer workstation (Windows Developer Mode enabled; zero cert required)
  ZiptideCtl shell-menu install --mode sparse --dev-mode

  # Check status, check/install verified MSI updates, or inspect active GPOs/readiness
  ZiptideCtl shell-menu status --json
  ZiptideCtl update --install
  ZiptideCtl policy --json
  ZiptideCtl doctor --json
  ```

### 2. Enterprise Full MSIX Bundle & Sparse MSIX (Intune / AD CS)
- Repack and sign either the Full `.msixbundle` or a single `Ziptide-<ver>-<arch>-sparse.msix` artifact with your internal AD CS code-signing certificate (SHA-256 or SHA-1 thumbprint, PFX, or `-SelfSign`) using `scripts/Sign-ZiptideMsix.ps1`:
  ```powershell
  ./scripts/Sign-ZiptideMsix.ps1 -MsixBundlePath .\Ziptide.msixbundle -Thumbprint <SHA256_OR_SHA1_THUMBPRINT> -Verify
  ./scripts/Sign-ZiptideMsix.ps1 -PackagePath .\Ziptide-1.0.0-x64-sparse.msix -Thumbprint <SHA256_OR_SHA1_THUMBPRINT> -Verify
  ```
- Provision offline for all users with:
  ```powershell
  DISM /Online /Add-ProvisionedAppxPackage /PackagePath:.\Ziptide.msixbundle /SkipLicense
  ```

### 3. Group Policy (ADMX / ADML) & Hardened Baseline
- Copy [Documents/PolicyDefinitions/Ziptide.admx](Documents/PolicyDefinitions/Ziptide.admx) and [Documents/PolicyDefinitions/en-US/Ziptide.adml](Documents/PolicyDefinitions/en-US/Ziptide.adml) to your AD Central Store (`\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions`).
- Policies are read from `HKLM\Software\Policies\BlueBlock\Ziptide`. See [Documents/Policies.md](Documents/Policies.md) for every supported policy and the opt-in Hardened Workstation Baseline in `packaging/windows/`.

### 4. Linux (`x86_64` / `aarch64`), macOS (Universal2) & Cross-Platform TUI (`ziptide browse`)
- Build the zero-network `ziptide` CLI natively from source with CMake + Ninja (zero modifications to Windows projects), plus the ~810 KiB keyboard-first Rust TUI (`tui/` -> `ziptide-tui`):
  ```bash
  cmake -S posix -B build-posix -G Ninja -DCMAKE_BUILD_TYPE=Release
  cmake --build build-posix -j
  ctest --test-dir build-posix --output-on-failure
  ./build-posix/ziptide --version
  ./build-posix/ziptide --policy-status

  # Build the zero-network Omarchy-themed TUI (works on Linux, macOS, and Windows Terminal)
  cargo build --manifest-path tui/Cargo.toml --release --locked
  ziptide browse archive.7z
  ziptide browse --diff old.tar.zst new.tar.zst
  ```
- **Enterprise Policy & Hardening on POSIX:**
  - Linux reads `/etc/ziptide/policy.toml` (must be root-owned and not group/world-writable; fails closed on malformed syntax or unsafe permissions; see [packaging/linux/policy.toml.example](packaging/linux/policy.toml.example)), enforces `PR_SET_MDWE` + `PR_SET_NO_NEW_PRIVS` + seccomp-bpf child-process blocking, and propagates `user.xdg.origin.url` / `user.xdg.referrer.url` xattrs onto extracted files.
  - macOS reads MDM Managed Preferences (`io.github.blueblock.ziptide`), falls back to `/etc/ziptide/policy.toml`, and propagates `com.apple.quarantine` xattrs onto extracted files.
  - `ziptide-tui` inherits terminal ANSI 16-color palettes (Omarchy themes apply automatically), enforces 256 KiB ANSI-sanitized in-memory previews, inspects archives for Zip-Slip/symlink/BiDi/double-extension/zip-bomb risks before extraction, and delegates every operation to the local `ziptide`/`ZiptideC.exe` engine so all enterprise policies stay enforced.
- **Linux Native Packages & Desktop Integrations ([packaging/linux/README.md](packaging/linux/README.md)):**
  - **Debian / Ubuntu (`.deb`) & Fedora / RHEL (`.rpm`):** Built in CI for `x86_64` and `aarch64` via `nfpm`, bundling `ziptide`, `ziptide-tui`, `ziptide-menu`, man page, bash/zsh/fish completions, Freedesktop `.desktop`/MIME + hicolor icons, and Nautilus/Dolphin/Nemo right-click integrations.
  - **Arch Linux / Omarchy:** Source (`packaging/linux/arch/ziptide/PKGBUILD`) and prebuilt (`packaging/linux/arch/ziptide-bin/PKGBUILD`) AUR recipes, plus `ziptide-menu` (`walker`/`fuzzel`/`rofi`/`wofi`/`fzf`) and `hyprland-ziptide.conf` floating window rules.
- **Native macOS App, Quick Look, Homebrew & MDM ([packaging/macos/README.md](packaging/macos/README.md)):**
  - **Universal2 `Ziptide.app` (`.dmg` & silent MDM `.pkg`):** Lightweight SwiftUI desktop app (`macos/`, < 25 MiB) bundling `ziptide`, `ziptide-tui`, a data-based **Quick Look Preview Extension** (press `Space` in Finder to inspect archive contents & security posture without extracting), UTI file associations, and Finder Services / Quick Actions.
  - **Homebrew & Enterprise MDM:** Ships [Formula/ziptide.rb](packaging/macos/homebrew/Formula/ziptide.rb), [Casks/ziptide-app.rb](packaging/macos/homebrew/Casks/ziptide-app.rb), and [io.github.blueblock.ziptide.mobileconfig](packaging/macos/io.github.blueblock.ziptide.mobileconfig) for Jamf Pro, Kandji, Mosyle, and Intune.

## System Requirements
- **Windows:** Windows 10 version 2004 (Build 19041) or later, Windows 11, or Windows Server 2022/2025 (`x64` or `arm64`)
- **Linux:** glibc 2.35+ (`x86_64` or `aarch64`), OpenSSL `libcrypto` (zero `libssl` / zero network)
- **macOS:** macOS 13 Ventura or later (Universal2 `arm64` + `x86_64`)

## Documentation
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [CODE-SIGNING-POLICY.md](CODE-SIGNING-POLICY.md) — Code signing, CI provenance, and verification policy
- [Documents/EnterpriseDeployment.md](Documents/EnterpriseDeployment.md) — AD GPO, Intune, AD CS MSIX, and hardening guide
- [Documents/Policies.md](Documents/Policies.md) — Group Policy & registry reference
- [Documents/Privacy.md](Documents/Privacy.md) — Zero-telemetry privacy statement
- [Security.md](Security.md) — Security policy, vulnerability reporting, and supply-chain stewardship

## Attribution & License
Ziptide is openly and transparently derived from **NanaZip** (MIT License, copyright M2-Team and Contributors) and **7-Zip** (GNU LGPL / unRAR restriction / BSD 3-Clause, copyright Igor Pavlov). Ziptide modifications and original icons are licensed under the MIT License. See [License.md](License.md) for complete notices.
