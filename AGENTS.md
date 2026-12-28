# AGENTS.md

Architecture map for `Ziptide` (`BlueBlock/Ziptide`).

## Overview
Independently maintained, zero-telemetry, source-audited fork of `M2Team/NanaZip` and `7-Zip` designed for Windows and Active Directory enterprise environments.

## Key Ziptide Customizations (Relative to `upstream/main`)
- **Zero Store / Zero Network:** `NanaZip.Modern/MainWindowToolBarPage.*` and `NanaZip.UI.Modern/NanaZip.UI.cpp` have all Microsoft Store (`StoreContext`) and Sponsor Edition logic removed.
- **Enterprise GPO Namespace:** `K7Base/K7BasePolicies.cpp` reads policies from `HKLM\Software\Policies\BlueBlock\Ziptide`, paired with `Documents/PolicyDefinitions/Ziptide.admx` and `en-US/Ziptide.adml` (including LPAC sandbox mode, structural risk policy, worker RAM cap, zip-bomb byte/ratio caps, symlink blocking, and NTFS ADS blocking).
- **LPAC Sandbox & Structural Risk Gate:** `Ziptide.Sandbox/` (`Ziptide.Sandbox.Broker.dll` + `Ziptide.Sandbox.Worker.exe`) isolates untrusted `IInArchive` parsing inside a zero-capability Windows LPAC/AppContainer worker process (with Win32k lockdown, ACG, no child processes, and Job Object limits) while enforcing in-broker path traversal, BiDi override, Windows filename collision, double-extension lure, polyglot offset, symlink/ADS, and zip-bomb gates via `LoadCodecs.cpp`.
- **Memory-Safe Pure-Rust Codecs:** `Ziptide.RustCodecs/` (`Ziptide.RustCodecs.dll`) implements pure-Rust (zero C dependencies) `IInArchive` / `IInArchiveGetStream` handlers for `zip`, `tar`, `gzip`, and `zstd`, routed by `Ziptide.Sandbox.Broker.dll` under the `RustParsersMode` GPO (`Prefer` with transparent LPAC 7-Zip fallback, `StrictOnly` fail-closed, or `Disabled`).
- **Modern WinUI 3 Desktop UI (.NET 11):** `Ziptide.App/` (`Ziptide.App.Core`, `Ziptide.App.Interop`, `Ziptide.App.WinUI`, `Ziptide.App.Tests`) provides a native Windows 11 Fluent 2 / Mica archive manager (labeled command bar, breadcrumb navigation, sortable archive browser, live LPAC/Pure-Rust Security Inspector, safe LPAC text preview, and modern Extract/Create/Hash/GPO dialogs), packaged self-contained into `App\Ziptide.App.exe` inside the WiX v5 MSI and verified via `scripts/Invoke-UiVisualAudit.ps1`.
- **Distinct OS/MSIX Identity & Branding:** `NanaZipPackage/Package.appxmanifest`, `NanaZip.UI.Modern/NanaZip.ShellExtension.cpp`, `NanaZip.Build.Tasks/RefreshProjectResources.cs`, `NanaZip.Modern/AboutPage.*`, `FM.cpp`, `HashGUI.cpp`, and `Console/Main.cpp` use `Ziptide` branding, `BlueBlock.Ziptide` / `BlueBlock.ZiptidePreview` package identities, and fresh Shell Extension COM CLSIDs (`9F4D7B21-...` / `4C8E1A53-...`).
- **Original Artwork:** All icons in `Assets/` are original MIT-licensed Ziptide icons generated from `Assets/ZiptideSources/` via `scripts/Generate-ZiptideAssets.ps1`. Upstream CC BY-ND artwork (`Assets/OriginalAssets*`) has been removed.
- **Build-From-Source Tasks:** Checked-in `NanaZip.Project/NanaZip.Build.Tasks.dll` is removed and `.gitignore`d; CI compiles `NanaZip.Build.Tasks/NanaZip.Build.Tasks.csproj` from source before running `BuildAllTargets.proj`.
- **Enterprise MSI Packaging:** `ZiptideInstaller/` (WiX v5.0.2) produces per-machine `x64` and `arm64` `.msi` installers for direct offline / AD GPO deployment, alongside `scripts/Sign-ZiptideMsix.ps1` for internal AD CS MSIX signing.

## Upstream Syncing Strategy
- Internal C++ filenames and inherited 7-Zip directory paths are intentionally preserved so security patches and CVE fixes from `upstream` (`M2Team/NanaZip`) can be audited and cherry-picked cleanly with minimal merge conflicts.
