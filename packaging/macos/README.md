# Ziptide macOS App, Quick Look, Homebrew & Enterprise MDM

Ziptide ships a native, lightweight Universal2 (`arm64` + `x86_64`) SwiftUI desktop app (`Ziptide.app`), Quick Look Preview Extension, Finder Services / Quick Actions, Homebrew definitions, and Enterprise MDM profile — with zero telemetry, zero Electron/WebView bloat, and full `com.apple.quarantine` xattr propagation.

## Installation Options

### 1. Drag-to-Applications `.dmg` (Personal Macs)
- Open `Ziptide-<ver>-macos-universal2.dmg` and drag `Ziptide.app` to `Applications`.
- If running an ad-hoc / self-signed build locally, clear quarantine once after verifying SHA-256 + SLSA provenance (`gh attestation verify`):
  ```bash
  xattr -dr com.apple.quarantine /Applications/Ziptide.app
  ```

### 2. Silent MDM `.pkg` (Jamf Pro, Kandji, Mosyle, Microsoft Intune)
- Installs `/Applications/Ziptide.app`, symlinks `/usr/local/bin/ziptide` and `/usr/local/bin/ziptide-tui`, plus `ziptide(1)` and bash/zsh/fish completions:
  ```bash
  sudo installer -pkg Ziptide-<ver>-macos-universal2.pkg -target /
  ```

### 3. Homebrew (CLI + TUI or App)
- `homebrew/Formula/ziptide.rb` — installs `ziptide` + `ziptide-tui` + man page + completions.
- `homebrew/Casks/ziptide-app.rb` — installs `Ziptide.app` and links the bundled `ziptide` and `ziptide-tui` binaries.

## Quick Look & Finder Actions
- **Quick Look Preview:** Open `Ziptide.app` once to register `ZiptideQuickLook.appex`, then press `Space` on any supported archive (`.7z`, `.zip`, `.rar`, `.tar.zst`, `.tar.xz`, `.iso`, `.wim`, `.cab`, `.squashfs`, etc.) in Finder to inspect its directory tree, sizes, compression ratio, encryption flags, and security findings without extracting.
- **Finder Right-Click Actions:** `Ziptide.app` registers native macOS `NSServices` (*Extract Here (Smart)*, *Extract to Folder*, *Compress to .tar.zst / .7z / .zip*, *Verify Checksum*). You can also install standalone Finder Quick Actions into `~/Library/Services/` with:
  ```bash
  bash packaging/macos/quick-actions/install-quick-actions.sh
  ```

## Enterprise MDM Configuration Profile
- Upload `io.github.blueblock.ziptide.mobileconfig` (preference domain `io.github.blueblock.ziptide`) to Jamf Pro, Kandji, Mosyle, or Microsoft Intune to govern `WriteZoneIdExtract`, `BlockSymlinksOnExtract`, `MaxExtractionSizeMB`, `MaxExpansionRatio`, `AllowedHandlers`/`BlockedHandlers`, and `AllowedCodecs`/`BlockedCodecs`.
- Verify active managed preferences on any Mac:
  ```bash
  ziptide --policy-status --json
  ```
