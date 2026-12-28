# Ziptide Windows Enterprise Deployment Guide

This guide covers deploying, hardening, and governing **Ziptide** across Windows 10 (version 2004 / Build 19041+), Windows 11, and Windows Server 2022/2025 fleets using Active Directory GPO, Microsoft Intune, AD CS MSIX signing, and Group Policy ADMX/ADML templates.

Ziptide's archive engine, LPAC sandbox worker, Pure-Rust codecs, shell extension, and CLI (`ZiptideC.exe`) make **zero outbound network requests**. The interactive WinUI 3 app (`Ziptide.App`) and companion admin CLI (`ZiptideCtl.exe`) provide an optional 24-hour cached update check + opt-in SHA-256 verified MSI updater that can be pointed at an internal corporate JSON manifest (`UpdateFeedUrl`) or disabled completely via Group Policy (`DisableUpdateCheck=1`, `DisableSelfUpdate=1`) for air-gapped fleets.

---

## Choosing a Packaging Format

| Capability | Per-Machine MSI (`x64` / `arm64`) | AD CS-Signed MSIX Bundle |
|---|---|---|
| **Offline / zero-cert deployment** | Yes (direct GPO / Intune / SCCM) | Requires internal AD CS code-signing cert trusted by endpoints |
| **File Manager UI** | Classic Win32 (`Ziptide.exe`) | Modern XAML (`NanaZip.Modern.FileManager.exe`) |
| **CLI & Progress GUI** | `ZiptideC.exe`, `ZiptideG.exe` on machine `PATH` | App Execution Aliases (`Ziptide.exe`, `ZiptideC.exe`, `ZiptideG.exe`, `7z.exe`, `7zG.exe`, `7zFM.exe`) |
| **Explorer Context Menu** | Classic `IExplorerCommand` menu (Windows 10/Server + Win11 *Show more options*; opt-out via `REGISTER_CONTEXT_MENU=0`) **plus** optional Zero-SDK Sparse MSIX (`BlueBlock.Ziptide.Shell`) for Windows 11 top-level Fluent menu | Windows 11 top-level Fluent context menu + classic menu |
| **File Associations** | Non-destructive `OpenWithProgids` + Windows Default Apps registration (opt-out via `REGISTER_FILE_ASSOCIATIONS=0`) | Manifest `windows.fileTypeAssociation` |
| **Side-by-Side Coexistence** | Isolated `HKCU\Software\BlueBlock\Ziptide`, `HKLM\Software\Policies\BlueBlock\Ziptide`, COM CLSID `{E7B3C914-8D2A-4F65-B1C8-3E5A90D4F217}` | Isolated `BlueBlock.Ziptide` package identity & CLSID |

---

## 1. Active Directory GPO Software Installation (`.msi`)

Per-machine MSI installers are published for both `x64` and `arm64`:
- `Ziptide-<version>-x64.msi`
- `Ziptide-<version>-arm64.msi`
- Fixed `UpgradeCode`: `{6B2D9E41-5A8C-4F13-9E72-1C4A8D30B5F4}` (seamless major upgrades across versions)
- Launch condition: `VersionNT64 AND (WindowsBuild >= 19041)`

### Supported MSI Properties

| Property | Default | Description |
|---|---|---|
| `REGISTER_FILE_ASSOCIATIONS` | `1` | Registers Ziptide in Windows Default Apps (`HKLM\Software\RegisteredApplications`) and `OpenWithProgids` for 31 archive extensions without forcibly overwriting existing user defaults. Set to `0` to skip file association registration. |
| `REGISTER_CONTEXT_MENU` | `1` | Registers the per-machine `IExplorerCommand` context menu (`{E7B3C914-8D2A-4F65-B1C8-3E5A90D4F217}`) for files (`*`), folders (`Directory`), and drives (`Drive`). Set to `0` to install CLI + File Manager without Explorer shell integration. |

### Command-Line Install & Uninstall Examples

```powershell
# Default silent per-machine install (file associations + Explorer context menu enabled)
msiexec.exe /i "Ziptide-1.0.350-x64.msi" /qn /norestart /l*v "%TEMP%\Ziptide-Install.log"

# Silent install without file associations or Explorer context menu (e.g., build servers / CLI-only hosts)
msiexec.exe /i "Ziptide-1.0.350-x64.msi" REGISTER_FILE_ASSOCIATIONS=0 REGISTER_CONTEXT_MENU=0 /qn /norestart

# Silent uninstall using the original MSI
msiexec.exe /x "Ziptide-1.0.350-x64.msi" /qn /norestart /l*v "%TEMP%\Ziptide-Uninstall.log"
```

### Deploying via AD GPO Software Installation

1. Copy `Ziptide-<version>-x64.msi` (and `arm64.msi` if deploying to ARM64 endpoints) to a DFS/SMB share readable by `Domain Computers` (for example, `\\contoso.internal\Software\Ziptide\`).
2. *(Optional)* If you need to override `REGISTER_FILE_ASSOCIATIONS=0` or `REGISTER_CONTEXT_MENU=0` in GPO Software Installation, generate an `.mst` transform (e.g., with Orca) setting those rows in the `Property` table and place it next to the `.msi`.
3. Open **Group Policy Management Console (GPMC)** and edit a GPO linked to the target computer OU.
4. Navigate to **Computer Configuration -> Policies -> Software Settings -> Software installation**.
5. Right-click -> **New -> Package**, select the MSI via its UNC path, and choose **Assigned** (or **Advanced** if attaching an `.mst` transform).
6. For future upgrades, add the new MSI to the same GPO; Windows Installer automatically upgrades older versions matching `UpgradeCode` `{6B2D9E41-5A8C-4F13-9E72-1C4A8D30B5F4}`.

### Windows 11 Top-Level Context Menu on MSI Installs (Sparse MSIX — Zero Windows SDK)

MSI installs include `ZiptideCtl.exe` and built-in Windows `AppxPackaging.dll` + `SignerSignEx2` (`AppxSip.dll`) integration so Windows 11 endpoints can enable the top-level `Ziptide ▸` context menu without installing the Windows SDK or Full MSIX:

```powershell
# Enterprise PKI / AD CS Code Signing cert (SHA-256 or SHA-1 thumbprint; auto-templates Publisher)
ZiptideCtl shell-menu install --mode sparse --cert-thumbprint <SHA256_OR_SHA1_THUMBPRINT>

# Personal workstation: create/reuse local self-signed cert & trust public .cer once
ZiptideCtl shell-menu install --mode sparse --self-sign

# Developer workstation (Windows Developer Mode enabled)
ZiptideCtl shell-menu install --mode sparse --dev-mode

# Centrally pre-build or re-sign a Sparse MSIX for fleet rollout:
.\packaging\msix\Build-SparseMsix.ps1 -Arch x64 -CertThumbprint <SHA256_OR_SHA1_THUMBPRINT>
Add-AppxPackage -Path .\Ziptide-1.0.0-x64-sparse.msix -ExternalLocation "C:\Program Files\Ziptide"
```

### Verifying Active Policies & Updates on an Endpoint

```powershell
ZiptideCtl policy --json
ZiptideCtl doctor --json
ZiptideCtl update --dry-run --json
```

---

## 2. Microsoft Intune Win32 App Packaging

Use the Microsoft Win32 Content Prep Tool (`IntuneWinAppUtil.exe`) to wrap the Ziptide MSI for Intune deployment (create separate Win32 apps for `x64` and `arm64` if targeting both architectures).

### Step 1: Build the `.intunewin` Package

```powershell
New-Item -ItemType Directory -Path .\intune-src, .\intune-out -Force | Out-Null
Copy-Item .\Ziptide-1.0.350-x64.msi .\intune-src\

.\IntuneWinAppUtil.exe `
    -c .\intune-src `
    -s Ziptide-1.0.350-x64.msi `
    -o .\intune-out `
    -q
```

### Step 2: Configure the Win32 App in Intune

- **App type:** Windows app (Win32)
- **Install command:**
  ```cmd
  msiexec /i "Ziptide-1.0.350-x64.msi" /qn /norestart
  ```
  *(Append `REGISTER_FILE_ASSOCIATIONS=0` and/or `REGISTER_CONTEXT_MENU=0` as needed.)*
- **Uninstall command:**
  Intune automatically populates `msiexec /x "{ProductCode}" /qn /norestart` from the `.msi` metadata.
- **Install behavior:** System
- **Device restart behavior:** Determine behavior based on return codes (`0` = Success, `1707` = Success, `3010` = Soft reboot, `1641` = Hard reboot)
- **Requirements:**
  - **Operating system architecture:** 64-bit (matching the MSI's `x64` or `arm64` build)
  - **Minimum operating system:** Windows 10 2004 (Build 19041)
- **Detection rules** (choose either):
  - **MSI rule (recommended):** Auto-populated MSI Product Code with **MSI product version check** set to `Greater than or equal to` `<version>` (e.g., `1.0.350`).
  - **File rule (alternative):** Path `%ProgramFiles%\Ziptide`, File `ZiptideC.exe`, Detection method `File or folder exists` (or `String (version)` >= `<version>`).

---

## 3. AD CS MSIX Repacking, Signing & Offline Provisioning

Public Ziptide `.msixbundle` releases are intentionally unsigned (`Publisher="CN=BlueBlock"`). Windows requires the `<Identity Publisher="..." />` value inside every inner `.msix` manifest to match the **exact Subject Distinguished Name (DN)** of your signing certificate.

### Prerequisites

1. **Windows 10/11 SDK** installed on the signing workstation (provides `makeappx.exe` and `signtool.exe`).
2. **Enterprise Code Signing Certificate** issued by your internal Active Directory Certificate Services (AD CS) PKI (with `Code Signing` EKU `1.3.6.1.5.5.7.3.3`).
3. **Endpoint Trust via GPO:** Deploy your AD CS Root CA to **Trusted Root Certification Authorities** and the code-signing certificate (or issuing CA) to **Trusted Publishers** on target workstations (`Computer Configuration -> Policies -> Windows Settings -> Security Settings -> Public Key Policies`).

### Repack and Sign with `scripts/Sign-ZiptideMsix.ps1`

`scripts/Sign-ZiptideMsix.ps1` automatically reads the certificate's exact Subject DN, unbundles the `.msixbundle`, patches `Publisher` in every inner `AppxManifest.xml`, removes stale signature/blockmap metadata, repacks and rebundles with the original version, and signs with SHA-256:

```powershell
# Option A: Sign using a certificate installed in Cert:\LocalMachine\My (or Cert:\CurrentUser\My)
.\scripts\Sign-ZiptideMsix.ps1 `
    -MsixBundlePath .\Ziptide_1.0.350.0.msixbundle `
    -OutputPath .\Ziptide_1.0.350.0_ADCS.msixbundle `
    -Thumbprint 0123456789ABCDEF0123456789ABCDEF01234567 `
    -Verify

# Option B: Sign using a password-protected PFX file (with optional RFC 3161 timestamp)
$pfxPassword = Read-Host -Prompt 'PFX Password' -AsSecureString
.\scripts\Sign-ZiptideMsix.ps1 `
    -MsixBundlePath .\Ziptide_1.0.350.0.msixbundle `
    -OutputPath .\Ziptide_1.0.350.0_ADCS.msixbundle `
    -PfxPath .\EnterpriseCodeSign.pfx `
    -PfxPassword $pfxPassword `
    -TimestampUrl http://timestamp.digicert.com `
    -Verify
```

> **Note:** Omit `-OutputPath` to update `-MsixBundlePath` in place (the original file is replaced only after repacking and signing succeed). For air-gapped environments without internet access, omit `-TimestampUrl` or point it to an internal RFC 3161 TSA.

### Machine-Wide Offline Provisioning (DISM / PowerShell)

Once signed with a trusted AD CS certificate, provision the `.msixbundle` for all current and future users on a workstation or golden OS image without Microsoft Store access:

```cmd
DISM.exe /Online /Add-ProvisionedAppxPackage /PackagePath:"C:\Packages\Ziptide_1.0.350.0_ADCS.msixbundle" /SkipLicense
```

Equivalent PowerShell command (elevated):

```powershell
Add-AppxProvisionedPackage -Online -PackagePath 'C:\Packages\Ziptide_1.0.350.0_ADCS.msixbundle' -SkipLicense
```

For single-user testing (non-elevated):

```powershell
Add-AppxPackage -Path '.\Ziptide_1.0.350.0_ADCS.msixbundle'
```

---

## 4. Group Policy (ADMX/ADML) & High-Security Workstation Baseline

All Ziptide components (Classic File Manager, Modern File Manager, `ZiptideC.exe`, `ZiptideG.exe`, and `NanaZip.ShellExtension.dll`) read machine-enforced policies from:

```text
HKLM\SOFTWARE\Policies\BlueBlock\Ziptide
```

### Installing ADMX / ADML Templates

Copy the policy templates from `Documents/PolicyDefinitions/`:
- **AD Central Store (domain-wide):**
  - `Documents/PolicyDefinitions/Ziptide.admx` -> `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\Ziptide.admx`
  - `Documents/PolicyDefinitions/en-US/Ziptide.adml` -> `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions\en-US\Ziptide.adml`
- **Local Group Policy (standalone host):**
  - `C:\Windows\PolicyDefinitions\Ziptide.admx`
  - `C:\Windows\PolicyDefinitions\en-US\Ziptide.adml`

In GPMC / `gpedit.msc`, policies appear under:
**Computer Configuration -> Policies -> Administrative Templates -> Ziptide**

### Available Enterprise Policy Settings

| Registry Value | Type | Default | Security Purpose |
|---|---|---|---|
| `AllowDynamicCodeGeneration` | `REG_DWORD` | `0` (Disabled) | Keeps Arbitrary Code Guard (ACG / W^X) active to block runtime JIT/dynamic code generation. |
| `AllowChildProcessCreation` | `REG_DWORD` | `0` (Disabled) | Blocks child process spawning from protected CLI and SFX processes. |
| `WriteZoneIdExtract` | `REG_DWORD` | Unset (User pref) | Forces NTFS Mark-of-the-Web (`Zone.Identifier` ADS) propagation: `0` = Off, `1` = All extracted files (recommended), `2` = Unsafe extensions only. |
| `AllowedHandlers` | `REG_MULTI_SZ` | Unset (All allowed) | Case-sensitive allowlist of archive handlers permitted to load. |
| `BlockedHandlers` | `REG_MULTI_SZ` | Unset | Case-sensitive blocklist of archive handlers (takes precedence over `AllowedHandlers`). |
| `AllowedCodecs` | `REG_MULTI_SZ` | Unset (All allowed) | Case-sensitive allowlist of compression codecs permitted to load. |
| `BlockedCodecs` | `REG_MULTI_SZ` | Unset | Case-sensitive blocklist of compression codecs (takes precedence over `AllowedCodecs`). |

### High-Security Workstation Baseline (`packaging/windows/`)

For standard corporate workstations that do not need to inspect executables, disk images, or legacy formats, Ziptide ships a ready-to-deploy **High-Security Workstation Baseline**:

- `packaging/windows/Hardened-Workstation-Baseline.reg`
- `packaging/windows/Set-ZiptideHardenedBaseline.ps1`

This baseline locks:
- `AllowDynamicCodeGeneration` = `0`
- `AllowChildProcessCreation` = `0`
- `WriteZoneIdExtract` = `1` (propagate Mark-of-the-Web to **all** extracted files)
- `AllowedHandlers` = `7z`, `brotli`, `bzip2`, `Cab`, `gzip`, `lz4`, `tar`, `xz`, `zip`, `zstd`

Restricting `AllowedHandlers` to those 10 mainstream archive formats prevents Ziptide from loading exotic or high-risk parsers (`PE`, `ELF`, `MachO`, `NTFS`, `Ext`, `VHD`, `VHDX`, `VMDK`, `QCOW`, `NSIS`, `CHM`, `Compound`, `Rar`, `Rar5`, `Iso`, etc.) on general-purpose endpoints.

#### Applying via PowerShell (Recommended for Intune Remediation / SCCM / MDT)

```powershell
# Apply the default 10-handler hardened baseline (run elevated)
.\packaging\windows\Set-ZiptideHardenedBaseline.ps1

# Apply baseline plus additional case-sensitive handlers required by a specific team (e.g., IT / Dev)
.\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -ExtraAllowedHandlers @('Rar', 'Rar5', 'Iso', 'wim')

# Inspect current active policy values (works non-elevated)
.\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -ShowStatus

# Remove the baseline policy values cleanly (run elevated)
.\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -Remove
```

#### Applying via `.reg` File or Group Policy Preferences

```cmd
reg.exe import "packaging\windows\Hardened-Workstation-Baseline.reg"
```

### Verifying Active Policies on an Endpoint

1. Run `.\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -ShowStatus` (or `reg query HKLM\SOFTWARE\Policies\BlueBlock\Ziptide`).
2. Run `ZiptideC.exe i` to verify that only permitted archive handlers and codecs are loaded.
3. Verify Mark-of-the-Web propagation by extracting a downloaded archive and checking `Get-Item <extracted-file> -Stream Zone.Identifier`.
