# ![Ziptide](Assets/Ziptide.png) Ziptide

**Ziptide** is an independently maintained, zero-telemetry, build-from-source file archiver for Windows and Active Directory environments — forked from [NanaZip](https://github.com/M2Team/NanaZip) (M2-Team) and [7-Zip](https://7-zip.org/) (Igor Pavlov).

## Key Differences from Upstream NanaZip

- **Zero Telemetry & Zero Store Network Calls:** Removed Microsoft Store Licensing API (`StoreContext`) checks, Sponsor Edition prompts, and all Store checkout code paths. Ziptide makes **no outbound network requests**.
- **Independent Identity & Side-by-Side Safety:**
  - Distinct MSIX identity (`BlueBlock.Ziptide` / `BlueBlock.ZiptidePreview`) — never overwritten or auto-updated by Microsoft Store.
  - Distinct File Explorer Shell Extension COM CLSIDs — can coexist cleanly with NanaZip or 7-Zip.
  - Dedicated Enterprise GPO policy namespace: `HKLM\Software\Policies\BlueBlock\Ziptide` (with [Ziptide.admx](Documents/PolicyDefinitions/Ziptide.admx) and [Ziptide.adml](Documents/PolicyDefinitions/en-US/Ziptide.adml)).
- **Original Artwork:** 100% original Ziptide icons (MIT-licensed; all upstream CC BY-ND 4.0 artwork removed).
- **Build-From-Source Hygiene:** Removed the checked-in precompiled `NanaZip.Build.Tasks.dll` binary; all build tasks are compiled from source during CI before building native binaries.
- **Native Enterprise MSI Installers (`x64` & `arm64`):** Built with WiX Toolset v5 (`ZiptideInstaller/`) for direct offline installs and Active Directory GPO Software Installation with zero certificate friction, plus unsigned MSIX bundles ready for internal AD CS code signing (`scripts/Sign-ZiptideMsix.ps1`).
- **Security Mitigations Retained:** Keeps all hardened binary mitigations — Control Flow Guard (CFG), CET Shadow Stack, strict handle checks, disabled dynamic code generation, Mark-of-the-Web (MOTW) propagation, child-process blocking for CLI/SFX, and GPO handler/codec allow/block lists.

## Deployment Options

### 1. Windows Installer `.msi` (Interactive, Silent, or AD GPO — Zero Cert Needed)
- Double-click `Ziptide-<ver>-x64.msi` or `Ziptide-<ver>-arm64.msi`, or assign via **Active Directory GPO** (*Computer Configuration -> Policies -> Software Settings -> Software installation*).
- Installs `Ziptide.exe` (File Manager), `ZiptideC.exe` (CLI), and `ZiptideG.exe` (GUI) to `C:\Program Files\Ziptide\` and registers `C:\Program Files\Ziptide` on the system `PATH`.

### 2. Enterprise MSIX Bundle (Windows 11 Modern Explorer Context Menu)
- Sign the `.msixbundle` artifact with your internal AD CS code-signing certificate (already trusted by domain-joined PCs) using:
  ```powershell
  ./scripts/Sign-ZiptideMsix.ps1 -MsixBundlePath .\Ziptide.msixbundle -Thumbprint <YOUR_ADCS_CERT_THUMBPRINT>
  ```
- Provision offline for all users with `DISM /Online /Add-ProvisionedAppxPackage /PackagePath:.\Ziptide.msixbundle /SkipLicense`.

### 3. Group Policy (ADMX / ADML)
- Copy [Documents/PolicyDefinitions/Ziptide.admx](Documents/PolicyDefinitions/Ziptide.admx) and [Documents/PolicyDefinitions/en-US/Ziptide.adml](Documents/PolicyDefinitions/en-US/Ziptide.adml) to your AD Central Store (`\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions`).
- Policies are read from `HKLM\Software\Policies\BlueBlock\Ziptide`.

## System Requirements
- Windows 10 version 2004 (Build 19041) or later, Windows 11, or Windows Server 2022/2025
- `x64` or `arm64`

## Attribution & License
Ziptide is openly and transparently derived from **NanaZip** (MIT License, copyright M2-Team and Contributors) and **7-Zip** (GNU LGPL / unRAR restriction / BSD 3-Clause, copyright Igor Pavlov). Ziptide modifications and original icons are licensed under the MIT License. See [License.md](License.md) for complete notices.
