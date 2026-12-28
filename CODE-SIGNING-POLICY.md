# Ziptide Code Signing Policy

This policy describes how official **Ziptide** release binaries and installers published on [GitHub Releases](https://github.com/BlueBlock/Ziptide/releases) are built, signed, and verified.

> **Status:** An open-source code signing application has been submitted to the [SignPath Foundation](https://signpath.org/). Until a public code-signing certificate is active, official releases are distributed with CI-generated SHA-256 checksums (`SHA256SUMS.txt`), GitHub SLSA build provenance attestations, and SSH-signed git commits and tags. Once SignPath Foundation signing is active, official release downloads will carry the SignPath Foundation certificate and attribution (*"Free code signing provided by SignPath.io, certificate by SignPath Foundation"*).

## Scope — What Is Built and Signed

- **CI-only official builds:** Only official release artifacts compiled directly from the public [`BlueBlock/Ziptide`](https://github.com/BlueBlock/Ziptide) repository on GitHub-hosted `windows-latest` Actions runners (`.github/workflows/BuildZiptide.yml`) are eligible for signing and publication.
- **No local developer builds:** Binaries built on a local developer workstation are never signed with release certificates or uploaded manually to GitHub Releases.
- **Pre-release automated gates:** Every release build passes:
  - Source compilation of `NanaZip.Build.Tasks`, native C++/C components, pure-Rust codecs (`Ziptide.RustCodecs`), and the `.NET 11` WinUI 3 app & admin CLI (`Ziptide.App`, `ZiptideCtl`).
  - Automated PE binary hygiene audits (`scripts/Test-BinaryHygiene.ps1`) verifying zero network imports on all archive-parsing, LPAC sandbox, Pure-Rust codec, and shell-extension binaries, and zero Microsoft Store/Sponsor code across all binaries.
  - Automated Windows Defender scanning (`MpCmdRun.exe -Scan -ScanType 3`) across all MSI, MSIX, portable ZIP, and GPO archives.
  - Automated Pester archive/codec test suite and live Windows MSI install, GPO policy, and clean uninstall E2E verification (`scripts/Test-MsiE2E.ps1`).
  - GitHub SLSA build provenance attestation (`actions/attest-build-provenance`) and `SHA256SUMS.txt` verification.
- **Third-party runtimes:** Standard OS/framework components bundled for self-contained execution (such as Microsoft `.NET` and Windows App SDK binaries) retain their original publisher signatures and are never re-signed.

## Team Roles & Account Security

All accounts with repository commit, release, or signing-approval privileges enforce hardware/TOTP Multi-Factor Authentication (MFA) and SSH commit/tag signing:

- **Committer, Reviewer & Release Approver:** [`BlueBlock`](https://github.com/BlueBlock)
  - Reviews all changes prior to merging into `main`.
  - Cuts cryptographically SSH-signed release tags (`v*`) to trigger CI builds.
  - Explicitly reviews and approves production signing requests prior to publishing releases.

## Privacy Commitment

Ziptide collects **zero** telemetry, analytics, usage metrics, crash reports, or machine identifiers. All native archive engine, LPAC sandbox, Pure-Rust codec, shell-extension, and CLI (`ZiptideC.exe` / `ZiptideG.exe` / `Ziptide.exe`) binaries make zero outbound network requests. The interactive desktop UI (`Ziptide.App`) and companion admin CLI (`ZiptideCtl`) include an optional, GPO-controllable update check (`DisableUpdateCheck=1`, `DisableSelfUpdate=1`, `UpdateFeedUrl`) that transfers zero user data. See [Documents/Privacy.md](Documents/Privacy.md) for full details.

## Verifying Official Downloads

Every official release asset on [GitHub Releases](https://github.com/BlueBlock/Ziptide/releases) can be cryptographically verified against its GitHub Actions build provenance and `SHA256SUMS.txt`:

```powershell
# Verify SHA-256 checksum
Get-FileHash .\Ziptide-1.1.0-x64.msi -Algorithm SHA256

# Verify GitHub SLSA build provenance attestation
gh attestation verify .\Ziptide-1.1.0-x64.msi --owner BlueBlock
```

When Authenticode signing is enabled, right-click any downloaded installer or executable, open **Properties → Digital Signatures**, and verify the signer details. For enterprise internal PKI (AD CS) signing of MSIX or Sparse MSIX packages, see [Documents/EnterpriseDeployment.md](Documents/EnterpriseDeployment.md).
