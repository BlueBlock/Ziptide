# Ziptide Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `1.x` (latest release) | Yes |
| Older releases | No — please upgrade to the latest `1.x` release before reporting |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Report suspected vulnerabilities privately using GitHub Private Vulnerability Reporting:
- https://github.com/BlueBlock/Ziptide/security/advisories/new

When reporting, please include:
- The affected Ziptide version (`ZiptideC i`) and package format (MSI, MSIX, or portable ZIP)
- Your Windows version and architecture (`x64` or `arm64`)
- Clear reproduction steps and, whenever possible, minimal Proof-of-Concept (PoC) archive files rather than generator scripts alone
- Any suggested fix or root-cause notes if available

### Scope & Upstream Coordination

- I prioritize memory safety, path traversal / Zip-Slip, symlink escapes, arbitrary code execution, mitigation bypasses, and policy enforcement bugs in Ziptide.
- Because Ziptide inherits core archive parsers and codecs from [7-Zip](https://7-zip.org/), [NanaZip](https://github.com/M2Team/NanaZip), and third-party codec libraries, if a vulnerability also reproduces in an upstream project, please note that in your report (or report it upstream as well) so disclosure and fixes can be coordinated cleanly.
- I will coordinate release timing, source fixes, and advisories to minimize the exposure window for high-severity issues.

## Security Architecture

Ziptide enforces defense-in-depth mitigations across its native Windows components:

- **LPAC / AppContainer Archive Parser Sandbox:** Untrusted `IInArchive` parsing is isolated in a zero-capability out-of-process Windows LPAC/AppContainer worker (`Ziptide.Sandbox.Worker.exe`) with Win32k syscall lockdown, ACG, child-process restriction, and Job Object process/RAM limits (`SandboxMode` GPO: `Auto` default, `Enforce` fail-closed).
- **Memory-Safe Pure-Rust Codecs:** Everyday archive formats (`zip`, `tar`, `gzip`, `zstd`) are parsed by pure-Rust handlers (`Ziptide.RustCodecs.dll`, zero C dependencies) before legacy C/C++ codecs see untrusted input (`RustParsersMode` GPO: `Prefer` default with transparent LPAC 7-Zip fallback, `StrictOnly` fail-closed, or `Disabled`).
- **Pre-Extraction Structural Risk Gate:** Blocks path traversal (`..`), absolute drive/UNC/NT paths, NUL/control characters, reserved DOS device names, and Unicode BiDi spoofing by default (`RiskPolicyMode = BlockCritical`), with GPO controls for symlink/ADS blocking, polyglot offset/collision/double-extension checks, and zip-bomb byte/ratio caps.
- **Control Flow Guard (CFG) & CET Shadow Stack:** Enabled on native binaries to harden against control-flow hijacking.
- **Arbitrary Code Guard (ACG):** Dynamic code generation is disabled by default in Release builds (`AllowDynamicCodeGeneration = 0`).
- **Child-Process Blocking:** Child process creation is blocked by default in CLI (`ZiptideC.exe`) and self-extracting (`*.sfx`) components (`AllowChildProcessCreation = 0`).
- **Mark-of-the-Web (MOTW) Propagation:** Supports propagating NTFS `Zone.Identifier` alternate data streams onto extracted files (`WriteZoneIdExtract`), controllable via Group Policy.
- **Enterprise Policy Allowlists & Blocklists:** Administrators can restrict active archive handlers and codecs via `HKLM\Software\Policies\BlueBlock\Ziptide` using the provided ADMX/ADML templates (see [Documents/Policies.md](Documents/Policies.md)).
- **Zero-Network Archive Engine & Zero-Store Guarantee:** All Microsoft Store (`StoreContext`) and Sponsor Edition code paths are removed. Every native/Rust archive-parsing, LPAC sandbox, Pure-Rust codec, shell-extension, and CLI (`ZiptideC.exe` / `ZiptideG.exe` / `Ziptide.exe`) binary makes zero outbound network calls — verified automatically in CI via PE binary import and string hygiene audits (`scripts/Test-BinaryHygiene.ps1`). The interactive WinUI 3 UI (`Ziptide.App`) and `ZiptideCtl` CLI provide an optional 24h update check and opt-in SHA-256 verified MSI updater controlled via GPO (`DisableUpdateCheck`, `DisableSelfUpdate`, `UpdateFeedUrl`).
- **Build-From-Source & Code Signing Policy:** All build tasks (`NanaZip.Build.Tasks`) and native binaries are compiled from source in CI with zero checked-in precompiled build binaries. See [CODE-SIGNING-POLICY.md](CODE-SIGNING-POLICY.md) for signing, verification, and maintainer role governance.

## Ownership & Supply-Chain Stewardship

- **Not for sale / no silent handoffs:** I will never quietly sell, monetize, or transfer ownership of this repository, its release pipelines, or downstream package manifests.
- **Public advance notice:** I will announce publicly in a pinned GitHub issue and in release notes *before* adding another maintainer with commit or release access, or transferring ownership.
- **Archive cleanly over unvetted handover:** If I step away from maintaining Ziptide without a vetted, publicly announced successor, I will archive this repository cleanly so users can inspect and fork it openly rather than handing control to an unknown third party.
- **Verifiable releases & signed provenance:** Official release binaries and installers are built exclusively in GitHub Actions CI with SHA-256 checksums and SLSA build provenance attestations (never uploaded manually), and new commits and release tags are cryptographically SSH-signed (`Verified` on GitHub).
