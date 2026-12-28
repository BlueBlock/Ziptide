# Ziptide Enterprise Policies

Administrators can configure system-wide Ziptide policies under the Windows registry key:

```text
HKLM\Software\Policies\BlueBlock\Ziptide
```

System-wide policies override per-user settings (`HKCU\Software\BlueBlock\Ziptide`) and are enforced directly inside the core Ziptide runtime (`K7Base` / `NanaZip.Core`) across the File Manager, GUI progress window, CLI (`ZiptideC.exe`), and self-extracting modules.

You can deploy these policies across an Active Directory domain using the included Group Policy Administrative Templates:
- [PolicyDefinitions/Ziptide.admx](PolicyDefinitions/Ziptide.admx)
- [PolicyDefinitions/en-US/Ziptide.adml](PolicyDefinitions/en-US/Ziptide.adml)

For end-to-end AD GPO, Intune, and MSIX deployment instructions, see [EnterpriseDeployment.md](EnterpriseDeployment.md).

## Hardened Workstation Baseline

An opt-in **High-Security Workstation Baseline** is provided in `packaging/windows/` (see `packaging/windows/Hardened-Workstation-Baseline.reg` and `packaging/windows/Set-ZiptideHardenedBaseline.ps1`). It enforces fail-closed LPAC/AppContainer parser isolation (`SandboxMode = 2`), strict structural risk blocking (`RiskPolicyMode = 2`), Job Object RAM & zip-bomb circuit breakers (`MaxWorkerMemoryMB = 1024`, `MaxExtractionSizeMB = 4096`, `MaxExpansionRatio = 100`), symlink and NTFS Alternate Data Stream blocking (`BlockSymlinksOnExtract = 1`, `BlockAlternateDataStreamsOnExtract = 1`), mandatory Mark-of-the-Web propagation (`WriteZoneIdExtract = 1`), ACG and worker child-process prohibition, and restricts `AllowedHandlers` to common archive formats (`7z`, `brotli`, `bzip2`, `Cab`, `gzip`, `lz4`, `tar`, `xz`, `zip`, `zstd`) — blocking exotic filesystem, firmware, and executable parsers (`PE`, `ELF`, `NTFS`, `VMDK`, `NSIS`, `CHM`, `Rar`, etc.) on non-developer endpoints.

## Supported Policies

### Allow dynamic code generation (`AllowDynamicCodeGeneration`)

Ziptide disables dynamic code generation (Arbitrary Code Guard / ACG) for its components by default in Release builds to reduce the risk of executing dynamically generated malicious code at runtime. Some third-party endpoint or accessibility software that injects JIT-generated code into Ziptide processes may require enabling this policy for compatibility.

- **Registry Value Name:** `AllowDynamicCodeGeneration`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Disabled (Default — dynamic code generation blocked)
  - `1`: Enabled (dynamic code generation allowed)

### Allow child process creation (`AllowChildProcessCreation`)

Ziptide blocks child process creation by default in its isolated LPAC sandbox workers, self-extracting (`*.sfx`) stubs, and (when `SandboxMode = 0`) in its command-line (`ZiptideC.exe`) and GUI (`ZiptideG.exe`) processes. When LPAC sandboxing is active (`SandboxMode = 1` or `2`), the trusted broker process spawns `Ziptide.Sandbox.Worker.exe` with `PROCESS_CREATION_MITIGATION_POLICY_CHILD_PROCESS_CREATION_ALWAYS_OFF` and a Job Object `ActiveProcessLimit = 1`, ensuring untrusted archive parsers can never launch child processes.

- **Registry Value Name:** `AllowChildProcessCreation`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Disabled (Default — child process creation blocked)
  - `1`: Enabled (child process creation allowed)

### Archive parser LPAC sandbox isolation (`SandboxMode`)

Controls whether Ziptide executes untrusted archive parsers (`NanaZip.Core.dll`, `NanaZip.Codecs.dll`, `NanaZip.ZS.Codecs.dll`) inside an isolated, zero-capability Windows **Low-Privilege AppContainer (LPAC)** worker process (`Ziptide.Sandbox.Worker.exe`) with Win32k system-call lockdown, Arbitrary Code Guard (ACG), no child process creation, no network access, and no direct filesystem access (archive bytes are streamed from the trusted broker over inherited anonymous pipes).

- **Registry Value Name:** `SandboxMode`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Disabled — parse archives in-process (broker extraction safety gates and structural risk checks still apply).
  - `1`: Auto (Default) — isolate parsing in LPAC (`S-1-15-2-2`) / AppContainer (`S-1-15-2-1`) whenever supported by the host environment, falling back gracefully to guarded in-process parsing if the OS denies container creation.
  - `2`: Enforce — strictly fail-closed; refuse to open or extract archives if LPAC/AppContainer isolation cannot be established (recommended for hardened enterprise endpoints).

### Structural archive risk analyzer (`RiskPolicyMode`)

Controls Ziptide's in-broker structural risk analyzer, which inspects archive headers and item paths before any extracted bytes touch disk.

- **Registry Value Name:** `RiskPolicyMode`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Off — disable structural risk checks.
  - `1`: BlockCritical (Default) — blocks unambiguous exploit tricks: path traversal (`..` escaping root), absolute/drive/UNC/NT device paths, NUL/control characters, Windows reserved DOS device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`), and Unicode BiDi override spoofing (`U+202A`–`U+202E`, `U+2066`–`U+2069`).
  - `2`: BlockSuspicious (Hardened Baseline) — enforces all `BlockCritical` checks plus blocks Windows case-insensitive / trailing-space / trailing-dot filename collisions (CVE-2023-38831 style), trailing-space/dot path obfuscation, double-extension launcher lures (e.g. `report.pdf.exe`, `invoice.docx.lnk`), and non-zero polyglot offsets (`kpidOffset > 0`) on pure archive formats (`zip`, `7z`, `tar`, `gzip`, `bzip2`, `xz`, `zstd`, `Rar`, `Rar5`).

### Memory-safe Rust archive parsers (`RustParsersMode`)

Controls whether Ziptide routes untrusted read/list/test/extract operations for everyday archive formats (`zip`, `tar`, `gzip`, `zstd`) through pure-Rust memory-safe parsers (`Ziptide.RustCodecs.dll`) guarded by the broker's structural risk analyzer and zip-bomb gates.

- **Registry Value Name:** `RustParsersMode`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Disabled — always parse via LPAC-sandboxed 7-Zip C++ handlers.
  - `1`: Prefer (Default & Hardened Baseline) — parse `zip`, `tar`, `gzip`, and `zstd` in pure Rust; transparently fall back to the LPAC-sandboxed 7-Zip worker for exotic legacy methods (e.g. Deflate64, encrypted ZIPs, multi-volume splits) or in-place archive updates (`IOutArchive`).
  - `2`: StrictOnly — strictly require pure-Rust parsing for `zip`, `tar`, `gzip`, and `zstd`; fail closed with `E_ACCESSDENIED` rather than falling back to legacy C++ parsers when an unsupported method is encountered.

### Maximum sandbox worker memory (`MaxWorkerMemoryMB`)

Sets a hard Windows Job Object `ProcessMemoryLimit` (in megabytes) on each LPAC sandbox worker process to neutralize allocation-bomb archives.

- **Registry Value Name:** `MaxWorkerMemoryMB`
- **Type:** `REG_DWORD`
- **Values:** `0` = unlimited (Default); e.g. `1024` = 1 GB cap (Hardened Baseline).

### Maximum cumulative extraction output size (`MaxExtractionSizeMB`)

Sets a hard broker-enforced limit (in megabytes) on cumulative bytes written during a single extraction operation. Exceeding the limit immediately terminates the worker Job Object and aborts extraction with `E_ACCESSDENIED`.

- **Registry Value Name:** `MaxExtractionSizeMB`
- **Type:** `REG_DWORD`
- **Values:** `0` = unlimited (Default); e.g. `4096` = 4 GB cap (Hardened Baseline).

### Maximum extraction expansion ratio (`MaxExpansionRatio`)

Sets a broker-enforced zip-bomb circuit breaker computed as `totalExtractedBytes / max(archiveInputBytes, 1 MB)`. Using a 1 MB floor avoids false positives on tiny benign text files while catching real zip bombs immediately and terminating the worker Job Object.

- **Registry Value Name:** `MaxExpansionRatio`
- **Type:** `REG_DWORD`
- **Values:** `0` = unlimited (Default); e.g. `100` = 100:1 cap (Hardened Baseline).

### Block symbolic links, hard links, and reparse points (`BlockSymlinksOnExtract`)

When enabled, the broker rejects extraction of any archive entry that carries a symbolic link (`kpidSymLink`), hard link (`kpidHardLink`), NT reparse point (`kpidNtReparse`), or POSIX symlink mode bits.

- **Registry Value Name:** `BlockSymlinksOnExtract`
- **Type:** `REG_DWORD`
- **Values:** `0` = Allow (Default); `1` = Block (Hardened Baseline).

### Block NTFS Alternate Data Streams (`BlockAlternateDataStreamsOnExtract`)

When enabled, the broker rejects extraction of embedded NTFS Alternate Data Streams (`kpidIsAltStream` or `:` stream specifiers in archive paths). Ziptide's own Mark-of-the-Web (`:Zone.Identifier`) propagation continues to work normally.

- **Registry Value Name:** `BlockAlternateDataStreamsOnExtract`
- **Type:** `REG_DWORD`
- **Values:** `0` = Allow (Default); `1` = Block (Hardened Baseline).

### Archive handler restrictions (`AllowedHandlers` / `BlockedHandlers`)

These values control which archive format handlers Ziptide is permitted to load. Restricting handlers significantly reduces attack surface by preventing unusual or unneeded container parsers from running on enterprise endpoints.

- If `AllowedHandlers` is present, **only** the handlers listed in `AllowedHandlers` are permitted.
- If `BlockedHandlers` is present, any handler listed in `BlockedHandlers` is blocked.
- `BlockedHandlers` **takes precedence** over `AllowedHandlers` — a handler present in both lists remains blocked.

When editing a `REG_MULTI_SZ` value in Registry Editor, place each handler name on its own line. Handler names are **case-sensitive**.

- **Registry Value Name:** `AllowedHandlers`
  - **Type:** `REG_MULTI_SZ`
  - **Value:** Case-sensitive list of allowed archive handlers.
- **Registry Value Name:** `BlockedHandlers`
  - **Type:** `REG_MULTI_SZ`
  - **Value:** Case-sensitive list of blocked archive handlers.

Known archive handlers:

```text
.Electron Archive (asar), .NET Single File Application, 7z, APFS, APM, Ar, Arj,
AVB, Base64, brotli, bzip2, Cab, Chm, COFF, Compound, Cpio, CramFS, Dmg, ELF,
Ext, FAT, FLV, GPT, gzip, HFS, Hxs, IHex, Iso, littlefs, lizard, LP, LVM, lz4,
lz5, Lzh, lzip, lzma, lzma86, MachO, MBR, MsLZ, Mub, Nsis, NTFS, PE, Ppmd, QCOW,
Rar, Rar5, ROMFS, Rpm, Sparse, Split, SquashFS, SWF, SWFc, tar, TE, Udf, UEFIc,
UEFIf, UFS, VDI, VHD, VHDX, VMDK, WebAssembly (WASM), wim, Xar, xz, Z, ZealFS,
zip, zstd
```

Run `ZiptideC i` to list the exact archive handlers currently enabled under the active policy on a workstation.

### Codec restrictions (`AllowedCodecs` / `BlockedCodecs`)

These values control which compression/encryption codecs Ziptide is permitted to load.

> **Note:** Some single-codec archive formats (for example, `brotli`) may invoke their associated codec directly without going through codec registration checks. To completely block a codec, also block its corresponding archive handler in `BlockedHandlers` (or omit it from `AllowedHandlers`).

- If `AllowedCodecs` is present, **only** the listed codecs are permitted.
- If `BlockedCodecs` is present, any listed codec is blocked.
- `BlockedCodecs` **takes precedence** over `AllowedCodecs`.

- **Registry Value Name:** `AllowedCodecs`
  - **Type:** `REG_MULTI_SZ`
  - **Value:** Case-sensitive list of allowed codecs.
- **Registry Value Name:** `BlockedCodecs`
  - **Type:** `REG_MULTI_SZ`
  - **Value:** Case-sensitive list of blocked codecs.

Known codecs:

```text
7zAES, AES256CBC, ARM, ARM64, ARMT, BCJ, BCJ2, BROTLI, BZip2, Copy, Deflate,
Deflate64, Delta, FLZMA2, IA64, LIZARD, LZ4, LZ5, LZMA, LZMA2, PPC, PPMD, Rar1,
Rar2, Rar3, Rar5, RISCV, SPARC, Swap2, Swap4, ZSTD
```

Run `ZiptideC i` to list the exact codecs currently enabled under the active policy on a workstation.

### Propagate Zone.Identifier stream (`WriteZoneIdExtract`)

Controls Mark-of-the-Web (MOTW) `Zone.Identifier` NTFS Alternate Data Stream propagation when extracting files from archives downloaded from the Internet or other untrusted zones.

- **Registry Value Name:** `WriteZoneIdExtract`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: No — do not propagate `Zone.Identifier`
  - `1`: Yes (all files) — propagate `Zone.Identifier` to all extracted files (recommended for enterprise baselines)
  - `2`: Only for unsafe extensions (does not cover all nested archive scenarios)

### Disable update checks (`DisableUpdateCheck`)

Disables the passive 24-hour update check in `Ziptide.App`, hides the in-app **Check for Updates** UI controls, and blocks `ZiptideCtl update` (exiting with code `2`). Recommended for air-gapped networks or Intune/SCCM/GPO-managed fleets.

- **Registry Value Name:** `DisableUpdateCheck`
- **Type:** `REG_DWORD`
- **Values:** `0` = Allowed (Default); `1` = Disabled (zero outbound update requests)

### Disable in-app and CLI MSI downloads (`DisableSelfUpdate`)

Disables the opt-in **Install Update** button in `Ziptide.App` and blocks `ZiptideCtl update --install` while still allowing passive update notifications (unless `DisableUpdateCheck = 1` is also set).

- **Registry Value Name:** `DisableSelfUpdate`
- **Type:** `REG_DWORD`
- **Values:** `0` = Allowed (Default); `1` = Disabled (notify-only)

### Custom enterprise update feed URL (`UpdateFeedUrl`)

Overrides the default GitHub Releases API check with an internal corporate JSON manifest URL (for example, `https://updates.example.internal/ziptide/latest.json`). Native Windows `WinHTTP` automatically honors corporate proxies and internal AD CS Trusted Root CAs and blocks HTTPS→HTTP redirect downgrades.

- **Registry Value Name:** `UpdateFeedUrl`
- **Type:** `REG_SZ`
- **JSON manifest format:**
  ```json
  {
    "version": "1.1.0",
    "release_url": "https://updates.example.internal/ziptide/v1.1.0",
    "msi_url_x64": "https://updates.example.internal/ziptide/Ziptide-1.1.0-x64.msi",
    "msi_sha256_x64": "<64-char-lowercase-sha256-hex>",
    "msi_url_arm64": "https://updates.example.internal/ziptide/Ziptide-1.1.0-arm64.msi",
    "msi_sha256_arm64": "<64-char-lowercase-sha256-hex>",
    "winget_id": "BlueBlock.Ziptide",
    "notes_summary": "Approved internal release — deploy via Software Center or Intune."
  }
  ```
  *(Single-architecture feeds may alternatively provide generic `msi_url` + `msi_sha256` or `sha256sums_url`. Omit `msi_url*` or set `DisableSelfUpdate = 1` for notify-only rollouts.)*
