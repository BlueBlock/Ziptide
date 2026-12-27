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

An opt-in **High-Security Workstation Baseline** is provided in `packaging/windows/` (see `packaging/windows/Hardened-Workstation-Baseline.reg`). It locks Mark-of-the-Web propagation to all extracted files (`WriteZoneIdExtract = 1`), keeps dynamic code generation and child-process creation disabled, and restricts `AllowedHandlers` to common archive formats (`7z`, `bzip2`, `Cab`, `gzip`, `tar`, `xz`, `zip`, `zstd`) — blocking exotic filesystem, firmware, and executable parsers (`PE`, `ELF`, `NTFS`, `VMDK`, `NSIS`, `CHM`, etc.) on non-developer endpoints.

## Supported Policies

### Allow dynamic code generation (`AllowDynamicCodeGeneration`)

Ziptide disables dynamic code generation (Arbitrary Code Guard / ACG) for its components by default in Release builds to reduce the risk of executing dynamically generated malicious code at runtime. Some third-party endpoint or accessibility software that injects JIT-generated code into Ziptide processes may require enabling this policy for compatibility.

- **Registry Value Name:** `AllowDynamicCodeGeneration`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Disabled (Default — dynamic code generation blocked)
  - `1`: Enabled (dynamic code generation allowed)

### Allow child process creation (`AllowChildProcessCreation`)

Ziptide blocks child process creation by default in its command-line (`ZiptideC.exe`) and self-extracting (`*.sfx`) components to reduce process-abuse risk from malicious archives. Some third-party input method editors (IMEs) or assistive technologies (ATs) may require enabling this policy.

- **Registry Value Name:** `AllowChildProcessCreation`
- **Type:** `REG_DWORD`
- **Values:**
  - `0`: Disabled (Default — child process creation blocked)
  - `1`: Enabled (child process creation allowed)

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
