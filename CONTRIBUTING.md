# Contributing to Ziptide

Thank you for your interest in contributing to **Ziptide** (`BlueBlock/Ziptide`).

## Core Project Invariants

Before opening an issue or pull request, please keep Ziptide's core guarantees in mind:

- **Zero Telemetry & Zero Network:** Never introduce Microsoft Store APIs (`StoreContext`), Sponsor prompts, analytics, crash reporting, automatic update checks, third-party CDNs, or background network calls.
- **Build-From-Source Hygiene:** Never commit precompiled executables, build task DLLs (such as `NanaZip.Build.Tasks.dll`), or opaque binaries.
- **License & Attribution Hygiene:** Ziptide modifications, scripts, and original icons are licensed under the MIT License; inherited 7-Zip and third-party libraries remain under their original licenses (see [License.md](License.md)). By submitting a pull request, you agree to license your original contributions under the MIT License.
- **Upstream Sync Hygiene:** Keep inherited `NanaZip.*` / `SevenZip` directory layouts aligned with upstream `M2Team/NanaZip` so security patches and CVE fixes can be audited and cherry-picked cleanly. Do not modify shared `Mile.*` headers/files unless fixing a Ziptide-specific build issue after discussion.

## Reporting Issues & Security Bugs

- For bugs and feature requests, please open an issue at https://github.com/BlueBlock/Ziptide/issues/new/choose.
- For security vulnerabilities, **do not** open a public issue — follow [Security.md](Security.md) and submit a private advisory at https://github.com/BlueBlock/Ziptide/security/advisories/new.

## Building Ziptide Locally (Windows)

### Prerequisites

- Visual Studio 2022 or later with C++ desktop development workloads (`x64` and `ARM64` MSVC toolchains and ATL/MFC components if building ARM64)
- Windows 11 SDK (`x64` and `ARM64` components)
- .NET SDK (required to compile `NanaZip.Build.Tasks` from source and run WiX v5 for `ZiptideInstaller/`)

### Build Commands

1. Build the build-tasks assembly from source first:
   ```powershell
   dotnet build NanaZip.Build.Tasks\NanaZip.Build.Tasks.csproj -c Release
   ```
2. Build all native targets and packages:
   - Run `BuildAllTargetsAsReleaseMode.cmd` (or `BuildAllTargets.cmd` for Debug + Release) from the repository root.
   - To restore NuGet packages before opening `NanaZip.slnx` in Visual Studio, run `RestoreNuGetPackages.cmd`.
3. Build the WiX v5 Enterprise MSI (`ZiptideInstaller/`):
   ```powershell
   dotnet build ZiptideInstaller\ZiptideInstaller.wixproj -c Release -p:Platform=x64
   ```

## Code Style & Upstream Modification Markers

- Follow the repository's `.editorconfig` and keep changes focused and clean.
- When modifying inherited 7-Zip mainline code (files inside `*\SevenZip\*`; see [License.md](License.md)), wrap changes in clear modification markers so future upstream 7-Zip/NanaZip syncs remain easy to audit:

```cpp
// **************** Ziptide Modification Start ****************
// Original upstream line commented out for reference
// **************** Ziptide Modification End ****************
```

- Keep all `comment` fields in `.resw` localization files in English.
- When updating shared UI or core logic:
  - Keep `NanaZip.Core` and `NanaZip.Universal` in sync where applicable.
  - Keep `NanaZip.UI.Classic` and `NanaZip.UI.Modern` in sync where applicable.
- Keep commit messages and pull request descriptions concise and in English, and test your changes locally before submitting.
