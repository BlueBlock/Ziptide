# Ziptide - Privacy Policy

Ziptide collects **zero** telemetry, analytics, usage metrics, crash reports, machine identifiers, or licensing data.

- **Archive Engine Strictly Offline:** All Microsoft Store Licensing API (`StoreContext`) and Sponsor Edition network calls present in upstream NanaZip have been removed. Every archive-parsing binary (`ZiptideC.exe`, `ZiptideG.exe`, `Ziptide.exe`, `NanaZip.Core.dll`, `NanaZip.Codecs.dll`, `NanaZip.ZS.Codecs.dll`, `Ziptide.Sandbox.Broker.dll`, `Ziptide.Sandbox.Worker.exe`, `Ziptide.RustCodecs.dll`, `NanaZip.ShellExtension.dll`, and `K7Base.dll`) contains **zero** network imports and makes **zero** outbound network requests (verified automatically in CI via `scripts/Test-BinaryHygiene.ps1`).
- **Optional Privacy-Respecting Update Check (`Ziptide.App` & `ZiptideCtl`):**
  - The interactive desktop UI (`Ziptide.App`) performs at most one cached check every 24 hours against GitHub Releases (or a corporate internal `UpdateFeedUrl`) over native Windows `WinHTTP`, sending only `User-Agent: Ziptide/<version>` (zero machine IDs, zero archive metadata).
  - Installer downloads are **never automatic** — they run only when you explicitly click **Install Update** or run `ZiptideCtl update --install`, and every `.msi` is strictly verified against `SHA256SUMS.txt` (or an internal manifest's `msi_sha256`) before `msiexec.exe` is launched.
  - Both update checks and self-updates can be turned off via the Settings toggle or enforced off fleet-wide via Group Policy (`DisableUpdateCheck=1` / `DisableSelfUpdate=1`) for air-gapped or Intune/SCCM-managed endpoints.
- **External Browser Links:** Opening release notes or clicking the **GitHub** button inside **About Ziptide** opens your default browser only on explicit user action.
