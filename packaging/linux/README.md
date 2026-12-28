# Ziptide Linux & Omarchy Desktop Integration

This directory holds Ziptide's zero-network Linux packaging specs and desktop integrations:

- `desktop/io.github.blueblock.ziptide.desktop` — Freedesktop `.desktop` entry with comprehensive archive `MimeType=` registrations (`Terminal=true`, `Exec=ziptide browse %f`, `StartupWMClass=ziptide-tui`).
- `integrations/ziptide-menu` — Unified launcher and action helper supporting `walker --dmenu` (Omarchy default), `fuzzel`, `rofi`, `wofi`, and `fzf`, plus non-interactive flags (`--browse`, `--smart-extract`, `--extract-here`, `--extract-to-folder`, `--compress`, `--test`, `--checksum`). Handles two-layer `.tar.zst` / `.tar.gz` / `.tar.xz` / `.tar.bz2` archives transparently in a single streaming pipeline.
- `integrations/hyprland-ziptide.conf` — Ready-to-source Hyprland/Omarchy floating window rules for `class:^(ziptide-tui)$`.
- `integrations/nautilus/ziptide-nautilus.py` — GNOME Files / Nautilus (`python-nautilus` / `python3-nautilus`) context submenu.
- `integrations/dolphin/ziptide-dolphin.desktop` — KDE Dolphin KIO ServiceMenu.
- `integrations/thunar/ziptide-thunar-uca.xml` — XFCE Thunar Custom Actions snippet.
- `integrations/nemo/*.nemo_action` — Cinnamon Nemo actions.
- `integrations/install-user-integrations.sh` — Zero-sudo per-user installer/uninstaller (`~/.local/share/...`).
- `arch/ziptide/PKGBUILD` & `arch/ziptide-bin/PKGBUILD` — Arch Linux / Omarchy AUR build recipes.
- `nfpm/nfpm.yaml` — Reproducible `.deb` (Debian/Ubuntu) and `.rpm` (Fedora/RHEL) package definition built in CI.
- `policy.toml.example` — Sample root-owned fail-closed `/etc/ziptide/policy.toml` enterprise policy.

## Quick Setup on Omarchy / Hyprland

1. Install Ziptide from `.deb`, `.rpm`, Arch `PKGBUILD`, or a portable release tarball.
2. Add the floating window rule to `~/.config/hypr/hyprland.conf`:
   ```ini
   source = /usr/share/doc/ziptide/hyprland-ziptide.conf
   ```
3. Set Ziptide as your default archive handler (works with Omarchy's Folio, Flea, Strata, and Nautilus via `xdg-open`):
   ```bash
   xdg-mime default io.github.blueblock.ziptide.desktop \
     application/x-7z-compressed application/zip application/vnd.rar \
     application/x-zstd-compressed-tar application/x-compressed-tar application/x-xz-compressed-tar
   ```
4. For Nautilus context menus on Arch/Omarchy, ensure `python-nautilus` is installed (`sudo pacman -S python-nautilus`) and reload Nautilus (`nautilus -q`).
