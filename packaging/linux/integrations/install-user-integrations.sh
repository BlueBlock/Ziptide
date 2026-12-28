#!/usr/bin/env bash
# install-user-integrations.sh — Zero-sudo per-user Linux desktop integration installer
#
# Installs the Freedesktop .desktop file, hicolor icons, and detected file-manager
# integrations (Nautilus, Dolphin, Nemo) into $XDG_DATA_HOME (~/.local/share).
#
# Usage:
#   ./install-user-integrations.sh             Install detected integrations
#   ./install-user-integrations.sh --uninstall Remove per-user integrations

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
DATA_HOME="${XDG_DATA_HOME:-${HOME}/.local/share}"

# Locate desktop/icon assets relative to either a source checkout or an extracted release tarball
find_asset() {
    local candidate
    for candidate in "$@"; do
        if [[ -f "${candidate}" ]]; then
            printf '%s' "${candidate}"
            return 0
        fi
    done
    return 1
}

if [[ "${1:-}" == "--uninstall" ]]; then
    rm -f \
        "${DATA_HOME}/applications/io.github.blueblock.ziptide.desktop" \
        "${DATA_HOME}/icons/hicolor/48x48/apps/ziptide.png" \
        "${DATA_HOME}/icons/hicolor/128x128/apps/ziptide.png" \
        "${DATA_HOME}/icons/hicolor/256x256/apps/ziptide.png" \
        "${DATA_HOME}/nautilus-python/extensions/ziptide-nautilus.py" \
        "${DATA_HOME}/kio/servicemenus/ziptide-dolphin.desktop" \
        "${DATA_HOME}/kservices5/ServiceMenus/ziptide-dolphin.desktop" \
        "${DATA_HOME}/nemo/actions/ziptide-browse.nemo_action" \
        "${DATA_HOME}/nemo/actions/ziptide-extract-smart.nemo_action" \
        "${DATA_HOME}/nemo/actions/ziptide-compress-tar-zst.nemo_action" \
        "${DATA_HOME}/nemo/actions/ziptide-compress-7z.nemo_action" \
        "${DATA_HOME}/nemo/actions/ziptide-checksum.nemo_action"
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${DATA_HOME}/applications" || true
    printf 'Removed per-user Ziptide desktop integrations from %s\n' "${DATA_HOME}"
    exit 0
fi

# 1. Freedesktop .desktop file
DESKTOP_SRC="$(find_asset \
    "${SCRIPT_DIR}/../desktop/io.github.blueblock.ziptide.desktop" \
    "${SCRIPT_DIR}/../../applications/io.github.blueblock.ziptide.desktop" \
    "/usr/share/applications/io.github.blueblock.ziptide.desktop" || true)"
if [[ -n "${DESKTOP_SRC}" ]]; then
    install -Dm0644 "${DESKTOP_SRC}" "${DATA_HOME}/applications/io.github.blueblock.ziptide.desktop"
    printf 'Installed %s\n' "${DATA_HOME}/applications/io.github.blueblock.ziptide.desktop"
fi

# 2. Hicolor PNG icons (48, 128, 256)
for pair in \
    "48x48:Square44x44Logo.targetsize-48_altform-unplated.png" \
    "128x128:Ziptide.png" \
    "256x256:Square44x44Logo.targetsize-256_altform-unplated.png"; do
    size="${pair%%:*}"
    src_name="${pair#*:}"
    icon_src="$(find_asset \
        "${SCRIPT_DIR}/../../../Assets/PackageAssets/${src_name}" \
        "${SCRIPT_DIR}/../../../Assets/${src_name}" \
        "${SCRIPT_DIR}/../../icons/hicolor/${size}/apps/ziptide.png" \
        "/usr/share/icons/hicolor/${size}/apps/ziptide.png" || true)"
    if [[ -n "${icon_src}" ]]; then
        install -Dm0644 "${icon_src}" "${DATA_HOME}/icons/hicolor/${size}/apps/ziptide.png"
    fi
done

# 3. Nautilus (GNOME Files / Omarchy)
NAUTILUS_SRC="$(find_asset \
    "${SCRIPT_DIR}/nautilus/ziptide-nautilus.py" \
    "${SCRIPT_DIR}/../../nautilus-python/extensions/ziptide-nautilus.py" \
    "/usr/share/nautilus-python/extensions/ziptide-nautilus.py" || true)"
if command -v nautilus >/dev/null 2>&1 && [[ -n "${NAUTILUS_SRC}" ]]; then
    install -Dm0644 "${NAUTILUS_SRC}" \
        "${DATA_HOME}/nautilus-python/extensions/ziptide-nautilus.py"
    printf 'Installed Nautilus extension (restart with: nautilus -q)\n'
fi

# 4. KDE Dolphin (Plasma 6 ServiceMenu)
DOLPHIN_SRC="$(find_asset \
    "${SCRIPT_DIR}/dolphin/ziptide-dolphin.desktop" \
    "${SCRIPT_DIR}/../../kio/servicemenus/ziptide-dolphin.desktop" \
    "/usr/share/kio/servicemenus/ziptide-dolphin.desktop" || true)"
if command -v dolphin >/dev/null 2>&1 && [[ -n "${DOLPHIN_SRC}" ]]; then
    install -Dm0755 "${DOLPHIN_SRC}" \
        "${DATA_HOME}/kio/servicemenus/ziptide-dolphin.desktop"
    printf 'Installed Dolphin ServiceMenu (Plasma 6)\n'
fi

# 5. Cinnamon Nemo
NEMO_DIR=""
for candidate_dir in "${SCRIPT_DIR}/nemo" "${SCRIPT_DIR}/../../nemo/actions" "/usr/share/nemo/actions"; do
    if [[ -d "${candidate_dir}" ]]; then
        NEMO_DIR="${candidate_dir}"
        break
    fi
done
if command -v nemo >/dev/null 2>&1 && [[ -n "${NEMO_DIR}" ]]; then
    for action in "${NEMO_DIR}"/ziptide-*.nemo_action; do
        [[ -f "${action}" ]] || continue
        install -Dm0644 "${action}" "${DATA_HOME}/nemo/actions/$(basename -- "${action}")"
    done
    printf 'Installed Nemo actions\n'
fi

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${DATA_HOME}/applications" || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "${DATA_HOME}/icons/hicolor" 2>/dev/null || true

printf 'Done! For Hyprland/Omarchy floating window rules, see hyprland-ziptide.conf.\n'
