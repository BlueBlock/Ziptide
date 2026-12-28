#!/usr/bin/env bash
# End-to-end validation suite for Ziptide Phase 6 Linux desktop integrations & packaging assets.
set -euo pipefail

BIN="${1:-}"
if [[ -z "${BIN}" || ! -x "${BIN}" ]]; then
    echo "Usage: $0 <path-to-ziptide-binary>" >&2
    exit 2
fi

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
MENU="${REPO_ROOT}/packaging/linux/integrations/ziptide-menu"
INSTALLER="${REPO_ROOT}/packaging/linux/integrations/install-user-integrations.sh"
DESKTOP="${REPO_ROOT}/packaging/linux/desktop/io.github.blueblock.ziptide.desktop"
NAUTILUS_PY="${REPO_ROOT}/packaging/linux/integrations/nautilus/ziptide-nautilus.py"
THUNAR_XML="${REPO_ROOT}/packaging/linux/integrations/thunar/ziptide-thunar-uca.xml"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/ziptide_linux_int.XXXXXX")"
trap 'rm -rf "${WORKDIR}"' EXIT

echo "=== 1. Syntax & Schema Validation ==="
bash -n "${MENU}"
bash -n "${INSTALLER}"
bash -n "${REPO_ROOT}/packaging/linux/nfpm/postinstall.sh"
bash -n "${REPO_ROOT}/packaging/linux/nfpm/postremove.sh"
python3 -m py_compile "${NAUTILUS_PY}"
python3 -c 'import sys, xml.etree.ElementTree as ET; ET.parse(sys.argv[1])' "${THUNAR_XML}"
if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "${DESKTOP}"
fi
echo "  PASS syntax/schema checks"

echo "=== 2. ziptide-menu Compress, Smart Extract, Test & Checksum ==="
export ZIPTIDE_BIN="$(realpath -- "${BIN}")"
unset DISPLAY WAYLAND_DISPLAY

# Create adversarial filenames (spaces + leading dash)
mkdir -p "${WORKDIR}/single_src/my_project"
printf 'hello single root\n' > "${WORKDIR}/single_src/my_project/readme.txt"
printf 'dash payload\n' > "${WORKDIR}/single_src/my_project/-dash file.txt"

mkdir -p "${WORKDIR}/multi_src"
printf 'file alpha\n' > "${WORKDIR}/multi_src/alpha.txt"
printf 'file beta\n' > "${WORKDIR}/multi_src/-beta file.txt"

# Test compress: tar.zst, 7z, zip on single-root directory
bash "${MENU}" --compress tar.zst "${WORKDIR}/single_src/my_project"
bash "${MENU}" --compress 7z "${WORKDIR}/single_src/my_project"
bash "${MENU}" --compress zip "${WORKDIR}/single_src/my_project"
test -f "${WORKDIR}/single_src/my_project.tar.zst"
test -f "${WORKDIR}/single_src/my_project.7z"
test -f "${WORKDIR}/single_src/my_project.zip"

# Non-clobbering compress on second run creates my_project-2.zip
bash "${MENU}" --compress zip "${WORKDIR}/single_src/my_project"
test -f "${WORKDIR}/single_src/my_project-2.zip"

# Compress multi-file selection (including leading-dash filename) -> tar.zst + zip
bash "${MENU}" --compress tar.zst "${WORKDIR}/multi_src/alpha.txt" "${WORKDIR}/multi_src/-beta file.txt"
bash "${MENU}" --compress zip "${WORKDIR}/multi_src/alpha.txt" "${WORKDIR}/multi_src/-beta file.txt"
test -f "${WORKDIR}/multi_src/multi_src.tar.zst"
test -f "${WORKDIR}/multi_src/multi_src.zip"

# Test Smart Extract on single-root .zip and .tar.zst (should extract directly as my_project/, NOT my_project/my_project/)
mkdir -p "${WORKDIR}/out_single_zip" "${WORKDIR}/out_single_tzst"
cp "${WORKDIR}/single_src/my_project.zip" "${WORKDIR}/out_single_zip/bundle.zip"
cp "${WORKDIR}/single_src/my_project.tar.zst" "${WORKDIR}/out_single_tzst/bundle.tar.zst"
bash "${MENU}" --smart-extract "${WORKDIR}/out_single_zip/bundle.zip"
bash "${MENU}" --smart-extract "${WORKDIR}/out_single_tzst/bundle.tar.zst"
cmp -s "${WORKDIR}/single_src/my_project/readme.txt" "${WORKDIR}/out_single_zip/my_project/readme.txt"
cmp -s "${WORKDIR}/single_src/my_project/-dash file.txt" "${WORKDIR}/out_single_zip/my_project/-dash file.txt"
cmp -s "${WORKDIR}/single_src/my_project/readme.txt" "${WORKDIR}/out_single_tzst/my_project/readme.txt"
cmp -s "${WORKDIR}/single_src/my_project/-dash file.txt" "${WORKDIR}/out_single_tzst/my_project/-dash file.txt"
test ! -d "${WORKDIR}/out_single_zip/bundle"
test ! -d "${WORKDIR}/out_single_tzst/bundle"
echo "  PASS smart-extract single-root (.zip & .tar.zst)"

# Test Smart Extract on multi-root ("tarbomb") .zip and .tar.zst (MUST auto-wrap in <stem>/)
mkdir -p "${WORKDIR}/out_multi_zip" "${WORKDIR}/out_multi_tzst"
cp "${WORKDIR}/multi_src/multi_src.zip" "${WORKDIR}/out_multi_zip/loose.zip"
cp "${WORKDIR}/multi_src/multi_src.tar.zst" "${WORKDIR}/out_multi_tzst/loose.tar.zst"
bash "${MENU}" --smart-extract "${WORKDIR}/out_multi_zip/loose.zip"
bash "${MENU}" --smart-extract "${WORKDIR}/out_multi_tzst/loose.tar.zst"
cmp -s "${WORKDIR}/multi_src/alpha.txt" "${WORKDIR}/out_multi_zip/loose/alpha.txt"
cmp -s "${WORKDIR}/multi_src/-beta file.txt" "${WORKDIR}/out_multi_zip/loose/-beta file.txt"
cmp -s "${WORKDIR}/multi_src/alpha.txt" "${WORKDIR}/out_multi_tzst/loose/alpha.txt"
cmp -s "${WORKDIR}/multi_src/-beta file.txt" "${WORKDIR}/out_multi_tzst/loose/-beta file.txt"
test ! -f "${WORKDIR}/out_multi_zip/alpha.txt"
test ! -f "${WORKDIR}/out_multi_tzst/alpha.txt"
echo "  PASS smart-extract multi-root auto-folder (.zip & .tar.zst)"

# Test --extract-to-folder, --test, and --checksum
mkdir -p "${WORKDIR}/out_folder"
cp "${WORKDIR}/single_src/my_project.7z" "${WORKDIR}/out_folder/pkg.7z"
bash "${MENU}" --extract-to-folder "${WORKDIR}/out_folder/pkg.7z"
test -f "${WORKDIR}/out_folder/pkg/my_project/readme.txt"
bash "${MENU}" --test "${WORKDIR}/single_src/my_project.7z"
HASH_OUT="$(bash "${MENU}" --checksum "${WORKDIR}/single_src/my_project.7z")"
echo "${HASH_OUT}" | grep -Eq '^[0-9a-fA-F]{64}  my_project\.7z$'
echo "  PASS --extract-to-folder, --test, --checksum"

echo "=== 3. Per-User Installer & Uninstaller Round-Trip ==="
FAKE_XDG="${WORKDIR}/xdg_data"
XDG_DATA_HOME="${FAKE_XDG}" bash "${INSTALLER}"
test -f "${FAKE_XDG}/applications/io.github.blueblock.ziptide.desktop"
test -f "${FAKE_XDG}/icons/hicolor/48x48/apps/ziptide.png"
test -f "${FAKE_XDG}/icons/hicolor/128x128/apps/ziptide.png"
test -f "${FAKE_XDG}/icons/hicolor/256x256/apps/ziptide.png"
XDG_DATA_HOME="${FAKE_XDG}" bash "${INSTALLER}" --uninstall
test ! -f "${FAKE_XDG}/applications/io.github.blueblock.ziptide.desktop"
test ! -f "${FAKE_XDG}/icons/hicolor/256x256/apps/ziptide.png"
echo "  PASS install-user-integrations.sh round-trip"
