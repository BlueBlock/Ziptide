#!/usr/bin/env bash
# build_macos_bundle.sh — Builds Universal2 Ziptide.app (SwiftUI + Quick Look Extension +
# bundled zero-network ziptide & ziptide-tui), then packages a drag-to-Applications .dmg
# and a silent MDM-ready .pkg installer.
#
# Usage:
#   bash macos/scripts/build_macos_bundle.sh \
#     --engine build-universal/ziptide \
#     --tui build-universal/ziptide-tui \
#     --version 1.2.0 \
#     --out-dir release-assets
#
# Optional signing & notarization environment variables (ad-hoc signed when omitted):
#   APPLE_DEVELOPER_ID_APP        e.g. "Developer ID Application: Example Corp (TEAMID)"
#   APPLE_DEVELOPER_ID_INSTALLER  e.g. "Developer ID Installer: Example Corp (TEAMID)"
#   APPLE_NOTARY_KEYCHAIN_PROFILE Keychain profile name for `xcrun notarytool`

set -euo pipefail

ENGINE_BIN=""
TUI_BIN=""
VERSION=""
OUT_DIR="release-assets"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --engine)  ENGINE_BIN="$2"; shift 2 ;;
        --tui)     TUI_BIN="$2"; shift 2 ;;
        --version) VERSION="$2"; shift 2 ;;
        --out-dir) OUT_DIR="$2"; shift 2 ;;
        *)
            echo "Unknown option: $1" >&2
            exit 2
            ;;
    esac
done

if [[ -z "${ENGINE_BIN}" || ! -x "${ENGINE_BIN}" ]]; then
    echo "Error: --engine must point to an executable Universal2 ziptide binary" >&2
    exit 2
fi
if [[ -z "${TUI_BIN}" || ! -x "${TUI_BIN}" ]]; then
    echo "Error: --tui must point to an executable Universal2 ziptide-tui binary" >&2
    exit 2
fi
if [[ -z "${VERSION}" ]]; then
    VERSION="$("${ENGINE_BIN}" --version | awk '{print $2}')"
fi

REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
MACOS_DIR="${REPO_ROOT}/macos"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ziptide_macos_pkg.XXXXXX")"
trap 'rm -rf "${WORK_DIR}"' EXIT

mkdir -p "${OUT_DIR}"
ABS_OUT_DIR="$(cd -- "${OUT_DIR}" && pwd)"
ABS_ENGINE="$(cd -- "$(dirname -- "${ENGINE_BIN}")" && pwd)/$(basename -- "${ENGINE_BIN}")"
ABS_TUI="$(cd -- "$(dirname -- "${TUI_BIN}")" && pwd)/$(basename -- "${TUI_BIN}")"

echo "=== 1. Run ZiptideKit Unit & Live Engine Integration Tests ==="
(
    cd "${MACOS_DIR}"
    ZIPTIDE_BIN="${ABS_ENGINE}" swift test
)

echo "=== 2. Build Universal2 Ziptide SwiftUI App (arm64 + x86_64) ==="
BIN_DIR="$(
    cd "${MACOS_DIR}"
    swift build -c release --arch arm64 --arch x86_64 --product Ziptide >&2
    swift build -c release --arch arm64 --arch x86_64 --show-bin-path
)"
APP_BIN="${BIN_DIR}/Ziptide"
if [[ ! -x "${APP_BIN}" ]]; then
    echo "Error: Universal2 Ziptide binary not found at ${APP_BIN}" >&2
    exit 1
fi
LIPO_APP="$(lipo -info "${APP_BIN}")"
echo "${LIPO_APP}"
grep -Fq 'arm64' <<< "${LIPO_APP}"
grep -Fq 'x86_64' <<< "${LIPO_APP}"

echo "=== 3. Build Universal2 Quick Look Preview Extension (arm64 + x86_64) ==="
SDK_PATH="$(xcrun --sdk macosx --show-sdk-path)"
QL_SOURCES=(
    "${MACOS_DIR}"/Sources/ZiptideKit/*.swift
    "${MACOS_DIR}/QuickLookExtension/PreviewProvider.swift"
)
QL_BUILD="${WORK_DIR}/ql"
mkdir -p "${QL_BUILD}"

for target_arch in arm64 x86_64; do
    swiftc -O \
        -parse-as-library \
        -module-name ZiptideQuickLook \
        -target "${target_arch}-apple-macos13.0" \
        -sdk "${SDK_PATH}" \
        -framework Foundation \
        -framework QuickLookUI \
        -framework UniformTypeIdentifiers \
        -framework CoreGraphics \
        -Xlinker -e -Xlinker _NSExtensionMain \
        "${QL_SOURCES[@]}" \
        -o "${QL_BUILD}/ZiptideQuickLook-${target_arch}"
done

lipo -create \
    "${QL_BUILD}/ZiptideQuickLook-arm64" \
    "${QL_BUILD}/ZiptideQuickLook-x86_64" \
    -output "${QL_BUILD}/ZiptideQuickLook"
chmod +x "${QL_BUILD}/ZiptideQuickLook"
LIPO_QL="$(lipo -info "${QL_BUILD}/ZiptideQuickLook")"
echo "${LIPO_QL}"
grep -Fq 'arm64' <<< "${LIPO_QL}"
grep -Fq 'x86_64' <<< "${LIPO_QL}"

echo "=== 4. Generate Multi-Resolution Ziptide.icns from MIT Source PNG ==="
ICONSET_DIR="${WORK_DIR}/Ziptide.iconset"
mkdir -p "${ICONSET_DIR}"
ICON_SRC="${REPO_ROOT}/Assets/ZiptideSources/ziptide-app.png"
for sz in 16 32 128 256 512; do
    sips -z "${sz}" "${sz}" "${ICON_SRC}" --out "${ICONSET_DIR}/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "${sz2}" "${sz2}" "${ICON_SRC}" --out "${ICONSET_DIR}/icon_${sz}x${sz}@2x.png" >/dev/null
done
iconutil -c icns "${ICONSET_DIR}" -o "${WORK_DIR}/Ziptide.icns"

echo "=== 5. Assemble Ziptide.app Bundle ==="
APP_BUNDLE="${WORK_DIR}/Ziptide.app"
QL_BUNDLE="${APP_BUNDLE}/Contents/PlugIns/ZiptideQuickLook.appex"

mkdir -p \
    "${APP_BUNDLE}/Contents/MacOS" \
    "${APP_BUNDLE}/Contents/Helpers" \
    "${APP_BUNDLE}/Contents/Resources" \
    "${QL_BUNDLE}/Contents/MacOS"

install -m 0755 "${APP_BIN}" "${APP_BUNDLE}/Contents/MacOS/Ziptide"
install -m 0755 "${ABS_ENGINE}" "${APP_BUNDLE}/Contents/Helpers/ziptide"
install -m 0755 "${ABS_TUI}" "${APP_BUNDLE}/Contents/Helpers/ziptide-tui"
install -m 0644 "${WORK_DIR}/Ziptide.icns" "${APP_BUNDLE}/Contents/Resources/Ziptide.icns"
install -m 0755 "${QL_BUILD}/ZiptideQuickLook" "${QL_BUNDLE}/Contents/MacOS/ZiptideQuickLook"

sed "s/@ZIPTIDE_VERSION@/${VERSION}/g" "${MACOS_DIR}/Resources/Info.plist.template" \
    > "${APP_BUNDLE}/Contents/Info.plist"
sed "s/@ZIPTIDE_VERSION@/${VERSION}/g" "${MACOS_DIR}/QuickLookExtension/Info.plist.template" \
    > "${QL_BUNDLE}/Contents/Info.plist"

plutil -lint "${APP_BUNDLE}/Contents/Info.plist"
plutil -lint "${QL_BUNDLE}/Contents/Info.plist"
plutil -lint "${REPO_ROOT}/packaging/macos/io.github.blueblock.ziptide.mobileconfig"

echo "=== 6. Zero-Network & Bundle Size Hygiene Audits ==="
bash "${REPO_ROOT}/posix/tests/audit_zero_network.sh" "${APP_BUNDLE}/Contents/Helpers/ziptide"
bash "${REPO_ROOT}/posix/tests/audit_zero_network.sh" "${APP_BUNDLE}/Contents/Helpers/ziptide-tui"

# Confirm SwiftUI app & Quick Look extension link zero networking frameworks
for bin in "${APP_BUNDLE}/Contents/MacOS/Ziptide" "${QL_BUNDLE}/Contents/MacOS/ZiptideQuickLook"; do
    OTOOL_OUT="$(otool -L "${bin}")"
    if grep -Eqi 'CFNetwork|Network\.framework|libcurl|libssl' <<< "${OTOOL_OUT}"; then
        echo "FAIL: Unexpected networking framework linked in ${bin}:" >&2
        echo "${OTOOL_OUT}" >&2
        exit 1
    fi
done

BUNDLE_KB="$(du -sk "${APP_BUNDLE}" | awk '{print $1}')"
BUNDLE_MB=$(( (BUNDLE_KB + 1023) / 1024 ))
echo "Ziptide.app Universal2 bundle size: ${BUNDLE_MB} MiB (${BUNDLE_KB} KiB)"
if [[ "${BUNDLE_KB}" -gt 25600 ]]; then
    echo "FAIL: Ziptide.app bundle (${BUNDLE_MB} MiB) exceeds 25 MiB budget!" >&2
    exit 1
fi

echo "=== 7. Code Signing (Developer ID when configured, else clean ad-hoc) ==="
if [[ -n "${APPLE_DEVELOPER_ID_APP:-}" ]]; then
    echo "Signing with Developer ID: ${APPLE_DEVELOPER_ID_APP}"
    codesign --force --options runtime --timestamp --sign "${APPLE_DEVELOPER_ID_APP}" \
        "${APP_BUNDLE}/Contents/Helpers/ziptide"
    codesign --force --options runtime --timestamp --sign "${APPLE_DEVELOPER_ID_APP}" \
        "${APP_BUNDLE}/Contents/Helpers/ziptide-tui"
    codesign --force --options runtime --timestamp \
        --entitlements "${MACOS_DIR}/QuickLookExtension/ZiptideQuickLook.entitlements" \
        --sign "${APPLE_DEVELOPER_ID_APP}" "${QL_BUNDLE}"
    codesign --force --options runtime --timestamp \
        --entitlements "${MACOS_DIR}/Resources/Ziptide.entitlements" \
        --sign "${APPLE_DEVELOPER_ID_APP}" "${APP_BUNDLE}"
else
    echo "APPLE_DEVELOPER_ID_APP not configured; applying clean ad-hoc signatures"
    codesign --force --sign - "${APP_BUNDLE}/Contents/Helpers/ziptide"
    codesign --force --sign - "${APP_BUNDLE}/Contents/Helpers/ziptide-tui"
    codesign --force --entitlements "${MACOS_DIR}/QuickLookExtension/ZiptideQuickLook.entitlements" \
        --sign - "${QL_BUNDLE}"
    codesign --force --entitlements "${MACOS_DIR}/Resources/Ziptide.entitlements" \
        --sign - "${APP_BUNDLE}"
fi
codesign --verify --deep --strict --verbose=2 "${APP_BUNDLE}"

echo "=== 8. Build Universal2 Drag-to-Applications .dmg ==="
DMG_STAGE="${WORK_DIR}/dmg-stage"
mkdir -p "${DMG_STAGE}"
cp -R "${APP_BUNDLE}" "${DMG_STAGE}/Ziptide.app"
ln -s /Applications "${DMG_STAGE}/Applications"

DMG_FILE="${ABS_OUT_DIR}/Ziptide-${VERSION}-macos-universal2.dmg"
rm -f "${DMG_FILE}"
for attempt in 1 2 3; do
    if hdiutil create \
        -volname "Ziptide ${VERSION}" \
        -srcfolder "${DMG_STAGE}" \
        -ov \
        -format UDZO \
        "${DMG_FILE}"; then
        break
    fi
    if [[ "${attempt}" -eq 3 ]]; then
        echo "FAIL: hdiutil create failed after 3 attempts" >&2
        exit 1
    fi
    sleep 2
done

echo "=== 9. Build Silent MDM .pkg Installer (App + CLI/TUI Symlinks + Man/Completions) ==="
PKG_ROOT="${WORK_DIR}/pkg-root"
mkdir -p \
    "${PKG_ROOT}/Applications" \
    "${PKG_ROOT}/usr/local/bin" \
    "${PKG_ROOT}/usr/local/share/man/man1" \
    "${PKG_ROOT}/usr/local/share/bash-completion/completions" \
    "${PKG_ROOT}/usr/local/share/zsh/site-functions" \
    "${PKG_ROOT}/usr/local/share/fish/vendor_completions.d" \
    "${PKG_ROOT}/usr/local/share/doc/ziptide"

cp -R "${APP_BUNDLE}" "${PKG_ROOT}/Applications/Ziptide.app"
ln -s /Applications/Ziptide.app/Contents/Helpers/ziptide "${PKG_ROOT}/usr/local/bin/ziptide"
ln -s /Applications/Ziptide.app/Contents/Helpers/ziptide-tui "${PKG_ROOT}/usr/local/bin/ziptide-tui"
install -m 0644 "${REPO_ROOT}/posix/docs/ziptide.1" "${PKG_ROOT}/usr/local/share/man/man1/ziptide.1"
install -m 0644 "${REPO_ROOT}/posix/completions/ziptide.bash" "${PKG_ROOT}/usr/local/share/bash-completion/completions/ziptide"
install -m 0644 "${REPO_ROOT}/posix/completions/_ziptide" "${PKG_ROOT}/usr/local/share/zsh/site-functions/_ziptide"
install -m 0644 "${REPO_ROOT}/posix/completions/ziptide.fish" "${PKG_ROOT}/usr/local/share/fish/vendor_completions.d/ziptide.fish"
install -m 0644 "${REPO_ROOT}/packaging/linux/policy.toml.example" "${PKG_ROOT}/usr/local/share/doc/ziptide/policy.toml.example"
install -m 0644 "${REPO_ROOT}/packaging/macos/io.github.blueblock.ziptide.mobileconfig" "${PKG_ROOT}/usr/local/share/doc/ziptide/io.github.blueblock.ziptide.mobileconfig"

COMPONENT_PKG="${WORK_DIR}/Ziptide-component.pkg"
PKG_FILE="${ABS_OUT_DIR}/Ziptide-${VERSION}-macos-universal2.pkg"
rm -f "${PKG_FILE}"

pkgbuild \
    --root "${PKG_ROOT}" \
    --identifier "io.github.blueblock.ziptide" \
    --version "${VERSION}" \
    --install-location "/" \
    "${COMPONENT_PKG}"

if [[ -n "${APPLE_DEVELOPER_ID_INSTALLER:-}" ]]; then
    productbuild \
        --package "${COMPONENT_PKG}" \
        --sign "${APPLE_DEVELOPER_ID_INSTALLER}" \
        --timestamp \
        "${PKG_FILE}"
else
    productbuild \
        --package "${COMPONENT_PKG}" \
        "${PKG_FILE}"
fi

# Optional notarization when Apple Developer credentials are configured
if [[ -n "${APPLE_DEVELOPER_ID_APP:-}" && -n "${APPLE_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
    echo "Submitting .dmg and .pkg for Apple notarization..."
    xcrun notarytool submit "${DMG_FILE}" --keychain-profile "${APPLE_NOTARY_KEYCHAIN_PROFILE}" --wait
    xcrun stapler staple "${DMG_FILE}"
    xcrun notarytool submit "${PKG_FILE}" --keychain-profile "${APPLE_NOTARY_KEYCHAIN_PROFILE}" --wait
    xcrun stapler staple "${PKG_FILE}"
fi

# Verify .pkg payload structure cleanly without installing
PKG_EXPAND="${WORK_DIR}/pkg-expand"
pkgutil --expand-full "${PKG_FILE}" "${PKG_EXPAND}"
test -x "${PKG_EXPAND}/Ziptide-component.pkg/Payload/Applications/Ziptide.app/Contents/MacOS/Ziptide"
test -x "${PKG_EXPAND}/Ziptide-component.pkg/Payload/Applications/Ziptide.app/Contents/PlugIns/ZiptideQuickLook.appex/Contents/MacOS/ZiptideQuickLook"
test -L "${PKG_EXPAND}/Ziptide-component.pkg/Payload/usr/local/bin/ziptide"

(
    cd "${ABS_OUT_DIR}"
    shasum -a 256 "$(basename -- "${DMG_FILE}")" > "$(basename -- "${DMG_FILE}").sha256"
    shasum -a 256 "$(basename -- "${PKG_FILE}")" > "$(basename -- "${PKG_FILE}").sha256"
)

ls -lh "${DMG_FILE}" "${PKG_FILE}"
echo "=== macOS Universal2 Ziptide.app, .dmg & .pkg Build PASSED ==="
