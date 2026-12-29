#!/usr/bin/env bash
# install-quick-actions.sh — Installs native macOS Finder Quick Actions (.workflow)
# into ~/Library/Services for Ziptide.app (zero sudo required).
#
# Usage:
#   ./install-quick-actions.sh             Install Finder Quick Actions
#   ./install-quick-actions.sh --uninstall Remove Ziptide Finder Quick Actions

set -euo pipefail

SERVICES_DIR="${HOME}/Library/Services"
APP_EXE="/Applications/Ziptide.app/Contents/MacOS/Ziptide"

ACTIONS=(
    "Ziptide - Extract Here (Smart):--smart-extract:public.data"
    "Ziptide - Extract to Folder:--extract-to-folder:public.data"
    "Ziptide - Compress to .tar.zst:--compress-tar-zst:public.item"
    "Ziptide - Compress to .7z:--compress-7z:public.item"
    "Ziptide - Compress to .zip:--compress-zip:public.item"
    "Ziptide - Verify SHA-256 Checksum:--checksum:public.data"
)

if [[ "${1:-}" == "--uninstall" ]]; then
    for spec in "${ACTIONS[@]}"; do
        name="${spec%%:*}"
        rm -rf "${SERVICES_DIR}/${name}.workflow"
    done
    printf 'Removed Ziptide Finder Quick Actions from %s\n' "${SERVICES_DIR}"
    exit 0
fi

mkdir -p "${SERVICES_DIR}"

for spec in "${ACTIONS[@]}"; do
    name="${spec%%:*}"
    rest="${spec#*:}"
    flag="${rest%%:*}"
    uti="${rest#*:}"

    wf="${SERVICES_DIR}/${name}.workflow"
    mkdir -p "${wf}/Contents"

    cat > "${wf}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>NSServices</key>
    <array>
        <dict>
            <key>NSMenuItem</key>
            <dict><key>default</key><string>${name}</string></dict>
            <key>NSMessage</key>
            <string>runWorkflowAsService</string>
            <key>NSSendFileTypes</key>
            <array><string>${uti}</string></array>
        </dict>
    </array>
</dict>
</plist>
EOF

    cat > "${wf}/Contents/document.wflow" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>AMApplicationBuild</key>
    <string>523</string>
    <key>AMApplicationVersion</key>
    <string>2.10</string>
    <key>AMDocumentVersion</key>
    <string>2</string>
    <key>actions</key>
    <array>
        <dict>
            <key>action</key>
            <dict>
                <key>AMActionVersion</key>
                <string>2.0.3</string>
                <key>AMApplication</key>
                <array><string>Automator</string></array>
                <key>AMParameterProperties</key>
                <dict>
                    <key>COMMAND_STRING</key><dict/>
                    <key>CheckedForUserDefaultShell</key><dict/>
                    <key>inputMethod</key><dict/>
                    <key>shell</key><dict/>
                    <key>source</key><dict/>
                </dict>
                <key>ActionBundlePath</key>
                <string>/System/Library/Automator/Run Shell Script.action</string>
                <key>ActionName</key>
                <string>Run Shell Script</string>
                <key>ActionParameters</key>
                <dict>
                    <key>COMMAND_STRING</key>
                    <string>if [ -x "${APP_EXE}" ]; then
  open -a "/Applications/Ziptide.app" --args "${flag}" "\$@"
fi</string>
                    <key>CheckedForUserDefaultShell</key>
                    <true/>
                    <key>inputMethod</key>
                    <integer>1</integer>
                    <key>shell</key>
                    <string>/bin/sh</string>
                    <key>source</key>
                    <string></string>
                </dict>
                <key>BundleIdentifier</key>
                <string>com.apple.RunShellScript</string>
                <key>Class Name</key>
                <string>RunShellScriptAction</string>
                <key>InputUUID</key>
                <string>B2F4B7E1-1C5B-4F42-8B1E-2C3D4E5F6A7B</string>
                <key>OutputUUID</key>
                <string>C3E5C8F2-2D6C-4A53-9C2F-3D4E5F6A7B8C</string>
                <key>UUID</key>
                <string>D4F6D9A3-3E7D-4B64-AD30-4E5F6A7B8C9D</string>
            </dict>
        </dict>
    </array>
    <key>connectors</key>
    <dict/>
    <key>workflowMetaData</key>
    <dict>
        <key>applicationBundleID</key>
        <string>com.apple.finder</string>
        <key>applicationBundleIDsByPath</key>
        <dict><key>/System/Library/CoreServices/Finder.app</key><string>com.apple.finder</string></dict>
        <key>applicationPath</key>
        <string>/System/Library/CoreServices/Finder.app</string>
        <key>inputTypeIdentifier</key>
        <string>com.apple.Automator.fileSystemObject</string>
        <key>outputTypeIdentifier</key>
        <string>com.apple.Automator.nothing</string>
        <key>presentationMode</key>
        <integer>15</integer>
        <key>processesInput</key>
        <integer>0</integer>
        <key>serviceApplicationBundleID</key>
        <string>com.apple.finder</string>
        <key>serviceApplicationPath</key>
        <string>/System/Library/CoreServices/Finder.app</string>
        <key>serviceInputTypeIdentifier</key>
        <string>com.apple.Automator.fileSystemObject</string>
        <key>serviceOutputTypeIdentifier</key>
        <string>com.apple.Automator.nothing</string>
        <key>workflowTypeIdentifier</key>
        <string>com.apple.Automator.servicesMenu</string>
    </dict>
</dict>
</plist>
EOF
    printf 'Installed %s\n' "${wf}"
done

printf 'Done! Enable Ziptide Quick Actions in System Settings -> Privacy & Security -> Extensions -> Finder.\n'
