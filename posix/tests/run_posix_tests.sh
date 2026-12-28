#!/usr/bin/env bash
# End-to-end integration test suite for Ziptide POSIX CLI (Linux & macOS)
# Tests: CLI flags, format/codec round-trips, encrypted 7z, Zip-Slip & symlink defense,
# origin/quarantine xattr propagation, /etc/ziptide/policy.toml enforcement (when sudo/root available),
# and zero-network static binary audit.
set -euo pipefail

BIN="${1:-}"
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
    echo "Usage: $0 <path-to-ziptide-binary>" >&2
    exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OS="$(uname -s)"
WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/ziptide_e2e.XXXXXX")"
POLICY_BACKUP=""
HAD_EXISTING_POLICY=0

cleanup() {
    if [[ "${POLICY_TOUCHED:-0}" -eq 1 ]]; then
        if [[ "$HAD_EXISTING_POLICY" -eq 1 && -f "$POLICY_BACKUP" ]]; then
            sudo cp -p "$POLICY_BACKUP" /etc/ziptide/policy.toml || true
        else
            sudo rm -f /etc/ziptide/policy.toml || true
            sudo rmdir /etc/ziptide 2>/dev/null || true
        fi
    fi
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

echo "=== 1. Zero-Network & Hardening Binary Audit ==="
bash "$SCRIPT_DIR/audit_zero_network.sh" "$BIN"

echo "=== 2. Diagnostic Flags (--version, --policy-status, i) ==="
VER_OUT="$("$BIN" --version)"
echo "Version: $VER_OUT"
grep -q '^Ziptide ' <<< "$VER_OUT"

STATUS_TXT="$("$BIN" --policy-status)"
echo "$STATUS_TXT"
grep -Fq 'Ziptide Enterprise Policy & Runtime Mitigations' <<< "$STATUS_TXT"

STATUS_JSON="$("$BIN" --policy-status --json)"
python3 -m json.tool <<< "$STATUS_JSON" > /dev/null

INFO_OUT="$("$BIN" i)"
for fmt in "7z" "zip" "tar" "gzip" "bzip2" "xz" "zstd" "brotli" "lz4" "lz5" "Rar" "Rar5" "Iso" "wim" "SquashFS"; do
    if ! grep -Fq -- "$fmt" <<< "$INFO_OUT"; then
        echo "FAIL: Format '$fmt' missing from 'ziptide i' output!" >&2
        exit 1
    fi
done
grep -Fq 'Security & Policy:' <<< "$INFO_OUT"

echo "=== 3. Codec & Format Round-Trips ==="
mkdir -p "$WORKDIR/src/sub"
printf 'Hello Ziptide POSIX! Line 1\nLine 2 with unicode: café 🚀\n' > "$WORKDIR/src/hello.txt"
python3 -c 'import os; open(os.sys.argv[1], "wb").write(b"ZIPTIDE_BLOCK_" * 8192)' "$WORKDIR/src/sub/payload.bin"
printf '#!/bin/sh\necho ok\n' > "$WORKDIR/src/script.sh"
chmod 0755 "$WORKDIR/src/script.sh"

# Multi-file container formats: 7z, zip, tar
for ext in 7z zip tar; do
    ARC="$WORKDIR/test.$ext"
    OUT="$WORKDIR/out_$ext"
    mkdir -p "$OUT"
    "$BIN" a -bd -y "$ARC" "$WORKDIR/src/." > /dev/null
    "$BIN" t -bd "$ARC" > /dev/null
    LIST_OUT="$("$BIN" l -bd "$ARC")"
    grep -Fq 'payload.bin' <<< "$LIST_OUT"
    "$BIN" x -bd -y "-o$OUT" "$ARC" > /dev/null
    cmp -s "$WORKDIR/src/hello.txt" "$OUT/hello.txt"
    cmp -s "$WORKDIR/src/sub/payload.bin" "$OUT/sub/payload.bin"
    echo "  PASS multi-file round-trip: .$ext"
done

# Single-stream modern & classic compression formats: zst, xz, gz, bz2, br, lz4, lz5, lizard
for pair in "zst:zstd" "xz:xz" "gz:gzip" "bz2:bzip2" "br:brotli" "lz4:lz4" "lz5:lz5" "liz:lizard"; do
    ext="${pair%%:*}"
    typ="${pair#*:}"
    ARC="$WORKDIR/payload.bin.$ext"
    OUT="$WORKDIR/out_stream_$ext"
    mkdir -p "$OUT"
    "$BIN" a -bd -y "-t$typ" "$ARC" "$WORKDIR/src/sub/payload.bin" > /dev/null
    "$BIN" t -bd "$ARC" > /dev/null
    "$BIN" x -bd -y "-o$OUT" "$ARC" > /dev/null
    cmp -s "$WORKDIR/src/sub/payload.bin" "$OUT/payload.bin"
    echo "  PASS stream codec round-trip: .$ext (-t$typ)"
done

# Encrypted 7z archive with header encryption (-mhe=on)
ENC_ARC="$WORKDIR/secret.7z"
ENC_OUT="$WORKDIR/out_secret"
mkdir -p "$ENC_OUT"
"$BIN" a -bd -y -pZiptideTestPass123 -mhe=on "$ENC_ARC" "$WORKDIR/src/hello.txt" > /dev/null
"$BIN" x -bd -y -pZiptideTestPass123 "-o$ENC_OUT" "$ENC_ARC" > /dev/null
cmp -s "$WORKDIR/src/hello.txt" "$ENC_OUT/hello.txt"
echo "  PASS encrypted 7z (-mhe=on)"

# Hash command
HASH_OUT="$("$BIN" h -bd -scrcsha256 "$WORKDIR/src/hello.txt")"
grep -qi 'SHA256' <<< "$HASH_OUT"
echo "  PASS hash command (SHA256)"

echo "=== 4. Zip-Slip & Symlink Traversal Defense ==="
ESCAPE_DIR="$WORKDIR/zipslip_parent"
EXTRACT_DIR="$ESCAPE_DIR/safe_out"
mkdir -p "$EXTRACT_DIR"
EVIL_ZIP="$WORKDIR/evil_zipslip.zip"
python3 - "$EVIL_ZIP" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w") as zf:
    zf.writestr("../zipslip_escaped.txt", "PWNED")
    zf.writestr("../../zipslip_escaped2.txt", "PWNED2")
    zf.writestr("safe.txt", "SAFE")
PY
"$BIN" x -bd -y "-o$EXTRACT_DIR" "$EVIL_ZIP" > /dev/null 2>&1 || true
if [[ -e "$ESCAPE_DIR/zipslip_escaped.txt" || -e "$WORKDIR/zipslip_escaped2.txt" ]]; then
    echo "FAIL: Zip-Slip traversal escaped extraction directory!" >&2
    exit 1
fi
echo "  PASS Zip-Slip defense (no parent-directory escape)"

# Symlink-chain escape in TAR: link -> /tmp, then link/ziptide_symlink_pwn.txt
EVIL_TAR="$WORKDIR/evil_symlink.tar"
SYMLINK_OUT="$WORKDIR/symlink_safe_out"
mkdir -p "$SYMLINK_OUT"
PWN_TARGET="$WORKDIR/symlink_target_outside"
mkdir -p "$PWN_TARGET"
python3 - "$EVIL_TAR" "$PWN_TARGET" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as tf:
    ti = tarfile.TarInfo("escape_link")
    ti.type = tarfile.SYMTYPE
    ti.linkname = sys.argv[2]
    tf.addfile(ti)
    data = b"PWNED_VIA_SYMLINK"
    f = tarfile.TarInfo("escape_link/pwn.txt")
    f.size = len(data)
    tf.addfile(f, io.BytesIO(data))
PY
"$BIN" x -bd -y "-o$SYMLINK_OUT" "$EVIL_TAR" > /dev/null 2>&1 || true
if [[ -e "$PWN_TARGET/pwn.txt" ]]; then
    echo "FAIL: Symlink traversal wrote outside extraction directory!" >&2
    exit 1
fi
echo "  PASS symlink-chain traversal defense"

echo "=== 5. Origin / Quarantine xattr Propagation ==="
XATTR_ARC="$WORKDIR/downloaded.zip"
cp "$WORKDIR/test.zip" "$XATTR_ARC"
XATTR_SUPPORTED=0
if [[ "$OS" == "Linux" ]]; then
    if python3 - "$XATTR_ARC" <<'PY'
import os, sys
try:
    os.setxattr(sys.argv[1], "user.xdg.origin.url", b"https://downloads.example.invalid/pkg.zip")
    os.setxattr(sys.argv[1], "user.xdg.referrer.url", b"https://example.invalid/")
    sys.exit(0)
except OSError:
    sys.exit(1)
PY
    then
        XATTR_SUPPORTED=1
    fi
elif [[ "$OS" == "Darwin" ]]; then
    if xattr -w com.apple.quarantine "0081;65a00000;Safari;" "$XATTR_ARC" 2>/dev/null; then
        XATTR_SUPPORTED=1
    fi
fi

if [[ "$XATTR_SUPPORTED" -eq 1 ]]; then
    # Default (-snz1 / all): both hello.txt and script.sh get origin xattr
    OUT_ALL="$WORKDIR/xattr_all"
    mkdir -p "$OUT_ALL"
    "$BIN" x -bd -y "-o$OUT_ALL" "$XATTR_ARC" > /dev/null
    python3 - "$OS" "$OUT_ALL/hello.txt" "$OUT_ALL/script.sh" <<'PY'
import os, subprocess, sys
os_name, f1, f2 = sys.argv[1], sys.argv[2], sys.argv[3]
if os_name == "Linux":
    assert os.getxattr(f1, "user.xdg.origin.url") == b"https://downloads.example.invalid/pkg.zip"
    assert os.getxattr(f1, "user.xdg.referrer.url") == b"https://example.invalid/"
    assert os.getxattr(f2, "user.xdg.origin.url") == b"https://downloads.example.invalid/pkg.zip"
else:
    v1 = subprocess.check_output(["xattr", "-p", "com.apple.quarantine", f1]).decode().strip()
    v2 = subprocess.check_output(["xattr", "-p", "com.apple.quarantine", f2]).decode().strip()
    assert "Safari" in v1 and "Safari" in v2
PY
    echo "  PASS origin xattr propagation (mode=all)"

    # Mode 2 (unsafe only): script.sh gets xattr, hello.txt does not
    OUT_UNSAFE="$WORKDIR/xattr_unsafe"
    mkdir -p "$OUT_UNSAFE"
    "$BIN" x -bd -y -snz2 "-o$OUT_UNSAFE" "$XATTR_ARC" > /dev/null
    python3 - "$OS" "$OUT_UNSAFE/hello.txt" "$OUT_UNSAFE/script.sh" <<'PY'
import os, subprocess, sys
os_name, safe_f, unsafe_f = sys.argv[1], sys.argv[2], sys.argv[3]
if os_name == "Linux":
    assert os.getxattr(unsafe_f, "user.xdg.origin.url") == b"https://downloads.example.invalid/pkg.zip"
    try:
        os.getxattr(safe_f, "user.xdg.origin.url")
        raise AssertionError("safe .txt should not have xattr under -snz2")
    except OSError:
        pass
else:
    v = subprocess.check_output(["xattr", "-p", "com.apple.quarantine", unsafe_f]).decode().strip()
    assert "Safari" in v
    rc = subprocess.call(["xattr", "-p", "com.apple.quarantine", safe_f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert rc != 0
PY
    echo "  PASS origin xattr propagation (mode=unsafe / -snz2)"

    # Mode 0 (off): neither gets xattr
    OUT_OFF="$WORKDIR/xattr_off"
    mkdir -p "$OUT_OFF"
    "$BIN" x -bd -y -snz0 "-o$OUT_OFF" "$XATTR_ARC" > /dev/null
    python3 - "$OS" "$OUT_OFF/script.sh" <<'PY'
import os, subprocess, sys
os_name, f = sys.argv[1], sys.argv[2]
if os_name == "Linux":
    try:
        os.getxattr(f, "user.xdg.origin.url")
        raise AssertionError("xattr should not be written under -snz0")
    except OSError:
        pass
else:
    rc = subprocess.call(["xattr", "-p", "com.apple.quarantine", f], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert rc != 0
PY
    echo "  PASS origin xattr propagation (mode=off / -snz0)"
else
    echo "  INFO: skipping xattr E2E (temp filesystem does not support user xattrs)"
fi

echo "=== 6. Enterprise Policy (/etc/ziptide/policy.toml) Tests ==="
if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    POLICY_TOUCHED=1
    if [[ -f /etc/ziptide/policy.toml ]]; then
        HAD_EXISTING_POLICY=1
        POLICY_BACKUP="$WORKDIR/orig_policy.toml"
        sudo cp -p /etc/ziptide/policy.toml "$POLICY_BACKUP"
    fi
    sudo mkdir -p /etc/ziptide

    # 6a. Block zip handler while allowing 7z
    printf 'blocked_handlers = ["zip"]\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0644 /etc/ziptide/policy.toml
    if "$BIN" t -bd "$WORKDIR/test.zip" > /dev/null 2>&1; then
        echo "FAIL: zip handler should have been blocked by /etc/ziptide/policy.toml!" >&2
        exit 1
    fi
    "$BIN" t -bd "$WORKDIR/test.7z" > /dev/null
    echo "  PASS policy blocked_handlers=[\"zip\"] (zip blocked, 7z allowed)"

    # 6b. block_symlinks_on_extract = true
    SAFE_SYM_TAR="$WORKDIR/rel_symlink.tar"
    python3 - "$SAFE_SYM_TAR" <<'PY'
import io, sys, tarfile
with tarfile.open(sys.argv[1], "w") as tf:
    data = b"hello"
    f = tarfile.TarInfo("a.txt")
    f.size = len(data)
    tf.addfile(f, io.BytesIO(data))
    ti = tarfile.TarInfo("b_link")
    ti.type = tarfile.SYMTYPE
    ti.linkname = "a.txt"
    tf.addfile(ti)
PY
    printf 'block_symlinks_on_extract = true\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0644 /etc/ziptide/policy.toml
    SYM_POL_OUT="$WORKDIR/sym_pol_out"
    mkdir -p "$SYM_POL_OUT"
    if "$BIN" x -bd -y "-o$SYM_POL_OUT" "$SAFE_SYM_TAR" > /dev/null 2>&1; then
        echo "FAIL: symlink extraction should have failed closed under block_symlinks_on_extract=true!" >&2
        exit 1
    fi
    if [[ -L "$SYM_POL_OUT/b_link" ]]; then
        echo "FAIL: symlink was created despite block_symlinks_on_extract=true!" >&2
        exit 1
    fi
    echo "  PASS policy block_symlinks_on_extract=true"

    # 6c. Zip-bomb size & expansion ratio limits
    BOMB_SRC="$WORKDIR/bomb_2mb.bin"
    BOMB_ARC="$WORKDIR/bomb.7z"
    python3 -c 'import sys; open(sys.argv[1], "wb").write(b"\x00" * (2 * 1024 * 1024))' "$BOMB_SRC"
    sudo rm -f /etc/ziptide/policy.toml
    "$BIN" a -bd -y "$BOMB_ARC" "$BOMB_SRC" > /dev/null
    printf 'max_extraction_size_mb = 1\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0644 /etc/ziptide/policy.toml
    BOMB_OUT="$WORKDIR/bomb_out"
    mkdir -p "$BOMB_OUT"
    if "$BIN" x -bd -y "-o$BOMB_OUT" "$BOMB_ARC" > /dev/null 2>&1; then
        echo "FAIL: 2 MiB extraction should have failed under max_extraction_size_mb=1!" >&2
        exit 1
    fi
    echo "  PASS policy max_extraction_size_mb=1 blocked 2 MiB archive"

    printf 'max_expansion_ratio = 5\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0644 /etc/ziptide/policy.toml
    BOMB_OUT2="$WORKDIR/bomb_out_ratio"
    mkdir -p "$BOMB_OUT2"
    if "$BIN" x -bd -y "-o$BOMB_OUT2" "$BOMB_ARC" > /dev/null 2>&1; then
        echo "FAIL: high-ratio archive should have failed under max_expansion_ratio=5!" >&2
        exit 1
    fi
    echo "  PASS policy max_expansion_ratio=5 blocked high-ratio archive"

    # 6d. Blocked codec enforcement (verifies pre-main REGISTER_CODEC static init honors policy)
    printf 'blocked_codecs = ["LZMA2"]\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0644 /etc/ziptide/policy.toml
    INFO_BLOCKED="$("$BIN" i)"
    if grep -q ' LZMA2$' <<< "$INFO_BLOCKED"; then
        echo "FAIL: LZMA2 codec should have been omitted under blocked_codecs=[\"LZMA2\"]!" >&2
        exit 1
    fi
    echo "  PASS policy blocked_codecs=[\"LZMA2\"] enforced at static registration"

    # 6e. Malformed policy.toml fails closed
    printf 'this is not valid toml ===\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0644 /etc/ziptide/policy.toml
    if "$BIN" --version > /dev/null 2>&1; then
        echo "FAIL: malformed /etc/ziptide/policy.toml should fail closed!" >&2
        exit 1
    fi
    echo "  PASS malformed /etc/ziptide/policy.toml failed closed"

    # 6e. World-writable policy.toml fails closed
    printf 'blocked_handlers = []\n' | sudo tee /etc/ziptide/policy.toml > /dev/null
    sudo chown 0:0 /etc/ziptide/policy.toml
    sudo chmod 0666 /etc/ziptide/policy.toml
    if "$BIN" --version > /dev/null 2>&1; then
        echo "FAIL: world-writable /etc/ziptide/policy.toml should fail closed!" >&2
        exit 1
    fi
    echo "  PASS world-writable /etc/ziptide/policy.toml failed closed"
else
    echo "  INFO: passwordless sudo unavailable; skipping /etc/ziptide/policy.toml E2E tests (covered by unit tests)"
fi

echo "=== ALL ZIPTIDE POSIX E2E TESTS PASSED ==="
