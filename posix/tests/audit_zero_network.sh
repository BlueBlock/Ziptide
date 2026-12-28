#!/usr/bin/env bash
# Static Zero-Network Binary Audit for Ziptide POSIX binaries (Linux ELF & macOS Mach-O)
# Fails if any network library or POSIX socket/DNS symbol is linked into `ziptide`.
set -euo pipefail

ALLOW_UNIX_IPC=0
if [[ "${1:-}" == "--allow-unix-ipc" ]]; then
    ALLOW_UNIX_IPC=1
    shift
fi

BIN="${1:-}"
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
    echo "Usage: $0 [--allow-unix-ipc] <path-to-binary>" >&2
    exit 2
fi

OS="$(uname -s)"
FAIL=0

FORBIDDEN_LIBS_REGEX='(libssl|libcurl|libhttp|libnghttp|libcares|libnss_dns|CFNetwork|NSURLSession|Network\.framework)'
if [[ "$ALLOW_UNIX_IPC" -eq 1 ]]; then
    # Used for interactive TUI binaries where crossterm/signal-hook-mio imports
    # sendmsg/recvmsg for local SIGWINCH resize pipes while still forbidding all
    # socket creation, DNS resolution, listening, and remote send/recv symbols.
    FORBIDDEN_SYMS_REGEX='(^|[^a-zA-Z0-9_])_?(socket|connect|bind|listen|accept|accept4|sendto|recvfrom|getaddrinfo|getnameinfo|gethostbyname|gethostbyaddr|curl_easy_init|SSL_CTX_new|SSL_connect)($|@|[^a-zA-Z0-9_])'
else
    FORBIDDEN_SYMS_REGEX='(^|[^a-zA-Z0-9_])_?(socket|connect|bind|listen|accept|accept4|sendto|recvfrom|sendmsg|recvmsg|getaddrinfo|getnameinfo|gethostbyname|gethostbyaddr|curl_easy_init|SSL_CTX_new|SSL_connect)($|@|[^a-zA-Z0-9_])'
fi

echo "=== Zero-Network Static Binary Audit ($OS): $BIN ==="

if [[ "$OS" == "Linux" ]]; then
    echo "--- Shared Library Dependencies (readelf -d) ---"
    NEEDED="$(readelf -d "$BIN" | grep 'NEEDED' || true)"
    echo "$NEEDED"
    if echo "$NEEDED" | grep -Eiq "$FORBIDDEN_LIBS_REGEX"; then
        echo "FAIL: Forbidden network library dependency detected!" >&2
        FAIL=1
    fi

    echo "--- Checking Undefined Imported Symbols (nm -D -u) ---"
    UNDEF="$(nm -D -u "$BIN" | awk '{print $NF}')"
    MATCHES="$(echo "$UNDEF" | grep -E "$FORBIDDEN_SYMS_REGEX" || true)"
    if [[ -n "$MATCHES" ]]; then
        echo "FAIL: Forbidden network symbols imported:" >&2
        echo "$MATCHES" >&2
        FAIL=1
    fi

    echo "--- Checking ELF Hardening (PIE, RELRO, NX) ---"
    if ! readelf -h "$BIN" | grep -q 'Type:[[:space:]]*DYN'; then
        echo "FAIL: Binary is not PIE (expected ET_DYN)!" >&2
        FAIL=1
    fi
    if ! readelf -l "$BIN" | grep -q 'GNU_RELRO'; then
        echo "FAIL: Binary missing GNU_RELRO!" >&2
        FAIL=1
    fi
    if ! readelf -d "$BIN" | grep -q 'BIND_NOW'; then
        echo "FAIL: Binary missing Full RELRO (BIND_NOW)!" >&2
        FAIL=1
    fi
    if readelf -l "$BIN" | grep -A1 'GNU_STACK' | grep -q 'RWE'; then
        echo "FAIL: Executable stack (GNU_STACK RWE) detected!" >&2
        FAIL=1
    fi
elif [[ "$OS" == "Darwin" ]]; then
    echo "--- Shared Library Dependencies (otool -L) ---"
    LIBS="$(otool -L "$BIN")"
    echo "$LIBS"
    if echo "$LIBS" | grep -Eiq "$FORBIDDEN_LIBS_REGEX"; then
        echo "FAIL: Forbidden network framework/library dependency detected!" >&2
        FAIL=1
    fi

    echo "--- Checking Undefined Imported Symbols (nm -u) ---"
    UNDEF="$(nm -u "$BIN")"
    MATCHES="$(echo "$UNDEF" | grep -E "$FORBIDDEN_SYMS_REGEX" || true)"
    if [[ -n "$MATCHES" ]]; then
        echo "FAIL: Forbidden network symbols imported:" >&2
        echo "$MATCHES" >&2
        FAIL=1
    fi

    echo "--- Checking Mach-O PIE Flag ---"
    if ! otool -hv "$BIN" | grep -q 'PIE'; then
        echo "FAIL: Binary is missing Mach-O PIE flag!" >&2
        FAIL=1
    fi
else
    echo "Unsupported OS for audit: $OS" >&2
    exit 2
fi

if [[ "$FAIL" -ne 0 ]]; then
    echo "=== AUDIT FAILED ===" >&2
    exit 1
fi

echo "=== Zero-Network & Hardening Audit PASSED ==="
