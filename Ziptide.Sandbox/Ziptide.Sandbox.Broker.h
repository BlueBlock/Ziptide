/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.Broker.h
 * PURPOSE:    Public C ABI for Ziptide LPAC Sandbox Broker and Extraction Safety Gate
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_SANDBOX_BROKER_H
#define ZIPTIDE_SANDBOX_BROKER_H

#include <Windows.h>
#include <cstdint>

typedef enum _ZIPTIDE_SANDBOX_TIER
{
    ZiptideSandboxTierInProcessGuarded = 0,
    ZiptideSandboxTierRestrictedToken = 1,
    ZiptideSandboxTierAppContainer = 2,
    ZiptideSandboxTierLpac = 3,
} ZIPTIDE_SANDBOX_TIER;

typedef struct _ZIPTIDE_SANDBOX_PROBE_INFO
{
    UINT32 StructSize;
    UINT32 ActivePolicyMode;       // K7_BASE_SANDBOX_MODE_*
    UINT32 AchievedTier;           // ZIPTIDE_SANDBOX_TIER
    UINT32 RiskPolicyMode;         // K7_BASE_RISK_POLICY_*
    UINT32 MaxWorkerMemoryMB;
    UINT32 MaxExtractionSizeMB;
    UINT32 MaxExpansionRatio;
    BOOL BlockSymlinksOnExtract;
    BOOL BlockAlternateDataStreamsOnExtract;
    DWORD LastWin32Error;
    UINT32 RustParsersMode;        // K7_BASE_RUST_PARSERS_*
    BOOL RustCodecsLoaded;
    WCHAR RustFormats[64];
} ZIPTIDE_SANDBOX_PROBE_INFO;

/**
 * @brief Creates a sandboxed (LPAC/AppContainer) or policy-guarded IInArchive proxy.
 * @param DllFileName Relative DLL filename containing the archive handler (e.g. L"NanaZip.Core.dll").
 * @param Clsid Archive handler CLSID.
 * @param FormatName Archive format name (e.g. L"zip", L"7z", L"tar").
 * @param DirectArchive Optional direct in-process IInArchive (used only when SandboxMode == Disabled
 *                      or when SandboxMode == Auto falls back to guarded in-process). AddRef'd if used.
 * @param OutArchive Receives the resulting IInArchive* proxy.
 */
EXTERN_C HRESULT WINAPI ZiptideSandboxCreateInArchive(
    _In_ LPCWSTR DllFileName,
    _In_ const GUID* Clsid,
    _In_opt_ LPCWSTR FormatName,
    _In_opt_ IUnknown* DirectArchive,
    _Out_ void** OutArchive);

/**
 * @brief Probes the highest sandbox isolation tier achievable in the current environment.
 */
EXTERN_C HRESULT WINAPI ZiptideSandboxProbeCapabilities(
    _Inout_ ZIPTIDE_SANDBOX_PROBE_INFO* OutInfo);

/**
 * @brief Copies the last security-policy block detail message into Buffer.
 * @return Number of characters written (excluding NUL), or 0 if none recorded.
 */
EXTERN_C UINT32 WINAPI ZiptideSandboxGetLastBlockedReason(
    _Out_writes_opt_(BufferChars) LPWSTR Buffer,
    _In_ UINT32 BufferChars);

/**
 * @brief Returns the isolation tier achieved by the most recently created sandboxed archive.
 */
EXTERN_C UINT32 WINAPI ZiptideSandboxGetLastAchievedTier();

#endif // ZIPTIDE_SANDBOX_BROKER_H
