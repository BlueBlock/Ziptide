/*
 * PROJECT:    NanaZip Platform Base Library (K7Base)
 * FILE:       K7BasePolicies.cpp
 * PURPOSE:    Implementation for NanaZip Platform Base Policies Interfaces
 *
 * LICENSE:    The MIT License
 *
 * MAINTAINER: dinhngtu (contact@tudinh.xyz)
 *             MouriNaruto (Kenji.Mouri@outlook.com)
 */

#include "K7BasePrivate.h"

#include <Mile.Helpers.CppBase.h>

#include <cstring>
#include <set>
#include <string>

namespace
{
    // Note: These static variables are initialized with default policy
    // settings. Also, no thread-safety mechanism is needed here because the
    // only modification of these variables happens in the
    // K7BaseInitializePolicies function should be called only once during the
    // K7Base library initialization phase as early as possible.

    static MO_BOOL g_AllowDynamicCodeGeneration = MO_FALSE;
    static MO_BOOL g_AllowChildProcessCreation = MO_FALSE;
    static std::set<std::string> g_AllowedHandlers;
    static std::set<std::string> g_BlockedHandlers;
    static std::set<std::string> g_AllowedCodecs;
    static std::set<std::string> g_BlockedCodecs;
    // MO_UINT32_MAX is undefined
    static MO_UINT32 g_WriteZoneIdExtract = MO_UINT32_MAX;
    // Ziptide sandbox & extraction safety policies
    static MO_UINT32 g_SandboxMode = K7_BASE_SANDBOX_MODE_AUTO;
    static MO_UINT32 g_MaxWorkerMemoryMB = 0;
    static MO_UINT32 g_MaxExtractionSizeMB = 0;
    static MO_UINT32 g_MaxExpansionRatio = 0;
    static MO_BOOL g_BlockSymlinksOnExtract = MO_FALSE;
    static MO_BOOL g_BlockAlternateDataStreamsOnExtract = MO_FALSE;
    static MO_UINT32 g_RiskPolicyMode = K7_BASE_RISK_POLICY_BLOCK_CRITICAL;
    static MO_UINT32 g_RustParsersMode = K7_BASE_RUST_PARSERS_PREFER;

    static void ParseNewlineList(
        _In_opt_ MO_CONSTANT_STRING Lines,
        _Inout_ std::set<std::string>& Target)
    {
        Target.clear();
        if (!Lines || !*Lines)
        {
            return;
        }
        std::string Source(Lines);
        std::size_t Start = 0;
        while (Start < Source.size())
        {
            std::size_t End = Source.find('\n', Start);
            if (End == std::string::npos)
            {
                End = Source.size();
            }
            std::string Item = Source.substr(Start, End - Start);
            if (!Item.empty() && Item.back() == '\r')
            {
                Item.pop_back();
            }
            if (!Item.empty())
            {
                Target.insert(std::move(Item));
            }
            Start = End + 1;
        }
    }

    static bool QueryDwordValue(
        _Out_ PDWORD Value,
        _In_ HKEY KeyHandle,
        _In_ LPCWSTR ValueName)
    {
        DWORD Type = REG_NONE;
        DWORD Length = sizeof(DWORD);
        if (ERROR_SUCCESS != ::RegQueryValueExW(
            KeyHandle,
            ValueName,
            nullptr,
            &Type,
            reinterpret_cast<LPBYTE>(Value),
            &Length))
        {
            return false;
        }
        if (REG_DWORD != Type || sizeof(DWORD) != Length)
        {
            return false;
        }
        return true;
    }

    static std::set<std::string> QueryMultiStringValue(
        _In_ HKEY KeyHandle,
        _In_ LPCWSTR ValueName)
    {
        std::set<std::string> Result;

        PMO_WIDE_CHAR Buffer = nullptr;

        do
        {
            DWORD Type = REG_NONE;
            DWORD Length = sizeof(DWORD);
            if (ERROR_SUCCESS != ::RegQueryValueExW(
                KeyHandle,
                ValueName,
                nullptr,
                &Type,
                nullptr,
                &Length))
            {
                break;
            }
            if (REG_MULTI_SZ != Type)
            {
                break;
            }

            Buffer = static_cast<PMO_WIDE_CHAR>(::MileAllocateMemory(Length));
            if (!Buffer)
            {
                break;
            }

            if (ERROR_SUCCESS != ::RegQueryValueExW(
                KeyHandle,
                ValueName,
                nullptr,
                nullptr,
                reinterpret_cast<LPBYTE>(Buffer),
                &Length))
            {
                break;
            }

            for (PMO_WIDE_CHAR Current = Buffer;
                *Current;
                Current += std::wcslen(Current) + 1)
            {
                Result.insert(Mile::ToString(CP_UTF8, std::wstring(Current)));
            }
        }
        while (false);

        if (Buffer)
        {
            ::MileFreeMemory(Buffer);
        }

        return Result;
    }
}

EXTERN_C MO_RESULT MOAPI K7BaseInitializePolicies()
{
    HKEY PoliciesKeyHandle = nullptr;
    if (ERROR_SUCCESS != ::RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        L"Software\\Policies\\BlueBlock\\Ziptide",
        0,
        KEY_READ | KEY_WOW64_64KEY,
        &PoliciesKeyHandle))
    {
        // NanaZip should use the default policy settings if the relevant
        // policies registry key cannot be opened successfully.
        return MO_RESULT_SUCCESS_OK;
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"AllowDynamicCodeGeneration"))
        {
            if (1 == Value)
            {
                // Only when the registry value is 1, NanaZip will allow dynamic
                // code generation.
                g_AllowDynamicCodeGeneration = MO_TRUE;
            }
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"AllowChildProcessCreation"))
        {
            if (1 == Value)
            {
                // Only when the registry value is 1, NanaZip will allow child
                // process creation.
                g_AllowChildProcessCreation = MO_TRUE;
            }
        }
    }

    g_AllowedHandlers = ::QueryMultiStringValue(
        PoliciesKeyHandle,
        L"AllowedHandlers");

    g_BlockedHandlers = ::QueryMultiStringValue(
        PoliciesKeyHandle,
        L"BlockedHandlers");

    g_AllowedCodecs = ::QueryMultiStringValue(
        PoliciesKeyHandle,
        L"AllowedCodecs");

    g_BlockedCodecs = ::QueryMultiStringValue(
        PoliciesKeyHandle,
        L"BlockedCodecs");

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"WriteZoneIdExtract"))
        {
            // Valid values are 0, 1, and 2.
            if (Value <= 2)
            {
                g_WriteZoneIdExtract = Value;
            }
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"SandboxMode"))
        {
            if (Value <= K7_BASE_SANDBOX_MODE_ENFORCE)
            {
                g_SandboxMode = Value;
            }
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"MaxWorkerMemoryMB"))
        {
            g_MaxWorkerMemoryMB = Value;
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"MaxExtractionSizeMB"))
        {
            g_MaxExtractionSizeMB = Value;
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"MaxExpansionRatio"))
        {
            g_MaxExpansionRatio = Value;
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"BlockSymlinksOnExtract"))
        {
            g_BlockSymlinksOnExtract = (Value != 0) ? MO_TRUE : MO_FALSE;
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"BlockAlternateDataStreamsOnExtract"))
        {
            g_BlockAlternateDataStreamsOnExtract = (Value != 0) ? MO_TRUE : MO_FALSE;
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"RiskPolicyMode"))
        {
            if (Value <= K7_BASE_RISK_POLICY_BLOCK_SUSPICIOUS)
            {
                g_RiskPolicyMode = Value;
            }
        }
    }

    {
        DWORD Value = 0;
        if (::QueryDwordValue(
            &Value,
            PoliciesKeyHandle,
            L"RustParsersMode"))
        {
            if (Value <= K7_BASE_RUST_PARSERS_STRICT_ONLY)
            {
                g_RustParsersMode = Value;
            }
        }
    }

    ::RegCloseKey(PoliciesKeyHandle);

    return MO_RESULT_SUCCESS_OK;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowDynamicCodeGenerationPolicy()
{
    return g_AllowDynamicCodeGeneration;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowChildProcessCreationPolicy()
{
    return g_AllowChildProcessCreation;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowedHandlerPolicy(
    _In_ MO_CONSTANT_STRING Name)
{
    std::string HandlerName = std::string(Name);
    if (!g_BlockedHandlers.empty() && g_BlockedHandlers.contains(HandlerName))
    {
        return MO_FALSE;
    }
    if (!g_AllowedHandlers.empty())
    {
        return g_AllowedHandlers.contains(HandlerName) ? MO_TRUE : MO_FALSE;
    }
    return MO_TRUE;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowedCodecPolicy(
    _In_ MO_CONSTANT_STRING Name)
{
    std::string CodecName = std::string(Name);
    if (!g_BlockedCodecs.empty() && g_BlockedCodecs.contains(CodecName))
    {
        return MO_FALSE;
    }
    if (!g_AllowedCodecs.empty())
    {
        return g_AllowedCodecs.contains(CodecName) ? MO_TRUE : MO_FALSE;
    }
    return MO_TRUE;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetWriteZoneIdExtractPolicy()
{
    return g_WriteZoneIdExtract;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetSandboxModePolicy()
{
    return g_SandboxMode;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxWorkerMemoryMBPolicy()
{
    return g_MaxWorkerMemoryMB;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxExtractionSizeMBPolicy()
{
    return g_MaxExtractionSizeMB;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxExpansionRatioPolicy()
{
    return g_MaxExpansionRatio;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetBlockSymlinksOnExtractPolicy()
{
    return g_BlockSymlinksOnExtract;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetBlockAlternateDataStreamsOnExtractPolicy()
{
    return g_BlockAlternateDataStreamsOnExtract;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetRiskPolicyModePolicy()
{
    return g_RiskPolicyMode;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetRustParsersModePolicy()
{
    return g_RustParsersMode;
}

EXTERN_C MO_UINT32 MOAPI K7BaseSerializePolicyListForWorker(
    _In_ MO_UINT32 ListKind,
    _Out_writes_opt_(BufferSize) MO_STRING Buffer,
    _In_ MO_UINT32 BufferSize)
{
    const std::set<std::string>* Source = nullptr;
    switch (ListKind)
    {
    case K7_BASE_POLICY_LIST_ALLOWED_HANDLERS:
        Source = &g_AllowedHandlers;
        break;
    case K7_BASE_POLICY_LIST_BLOCKED_HANDLERS:
        Source = &g_BlockedHandlers;
        break;
    case K7_BASE_POLICY_LIST_ALLOWED_CODECS:
        Source = &g_AllowedCodecs;
        break;
    case K7_BASE_POLICY_LIST_BLOCKED_CODECS:
        Source = &g_BlockedCodecs;
        break;
    default:
        return 0;
    }

    std::string Serialized;
    for (const auto& Entry : *Source)
    {
        if (!Serialized.empty())
        {
            Serialized.push_back('\n');
        }
        Serialized.append(Entry);
    }

    const MO_UINT32 Required = static_cast<MO_UINT32>(Serialized.size() + 1);
    if (Buffer && BufferSize >= Required)
    {
        std::memcpy(Buffer, Serialized.c_str(), Required);
    }
    return Required;
}

EXTERN_C MO_RESULT MOAPI K7BaseSetPolicyOverridesForWorker(
    _In_opt_ MO_CONSTANT_STRING AllowedHandlersLines,
    _In_opt_ MO_CONSTANT_STRING BlockedHandlersLines,
    _In_opt_ MO_CONSTANT_STRING AllowedCodecsLines,
    _In_opt_ MO_CONSTANT_STRING BlockedCodecsLines)
{
    ::ParseNewlineList(AllowedHandlersLines, g_AllowedHandlers);
    ::ParseNewlineList(BlockedHandlersLines, g_BlockedHandlers);
    ::ParseNewlineList(AllowedCodecsLines, g_AllowedCodecs);
    ::ParseNewlineList(BlockedCodecsLines, g_BlockedCodecs);
    return MO_RESULT_SUCCESS_OK;
}
