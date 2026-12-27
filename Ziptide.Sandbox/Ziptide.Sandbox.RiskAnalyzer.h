/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.RiskAnalyzer.h
 * PURPOSE:    In-broker structural risk analyzer and GPO extraction safety gates
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_SANDBOX_RISK_ANALYZER_H
#define ZIPTIDE_SANDBOX_RISK_ANALYZER_H

#include <cstdint>
#include <string>
#include <unordered_map>

namespace Ziptide::Sandbox
{
    struct RiskPolicyConfig
    {
        uint32_t RiskPolicyMode = 1;       // 0=Off, 1=BlockCritical, 2=BlockSuspicious
        uint32_t MaxExtractionSizeMB = 0;  // 0=Unlimited
        uint32_t MaxExpansionRatio = 0;    // 0=Unlimited (denominator floored to 1 MiB)
        bool BlockSymlinks = false;
        bool BlockAlternateDataStreams = false;
    };

    enum class RiskReason : uint32_t
    {
        None = 0,
        PathTraversal = 1,
        AbsoluteOrDevicePath = 2,
        ControlOrNullCharacter = 3,
        ReservedDosDeviceName = 4,
        UnicodeBidiSpoofing = 5,
        SymlinkBlockedByPolicy = 6,
        AlternateDataStreamBlockedByPolicy = 7,
        TrailingSpaceOrDotObfuscation = 8,
        WindowsFilenameCollision = 9,
        DoubleExtensionDisguise = 10,
        PolyglotArchiveOffset = 11,
        ExtractionSizeLimitExceeded = 12,
        ExpansionRatioLimitExceeded = 13,
    };

    struct RiskVerdict
    {
        bool Blocked = false;
        uint32_t Score = 0;
        RiskReason Reason = RiskReason::None;
        std::wstring Detail;
    };

    struct ArchiveItemDescriptor
    {
        std::wstring Path;
        bool IsDir = false;
        bool IsAltStream = false;
        bool HasSymLink = false;
        bool HasHardLink = false;
        bool HasNtReparse = false;
        uint32_t PosixAttrib = 0;
    };

    class RiskAnalyzer
    {
    public:
        explicit RiskAnalyzer(const RiskPolicyConfig& Policy);

        void ResetExtractionState(uint64_t ArchiveInputBytes);

        // Evaluates archive-level header structure (polyglot offsets on pure archive formats).
        RiskVerdict EvaluateArchiveHeader(
            const std::wstring& FormatName,
            int64_t ArchiveOffset,
            uint64_t TailSize) const;

        // Evaluates a single item before extraction and records canonical Windows paths for collision checks.
        RiskVerdict EvaluateItemForExtract(const ArchiveItemDescriptor& Item);

        // Accounts for newly decompressed output bytes and checks size + expansion-ratio limits.
        RiskVerdict AccountExtractedBytes(uint64_t JustWrittenBytes);

        uint64_t TotalExtractedBytes() const { return m_TotalExtractedBytes; }

        static RiskPolicyConfig LoadFromK7BasePolicies();

    private:
        struct SeenEntry
        {
            bool IsDir = false;
            std::wstring OriginalPath;
        };

        RiskPolicyConfig m_Policy;
        uint64_t m_ArchiveInputBytes = 0;
        uint64_t m_TotalExtractedBytes = 0;
        std::unordered_map<std::wstring, SeenEntry> m_CanonicalPaths;
    };
}

#endif // ZIPTIDE_SANDBOX_RISK_ANALYZER_H
