/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.RiskAnalyzer.cpp
 * PURPOSE:    Implementation of in-broker structural risk analyzer and GPO extraction gates
 *
 * LICENSE:    The MIT License
 */

#include "Ziptide.Sandbox.RiskAnalyzer.h"

#include <K7Base.h>

#include <algorithm>
#include <cwctype>
#include <limits>
#include <vector>

namespace Ziptide::Sandbox
{
    namespace
    {
        constexpr uint64_t kOneMiB = 1024ull * 1024ull;

        std::wstring ToLowerAscii(const std::wstring& s)
        {
            std::wstring out;
            out.reserve(s.size());
            for (wchar_t c : s)
            {
                if (c >= L'A' && c <= L'Z')
                {
                    out.push_back(static_cast<wchar_t>(c - L'A' + L'a'));
                }
                else
                {
                    out.push_back(c);
                }
            }
            return out;
        }

        std::wstring ToLowerWin32(const std::wstring& s)
        {
            if (s.empty())
            {
                return {};
            }
            std::wstring out = s;
            ::CharLowerBuffW(out.data(), static_cast<DWORD>(out.size()));
            return out;
        }

        bool IsBidiOverrideOrIsolate(wchar_t c)
        {
            // U+202A..U+202E (LRE, RLE, PDF, LRO, RLO)
            // U+2066..U+2069 (LRI, RLI, FSI, PDI)
            return (c >= 0x202Au && c <= 0x202Eu) ||
                   (c >= 0x2066u && c <= 0x2069u);
        }

        bool IsReservedDosDeviceName(const std::wstring& segment)
        {
            // Strip trailing spaces and dots first (Win32 normalizes them away).
            std::wstring trimmed = segment;
            while (!trimmed.empty() && (trimmed.back() == L' ' || trimmed.back() == L'.'))
            {
                trimmed.pop_back();
            }
            // Device match applies to stem before the first dot or colon.
            const size_t cut = trimmed.find_first_of(L".:");
            if (cut != std::wstring::npos)
            {
                trimmed.resize(cut);
            }
            while (!trimmed.empty() && trimmed.back() == L' ')
            {
                trimmed.pop_back();
            }
            const std::wstring lower = ToLowerAscii(trimmed);
            if (lower == L"con" || lower == L"prn" || lower == L"aux" || lower == L"nul")
            {
                return true;
            }
            if (lower.size() == 4 &&
                (lower.compare(0, 3, L"com") == 0 || lower.compare(0, 3, L"lpt") == 0) &&
                lower[3] >= L'1' && lower[3] <= L'9')
            {
                return true;
            }
            return false;
        }

        bool IsPureArchiveFormat(const std::wstring& formatName)
        {
            const std::wstring lower = ToLowerAscii(formatName);
            return lower == L"zip" ||
                   lower == L"7z" ||
                   lower == L"tar" ||
                   lower == L"gzip" ||
                   lower == L"bzip2" ||
                   lower == L"xz" ||
                   lower == L"zstd" ||
                   lower == L"rar" ||
                   lower == L"rar5";
        }

        bool IsDangerousLauncherExt(const std::wstring& extLower)
        {
            static const wchar_t* const kExts[] = {
                L"exe", L"scr", L"pif", L"com", L"bat", L"cmd",
                L"vbs", L"vbe", L"js", L"jse", L"wsf", L"hta",
                L"lnk", L"ps1", L"msi"
            };
            for (const wchar_t* e : kExts)
            {
                if (extLower == e)
                {
                    return true;
                }
            }
            return false;
        }

        bool IsDecoyDocumentExt(const std::wstring& extLower)
        {
            static const wchar_t* const kExts[] = {
                L"pdf", L"doc", L"docx", L"xls", L"xlsx", L"ppt", L"pptx",
                L"txt", L"rtf", L"csv", L"jpg", L"jpeg", L"png", L"gif",
                L"bmp", L"mp3", L"mp4", L"wav", L"mov"
            };
            for (const wchar_t* e : kExts)
            {
                if (extLower == e)
                {
                    return true;
                }
            }
            return false;
        }

        bool HasDoubleExtensionDisguise(const std::wstring& fileName)
        {
            std::wstring s = fileName;
            while (!s.empty() && (s.back() == L' ' || s.back() == L'.'))
            {
                s.pop_back();
            }
            const size_t lastDot = s.rfind(L'.');
            if (lastDot == std::wstring::npos || lastDot == 0 || lastDot + 1 >= s.size())
            {
                return false;
            }
            const std::wstring lastExt = ToLowerAscii(s.substr(lastDot + 1));
            if (!IsDangerousLauncherExt(lastExt))
            {
                return false;
            }

            // Look at stem before lastDot, trimming any attacker padding spaces (e.g. "invoice.pdf     .exe")
            std::wstring stem = s.substr(0, lastDot);
            while (!stem.empty() && (stem.back() == L' ' || stem.back() == L'.'))
            {
                stem.pop_back();
            }
            const size_t prevDot = stem.rfind(L'.');
            if (prevDot == std::wstring::npos || prevDot + 1 >= stem.size())
            {
                return false;
            }
            const std::wstring decoyExt = ToLowerAscii(stem.substr(prevDot + 1));
            return IsDecoyDocumentExt(decoyExt);
        }

        std::vector<std::wstring> SplitPathSegments(const std::wstring& path)
        {
            std::vector<std::wstring> segments;
            size_t start = 0;
            while (start < path.size())
            {
                size_t end = path.find_first_of(L"\\/", start);
                if (end == std::wstring::npos)
                {
                    end = path.size();
                }
                if (end > start)
                {
                    segments.push_back(path.substr(start, end - start));
                }
                start = end + 1;
            }
            return segments;
        }
    }

    RiskAnalyzer::RiskAnalyzer(const RiskPolicyConfig& Policy)
        : m_Policy(Policy)
    {
    }

    void RiskAnalyzer::ResetExtractionState(uint64_t ArchiveInputBytes)
    {
        m_ArchiveInputBytes = ArchiveInputBytes;
        m_TotalExtractedBytes = 0;
        m_CanonicalPaths.clear();
    }

    RiskPolicyConfig RiskAnalyzer::LoadFromK7BasePolicies()
    {
        RiskPolicyConfig cfg{};
        cfg.RiskPolicyMode = ::K7BaseGetRiskPolicyModePolicy();
        cfg.MaxExtractionSizeMB = ::K7BaseGetMaxExtractionSizeMBPolicy();
        cfg.MaxExpansionRatio = ::K7BaseGetMaxExpansionRatioPolicy();
        cfg.BlockSymlinks = (::K7BaseGetBlockSymlinksOnExtractPolicy() != MO_FALSE);
        cfg.BlockAlternateDataStreams = (::K7BaseGetBlockAlternateDataStreamsOnExtractPolicy() != MO_FALSE);
        return cfg;
    }

    RiskVerdict RiskAnalyzer::EvaluateArchiveHeader(
        const std::wstring& FormatName,
        int64_t ArchiveOffset,
        uint64_t TailSize) const
    {
        UNREFERENCED_PARAMETER(TailSize);

        RiskVerdict v{};
        if (m_Policy.RiskPolicyMode < 2)
        {
            return v;
        }

        if (ArchiveOffset > 0 && IsPureArchiveFormat(FormatName))
        {
            v.Blocked = true;
            v.Score = 70;
            v.Reason = RiskReason::PolyglotArchiveOffset;
            v.Detail = L"Blocked suspicious polyglot archive with non-zero header offset (" +
                       FormatName + L", offset=" + std::to_wstring(ArchiveOffset) + L").";
            return v;
        }
        return v;
    }

    RiskVerdict RiskAnalyzer::EvaluateItemForExtract(const ArchiveItemDescriptor& Item)
    {
        RiskVerdict v{};

        // 1. Explicit GPO link & ADS gates (enforced regardless of RiskPolicyMode)
        const bool isPosixSymlink = ((Item.PosixAttrib & 0xF000u) == 0xA000u);
        if (m_Policy.BlockSymlinks &&
            (Item.HasSymLink || Item.HasHardLink || Item.HasNtReparse || isPosixSymlink))
        {
            v.Blocked = true;
            v.Score = 90;
            v.Reason = RiskReason::SymlinkBlockedByPolicy;
            v.Detail = L"Blocked symbolic/hard link or reparse point by policy: " + Item.Path;
            return v;
        }

        if (m_Policy.BlockAlternateDataStreams)
        {
            if (Item.IsAltStream || Item.Path.find(L':') != std::wstring::npos)
            {
                v.Blocked = true;
                v.Score = 85;
                v.Reason = RiskReason::AlternateDataStreamBlockedByPolicy;
                v.Detail = L"Blocked NTFS Alternate Data Stream by policy: " + Item.Path;
                return v;
            }
        }

        if (m_Policy.RiskPolicyMode == 0 || Item.Path.empty())
        {
            return v;
        }

        // 2. Critical structural checks (RiskPolicyMode >= 1: BlockCritical, ON by default)
        for (wchar_t c : Item.Path)
        {
            if (c == L'\0' || c < 0x20u)
            {
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::ControlOrNullCharacter;
                v.Detail = L"Blocked archive entry containing NUL or control character.";
                return v;
            }
            if (IsBidiOverrideOrIsolate(c))
            {
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::UnicodeBidiSpoofing;
                v.Detail = L"Blocked archive entry containing Unicode BiDi override spoofing character.";
                return v;
            }
        }

        // Detect UNC (\\server\...), NT device (\??\, \\?\, \\.\), or Windows drive prefix (C:...)
        if (Item.Path.size() >= 2)
        {
            const wchar_t c0 = Item.Path[0];
            const wchar_t c1 = Item.Path[1];
            const bool isDrivePrefix =
                (((c0 >= L'A' && c0 <= L'Z') || (c0 >= L'a' && c0 <= L'z')) && c1 == L':');
            const bool isUncOrDevice =
                ((c0 == L'\\' || c0 == L'/') && (c1 == L'\\' || c1 == L'/')) ||
                (Item.Path.size() >= 4 &&
                 (c0 == L'\\' || c0 == L'/') && c1 == L'?' && Item.Path[2] == L'?' &&
                 (Item.Path[3] == L'\\' || Item.Path[3] == L'/'));

            if (isDrivePrefix || isUncOrDevice)
            {
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::AbsoluteOrDevicePath;
                v.Detail = L"Blocked archive entry with absolute drive, UNC, or NT device path: " + Item.Path;
                return v;
            }
        }

        const std::vector<std::wstring> segments = SplitPathSegments(Item.Path);
        int depth = 0;
        std::wstring canonicalPath;

        for (size_t i = 0; i < segments.size(); ++i)
        {
            const std::wstring& seg = segments[i];
            if (seg == L".")
            {
                continue;
            }
            if (seg == L"..")
            {
                --depth;
                // Any ".." segment in archive path is blocked (critical traversal/pivot vector).
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::PathTraversal;
                v.Detail = L"Blocked archive entry containing path traversal ('..'): " + Item.Path;
                return v;
            }
            ++depth;

            // Drive letter hidden inside a segment (e.g. foo/C:/bar)
            if (seg.size() >= 2 &&
                ((seg[0] >= L'A' && seg[0] <= L'Z') || (seg[0] >= L'a' && seg[0] <= L'z')) &&
                seg[1] == L':')
            {
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::AbsoluteOrDevicePath;
                v.Detail = L"Blocked archive entry containing embedded drive specifier: " + Item.Path;
                return v;
            }

            if (IsReservedDosDeviceName(seg))
            {
                v.Blocked = true;
                v.Score = 95;
                v.Reason = RiskReason::ReservedDosDeviceName;
                v.Detail = L"Blocked archive entry using reserved Windows DOS device name: " + Item.Path;
                return v;
            }

            // 3. Suspicious checks (RiskPolicyMode >= 2: BlockSuspicious)
            if (m_Policy.RiskPolicyMode >= 2)
            {
                if (!seg.empty() && (seg.back() == L' ' || seg.back() == L'.'))
                {
                    v.Blocked = true;
                    v.Score = 80;
                    v.Reason = RiskReason::TrailingSpaceOrDotObfuscation;
                    v.Detail = L"Blocked archive entry with trailing space/dot filename obfuscation: " + Item.Path;
                    return v;
                }
            }

            // Build Windows-canonical segment (strip trailing spaces/dots, Win32 case-fold)
            std::wstring canonSeg = seg;
            while (!canonSeg.empty() && (canonSeg.back() == L' ' || canonSeg.back() == L'.'))
            {
                canonSeg.pop_back();
            }
            canonSeg = ToLowerWin32(canonSeg);
            if (!canonicalPath.empty())
            {
                canonicalPath.push_back(L'\\');
            }
            canonicalPath.append(canonSeg);
        }

        if (m_Policy.RiskPolicyMode >= 2 && !segments.empty())
        {
            if (!Item.IsDir && HasDoubleExtensionDisguise(segments.back()))
            {
                v.Blocked = true;
                v.Score = 85;
                v.Reason = RiskReason::DoubleExtensionDisguise;
                v.Detail = L"Blocked suspicious double-extension executable lure: " + Item.Path;
                return v;
            }

            if (!canonicalPath.empty() && !Item.IsAltStream)
            {
                auto it = m_CanonicalPaths.find(canonicalPath);
                if (it != m_CanonicalPaths.end())
                {
                    // Duplicate identical directory entries are common in tar/zip;
                    // file/file or file/dir canonical collisions are the WinRAR CVE-2023-38831 vector.
                    if (!it->second.IsDir || !Item.IsDir)
                    {
                        v.Blocked = true;
                        v.Score = 90;
                        v.Reason = RiskReason::WindowsFilenameCollision;
                        v.Detail = L"Blocked Windows canonical filename collision: '" +
                                   Item.Path + L"' collides with '" + it->second.OriginalPath + L"'.";
                        return v;
                    }
                }
                else
                {
                    m_CanonicalPaths.emplace(
                        std::move(canonicalPath),
                        SeenEntry{ Item.IsDir, Item.Path });
                }
            }
        }

        return v;
    }

    RiskVerdict RiskAnalyzer::AccountExtractedBytes(uint64_t JustWrittenBytes)
    {
        RiskVerdict v{};
        if (JustWrittenBytes > (std::numeric_limits<uint64_t>::max)() - m_TotalExtractedBytes)
        {
            m_TotalExtractedBytes = (std::numeric_limits<uint64_t>::max)();
        }
        else
        {
            m_TotalExtractedBytes += JustWrittenBytes;
        }

        if (m_Policy.MaxExtractionSizeMB > 0)
        {
            const uint64_t maxBytes =
                static_cast<uint64_t>(m_Policy.MaxExtractionSizeMB) * kOneMiB;
            if (m_TotalExtractedBytes > maxBytes)
            {
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::ExtractionSizeLimitExceeded;
                v.Detail = L"Blocked extraction: cumulative output exceeded MaxExtractionSizeMB policy (" +
                           std::to_wstring(m_Policy.MaxExtractionSizeMB) + L" MB).";
                return v;
            }
        }

        if (m_Policy.MaxExpansionRatio > 0)
        {
            const uint64_t denom = (m_ArchiveInputBytes > kOneMiB) ? m_ArchiveInputBytes : kOneMiB;
            const uint64_t maxAllowed =
                (denom > (std::numeric_limits<uint64_t>::max)() / m_Policy.MaxExpansionRatio)
                ? (std::numeric_limits<uint64_t>::max)()
                : denom * static_cast<uint64_t>(m_Policy.MaxExpansionRatio);

            if (m_TotalExtractedBytes > maxAllowed)
            {
                v.Blocked = true;
                v.Score = 100;
                v.Reason = RiskReason::ExpansionRatioLimitExceeded;
                v.Detail = L"Blocked suspected zip bomb: expansion ratio exceeded MaxExpansionRatio policy (" +
                           std::to_wstring(m_Policy.MaxExpansionRatio) + L":1).";
                return v;
            }
        }

        return v;
    }
}
