/*
 * PROJECT:    Ziptide (POSIX Security & Enterprise Policy Library)
 * FILE:       posix/k7base_posix/k7base_policy.cpp
 * PURPOSE:    Strict fail-closed Linux /etc/ziptide/policy.toml & macOS MDM policy loader
 *
 * LICENSE:    The MIT License
 */

#include "k7base_posix_internal.hpp"

#include <cctype>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <mutex>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <vector>

#ifdef __APPLE__
#include <CoreFoundation/CoreFoundation.h>
#endif

namespace
{
    constexpr const char* kDefaultLinuxPolicyPath = "/etc/ziptide/policy.toml";
    constexpr size_t kMaxPolicyFileBytes = 1024u * 1024u; // 1 MiB cap

    // Construct-on-first-use singleton to prevent Static Initialization Order Fiasco
    // when 7-Zip's REGISTER_CODEC static constructors call K7BaseGetAllowedCodecPolicy()
    // prior to main().
    struct PolicyState
    {
        std::once_flag init_once;
        std::mutex mutex;
        ziptide::posix_policy::PolicyConfig policy;
        bool init_succeeded = true;
        std::string init_error;
        std::string dynamic_code_status = "not-applied";
        std::string child_process_status = "not-applied";
    };

    PolicyState& State()
    {
        static PolicyState* s_state = new PolicyState();
        return *s_state;
    }

    bool IsAsciiSpace(char c)
    {
        return c == ' ' || c == '\t' || c == '\r';
    }

    std::string Trim(const std::string& s)
    {
        size_t start = 0;
        while (start < s.size() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n'))
        {
            ++start;
        }
        size_t end = s.size();
        while (end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n'))
        {
            --end;
        }
        return s.substr(start, end - start);
    }

    std::string EscapeJson(const std::string& input)
    {
        std::string out;
        out.reserve(input.size() + 8);
        for (unsigned char c : input)
        {
            switch (c)
            {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20)
                {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                }
                else
                {
                    out.push_back(static_cast<char>(c));
                }
                break;
            }
        }
        return out;
    }

    struct TomlCursor
    {
        const std::string& src;
        size_t pos = 0;
        size_t line = 1;

        bool Eof() const { return pos >= src.size(); }
        char Peek() const { return pos < src.size() ? src[pos] : '\0'; }
        char Get()
        {
            if (pos >= src.size()) return '\0';
            char c = src[pos++];
            if (c == '\n') ++line;
            return c;
        }

        void SkipSpaces()
        {
            while (!Eof() && IsAsciiSpace(Peek()))
            {
                Get();
            }
        }

        void SkipWhitespaceAndComments()
        {
            while (!Eof())
            {
                char c = Peek();
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
                {
                    Get();
                }
                else if (c == '#')
                {
                    while (!Eof() && Peek() != '\n')
                    {
                        Get();
                    }
                }
                else
                {
                    break;
                }
            }
        }

        bool SkipToEndOfLine(std::string& out_error)
        {
            SkipSpaces();
            if (!Eof() && Peek() == '#')
            {
                while (!Eof() && Peek() != '\n')
                {
                    Get();
                }
            }
            if (!Eof())
            {
                if (Peek() != '\n')
                {
                    out_error = "line " + std::to_string(line) + ": unexpected trailing characters";
                    return false;
                }
                Get();
            }
            return true;
        }
    };

    bool ParseTomlString(TomlCursor& cur, std::string& out_val, std::string& out_error)
    {
        const size_t start_line = cur.line;
        const char quote = cur.Get();
        out_val.clear();
        if (quote == '"')
        {
            while (!cur.Eof())
            {
                char c = cur.Get();
                if (c == '"')
                {
                    return true;
                }
                if (c == '\n' || c == '\r' || static_cast<unsigned char>(c) < 0x20)
                {
                    out_error = "line " + std::to_string(start_line) + ": unclosed or invalid basic string";
                    return false;
                }
                if (c == '\\')
                {
                    if (cur.Eof())
                    {
                        out_error = "line " + std::to_string(start_line) + ": unterminated escape sequence";
                        return false;
                    }
                    char esc = cur.Get();
                    switch (esc)
                    {
                    case '"': out_val.push_back('"'); break;
                    case '\\': out_val.push_back('\\'); break;
                    case 'n': out_val.push_back('\n'); break;
                    case 'r': out_val.push_back('\r'); break;
                    case 't': out_val.push_back('\t'); break;
                    case 'b': out_val.push_back('\b'); break;
                    case 'f': out_val.push_back('\f'); break;
                    default:
                        out_error = "line " + std::to_string(cur.line) + ": unsupported escape sequence \\" + std::string(1, esc);
                        return false;
                    }
                }
                else
                {
                    out_val.push_back(c);
                }
            }
            out_error = "line " + std::to_string(start_line) + ": unterminated string";
            return false;
        }
        else if (quote == '\'')
        {
            while (!cur.Eof())
            {
                char c = cur.Get();
                if (c == '\'')
                {
                    return true;
                }
                if (c == '\n' || c == '\r' || static_cast<unsigned char>(c) < 0x20)
                {
                    out_error = "line " + std::to_string(start_line) + ": unclosed or invalid literal string";
                    return false;
                }
                out_val.push_back(c);
            }
            out_error = "line " + std::to_string(start_line) + ": unterminated literal string";
            return false;
        }
        out_error = "line " + std::to_string(start_line) + ": expected quoted string";
        return false;
    }

    bool ParseTomlStringArray(TomlCursor& cur, std::vector<std::string>& out_items, std::string& out_error)
    {
        const size_t start_line = cur.line;
        if (cur.Get() != '[')
        {
            out_error = "line " + std::to_string(start_line) + ": expected '['";
            return false;
        }
        out_items.clear();
        for (;;)
        {
            cur.SkipWhitespaceAndComments();
            if (cur.Eof())
            {
                out_error = "line " + std::to_string(start_line) + ": unterminated array";
                return false;
            }
            if (cur.Peek() == ']')
            {
                cur.Get();
                return true;
            }
            std::string item;
            if (!ParseTomlString(cur, item, out_error))
            {
                return false;
            }
            out_items.push_back(std::move(item));
            cur.SkipWhitespaceAndComments();
            if (cur.Eof())
            {
                out_error = "line " + std::to_string(start_line) + ": unterminated array";
                return false;
            }
            if (cur.Peek() == ',')
            {
                cur.Get();
                continue;
            }
            if (cur.Peek() == ']')
            {
                cur.Get();
                return true;
            }
            out_error = "line " + std::to_string(cur.line) + ": expected ',' or ']' in array";
            return false;
        }
    }

    bool ParseTomlBool(TomlCursor& cur, bool& out_val, std::string& out_error)
    {
        const size_t start_line = cur.line;
        std::string token;
        while (!cur.Eof() && std::isalpha(static_cast<unsigned char>(cur.Peek())))
        {
            token.push_back(cur.Get());
        }
        if (token == "true")
        {
            out_val = true;
            return true;
        }
        if (token == "false")
        {
            out_val = false;
            return true;
        }
        out_error = "line " + std::to_string(start_line) + ": expected boolean true/false";
        return false;
    }

    bool ParseTomlUint32(TomlCursor& cur, uint32_t& out_val, std::string& out_error)
    {
        const size_t start_line = cur.line;
        if (cur.Eof() || !std::isdigit(static_cast<unsigned char>(cur.Peek())))
        {
            out_error = "line " + std::to_string(start_line) + ": expected non-negative integer";
            return false;
        }
        uint64_t acc = 0;
        bool prev_underscore = false;
        while (!cur.Eof())
        {
            char c = cur.Peek();
            if (std::isdigit(static_cast<unsigned char>(c)))
            {
                prev_underscore = false;
                acc = acc * 10u + static_cast<uint64_t>(c - '0');
                if (acc > std::numeric_limits<uint32_t>::max())
                {
                    out_error = "line " + std::to_string(start_line) + ": integer overflow";
                    return false;
                }
                cur.Get();
            }
            else if (c == '_')
            {
                if (prev_underscore)
                {
                    out_error = "line " + std::to_string(start_line) + ": consecutive underscores in integer";
                    return false;
                }
                prev_underscore = true;
                cur.Get();
            }
            else
            {
                break;
            }
        }
        if (prev_underscore)
        {
            out_error = "line " + std::to_string(start_line) + ": trailing underscore in integer";
            return false;
        }
        out_val = static_cast<uint32_t>(acc);
        return true;
    }

    bool ParseEnumUint32OrString(
        TomlCursor& cur,
        uint32_t max_val,
        const char* const* names,
        size_t name_count,
        uint32_t& out_val,
        std::string& out_error)
    {
        const size_t start_line = cur.line;
        if (cur.Peek() == '"' || cur.Peek() == '\'')
        {
            std::string raw;
            if (!ParseTomlString(cur, raw, out_error))
            {
                return false;
            }
            const std::string lower = ziptide::posix_policy::ToAsciiLower(raw);
            for (size_t i = 0; i < name_count; ++i)
            {
                if (lower == names[i])
                {
                    out_val = static_cast<uint32_t>(i);
                    return true;
                }
            }
            out_error = "line " + std::to_string(start_line) + ": invalid enum string '" + raw + "'";
            return false;
        }
        uint32_t num = 0;
        if (!ParseTomlUint32(cur, num, out_error))
        {
            return false;
        }
        if (num > max_val)
        {
            out_error = "line " + std::to_string(start_line) + ": enum value out of range (max " + std::to_string(max_val) + ")";
            return false;
        }
        out_val = num;
        return true;
    }

    std::string CanonicalKey(const std::string& raw)
    {
        // Map both canonical snake_case and Windows ADMX PascalCase keys to canonical snake_case
        const std::string lower = ziptide::posix_policy::ToAsciiLower(raw);
        if (lower == "allow_dynamic_code_generation" || lower == "allowdynamiccodegeneration")
            return "allow_dynamic_code_generation";
        if (lower == "allow_child_process_creation" || lower == "allowchildprocesscreation")
            return "allow_child_process_creation";
        if (lower == "allowed_handlers" || lower == "allowedhandlers")
            return "allowed_handlers";
        if (lower == "blocked_handlers" || lower == "blockedhandlers")
            return "blocked_handlers";
        if (lower == "allowed_codecs" || lower == "allowedcodecs")
            return "allowed_codecs";
        if (lower == "blocked_codecs" || lower == "blockedcodecs")
            return "blocked_codecs";
        if (lower == "write_zone_id_extract" || lower == "writezoneidextract")
            return "write_zone_id_extract";
        if (lower == "sandbox_mode" || lower == "sandboxmode")
            return "sandbox_mode";
        if (lower == "max_worker_memory_mb" || lower == "maxworkermemorymb")
            return "max_worker_memory_mb";
        if (lower == "max_extraction_size_mb" || lower == "maxextractionsizemb")
            return "max_extraction_size_mb";
        if (lower == "max_expansion_ratio" || lower == "maxexpansionratio")
            return "max_expansion_ratio";
        if (lower == "block_symlinks_on_extract" || lower == "blocksymlinksonextract")
            return "block_symlinks_on_extract";
        if (lower == "block_alternate_data_streams_on_extract" || lower == "blockalternatedatastreamsonextract")
            return "block_alternate_data_streams_on_extract";
        if (lower == "risk_policy_mode" || lower == "riskpolicymode")
            return "risk_policy_mode";
        if (lower == "rust_parsers_mode" || lower == "rustparsersmode")
            return "rust_parsers_mode";
        return "";
    }

    void ParseNewlineList(
        const char* lines,
        std::set<std::string>& target)
    {
        target.clear();
        if (!lines || !*lines)
        {
            return;
        }
        std::string source(lines);
        size_t start = 0;
        while (start < source.size())
        {
            size_t end = source.find('\n', start);
            if (end == std::string::npos)
            {
                end = source.size();
            }
            std::string item = source.substr(start, end - start);
            if (!item.empty() && item.back() == '\r')
            {
                item.pop_back();
            }
            if (!item.empty())
            {
                target.insert(ziptide::posix_policy::ToAsciiLower(item));
            }
            start = end + 1;
        }
    }

#ifdef __APPLE__
    CFStringRef MacOsAppId()
    {
        return CFSTR("io.github.blueblock.ziptide");
    }

    bool ReadCfString(CFStringRef str, std::string& out)
    {
        if (!str || CFGetTypeID(str) != CFStringGetTypeID())
        {
            return false;
        }
        const CFIndex len = CFStringGetLength(str);
        const CFIndex maxSize = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
        std::vector<char> buf(static_cast<size_t>(maxSize), 0);
        if (!CFStringGetCString(str, buf.data(), maxSize, kCFStringEncodingUTF8))
        {
            return false;
        }
        out.assign(buf.data());
        return true;
    }

    CFPropertyListRef CopyPrefEitherKey(const char* pascal_key, const char* snake_key)
    {
        CFStringRef app_id = MacOsAppId();
        CFStringRef k1 = CFStringCreateWithCString(kCFAllocatorDefault, pascal_key, kCFStringEncodingUTF8);
        CFPropertyListRef val = k1 ? CFPreferencesCopyAppValue(k1, app_id) : nullptr;
        if (k1) CFRelease(k1);
        if (val) return val;

        CFStringRef k2 = CFStringCreateWithCString(kCFAllocatorDefault, snake_key, kCFStringEncodingUTF8);
        val = k2 ? CFPreferencesCopyAppValue(k2, app_id) : nullptr;
        if (k2) CFRelease(k2);
        return val;
    }

    bool LoadMacOsManagedPreferences(
        ziptide::posix_policy::PolicyConfig& out_config,
        bool& out_found_any,
        std::string& out_error)
    {
        out_found_any = false;

        auto readBoolPref = [&](const char* pascal_k, const char* snake_k, bool& target) -> bool {
            CFPropertyListRef val = CopyPrefEitherKey(pascal_k, snake_k);
            if (!val) return true;
            out_found_any = true;
            bool ok = false;
            if (CFGetTypeID(val) == CFBooleanGetTypeID())
            {
                target = CFBooleanGetValue(static_cast<CFBooleanRef>(val));
                ok = true;
            }
            else if (CFGetTypeID(val) == CFNumberGetTypeID())
            {
                int64_t n = 0;
                if (CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt64Type, &n) && (n == 0 || n == 1))
                {
                    target = (n != 0);
                    ok = true;
                }
            }
            CFRelease(val);
            if (!ok)
            {
                out_error = std::string("macOS MDM preference '") + pascal_k + "' has invalid boolean type";
            }
            return ok;
        };

        auto readUintPref = [&](const char* pascal_k, const char* snake_k, uint32_t max_val, uint32_t& target) -> bool {
            CFPropertyListRef val = CopyPrefEitherKey(pascal_k, snake_k);
            if (!val) return true;
            out_found_any = true;
            bool ok = false;
            if (CFGetTypeID(val) == CFNumberGetTypeID())
            {
                int64_t n = 0;
                if (CFNumberGetValue(static_cast<CFNumberRef>(val), kCFNumberSInt64Type, &n) &&
                    n >= 0 && static_cast<uint64_t>(n) <= max_val)
                {
                    target = static_cast<uint32_t>(n);
                    ok = true;
                }
            }
            CFRelease(val);
            if (!ok)
            {
                out_error = std::string("macOS MDM preference '") + pascal_k + "' has invalid integer value";
            }
            return ok;
        };

        auto readStringListPref = [&](const char* pascal_k, const char* snake_k, std::set<std::string>& target) -> bool {
            CFPropertyListRef val = CopyPrefEitherKey(pascal_k, snake_k);
            if (!val) return true;
            out_found_any = true;
            if (CFGetTypeID(val) != CFArrayGetTypeID())
            {
                CFRelease(val);
                out_error = std::string("macOS MDM preference '") + pascal_k + "' must be an array of strings";
                return false;
            }
            CFArrayRef arr = static_cast<CFArrayRef>(val);
            const CFIndex count = CFArrayGetCount(arr);
            target.clear();
            for (CFIndex i = 0; i < count; ++i)
            {
                CFTypeRef elem = CFArrayGetValueAtIndex(arr, i);
                std::string s;
                if (!elem || CFGetTypeID(elem) != CFStringGetTypeID() ||
                    !ReadCfString(static_cast<CFStringRef>(elem), s))
                {
                    CFRelease(val);
                    out_error = std::string("macOS MDM preference '") + pascal_k + "' contains non-string element";
                    return false;
                }
                if (!s.empty())
                {
                    target.insert(ziptide::posix_policy::ToAsciiLower(s));
                }
            }
            CFRelease(val);
            return true;
        };

        if (!readBoolPref("AllowDynamicCodeGeneration", "allow_dynamic_code_generation", out_config.allow_dynamic_code_generation)) return false;
        if (!readBoolPref("AllowChildProcessCreation", "allow_child_process_creation", out_config.allow_child_process_creation)) return false;
        if (!readStringListPref("AllowedHandlers", "allowed_handlers", out_config.allowed_handlers_lower)) return false;
        if (!readStringListPref("BlockedHandlers", "blocked_handlers", out_config.blocked_handlers_lower)) return false;
        if (!readStringListPref("AllowedCodecs", "allowed_codecs", out_config.allowed_codecs_lower)) return false;
        if (!readStringListPref("BlockedCodecs", "blocked_codecs", out_config.blocked_codecs_lower)) return false;
        if (!readUintPref("WriteZoneIdExtract", "write_zone_id_extract", 2u, out_config.write_zone_id_extract)) return false;
        if (!readUintPref("SandboxMode", "sandbox_mode", K7_BASE_SANDBOX_MODE_ENFORCE, out_config.sandbox_mode)) return false;
        if (!readUintPref("MaxWorkerMemoryMB", "max_worker_memory_mb", std::numeric_limits<uint32_t>::max(), out_config.max_worker_memory_mb)) return false;
        if (!readUintPref("MaxExtractionSizeMB", "max_extraction_size_mb", std::numeric_limits<uint32_t>::max(), out_config.max_extraction_size_mb)) return false;
        if (!readUintPref("MaxExpansionRatio", "max_expansion_ratio", std::numeric_limits<uint32_t>::max(), out_config.max_expansion_ratio)) return false;
        if (!readBoolPref("BlockSymlinksOnExtract", "block_symlinks_on_extract", out_config.block_symlinks_on_extract)) return false;
        if (!readBoolPref("BlockAlternateDataStreamsOnExtract", "block_alternate_data_streams_on_extract", out_config.block_alternate_data_streams_on_extract)) return false;
        if (!readUintPref("RiskPolicyMode", "risk_policy_mode", K7_BASE_RISK_POLICY_BLOCK_SUSPICIOUS, out_config.risk_policy_mode)) return false;
        if (!readUintPref("RustParsersMode", "rust_parsers_mode", K7_BASE_RUST_PARSERS_STRICT_ONLY, out_config.rust_parsers_mode)) return false;

        if (out_found_any)
        {
            out_config.source = "macOS Managed Preferences (io.github.blueblock.ziptide)";
        }
        return true;
    }
#endif

    void EnsureInitialized()
    {
        auto& st = State();
        std::call_once(st.init_once, [&st]() {
            ziptide::posix_policy::PolicyConfig loaded;
            std::string error;
            bool ok = true;

#ifdef __APPLE__
            bool found_mdm = false;
            ok = LoadMacOsManagedPreferences(loaded, found_mdm, error);
            if (ok && !found_mdm)
            {
                ok = ziptide::posix_policy::LoadPolicyFromFile(
                    kDefaultLinuxPolicyPath,
                    /*require_root_ownership=*/true,
                    loaded,
                    error);
            }
#else
            ok = ziptide::posix_policy::LoadPolicyFromFile(
                kDefaultLinuxPolicyPath,
                /*require_root_ownership=*/true,
                loaded,
                error);
#endif
            std::lock_guard<std::mutex> lock(st.mutex);
            st.init_succeeded = ok;
            st.init_error = error;
            if (ok)
            {
                st.policy = std::move(loaded);
            }
            else
            {
                // Fail-closed: deny everything until process exits
                st.policy = ziptide::posix_policy::PolicyConfig{};
                st.policy.source = "FAILED-CLOSED (" + error + ")";
            }
        });
    }
}

namespace ziptide::posix_policy
{
    std::string ToAsciiLower(const std::string& input)
    {
        std::string out = input;
        for (char& c : out)
        {
            if (c >= 'A' && c <= 'Z')
            {
                c = static_cast<char>(c - 'A' + 'a');
            }
        }
        return out;
    }

    bool ParsePolicyToml(
        const std::string& content,
        PolicyConfig& out_config,
        std::string& out_error)
    {
        PolicyConfig parsed;
        std::set<std::string> seen_keys;
        TomlCursor cur{ content, 0, 1 };

        // Optional UTF-8 BOM
        if (content.size() >= 3 &&
            static_cast<unsigned char>(content[0]) == 0xEF &&
            static_cast<unsigned char>(content[1]) == 0xBB &&
            static_cast<unsigned char>(content[2]) == 0xBF)
        {
            cur.pos = 3;
        }

        while (true)
        {
            cur.SkipWhitespaceAndComments();
            if (cur.Eof())
            {
                break;
            }

            // Optional [policy] or [ziptide] table header
            if (cur.Peek() == '[')
            {
                const size_t sec_line = cur.line;
                cur.Get();
                std::string sec;
                while (!cur.Eof() && cur.Peek() != ']' && cur.Peek() != '\n')
                {
                    sec.push_back(cur.Get());
                }
                if (cur.Eof() || cur.Peek() != ']')
                {
                    out_error = "line " + std::to_string(sec_line) + ": unterminated section header";
                    return false;
                }
                cur.Get();
                const std::string sec_lower = ToAsciiLower(Trim(sec));
                if (sec_lower != "policy" && sec_lower != "ziptide")
                {
                    out_error = "line " + std::to_string(sec_line) + ": unknown section [" + sec + "]";
                    return false;
                }
                if (!cur.SkipToEndOfLine(out_error))
                {
                    return false;
                }
                continue;
            }

            const size_t key_line = cur.line;
            std::string raw_key;
            while (!cur.Eof())
            {
                char c = cur.Peek();
                if (std::isalnum(static_cast<unsigned char>(c)) || c == '_' || c == '-')
                {
                    raw_key.push_back(cur.Get());
                }
                else
                {
                    break;
                }
            }
            if (raw_key.empty())
            {
                out_error = "line " + std::to_string(key_line) + ": expected policy key";
                return false;
            }

            cur.SkipSpaces();
            if (cur.Eof() || cur.Peek() != '=')
            {
                out_error = "line " + std::to_string(key_line) + ": expected '=' after key '" + raw_key + "'";
                return false;
            }
            cur.Get();
            cur.SkipSpaces();

            const std::string key = CanonicalKey(raw_key);
            if (key.empty())
            {
                out_error = "line " + std::to_string(key_line) + ": unknown policy key '" + raw_key + "'";
                return false;
            }
            if (!seen_keys.insert(key).second)
            {
                out_error = "line " + std::to_string(key_line) + ": duplicate policy key '" + raw_key + "'";
                return false;
            }

            if (key == "allow_dynamic_code_generation")
            {
                if (!ParseTomlBool(cur, parsed.allow_dynamic_code_generation, out_error)) return false;
            }
            else if (key == "allow_child_process_creation")
            {
                if (!ParseTomlBool(cur, parsed.allow_child_process_creation, out_error)) return false;
            }
            else if (key == "block_symlinks_on_extract")
            {
                if (!ParseTomlBool(cur, parsed.block_symlinks_on_extract, out_error)) return false;
            }
            else if (key == "block_alternate_data_streams_on_extract")
            {
                if (!ParseTomlBool(cur, parsed.block_alternate_data_streams_on_extract, out_error)) return false;
            }
            else if (key == "allowed_handlers" || key == "blocked_handlers" ||
                     key == "allowed_codecs" || key == "blocked_codecs")
            {
                std::vector<std::string> items;
                if (!ParseTomlStringArray(cur, items, out_error)) return false;
                std::set<std::string>* target =
                    (key == "allowed_handlers") ? &parsed.allowed_handlers_lower :
                    (key == "blocked_handlers") ? &parsed.blocked_handlers_lower :
                    (key == "allowed_codecs") ? &parsed.allowed_codecs_lower :
                    &parsed.blocked_codecs_lower;
                for (const auto& item : items)
                {
                    if (!item.empty())
                    {
                        target->insert(ToAsciiLower(item));
                    }
                }
            }
            else if (key == "write_zone_id_extract")
            {
                if (cur.Peek() == '"' || cur.Peek() == '\'')
                {
                    std::string raw;
                    if (!ParseTomlString(cur, raw, out_error)) return false;
                    const std::string lower = ToAsciiLower(raw);
                    if (lower == "none" || lower == "off") parsed.write_zone_id_extract = 0;
                    else if (lower == "all") parsed.write_zone_id_extract = 1;
                    else if (lower == "unsafe" || lower == "office") parsed.write_zone_id_extract = 2;
                    else
                    {
                        out_error = "line " + std::to_string(key_line) + ": invalid write_zone_id_extract '" + raw + "'";
                        return false;
                    }
                }
                else
                {
                    uint32_t v = 0;
                    if (!ParseTomlUint32(cur, v, out_error)) return false;
                    if (v > 2)
                    {
                        out_error = "line " + std::to_string(key_line) + ": write_zone_id_extract must be 0, 1, or 2";
                        return false;
                    }
                    parsed.write_zone_id_extract = v;
                }
            }
            else if (key == "sandbox_mode")
            {
                static const char* const kNames[] = { "disabled", "auto", "enforce" };
                if (!ParseEnumUint32OrString(cur, 2, kNames, 3, parsed.sandbox_mode, out_error)) return false;
            }
            else if (key == "risk_policy_mode")
            {
                static const char* const kNames[] = { "off", "block_critical", "block_suspicious" };
                if (!ParseEnumUint32OrString(cur, 2, kNames, 3, parsed.risk_policy_mode, out_error)) return false;
            }
            else if (key == "rust_parsers_mode")
            {
                static const char* const kNames[] = { "disabled", "prefer", "strict_only" };
                if (!ParseEnumUint32OrString(cur, 2, kNames, 3, parsed.rust_parsers_mode, out_error)) return false;
            }
            else if (key == "max_worker_memory_mb")
            {
                if (!ParseTomlUint32(cur, parsed.max_worker_memory_mb, out_error)) return false;
            }
            else if (key == "max_extraction_size_mb")
            {
                if (!ParseTomlUint32(cur, parsed.max_extraction_size_mb, out_error)) return false;
            }
            else if (key == "max_expansion_ratio")
            {
                if (!ParseTomlUint32(cur, parsed.max_expansion_ratio, out_error)) return false;
            }

            if (!cur.SkipToEndOfLine(out_error))
            {
                return false;
            }
        }

        out_config = std::move(parsed);
        return true;
    }

    bool LoadPolicyFromFile(
        const std::string& path,
        bool require_root_ownership,
        PolicyConfig& out_config,
        std::string& out_error)
    {
        out_error.clear();
        const int fd = ::open(path.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0)
        {
            if (errno == ENOENT)
            {
                out_config = PolicyConfig{};
                out_config.source = "defaults (" + path + " not present)";
                return true;
            }
            if (errno == ELOOP)
            {
                out_error = "policy file '" + path + "' must not be a symbolic link";
                return false;
            }
            out_error = "cannot open policy file '" + path + "': " + std::strerror(errno);
            return false;
        }

        struct stat st {};
        if (::fstat(fd, &st) != 0)
        {
            const int err = errno;
            ::close(fd);
            out_error = "fstat failed on policy file '" + path + "': " + std::strerror(err);
            return false;
        }

        if (!S_ISREG(st.st_mode))
        {
            ::close(fd);
            out_error = "policy file '" + path + "' is not a regular file";
            return false;
        }

        if (require_root_ownership)
        {
            if (st.st_uid != 0)
            {
                ::close(fd);
                out_error = "policy file '" + path + "' is not owned by root (uid=" + std::to_string(st.st_uid) + ")";
                return false;
            }
            if ((st.st_mode & 0022) != 0)
            {
                ::close(fd);
                out_error = "policy file '" + path + "' is writable by group or others (unsafe permissions)";
                return false;
            }
        }

        if (st.st_size < 0 || static_cast<uint64_t>(st.st_size) > kMaxPolicyFileBytes)
        {
            ::close(fd);
            out_error = "policy file '" + path + "' exceeds 1 MiB size limit";
            return false;
        }

        std::string content;
        content.reserve(static_cast<size_t>(st.st_size));
        char buf[4096];
        for (;;)
        {
            const ssize_t n = ::read(fd, buf, sizeof(buf));
            if (n < 0)
            {
                if (errno == EINTR) continue;
                const int err = errno;
                ::close(fd);
                out_error = "read failed on policy file '" + path + "': " + std::strerror(err);
                return false;
            }
            if (n == 0)
            {
                break;
            }
            if (content.size() + static_cast<size_t>(n) > kMaxPolicyFileBytes)
            {
                ::close(fd);
                out_error = "policy file '" + path + "' exceeded 1 MiB while reading";
                return false;
            }
            content.append(buf, static_cast<size_t>(n));
        }
        ::close(fd);

        if (!ParsePolicyToml(content, out_config, out_error))
        {
            out_error = path + ": " + out_error;
            return false;
        }
        out_config.source = path;
        return true;
    }

    bool EvaluateHandlerPolicy(const PolicyConfig& config, const char* name)
    {
        if (!name || !*name)
        {
            return false;
        }
        const std::string lower = ToAsciiLower(name);
        if (!config.blocked_handlers_lower.empty() && config.blocked_handlers_lower.count(lower) > 0)
        {
            return false;
        }
        if (!config.allowed_handlers_lower.empty())
        {
            return config.allowed_handlers_lower.count(lower) > 0;
        }
        return true;
    }

    bool EvaluateCodecPolicy(const PolicyConfig& config, const char* name)
    {
        if (!name || !*name)
        {
            return false;
        }
        const std::string lower = ToAsciiLower(name);
        if (!config.blocked_codecs_lower.empty() && config.blocked_codecs_lower.count(lower) > 0)
        {
            return false;
        }
        if (!config.allowed_codecs_lower.empty())
        {
            return config.allowed_codecs_lower.count(lower) > 0;
        }
        return true;
    }

    void SetActivePolicyForTesting(const PolicyConfig& config, bool init_ok, const std::string& error)
    {
        EnsureInitialized();
        auto& st = State();
        std::lock_guard<std::mutex> lock(st.mutex);
        st.policy = config;
        st.init_succeeded = init_ok;
        st.init_error = error;
    }

    void SetDynamicCodeMitigationStatus(const std::string& status)
    {
        auto& st = State();
        std::lock_guard<std::mutex> lock(st.mutex);
        st.dynamic_code_status = status;
    }

    void SetChildProcessMitigationStatus(const std::string& status)
    {
        auto& st = State();
        std::lock_guard<std::mutex> lock(st.mutex);
        st.child_process_status = status;
    }
}

EXTERN_C MO_RESULT MOAPI K7BaseInitialize(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.init_succeeded ? MO_RESULT_SUCCESS_OK : MO_RESULT_ERROR_FAIL;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowDynamicCodeGenerationPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return (st.init_succeeded && st.policy.allow_dynamic_code_generation) ? MO_TRUE : MO_FALSE;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowChildProcessCreationPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return (st.init_succeeded && st.policy.allow_child_process_creation) ? MO_TRUE : MO_FALSE;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowedHandlerPolicy(_In_ MO_CONSTANT_STRING Name)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    if (!st.init_succeeded)
    {
        return MO_FALSE;
    }
    return ziptide::posix_policy::EvaluateHandlerPolicy(st.policy, Name) ? MO_TRUE : MO_FALSE;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowedCodecPolicy(_In_ MO_CONSTANT_STRING Name)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    if (!st.init_succeeded)
    {
        return MO_FALSE;
    }
    return ziptide::posix_policy::EvaluateCodecPolicy(st.policy, Name) ? MO_TRUE : MO_FALSE;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetWriteZoneIdExtractPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.write_zone_id_extract;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetSandboxModePolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.sandbox_mode;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxWorkerMemoryMBPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.max_worker_memory_mb;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxExtractionSizeMBPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.max_extraction_size_mb;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxExpansionRatioPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.max_expansion_ratio;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetBlockSymlinksOnExtractPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.block_symlinks_on_extract ? MO_TRUE : MO_FALSE;
}

EXTERN_C MO_BOOL MOAPI K7BaseGetBlockAlternateDataStreamsOnExtractPolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.block_alternate_data_streams_on_extract ? MO_TRUE : MO_FALSE;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetRiskPolicyModePolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.risk_policy_mode;
}

EXTERN_C MO_UINT32 MOAPI K7BaseGetRustParsersModePolicy(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.rust_parsers_mode;
}

EXTERN_C MO_UINT32 MOAPI K7BaseSerializePolicyListForWorker(
    _In_ MO_UINT32 ListKind,
    _Out_writes_opt_(BufferSize) MO_STRING Buffer,
    _In_ MO_UINT32 BufferSize)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    const std::set<std::string>* source = nullptr;
    switch (ListKind)
    {
    case K7_BASE_POLICY_LIST_ALLOWED_HANDLERS: source = &st.policy.allowed_handlers_lower; break;
    case K7_BASE_POLICY_LIST_BLOCKED_HANDLERS: source = &st.policy.blocked_handlers_lower; break;
    case K7_BASE_POLICY_LIST_ALLOWED_CODECS:   source = &st.policy.allowed_codecs_lower; break;
    case K7_BASE_POLICY_LIST_BLOCKED_CODECS:   source = &st.policy.blocked_codecs_lower; break;
    default: return 0;
    }

    std::string serialized;
    for (const auto& entry : *source)
    {
        if (!serialized.empty()) serialized.push_back('\n');
        serialized.append(entry);
    }

    const MO_UINT32 required = static_cast<MO_UINT32>(serialized.size() + 1);
    if (Buffer && BufferSize >= required)
    {
        std::memcpy(Buffer, serialized.c_str(), required);
    }
    return required;
}

EXTERN_C MO_RESULT MOAPI K7BaseSetPolicyOverridesForWorker(
    _In_opt_ MO_CONSTANT_STRING AllowedHandlersLines,
    _In_opt_ MO_CONSTANT_STRING BlockedHandlersLines,
    _In_opt_ MO_CONSTANT_STRING AllowedCodecsLines,
    _In_opt_ MO_CONSTANT_STRING BlockedCodecsLines)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    ParseNewlineList(AllowedHandlersLines, st.policy.allowed_handlers_lower);
    ParseNewlineList(BlockedHandlersLines, st.policy.blocked_handlers_lower);
    ParseNewlineList(AllowedCodecsLines, st.policy.allowed_codecs_lower);
    ParseNewlineList(BlockedCodecsLines, st.policy.blocked_codecs_lower);
    return MO_RESULT_SUCCESS_OK;
}

EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetInitError(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.init_error.c_str();
}

EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetPolicySource(void)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.policy.source.c_str();
}

EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetDynamicCodeMitigationStatus(void)
{
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.dynamic_code_status.c_str();
}

EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetChildProcessMitigationStatus(void)
{
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);
    return st.child_process_status.c_str();
}

EXTERN_C void MOAPI K7BasePosixPrintPolicyStatus(_In_ MO_BOOL JsonFormat)
{
    EnsureInitialized();
    auto& st = State();
    std::lock_guard<std::mutex> lock(st.mutex);

    auto zoneLabel = [](uint32_t v) -> const char* {
        if (v == 0) return "0 (off)";
        if (v == 1) return "1 (all)";
        if (v == 2) return "2 (unsafe)";
        return "default (1 / all)";
    };

    if (JsonFormat)
    {
        auto printJsonArray = [](const std::set<std::string>& items) {
            std::printf("[");
            bool first = true;
            for (const auto& s : items)
            {
                if (!first) std::printf(", ");
                std::printf("\"%s\"", EscapeJson(s).c_str());
                first = false;
            }
            std::printf("]");
        };

        std::printf("{\n");
        std::printf("  \"policy_source\": \"%s\",\n", EscapeJson(st.policy.source).c_str());
        std::printf("  \"allow_dynamic_code_generation\": %s,\n", st.policy.allow_dynamic_code_generation ? "true" : "false");
        std::printf("  \"allow_child_process_creation\": %s,\n", st.policy.allow_child_process_creation ? "true" : "false");
        std::printf("  \"dynamic_code_mitigation\": \"%s\",\n", EscapeJson(st.dynamic_code_status).c_str());
        std::printf("  \"child_process_mitigation\": \"%s\",\n", EscapeJson(st.child_process_status).c_str());
        std::printf("  \"write_zone_id_extract\": %u,\n",
            st.policy.write_zone_id_extract == MO_UINT32_MAX ? 1u : st.policy.write_zone_id_extract);
        std::printf("  \"write_zone_id_extract_configured\": %s,\n",
            st.policy.write_zone_id_extract == MO_UINT32_MAX ? "false" : "true");
        std::printf("  \"block_symlinks_on_extract\": %s,\n", st.policy.block_symlinks_on_extract ? "true" : "false");
        std::printf("  \"max_extraction_size_mb\": %u,\n", st.policy.max_extraction_size_mb);
        std::printf("  \"max_expansion_ratio\": %u,\n", st.policy.max_expansion_ratio);
        std::printf("  \"allowed_handlers\": "); printJsonArray(st.policy.allowed_handlers_lower); std::printf(",\n");
        std::printf("  \"blocked_handlers\": "); printJsonArray(st.policy.blocked_handlers_lower); std::printf(",\n");
        std::printf("  \"allowed_codecs\": "); printJsonArray(st.policy.allowed_codecs_lower); std::printf(",\n");
        std::printf("  \"blocked_codecs\": "); printJsonArray(st.policy.blocked_codecs_lower); std::printf("\n");
        std::printf("}\n");
        return;
    }

    auto printTextList = [](const std::set<std::string>& items, const char* empty_label) {
        if (items.empty())
        {
            std::printf("%s\n", empty_label);
            return;
        }
        bool first = true;
        for (const auto& s : items)
        {
            if (!first) std::printf(", ");
            std::printf("%s", s.c_str());
            first = false;
        }
        std::printf("\n");
    };

    std::printf("Ziptide Enterprise Policy & Runtime Mitigations\n");
    std::printf("  Policy Source:               %s\n", st.policy.source.c_str());
    std::printf("  Dynamic Code Mitigation:     %s\n", st.dynamic_code_status.c_str());
    std::printf("  Child Process Mitigation:    %s\n", st.child_process_status.c_str());
    std::printf("  Origin/MOTW xattr Mode:      %s\n", zoneLabel(st.policy.write_zone_id_extract));
    std::printf("  Block Symlinks On Extract:   %s\n", st.policy.block_symlinks_on_extract ? "true" : "false");
    std::printf("  Max Extraction Size (MB):    %u%s\n",
        st.policy.max_extraction_size_mb,
        st.policy.max_extraction_size_mb == 0 ? " (unlimited)" : "");
    std::printf("  Max Expansion Ratio:         %u%s\n",
        st.policy.max_expansion_ratio,
        st.policy.max_expansion_ratio == 0 ? " (unlimited)" : "");
    std::printf("  Allowed Handlers:            "); printTextList(st.policy.allowed_handlers_lower, "(all)");
    std::printf("  Blocked Handlers:            "); printTextList(st.policy.blocked_handlers_lower, "(none)");
    std::printf("  Allowed Codecs:              "); printTextList(st.policy.allowed_codecs_lower, "(all)");
    std::printf("  Blocked Codecs:              "); printTextList(st.policy.blocked_codecs_lower, "(none)");
}
