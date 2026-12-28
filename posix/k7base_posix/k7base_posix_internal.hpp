/*
 * PROJECT:    Ziptide (POSIX Security & Enterprise Policy Library)
 * FILE:       posix/k7base_posix/k7base_posix_internal.hpp
 * PURPOSE:    Internal C++ declarations and unit-testable policy helpers
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_K7BASE_POSIX_INTERNAL_HPP
#define ZIPTIDE_K7BASE_POSIX_INTERNAL_HPP

#include <K7Base.h>

#include <cstdint>
#include <set>
#include <string>

namespace ziptide::posix_policy
{
    struct PolicyConfig
    {
        bool allow_dynamic_code_generation = false;
        bool allow_child_process_creation = false;
        std::set<std::string> allowed_handlers_lower;
        std::set<std::string> blocked_handlers_lower;
        std::set<std::string> allowed_codecs_lower;
        std::set<std::string> blocked_codecs_lower;
        uint32_t write_zone_id_extract = MO_UINT32_MAX;
        uint32_t sandbox_mode = K7_BASE_SANDBOX_MODE_AUTO;
        uint32_t max_worker_memory_mb = 0;
        uint32_t max_extraction_size_mb = 0;
        uint32_t max_expansion_ratio = 0;
        bool block_symlinks_on_extract = false;
        bool block_alternate_data_streams_on_extract = false;
        uint32_t risk_policy_mode = K7_BASE_RISK_POLICY_BLOCK_CRITICAL;
        uint32_t rust_parsers_mode = K7_BASE_RUST_PARSERS_PREFER;
        std::string source = "defaults (no enterprise policy configured)";
    };

    /**
     * @brief Normalizes an ASCII identifier to lowercase for case-insensitive matching.
     */
    std::string ToAsciiLower(const std::string& input);

    /**
     * @brief Strictly parses a TOML policy document into `out_config`.
     *        Fails closed on syntax errors, unknown sections/keys, duplicate keys,
     *        or out-of-range values.
     */
    bool ParsePolicyToml(
        const std::string& content,
        PolicyConfig& out_config,
        std::string& out_error);

    /**
     * @brief Opens `path` with O_NOFOLLOW, verifies regular file, size cap, and
     *        (when `require_root_ownership` is true) root ownership + non-group/world-writable
     *        mode via fstat(fd), then parses TOML strictly.
     *        If the file does not exist (ENOENT), sets defaults and returns true.
     *        Returns false (fail-closed) on untrusted ownership/permissions, symlink,
     *        I/O failure, or malformed TOML.
     */
    bool LoadPolicyFromFile(
        const std::string& path,
        bool require_root_ownership,
        PolicyConfig& out_config,
        std::string& out_error);

    /**
     * @brief Evaluates handler allow/block rules (blocked always overrides allowed).
     */
    bool EvaluateHandlerPolicy(const PolicyConfig& config, const char* name);

    /**
     * @brief Evaluates codec allow/block rules (blocked always overrides allowed).
     */
    bool EvaluateCodecPolicy(const PolicyConfig& config, const char* name);

    /**
     * @brief Internal helper to replace active policy state (for unit tests only).
     */
    void SetActivePolicyForTesting(const PolicyConfig& config, bool init_ok, const std::string& error);

    /**
     * @brief Records mitigation state strings reported by --policy-status and `ziptide i`.
     */
    void SetDynamicCodeMitigationStatus(const std::string& status);
    void SetChildProcessMitigationStatus(const std::string& status);
}

#endif /* ZIPTIDE_K7BASE_POSIX_INTERNAL_HPP */
