/*
 * PROJECT:    Ziptide (POSIX Unit Test Suite)
 * FILE:       posix/tests/k7base_unit_tests.cpp
 * PURPOSE:    Unit tests for strict TOML parser, fstat ownership/permission checks,
 *             handler/codec precedence, K7BaseHash NIST vectors, and origin xattrs.
 *
 * LICENSE:    The MIT License
 */

#include "k7base_posix_internal.hpp"

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <sstream>
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

namespace
{
    int g_Failures = 0;

    void Check(bool cond, const char* expr, int line)
    {
        if (!cond)
        {
            std::cerr << "FAIL [line " << line << "]: " << expr << "\n";
            ++g_Failures;
        }
    }

#define CHECK(expr) Check((expr), #expr, __LINE__)

    std::string HexEncode(const unsigned char* data, size_t len)
    {
        static const char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(len * 2);
        for (size_t i = 0; i < len; ++i)
        {
            out.push_back(kHex[(data[i] >> 4) & 0xF]);
            out.push_back(kHex[data[i] & 0xF]);
        }
        return out;
    }

    std::string ComputeHashHex(
        K7_BASE_HASH_ALGORITHM_TYPE alg,
        const std::string& data,
        const std::string& hmac_key = "")
    {
        K7_BASE_HASH_HANDLE handle = nullptr;
        MO_RESULT hr = K7BaseHashCreate(
            &handle,
            alg,
            hmac_key.empty() ? nullptr : const_cast<char*>(hmac_key.data()),
            static_cast<MO_UINT32>(hmac_key.size()));
        CHECK(hr == MO_RESULT_SUCCESS_OK);
        CHECK(handle != nullptr);

        MO_UINT32 size = 0;
        CHECK(K7BaseHashGetSize(handle, &size) == MO_RESULT_SUCCESS_OK);
        CHECK(size > 0);

        // Split update into chunks to test incremental streaming
        const size_t split = data.size() / 2;
        if (split > 0)
        {
            CHECK(K7BaseHashUpdate(handle, const_cast<char*>(data.data()), static_cast<MO_UINT32>(split)) == MO_RESULT_SUCCESS_OK);
        }
        if (data.size() > split)
        {
            CHECK(K7BaseHashUpdate(handle, const_cast<char*>(data.data() + split), static_cast<MO_UINT32>(data.size() - split)) == MO_RESULT_SUCCESS_OK);
        }

        // Test duplicate mid-stream
        K7_BASE_HASH_HANDLE dup = nullptr;
        CHECK(K7BaseHashDuplicate(handle, &dup) == MO_RESULT_SUCCESS_OK);
        CHECK(dup != nullptr);

        std::vector<unsigned char> out1(size, 0);
        std::vector<unsigned char> out2(size, 0);
        CHECK(K7BaseHashFinal(handle, out1.data(), size) == MO_RESULT_SUCCESS_OK);
        CHECK(K7BaseHashFinal(dup, out2.data(), size) == MO_RESULT_SUCCESS_OK);
        CHECK(out1 == out2);

        CHECK(K7BaseHashDestroy(handle) == MO_RESULT_SUCCESS_OK);
        CHECK(K7BaseHashDestroy(dup) == MO_RESULT_SUCCESS_OK);

        return HexEncode(out1.data(), out1.size());
    }

    void TestValidPolicyToml()
    {
        using namespace ziptide::posix_policy;
        const std::string toml =
            "\xEF\xBB\xBF# Enterprise policy example\n"
            "[policy]\n"
            "allow_dynamic_code_generation = false\n"
            "allow_child_process_creation = true # comment\n"
            "write_zone_id_extract = \"unsafe\"\n"
            "block_symlinks_on_extract = true\n"
            "max_extraction_size_mb = 512\n"
            "max_expansion_ratio = 100\n"
            "allowed_handlers = [\n"
            "  \"7z\",\n"
            "  \"ZIP\",\n"
            "  'tar',\n"
            "]\n"
            "blocked_handlers = [\"Rar\", \"rar5\", \"CHM\"]\n"
            "allowed_codecs = [\"LZMA2\", \"zstd\"]\n"
            "blocked_codecs = [\"Deflate64\"]\n";

        PolicyConfig cfg;
        std::string err;
        CHECK(ParsePolicyToml(toml, cfg, err));
        CHECK(err.empty());
        CHECK(!cfg.allow_dynamic_code_generation);
        CHECK(cfg.allow_child_process_creation);
        CHECK(cfg.write_zone_id_extract == 2u);
        CHECK(cfg.block_symlinks_on_extract);
        CHECK(cfg.max_extraction_size_mb == 512u);
        CHECK(cfg.max_expansion_ratio == 100u);

        // Case-insensitive handler/codec evaluation & precedence
        CHECK(EvaluateHandlerPolicy(cfg, "7z"));
        CHECK(EvaluateHandlerPolicy(cfg, "7Z"));
        CHECK(EvaluateHandlerPolicy(cfg, "zip"));
        CHECK(EvaluateHandlerPolicy(cfg, "TAR"));
        CHECK(!EvaluateHandlerPolicy(cfg, "Rar"));
        CHECK(!EvaluateHandlerPolicy(cfg, "rar"));
        CHECK(!EvaluateHandlerPolicy(cfg, "xz")); // Not in allowlist

        // Blocked overrides Allowed even when both contain the same name
        cfg.allowed_handlers_lower.insert("rar");
        CHECK(!EvaluateHandlerPolicy(cfg, "Rar"));

        CHECK(EvaluateCodecPolicy(cfg, "lzma2"));
        CHECK(EvaluateCodecPolicy(cfg, "ZSTD"));
        CHECK(!EvaluateCodecPolicy(cfg, "Deflate64"));
        CHECK(!EvaluateCodecPolicy(cfg, "BZip2"));
    }

    void TestMalformedPolicyFailsClosed()
    {
        using namespace ziptide::posix_policy;
        const char* bad_inputs[] = {
            "bloked_handlers = [\"rar\"]\n",                  // unknown key typo
            "[unknown_section]\nblock_symlinks_on_extract = true\n", // unknown section
            "block_symlinks_on_extract = true\nblock_symlinks_on_extract = false\n", // duplicate key
            "blocked_handlers = [\"rar\"\n",                 // unclosed array
            "blocked_handlers = [123]\n",                     // non-string element
            "write_zone_id_extract = 3\n",                    // out of range
            "write_zone_id_extract = \"invalid\"\n",          // invalid enum string
            "max_extraction_size_mb = 99999999999999\n",      // overflow
            "allow_dynamic_code_generation = yes\n",          // invalid bool
            "blocked_handlers = [\"unterminated\n",           // unclosed string
            "block_symlinks_on_extract = true trailing\n",    // trailing junk
        };

        for (const char* bad : bad_inputs)
        {
            PolicyConfig cfg;
            std::string err;
            CHECK(!ParsePolicyToml(bad, cfg, err));
            CHECK(!err.empty());
        }
    }

    void TestFileSecurityChecks()
    {
        using namespace ziptide::posix_policy;
        char dir_tmpl[] = "/tmp/ziptide_test_XXXXXX";
        char* tmpdir = ::mkdtemp(dir_tmpl);
        CHECK(tmpdir != nullptr);
        if (!tmpdir) return;

        const std::string missing_path = std::string(tmpdir) + "/nonexistent.toml";
        PolicyConfig cfg;
        std::string err;
        // Missing policy file -> defaults apply (returns true)
        CHECK(LoadPolicyFromFile(missing_path, true, cfg, err));

        // Create a real policy file owned by current user
        const std::string good_path = std::string(tmpdir) + "/policy.toml";
        {
            int fd = ::open(good_path.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0644);
            CHECK(fd >= 0);
            const char* body = "blocked_handlers = [\"rar\"]\n";
            CHECK(::write(fd, body, std::strlen(body)) == static_cast<ssize_t>(std::strlen(body)));
            ::close(fd);
        }

        // Without root requirement, succeeds
        CHECK(LoadPolicyFromFile(good_path, false, cfg, err));
        CHECK(!EvaluateHandlerPolicy(cfg, "Rar"));
        CHECK(EvaluateHandlerPolicy(cfg, "zip"));

        // With root requirement: if not running as root, non-root file MUST fail closed!
        if (::geteuid() != 0)
        {
            CHECK(!LoadPolicyFromFile(good_path, true, cfg, err));
            CHECK(err.find("not owned by root") != std::string::npos);
        }

        // World-writable file MUST fail closed when require_root_ownership=true (even as root)
        CHECK(::chmod(good_path.c_str(), 0666) == 0);
        CHECK(!LoadPolicyFromFile(good_path, true, cfg, err));

        // Symlink MUST fail closed via O_NOFOLLOW
        const std::string link_path = std::string(tmpdir) + "/policy_link.toml";
        CHECK(::symlink(good_path.c_str(), link_path.c_str()) == 0);
        CHECK(!LoadPolicyFromFile(link_path, false, cfg, err));
        CHECK(err.find("symbolic link") != std::string::npos);

        // Directory MUST fail closed
        CHECK(!LoadPolicyFromFile(tmpdir, false, cfg, err));

        ::unlink(link_path.c_str());
        ::unlink(good_path.c_str());
        ::rmdir(tmpdir);
    }

    void TestHashNistVectors()
    {
        // NIST / RFC vectors for "abc"
        CHECK(ComputeHashHex(K7_BASE_HASH_ALGORITHM_MD5, "abc") ==
              "900150983cd24fb0d6963f7d28e17f72");
        CHECK(ComputeHashHex(K7_BASE_HASH_ALGORITHM_SHA1, "abc") ==
              "a9993e364706816aba3e25717850c26c9cd0d89d");
        CHECK(ComputeHashHex(K7_BASE_HASH_ALGORITHM_SHA256, "abc") ==
              "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        CHECK(ComputeHashHex(K7_BASE_HASH_ALGORITHM_SHA384, "abc") ==
              "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
        CHECK(ComputeHashHex(K7_BASE_HASH_ALGORITHM_SHA512, "abc") ==
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

        // RFC 4231 Test Case 2: HMAC-SHA256(key="Jefe", data="what do ya want for nothing?")
        CHECK(ComputeHashHex(K7_BASE_HASH_ALGORITHM_SHA256, "what do ya want for nothing?", "Jefe") ==
              "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    void TestOriginExtensionsAndXattrRoundTrip()
    {
        CHECK(K7BasePosixIsUnsafeOriginExtension("/tmp/foo/report.docx") == MO_TRUE);
        CHECK(K7BasePosixIsUnsafeOriginExtension("/tmp/foo/install.SH") == MO_TRUE);
        CHECK(K7BasePosixIsUnsafeOriginExtension("installer.AppImage") == MO_TRUE);
        CHECK(K7BasePosixIsUnsafeOriginExtension("nested.7z") == MO_TRUE);
        CHECK(K7BasePosixIsUnsafeOriginExtension("/tmp/foo/readme.txt") == MO_FALSE);
        CHECK(K7BasePosixIsUnsafeOriginExtension("/tmp/foo/photo.png") == MO_FALSE);
        CHECK(K7BasePosixIsUnsafeOriginExtension("/tmp/foo/Makefile") == MO_FALSE);

        char dir_tmpl[] = "/tmp/ziptide_xattr_XXXXXX";
        char* tmpdir = ::mkdtemp(dir_tmpl);
        CHECK(tmpdir != nullptr);
        if (!tmpdir) return;

        const std::string src = std::string(tmpdir) + "/archive.zip";
        const std::string dst = std::string(tmpdir) + "/extracted.sh";
        const std::string link = std::string(tmpdir) + "/symlink.sh";

        {
            int fd1 = ::open(src.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0644);
            int fd2 = ::open(dst.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0444); // test read-only file!
            CHECK(fd1 >= 0 && fd2 >= 0);
            ::close(fd1);
            ::close(fd2);
        }
        CHECK(::symlink(dst.c_str(), link.c_str()) == 0);

#if defined(__APPLE__)
        const char* attr_name = "com.apple.quarantine";
        const char* attr_val = "0081;65a00000;Safari;";
        const int set_rc = ::setxattr(src.c_str(), attr_name, attr_val, std::strlen(attr_val), 0, XATTR_NOFOLLOW);
#else
        const char* attr_name = "user.xdg.origin.url";
        const char* attr_val = "https://example.invalid/downloads/test.zip";
        const int set_rc = ::lsetxattr(src.c_str(), attr_name, attr_val, std::strlen(attr_val), 0);
#endif
        if (set_rc == 0)
        {
            K7_BASE_POSIX_ORIGIN_HANDLE handle = nullptr;
            CHECK(K7BasePosixReadOriginMetadata(src.c_str(), &handle) == MO_RESULT_SUCCESS_OK);
            CHECK(handle != nullptr);

            int unsupported = 0;
            CHECK(K7BasePosixWriteOriginMetadata(dst.c_str(), handle, &unsupported) == MO_RESULT_SUCCESS_OK);
            CHECK(unsupported == 0);

            // Verify xattr propagated onto read-only extracted file AND mode stayed 0444
            char readback[256] {};
#if defined(__APPLE__)
            const ssize_t got = ::getxattr(dst.c_str(), attr_name, readback, sizeof(readback) - 1, 0, XATTR_NOFOLLOW);
#else
            const ssize_t got = ::lgetxattr(dst.c_str(), attr_name, readback, sizeof(readback) - 1);
#endif
            CHECK(got == static_cast<ssize_t>(std::strlen(attr_val)));
            CHECK(std::strcmp(readback, attr_val) == 0);

            struct stat st {};
            CHECK(::lstat(dst.c_str(), &st) == 0);
            CHECK((st.st_mode & 0777) == 0444);

            // Verify symlink target is NOT touched / no crash
            CHECK(K7BasePosixWriteOriginMetadata(link.c_str(), handle, &unsupported) == MO_RESULT_SUCCESS_OK);

            K7BasePosixFreeOriginMetadata(handle);
        }
        else
        {
            std::cout << "INFO: skipping xattr round-trip (filesystem errno=" << errno << ")\n";
        }

        ::unlink(link.c_str());
        ::chmod(dst.c_str(), 0644);
        ::unlink(dst.c_str());
        ::unlink(src.c_str());
        ::rmdir(tmpdir);
    }
}

int main()
{
    TestValidPolicyToml();
    TestMalformedPolicyFailsClosed();
    TestFileSecurityChecks();
    TestHashNistVectors();
    TestOriginExtensionsAndXattrRoundTrip();

    if (g_Failures > 0)
    {
        std::cerr << "k7base_unit_tests FAILED with " << g_Failures << " error(s).\n";
        return 1;
    }
    std::cout << "k7base_unit_tests PASSED.\n";
    return 0;
}
