/*
 * PROJECT:    Ziptide (POSIX Security & Enterprise Policy Library)
 * FILE:       posix/k7base_posix/k7base_mitigations.cpp
 * PURPOSE:    Linux PR_SET_MDWE, PR_SET_NO_NEW_PRIVS + seccomp-bpf, and macOS Hardened Runtime
 *
 * LICENSE:    The MIT License
 */

#include "k7base_posix_internal.hpp"

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>

#if defined(__linux__)
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef PR_SET_MDWE
#define PR_SET_MDWE 65
#endif
#ifndef PR_MDWE_REFUSE_EXEC_GAIN
#define PR_MDWE_REFUSE_EXEC_GAIN (1UL << 0)
#endif
#elif defined(__APPLE__)
#include <sys/types.h>
#include <unistd.h>
extern "C" int csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);
#ifndef CS_OPS_STATUS
#define CS_OPS_STATUS 0
#endif
#ifndef CS_RUNTIME
#define CS_RUNTIME 0x00010000
#endif
#endif

EXTERN_C MO_RESULT MOAPI K7BaseDisableDynamicCodeGeneration(void)
{
    if (MO_TRUE == K7BaseGetAllowDynamicCodeGenerationPolicy())
    {
        ziptide::posix_policy::SetDynamicCodeMitigationStatus("disabled-by-policy");
        return MO_RESULT_SUCCESS_OK;
    }

#if defined(__linux__)
    if (::prctl(PR_SET_MDWE, PR_MDWE_REFUSE_EXEC_GAIN, 0, 0, 0) == 0)
    {
        ziptide::posix_policy::SetDynamicCodeMitigationStatus("enforced (PR_SET_MDWE)");
        return MO_RESULT_SUCCESS_OK;
    }

    const int err = errno;
    if (err == EINVAL || err == ENOSYS || err == EPERM)
    {
        // Graceful fallback on kernels < 6.3 or restricted container runtimes.
        ziptide::posix_policy::SetDynamicCodeMitigationStatus(
            "fallback (kernel unsupported: " + std::string(std::strerror(err)) + ")");
        return MO_RESULT_SUCCESS_OK;
    }
    ziptide::posix_policy::SetDynamicCodeMitigationStatus(
        "error (" + std::string(std::strerror(err)) + ")");
    return MO_RESULT_ERROR_FAIL;
#elif defined(__APPLE__)
    uint32_t flags = 0;
    if (::csops(::getpid(), CS_OPS_STATUS, &flags, sizeof(flags)) == 0 && (flags & CS_RUNTIME) != 0)
    {
        ziptide::posix_policy::SetDynamicCodeMitigationStatus("enforced (macOS Hardened Runtime)");
    }
    else
    {
        ziptide::posix_policy::SetDynamicCodeMitigationStatus("advisory (unsigned/dev build)");
    }
    return MO_RESULT_SUCCESS_OK;
#else
    ziptide::posix_policy::SetDynamicCodeMitigationStatus("unavailable");
    return MO_RESULT_SUCCESS_OK;
#endif
}

EXTERN_C MO_RESULT MOAPI K7BaseDisableChildProcessCreation(void)
{
    if (MO_TRUE == K7BaseGetAllowChildProcessCreationPolicy())
    {
        ziptide::posix_policy::SetChildProcessMitigationStatus("disabled-by-policy");
        return MO_RESULT_SUCCESS_OK;
    }

#if defined(__linux__)
    if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
    {
        const int err = errno;
        ziptide::posix_policy::SetChildProcessMitigationStatus(
            "fallback (PR_SET_NO_NEW_PRIVS failed: " + std::string(std::strerror(err)) + ")");
        return MO_RESULT_SUCCESS_OK;
    }

#if defined(__x86_64__)
    constexpr uint32_t kExpectedArch = AUDIT_ARCH_X86_64;
#elif defined(__aarch64__)
    constexpr uint32_t kExpectedArch = AUDIT_ARCH_AARCH64;
#else
    constexpr uint32_t kExpectedArch = 0;
#endif

    if (kExpectedArch == 0)
    {
        ziptide::posix_policy::SetChildProcessMitigationStatus("enforced (NO_NEW_PRIVS only)");
        return MO_RESULT_SUCCESS_OK;
    }

    // Minimal classic BPF filter:
    //  - Validates syscall architecture (kills cross-arch ABI bypass attempts)
    //  - Denies execve, execveat, and (where defined) fork/vfork with EPERM
    //  - Allows clone/clone3 so multithreaded codecs (pthread_create) continue working
    struct sock_filter filter[] = {
        // Load seccomp_data.arch
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, kExpectedArch, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Load seccomp_data.nr
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(offsetof(struct seccomp_data, nr))),

        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_execve), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),

#ifdef __NR_execveat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_execveat), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_fork
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_fork), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
#ifdef __NR_vfork
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, static_cast<uint32_t>(__NR_vfork), 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog {};
    prog.len = static_cast<unsigned short>(sizeof(filter) / sizeof(filter[0]));
    prog.filter = filter;

    if (::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) == 0)
    {
        ziptide::posix_policy::SetChildProcessMitigationStatus("enforced (NO_NEW_PRIVS + seccomp-bpf)");
        return MO_RESULT_SUCCESS_OK;
    }

    const int err = errno;
    if (err == EINVAL || err == ENOSYS || err == EPERM || err == EACCES)
    {
        ziptide::posix_policy::SetChildProcessMitigationStatus(
            "enforced (NO_NEW_PRIVS; seccomp unavailable: " + std::string(std::strerror(err)) + ")");
        return MO_RESULT_SUCCESS_OK;
    }

    ziptide::posix_policy::SetChildProcessMitigationStatus(
        "enforced (NO_NEW_PRIVS; seccomp error: " + std::string(std::strerror(err)) + ")");
    return MO_RESULT_SUCCESS_OK;
#elif defined(__APPLE__)
    ziptide::posix_policy::SetChildProcessMitigationStatus("advisory (macOS sandbox-exec / App Sandbox boundary)");
    return MO_RESULT_SUCCESS_OK;
#else
    ziptide::posix_policy::SetChildProcessMitigationStatus("unavailable");
    return MO_RESULT_SUCCESS_OK;
#endif
}
