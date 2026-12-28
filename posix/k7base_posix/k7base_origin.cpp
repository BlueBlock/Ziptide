/*
 * PROJECT:    Ziptide (POSIX Security & Enterprise Policy Library)
 * FILE:       posix/k7base_posix/k7base_origin.cpp
 * PURPOSE:    Linux XDG origin xattr & macOS com.apple.quarantine MOTW propagation
 *
 * LICENSE:    The MIT License
 */

#include "k7base_posix_internal.hpp"

#include <cerrno>
#include <cstring>
#include <new>
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

namespace
{
    constexpr size_t kMaxOriginXattrBytes = 16u * 1024u;

    struct OriginEntry
    {
        std::string name;
        std::vector<unsigned char> value;
    };

    struct OriginMetadata
    {
        std::vector<OriginEntry> entries;
    };

    bool IsFsUnsupportedError(int err)
    {
        return err == ENOTSUP
#ifdef EOPNOTSUPP
            || err == EOPNOTSUPP
#endif
            || err == ENOSYS
            || err == EROFS;
    }

    bool ReadSingleXattr(const char* path, const char* attr_name, OriginEntry& out_entry)
    {
#if defined(__APPLE__)
        const ssize_t sz = ::getxattr(path, attr_name, nullptr, 0, 0, XATTR_NOFOLLOW);
#else
        const ssize_t sz = ::lgetxattr(path, attr_name, nullptr, 0);
#endif
        if (sz <= 0 || static_cast<size_t>(sz) > kMaxOriginXattrBytes)
        {
            return false;
        }
        std::vector<unsigned char> buf(static_cast<size_t>(sz));
#if defined(__APPLE__)
        const ssize_t got = ::getxattr(path, attr_name, buf.data(), buf.size(), 0, XATTR_NOFOLLOW);
#else
        const ssize_t got = ::lgetxattr(path, attr_name, buf.data(), buf.size());
#endif
        if (got <= 0)
        {
            return false;
        }
        buf.resize(static_cast<size_t>(got));
        out_entry.name = attr_name;
        out_entry.value = std::move(buf);
        return true;
    }

    // Space-delimited lowercase extensions considered unsafe for write_zone_id_extract = 2
    constexpr const char* kUnsafeExtensions =
        " doc dot wbk docx docm dotx dotm docb wll wwl"
        " xls xlt xlm xlsx xlsm xltx xltm xlsb xla xlam"
        " ppt pot pps ppa ppam pptx pptm potx potm ppsx ppsm sldx sldm"
        " odt ods odp rtf pdf"
        " sh bash zsh fish csh ksh py pl rb lua awk command tool"
        " app dmg pkg mpkg workflow action desktop appimage run bin elf so dylib jar class"
        " bat cmd com exe dll hta js jse lnk msi pif ps1 scr vbe vbs wsf"
        " 7z zip tar gz tgz bz2 xz txz zst tzst rar iso wim br lz4 lz5 vhd vhdx"
        " ";
}

EXTERN_C MO_RESULT MOAPI K7BasePosixReadOriginMetadata(
    _In_ MO_CONSTANT_STRING ArchivePath,
    _Out_ PK7_BASE_POSIX_ORIGIN_HANDLE OutHandle)
{
    if (!OutHandle)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
    *OutHandle = nullptr;
    if (!ArchivePath || !*ArchivePath)
    {
        return MO_RESULT_SUCCESS_OK;
    }

    auto* meta = new (std::nothrow) OriginMetadata();
    if (!meta)
    {
        return MO_RESULT_ERROR_OUT_OF_MEMORY;
    }

#if defined(__APPLE__)
    static const char* const kAttrNames[] = {
        "com.apple.quarantine",
    };
#else
    static const char* const kAttrNames[] = {
        "user.xdg.origin.url",
        "user.xdg.referrer.url",
    };
#endif

    for (const char* attr_name : kAttrNames)
    {
        OriginEntry entry;
        if (ReadSingleXattr(ArchivePath, attr_name, entry))
        {
            meta->entries.push_back(std::move(entry));
        }
    }

    if (meta->entries.empty())
    {
        delete meta;
        return MO_RESULT_SUCCESS_OK;
    }

    *OutHandle = reinterpret_cast<K7_BASE_POSIX_ORIGIN_HANDLE>(meta);
    return MO_RESULT_SUCCESS_OK;
}

EXTERN_C MO_RESULT MOAPI K7BasePosixWriteOriginMetadata(
    _In_ MO_CONSTANT_STRING FilePath,
    _In_opt_ K7_BASE_POSIX_ORIGIN_HANDLE Handle,
    _Out_opt_ int* OutUnsupportedFs)
{
    if (OutUnsupportedFs)
    {
        *OutUnsupportedFs = 0;
    }
    if (!Handle || !FilePath || !*FilePath)
    {
        return MO_RESULT_SUCCESS_OK;
    }

    // Refuse to write origin xattrs onto symlinks or non-regular files.
    struct stat st {};
    if (::lstat(FilePath, &st) != 0 || !S_ISREG(st.st_mode))
    {
        return MO_RESULT_SUCCESS_OK;
    }

    const auto* meta = reinterpret_cast<const OriginMetadata*>(Handle);
    bool restored_mode = false;
    const mode_t orig_mode = st.st_mode & 07777;
    if ((orig_mode & S_IWUSR) == 0 && st.st_uid == ::geteuid())
    {
        if (::chmod(FilePath, orig_mode | S_IWUSR) == 0)
        {
            restored_mode = true;
        }
    }

    MO_RESULT result = MO_RESULT_SUCCESS_OK;
    for (const auto& entry : meta->entries)
    {
#if defined(__APPLE__)
        const int rc = ::setxattr(
            FilePath,
            entry.name.c_str(),
            entry.value.data(),
            entry.value.size(),
            0,
            XATTR_NOFOLLOW);
#else
        const int rc = ::lsetxattr(
            FilePath,
            entry.name.c_str(),
            entry.value.data(),
            entry.value.size(),
            0);
#endif
        if (rc != 0)
        {
            const int err = errno;
            if (IsFsUnsupportedError(err))
            {
                if (OutUnsupportedFs)
                {
                    *OutUnsupportedFs = 1;
                }
                result = MO_RESULT_SUCCESS_OK;
                break;
            }
            result = MO_RESULT_ERROR_FAIL;
            break;
        }
    }

    if (restored_mode)
    {
        (void)::chmod(FilePath, orig_mode);
    }

    return result;
}

EXTERN_C void MOAPI K7BasePosixFreeOriginMetadata(
    _Inout_opt_ K7_BASE_POSIX_ORIGIN_HANDLE Handle)
{
    if (!Handle)
    {
        return;
    }
    auto* meta = reinterpret_cast<OriginMetadata*>(Handle);
    delete meta;
}

EXTERN_C MO_BOOL MOAPI K7BasePosixIsUnsafeOriginExtension(
    _In_ MO_CONSTANT_STRING FilePath)
{
    if (!FilePath || !*FilePath)
    {
        return MO_FALSE;
    }

    const char* last_slash = std::strrchr(FilePath, '/');
    const char* base = last_slash ? (last_slash + 1) : FilePath;
    const char* last_dot = std::strrchr(base, '.');
    if (!last_dot || last_dot == base || last_dot[1] == '\0')
    {
        return MO_FALSE;
    }

    std::string ext = " " + ziptide::posix_policy::ToAsciiLower(last_dot + 1) + " ";
    return std::strstr(kUnsafeExtensions, ext.c_str()) != nullptr ? MO_TRUE : MO_FALSE;
}
