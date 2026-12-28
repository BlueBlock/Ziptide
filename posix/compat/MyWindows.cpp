/*
 * PROJECT:    Ziptide (POSIX Compatibility Layer)
 * FILE:       posix/compat/MyWindows.cpp
 * PURPOSE:    POSIX implementations of Win32/COM helper functions declared in MyWindows.h
 *
 * LICENSE:    The MIT License
 */

#include "Common/Common.h"

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <wchar.h>

namespace
{
    struct BstrAllocation
    {
        UINT ByteLen;
        OLECHAR Data[1];
    };

    static const size_t kBstrHeaderSize = offsetof(BstrAllocation, Data);
}

EXTERN_C BSTR SysAllocStringByteLen(LPCSTR psz, UINT len)
{
    if (len > (UINT_MAX - kBstrHeaderSize - sizeof(OLECHAR) * 2u))
    {
        return NULL;
    }
    const size_t totalSize = kBstrHeaderSize + (size_t)len + sizeof(OLECHAR) * 2u;
    unsigned char* raw = (unsigned char*)malloc(totalSize);
    if (!raw)
    {
        return NULL;
    }
    BstrAllocation* alloc = (BstrAllocation*)raw;
    alloc->ByteLen = len;
    unsigned char* payload = (unsigned char*)alloc->Data;
    if (psz && len > 0)
    {
        memcpy(payload, psz, len);
    }
    else if (len > 0)
    {
        memset(payload, 0, len);
    }
    memset(payload + len, 0, sizeof(OLECHAR) * 2u);
    return alloc->Data;
}

EXTERN_C BSTR SysAllocStringLen(const OLECHAR* sz, UINT len)
{
    if (len > (UINT_MAX - kBstrHeaderSize) / sizeof(OLECHAR) - 2u)
    {
        return NULL;
    }
    const UINT byteLen = (UINT)((size_t)len * sizeof(OLECHAR));
    BSTR bstr = SysAllocStringByteLen(NULL, byteLen);
    if (!bstr)
    {
        return NULL;
    }
    if (sz && len > 0)
    {
        memcpy(bstr, sz, byteLen);
    }
    bstr[len] = 0;
    return bstr;
}

EXTERN_C BSTR SysAllocString(const OLECHAR* sz)
{
    if (!sz)
    {
        return NULL;
    }
    const size_t len = wcslen(sz);
    if (len > (size_t)UINT_MAX / sizeof(OLECHAR))
    {
        return NULL;
    }
    return SysAllocStringLen(sz, (UINT)len);
}

EXTERN_C void SysFreeString(BSTR bstr)
{
    if (!bstr)
    {
        return;
    }
    unsigned char* raw = ((unsigned char*)bstr) - kBstrHeaderSize;
    free(raw);
}

EXTERN_C UINT SysStringByteLen(BSTR bstr)
{
    if (!bstr)
    {
        return 0;
    }
    const BstrAllocation* alloc = (const BstrAllocation*)(((const unsigned char*)bstr) - kBstrHeaderSize);
    return alloc->ByteLen;
}

EXTERN_C UINT SysStringLen(BSTR bstr)
{
    return SysStringByteLen(bstr) / (UINT)sizeof(OLECHAR);
}

EXTERN_C HRESULT VariantClear(VARIANTARG* prop)
{
    if (!prop)
    {
        return E_INVALIDARG;
    }
    if (prop->vt == VT_BSTR)
    {
        SysFreeString(prop->bstrVal);
        prop->bstrVal = NULL;
    }
    prop->vt = VT_EMPTY;
    return S_OK;
}

EXTERN_C HRESULT VariantCopy(VARIANTARG* dest, const VARIANTARG* src)
{
    if (!dest || !src)
    {
        return E_INVALIDARG;
    }
    if (dest == src)
    {
        return S_OK;
    }
    HRESULT hr = VariantClear(dest);
    if (FAILED(hr))
    {
        return hr;
    }
    if (src->vt == VT_BSTR)
    {
        if (src->bstrVal)
        {
            const UINT byteLen = SysStringByteLen(src->bstrVal);
            dest->bstrVal = SysAllocStringByteLen((LPCSTR)src->bstrVal, byteLen);
            if (!dest->bstrVal)
            {
                return E_OUTOFMEMORY;
            }
        }
        else
        {
            dest->bstrVal = NULL;
        }
        dest->vt = VT_BSTR;
    }
    else
    {
        *dest = *src;
    }
    return S_OK;
}

EXTERN_C DWORD GetLastError()
{
    return (DWORD)errno;
}

EXTERN_C void SetLastError(DWORD dwCode)
{
    errno = (int)dwCode;
}

EXTERN_C LONG CompareFileTime(const FILETIME* ft1, const FILETIME* ft2)
{
    if (ft1->dwHighDateTime < ft2->dwHighDateTime) return -1;
    if (ft1->dwHighDateTime > ft2->dwHighDateTime) return 1;
    if (ft1->dwLowDateTime < ft2->dwLowDateTime) return -1;
    if (ft1->dwLowDateTime > ft2->dwLowDateTime) return 1;
    return 0;
}

EXTERN_C DWORD GetCurrentThreadId()
{
    return (DWORD)(uintptr_t)pthread_self();
}

EXTERN_C DWORD GetCurrentProcessId()
{
    return (DWORD)getpid();
}

/* Defined in NanaZip.ZS.Codecs/SevenZip/CPP/7zip/IPassword.h (group 5, subId 0x12) */
EXTERN_C const GUID IID_ICryptoAuthVerify = {
    0x23170F69u, 0x40C1u, 0x278Au, { 0, 0, 0, 5, 0, 0x12, 0, 0 }
};

namespace
{
    constexpr uint64_t kTicksPerSecond = 10000000ULL;
    constexpr uint64_t kUnixEpochInTicks = 116444736000000000ULL;

    uint64_t FileTimeToTicks(const FILETIME* ft)
    {
        return (static_cast<uint64_t>(ft->dwHighDateTime) << 32) | static_cast<uint64_t>(ft->dwLowDateTime);
    }

    void TicksToFileTime(uint64_t ticks, FILETIME* ft)
    {
        ft->dwLowDateTime = static_cast<DWORD>(ticks & 0xFFFFFFFFULL);
        ft->dwHighDateTime = static_cast<DWORD>(ticks >> 32);
    }
}

BOOL WINAPI FileTimeToLocalFileTime(const FILETIME* fileTime, FILETIME* localFileTime)
{
    if (!fileTime || !localFileTime)
    {
        return FALSE;
    }
    const uint64_t utcTicks = FileTimeToTicks(fileTime);
    const int64_t unixSec = static_cast<int64_t>((utcTicks >= kUnixEpochInTicks)
        ? ((utcTicks - kUnixEpochInTicks) / kTicksPerSecond)
        : 0ULL);
    const time_t t = static_cast<time_t>(unixSec);
    struct tm localTm {};
    if (!localtime_r(&t, &localTm))
    {
        *localFileTime = *fileTime;
        return TRUE;
    }
    const time_t localAsUtc = timegm(&localTm);
    const int64_t offsetSec = static_cast<int64_t>(localAsUtc) - static_cast<int64_t>(t);
    const int64_t adjusted = static_cast<int64_t>(utcTicks) + offsetSec * static_cast<int64_t>(kTicksPerSecond);
    TicksToFileTime(adjusted > 0 ? static_cast<uint64_t>(adjusted) : 0ULL, localFileTime);
    return TRUE;
}

BOOL WINAPI LocalFileTimeToFileTime(const FILETIME* localFileTime, FILETIME* fileTime)
{
    if (!localFileTime || !fileTime)
    {
        return FALSE;
    }
    const uint64_t localTicks = FileTimeToTicks(localFileTime);
    if (localTicks < kUnixEpochInTicks)
    {
        *fileTime = *localFileTime;
        return TRUE;
    }
    const uint64_t remTicks = (localTicks - kUnixEpochInTicks) % kTicksPerSecond;
    const time_t localSec = static_cast<time_t>((localTicks - kUnixEpochInTicks) / kTicksPerSecond);
    struct tm localTm {};
    if (!gmtime_r(&localSec, &localTm))
    {
        *fileTime = *localFileTime;
        return TRUE;
    }
    localTm.tm_isdst = -1;
    const time_t utcSec = mktime(&localTm);
    if (utcSec == static_cast<time_t>(-1))
    {
        *fileTime = *localFileTime;
        return TRUE;
    }
    const uint64_t utcTicks = kUnixEpochInTicks + static_cast<uint64_t>(utcSec) * kTicksPerSecond + remTicks;
    TicksToFileTime(utcTicks, fileTime);
    return TRUE;
}

BOOL WINAPI FileTimeToSystemTime(const FILETIME* fileTime, SYSTEMTIME* systemTime)
{
    if (!fileTime || !systemTime)
    {
        return FALSE;
    }
    const uint64_t ticks = FileTimeToTicks(fileTime);
    const int64_t unixSec = (ticks >= kUnixEpochInTicks)
        ? static_cast<int64_t>((ticks - kUnixEpochInTicks) / kTicksPerSecond)
        : -static_cast<int64_t>((kUnixEpochInTicks - ticks + kTicksPerSecond - 1ULL) / kTicksPerSecond);
    const uint64_t subSecTicks = ticks % kTicksPerSecond;
    const time_t t = static_cast<time_t>(unixSec);
    struct tm utcTm {};
    if (!gmtime_r(&t, &utcTm))
    {
        return FALSE;
    }
    systemTime->wYear = static_cast<WORD>(utcTm.tm_year + 1900);
    systemTime->wMonth = static_cast<WORD>(utcTm.tm_mon + 1);
    systemTime->wDayOfWeek = static_cast<WORD>(utcTm.tm_wday);
    systemTime->wDay = static_cast<WORD>(utcTm.tm_mday);
    systemTime->wHour = static_cast<WORD>(utcTm.tm_hour);
    systemTime->wMinute = static_cast<WORD>(utcTm.tm_min);
    systemTime->wSecond = static_cast<WORD>(utcTm.tm_sec);
    systemTime->wMilliseconds = static_cast<WORD>(subSecTicks / 10000ULL);
    return TRUE;
}

DWORD GetTickCount()
{
    struct timespec ts {};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
    {
        return 0;
    }
    const uint64_t ms = static_cast<uint64_t>(ts.tv_sec) * 1000ULL + static_cast<uint64_t>(ts.tv_nsec) / 1000000ULL;
    return static_cast<DWORD>(ms & 0xFFFFFFFFULL);
}
