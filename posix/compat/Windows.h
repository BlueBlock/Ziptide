/*
 * PROJECT:    Ziptide (POSIX Compatibility Layer)
 * FILE:       posix/compat/Windows.h
 * PURPOSE:    Minimal POSIX shim for headers that include <Windows.h> on Windows
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_POSIX_COMPAT_WINDOWS_H
#define ZIPTIDE_POSIX_COMPAT_WINDOWS_H

#ifndef _WIN32

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>

#include "Common/Common.h"
#include "K7Base.h"

#ifndef E_ACCESSDENIED
#define E_ACCESSDENIED ((HRESULT)0x80070005L)
#endif

inline void ExitProcess(unsigned int uExitCode)
{
    exit((int)uExitCode);
}

#endif /* !_WIN32 */

#endif /* ZIPTIDE_POSIX_COMPAT_WINDOWS_H */
