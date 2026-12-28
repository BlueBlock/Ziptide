/*
 * PROJECT:    Ziptide (POSIX Compatibility Layer)
 * FILE:       posix/compat/intrin.h
 * PURPOSE:    Minimal POSIX shim for MSVC <intrin.h> intrinsics used in ZstdEncoder.cpp
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_POSIX_COMPAT_INTRIN_H
#define ZIPTIDE_POSIX_COMPAT_INTRIN_H

#ifndef _MSC_VER

#include <stdint.h>

static inline unsigned char _BitScanReverse(unsigned long* Index, unsigned long Mask)
{
    if (Mask == 0)
    {
        return 0;
    }
    unsigned int val = (unsigned int)Mask;
    *Index = (unsigned long)(31u - (unsigned int)__builtin_clz(val));
    return 1;
}

#endif /* !_MSC_VER */

#endif /* ZIPTIDE_POSIX_COMPAT_INTRIN_H */
