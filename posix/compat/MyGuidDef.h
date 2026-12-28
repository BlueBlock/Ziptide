/*
 * PROJECT:    Ziptide (POSIX Compatibility Layer)
 * FILE:       posix/compat/MyGuidDef.h
 * PURPOSE:    POSIX GUID / DEFINE_GUID definitions compatible with 7-Zip COM interfaces
 *
 * LICENSE:    The MIT License
 */

#ifndef ERROR_INVALID_DATA
#define ERROR_INVALID_DATA 13L
#endif
#ifndef ERROR_HANDLE_EOF
#define ERROR_HANDLE_EOF 38L
#endif

#ifndef EXTERN_C
#ifdef __cplusplus
#define EXTERN_C extern "C"
#else
#define EXTERN_C extern
#endif
#endif

#ifndef GUID_DEFINED
#define GUID_DEFINED

#include <stdint.h>
#include <string.h>

typedef struct _GUID
{
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    unsigned char Data4[8];
} GUID;

#ifdef __cplusplus
#define REFGUID const GUID &
#else
#define REFGUID const GUID *
#endif

typedef GUID IID;
typedef GUID CLSID;

#define REFIID   REFGUID
#define REFCLSID REFGUID

#ifdef __cplusplus
inline bool operator==(REFGUID g1, REFGUID g2)
{
    return memcmp(&g1, &g2, sizeof(GUID)) == 0;
}

inline bool operator!=(REFGUID g1, REFGUID g2)
{
    return !(g1 == g2);
}
#endif

#endif /* GUID_DEFINED */

#ifdef DEFINE_GUID
#undef DEFINE_GUID
#endif

#ifdef __cplusplus
#define Z7_POSIX_EXTERN_C extern "C"
#else
#define Z7_POSIX_EXTERN_C extern
#endif

#ifdef INITGUID
#define DEFINE_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    Z7_POSIX_EXTERN_C const GUID name; \
    Z7_POSIX_EXTERN_C const GUID name = { (uint32_t)(l), (uint16_t)(w1), (uint16_t)(w2), { (b1), (b2), (b3), (b4), (b5), (b6), (b7), (b8) } }
#else
#define DEFINE_GUID(name, l, w1, w2, b1, b2, b3, b4, b5, b6, b7, b8) \
    Z7_POSIX_EXTERN_C const GUID name
#endif
