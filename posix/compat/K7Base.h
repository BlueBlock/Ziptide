/*
 * PROJECT:    Ziptide (POSIX Compatibility Layer)
 * FILE:       posix/compat/K7Base.h
 * PURPOSE:    POSIX C ABI header matching K7Base/K7Base.h without <Windows.h>
 *
 * LICENSE:    The MIT License
 */

#ifndef K7_BASE
#define K7_BASE

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
#ifndef EXTERN_C
#define EXTERN_C extern "C"
#endif
#else
#ifndef EXTERN_C
#define EXTERN_C extern
#endif
#endif

#ifndef MOAPI
#define MOAPI
#endif

#ifndef _In_
#define _In_
#endif
#ifndef _In_opt_
#define _In_opt_
#endif
#ifndef _Out_
#define _Out_
#endif
#ifndef _Out_opt_
#define _Out_opt_
#endif
#ifndef _Inout_
#define _Inout_
#endif
#ifndef _Inout_opt_
#define _Inout_opt_
#endif
#ifndef _Out_writes_opt_
#define _Out_writes_opt_(x)
#endif

typedef int MO_BOOL;
typedef MO_BOOL* PMO_BOOL;
#define MO_FALSE ((MO_BOOL)0)
#define MO_TRUE  ((MO_BOOL)1)

typedef int32_t MO_INT32;
typedef uint32_t MO_UINT32;
typedef MO_UINT32* PMO_UINT32;
#define MO_UINT32_MAX ((MO_UINT32)0xFFFFFFFFu)

typedef int32_t MO_RESULT;
#define MO_RESULT_SUCCESS_OK               ((MO_RESULT)0x00000000L)
#define MO_RESULT_ERROR_FAIL               ((MO_RESULT)0x80004005L)
#define MO_RESULT_ERROR_NOT_IMPLEMENTED    ((MO_RESULT)0x80004001L)
#define MO_RESULT_ERROR_INVALID_PARAMETER  ((MO_RESULT)0x80070057L)
#define MO_RESULT_ERROR_OUT_OF_MEMORY      ((MO_RESULT)0x8007000EL)

typedef void* MO_POINTER;
typedef MO_POINTER* PMO_POINTER;
typedef char* MO_STRING;
typedef const char* MO_CONSTANT_STRING;
typedef wchar_t MO_WIDE_CHAR;
typedef MO_WIDE_CHAR* PMO_WIDE_CHAR;

#define MO_DECLARE_HANDLE(name) \
    struct name##__ { int unused; }; \
    typedef struct name##__* name

#ifndef K7_BASE_HASH
#define K7_BASE_HASH

typedef enum _K7_BASE_HASH_ALGORITHM_TYPE
{
    K7_BASE_HASH_ALGORITHM_MD2 = 0,
    K7_BASE_HASH_ALGORITHM_MD4 = 1,
    K7_BASE_HASH_ALGORITHM_MD5 = 2,
    K7_BASE_HASH_ALGORITHM_SHA1 = 3,
    K7_BASE_HASH_ALGORITHM_SHA256 = 4,
    K7_BASE_HASH_ALGORITHM_SHA384 = 5,
    K7_BASE_HASH_ALGORITHM_SHA512 = 6,
    K7_BASE_HASH_ALGORITHM_MAXIMUM
} K7_BASE_HASH_ALGORITHM_TYPE, *PK7_BASE_HASH_ALGORITHM_TYPE;

MO_DECLARE_HANDLE(K7_BASE_HASH_HANDLE);
typedef K7_BASE_HASH_HANDLE* PK7_BASE_HASH_HANDLE;

EXTERN_C MO_RESULT MOAPI K7BaseHashCreate(
    _Inout_ PK7_BASE_HASH_HANDLE HashHandle,
    _In_ K7_BASE_HASH_ALGORITHM_TYPE Algorithm,
    _In_opt_ MO_POINTER SecretBuffer,
    _In_ MO_UINT32 SecretSize);

EXTERN_C MO_RESULT MOAPI K7BaseHashDestroy(
    _Inout_opt_ K7_BASE_HASH_HANDLE HashHandle);

EXTERN_C MO_RESULT MOAPI K7BaseHashUpdate(
    _Inout_ K7_BASE_HASH_HANDLE HashHandle,
    _In_ MO_POINTER InputBuffer,
    _In_ MO_UINT32 InputSize);

EXTERN_C MO_RESULT MOAPI K7BaseHashFinal(
    _Inout_ K7_BASE_HASH_HANDLE HashHandle,
    _Out_ MO_POINTER OutputBuffer,
    _In_ MO_UINT32 OutputSize);

EXTERN_C MO_RESULT MOAPI K7BaseHashGetSize(
    _In_ K7_BASE_HASH_HANDLE HashHandle,
    _Out_ PMO_UINT32 HashSize);

EXTERN_C MO_RESULT MOAPI K7BaseHashDuplicate(
    _In_ K7_BASE_HASH_HANDLE SourceHashHandle,
    _Out_ PK7_BASE_HASH_HANDLE DestinationHashHandle);

#endif /* !K7_BASE_HASH */

#ifndef K7_BASE_POLICIES
#define K7_BASE_POLICIES

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowDynamicCodeGenerationPolicy(void);

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowChildProcessCreationPolicy(void);

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowedHandlerPolicy(
    _In_ MO_CONSTANT_STRING Name);

EXTERN_C MO_BOOL MOAPI K7BaseGetAllowedCodecPolicy(
    _In_ MO_CONSTANT_STRING Name);

EXTERN_C MO_UINT32 MOAPI K7BaseGetWriteZoneIdExtractPolicy(void);

typedef enum _K7_BASE_SANDBOX_MODE_TYPE
{
    K7_BASE_SANDBOX_MODE_DISABLED = 0,
    K7_BASE_SANDBOX_MODE_AUTO = 1,
    K7_BASE_SANDBOX_MODE_ENFORCE = 2,
} K7_BASE_SANDBOX_MODE_TYPE;

typedef enum _K7_BASE_RISK_POLICY_MODE_TYPE
{
    K7_BASE_RISK_POLICY_OFF = 0,
    K7_BASE_RISK_POLICY_BLOCK_CRITICAL = 1,
    K7_BASE_RISK_POLICY_BLOCK_SUSPICIOUS = 2,
} K7_BASE_RISK_POLICY_MODE_TYPE;

typedef enum _K7_BASE_RUST_PARSERS_MODE_TYPE
{
    K7_BASE_RUST_PARSERS_DISABLED = 0,
    K7_BASE_RUST_PARSERS_PREFER = 1,
    K7_BASE_RUST_PARSERS_STRICT_ONLY = 2,
} K7_BASE_RUST_PARSERS_MODE_TYPE;

typedef enum _K7_BASE_POLICY_LIST_KIND
{
    K7_BASE_POLICY_LIST_ALLOWED_HANDLERS = 0,
    K7_BASE_POLICY_LIST_BLOCKED_HANDLERS = 1,
    K7_BASE_POLICY_LIST_ALLOWED_CODECS = 2,
    K7_BASE_POLICY_LIST_BLOCKED_CODECS = 3,
} K7_BASE_POLICY_LIST_KIND;

EXTERN_C MO_UINT32 MOAPI K7BaseGetSandboxModePolicy(void);
EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxWorkerMemoryMBPolicy(void);
EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxExtractionSizeMBPolicy(void);
EXTERN_C MO_UINT32 MOAPI K7BaseGetMaxExpansionRatioPolicy(void);
EXTERN_C MO_BOOL MOAPI K7BaseGetBlockSymlinksOnExtractPolicy(void);
EXTERN_C MO_BOOL MOAPI K7BaseGetBlockAlternateDataStreamsOnExtractPolicy(void);
EXTERN_C MO_UINT32 MOAPI K7BaseGetRiskPolicyModePolicy(void);
EXTERN_C MO_UINT32 MOAPI K7BaseGetRustParsersModePolicy(void);

EXTERN_C MO_UINT32 MOAPI K7BaseSerializePolicyListForWorker(
    _In_ MO_UINT32 ListKind,
    _Out_writes_opt_(BufferSize) MO_STRING Buffer,
    _In_ MO_UINT32 BufferSize);

EXTERN_C MO_RESULT MOAPI K7BaseSetPolicyOverridesForWorker(
    _In_opt_ MO_CONSTANT_STRING AllowedHandlersLines,
    _In_opt_ MO_CONSTANT_STRING BlockedHandlersLines,
    _In_opt_ MO_CONSTANT_STRING AllowedCodecsLines,
    _In_opt_ MO_CONSTANT_STRING BlockedCodecsLines);

#endif /* !K7_BASE_POLICIES */

#ifndef K7_BASE_MITIGATIONS
#define K7_BASE_MITIGATIONS

EXTERN_C MO_RESULT MOAPI K7BaseDisableDynamicCodeGeneration(void);
EXTERN_C MO_RESULT MOAPI K7BaseDisableChildProcessCreation(void);

#endif /* !K7_BASE_MITIGATIONS */

#ifndef K7_BASE_INITIALIZE
#define K7_BASE_INITIALIZE

EXTERN_C MO_RESULT MOAPI K7BaseInitialize(void);

#endif /* !K7_BASE_INITIALIZE */

#ifndef _WIN32
#ifndef K7_BASE_POSIX_EXTENSIONS
#define K7_BASE_POSIX_EXTENSIONS

MO_DECLARE_HANDLE(K7_BASE_POSIX_ORIGIN_HANDLE);
typedef K7_BASE_POSIX_ORIGIN_HANDLE* PK7_BASE_POSIX_ORIGIN_HANDLE;

/**
 * @brief Reads OS origin/quarantine xattrs from a source archive path.
 *        On Linux: user.xdg.origin.url and user.xdg.referrer.url.
 *        On macOS: com.apple.quarantine.
 *        Sets *OutHandle to NULL if no origin attributes are present.
 */
EXTERN_C MO_RESULT MOAPI K7BasePosixReadOriginMetadata(
    _In_ MO_CONSTANT_STRING ArchivePath,
    _Out_ PK7_BASE_POSIX_ORIGIN_HANDLE OutHandle);

/**
 * @brief Propagates origin/quarantine xattrs onto an extracted regular file.
 *        Never follows symlinks. Sets *OutUnsupportedFs = 1 on ENOTSUP/EOPNOTSUPP.
 */
EXTERN_C MO_RESULT MOAPI K7BasePosixWriteOriginMetadata(
    _In_ MO_CONSTANT_STRING FilePath,
    _In_opt_ K7_BASE_POSIX_ORIGIN_HANDLE Handle,
    _Out_opt_ int* OutUnsupportedFs);

EXTERN_C void MOAPI K7BasePosixFreeOriginMetadata(
    _Inout_opt_ K7_BASE_POSIX_ORIGIN_HANDLE Handle);

/**
 * @brief Returns MO_TRUE if the file path extension is considered unsafe for
 *        write_zone_id_extract = 2 (office documents, scripts, binaries, nested archives).
 */
EXTERN_C MO_BOOL MOAPI K7BasePosixIsUnsafeOriginExtension(
    _In_ MO_CONSTANT_STRING FilePath);

/**
 * @brief Returns a human-readable error message if K7BaseInitialize failed (e.g., malformed policy.toml).
 */
EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetInitError(void);

/**
 * @brief Returns a compact summary of the active policy source and mitigation states.
 */
EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetPolicySource(void);
EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetDynamicCodeMitigationStatus(void);
EXTERN_C MO_CONSTANT_STRING MOAPI K7BasePosixGetChildProcessMitigationStatus(void);

/**
 * @brief Prints full active policy & runtime mitigation status to stdout (text or JSON).
 */
EXTERN_C void MOAPI K7BasePosixPrintPolicyStatus(
    _In_ MO_BOOL JsonFormat);

#endif /* !K7_BASE_POSIX_EXTENSIONS */
#endif /* !_WIN32 */

#endif /* !K7_BASE */
