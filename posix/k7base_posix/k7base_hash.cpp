/*
 * PROJECT:    Ziptide (POSIX Security & Enterprise Policy Library)
 * FILE:       posix/k7base_posix/k7base_hash.cpp
 * PURPOSE:    OS-native K7BaseHash* provider (OpenSSL EVP libcrypto on Linux, CommonCrypto on macOS)
 *
 * LICENSE:    The MIT License
 */

#include <K7Base.h>

#include <cstring>
#include <new>
#include <vector>

#if defined(__APPLE__)
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonHMAC.h>
#else
#include <openssl/evp.h>
#include <openssl/params.h>
#endif

namespace
{
    MO_UINT32 DigestSizeForAlgorithm(K7_BASE_HASH_ALGORITHM_TYPE alg)
    {
        switch (alg)
        {
        case K7_BASE_HASH_ALGORITHM_MD5:    return 16;
        case K7_BASE_HASH_ALGORITHM_SHA1:   return 20;
        case K7_BASE_HASH_ALGORITHM_SHA256: return 32;
        case K7_BASE_HASH_ALGORITHM_SHA384: return 48;
        case K7_BASE_HASH_ALGORITHM_SHA512: return 64;
        default: return 0;
        }
    }

#if defined(__APPLE__)

    struct HashContext
    {
        K7_BASE_HASH_ALGORITHM_TYPE algorithm;
        MO_UINT32 digest_size;
        bool is_hmac;
        union
        {
            CC_MD5_CTX md5;
            CC_SHA1_CTX sha1;
            CC_SHA256_CTX sha256;
            CC_SHA512_CTX sha384;
            CC_SHA512_CTX sha512;
            CCHmacContext hmac;
        } state;
    };

    bool InitAppleContext(HashContext* ctx, const void* secret, MO_UINT32 secret_size)
    {
        ctx->is_hmac = (secret != nullptr && secret_size > 0);
        if (ctx->is_hmac)
        {
            CCHmacAlgorithm hmac_alg;
            switch (ctx->algorithm)
            {
            case K7_BASE_HASH_ALGORITHM_MD5:    hmac_alg = kCCHmacAlgMD5; break;
            case K7_BASE_HASH_ALGORITHM_SHA1:   hmac_alg = kCCHmacAlgSHA1; break;
            case K7_BASE_HASH_ALGORITHM_SHA256: hmac_alg = kCCHmacAlgSHA256; break;
            case K7_BASE_HASH_ALGORITHM_SHA384: hmac_alg = kCCHmacAlgSHA384; break;
            case K7_BASE_HASH_ALGORITHM_SHA512: hmac_alg = kCCHmacAlgSHA512; break;
            default: return false;
            }
            CCHmacInit(&ctx->state.hmac, hmac_alg, secret, secret_size);
            return true;
        }

        switch (ctx->algorithm)
        {
        case K7_BASE_HASH_ALGORITHM_MD5:
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
            CC_MD5_Init(&ctx->state.md5);
#pragma clang diagnostic pop
            return true;
        case K7_BASE_HASH_ALGORITHM_SHA1:   CC_SHA1_Init(&ctx->state.sha1); return true;
        case K7_BASE_HASH_ALGORITHM_SHA256: CC_SHA256_Init(&ctx->state.sha256); return true;
        case K7_BASE_HASH_ALGORITHM_SHA384: CC_SHA384_Init(&ctx->state.sha384); return true;
        case K7_BASE_HASH_ALGORITHM_SHA512: CC_SHA512_Init(&ctx->state.sha512); return true;
        default: return false;
        }
    }

#else // Linux / OpenSSL 3 EVP

    const EVP_MD* EvpMdForAlgorithm(K7_BASE_HASH_ALGORITHM_TYPE alg)
    {
        switch (alg)
        {
        case K7_BASE_HASH_ALGORITHM_MD5:    return EVP_md5();
        case K7_BASE_HASH_ALGORITHM_SHA1:   return EVP_sha1();
        case K7_BASE_HASH_ALGORITHM_SHA256: return EVP_sha256();
        case K7_BASE_HASH_ALGORITHM_SHA384: return EVP_sha384();
        case K7_BASE_HASH_ALGORITHM_SHA512: return EVP_sha512();
        default: return nullptr;
        }
    }

    const char* DigestNameForAlgorithm(K7_BASE_HASH_ALGORITHM_TYPE alg)
    {
        switch (alg)
        {
        case K7_BASE_HASH_ALGORITHM_MD5:    return "MD5";
        case K7_BASE_HASH_ALGORITHM_SHA1:   return "SHA1";
        case K7_BASE_HASH_ALGORITHM_SHA256: return "SHA256";
        case K7_BASE_HASH_ALGORITHM_SHA384: return "SHA384";
        case K7_BASE_HASH_ALGORITHM_SHA512: return "SHA512";
        default: return nullptr;
        }
    }

    struct HashContext
    {
        K7_BASE_HASH_ALGORITHM_TYPE algorithm = K7_BASE_HASH_ALGORITHM_MAXIMUM;
        MO_UINT32 digest_size = 0;
        bool is_hmac = false;
        EVP_MD_CTX* md_ctx = nullptr;
        EVP_MAC* mac = nullptr;
        EVP_MAC_CTX* mac_ctx = nullptr;

        ~HashContext()
        {
            if (md_ctx) EVP_MD_CTX_free(md_ctx);
            if (mac_ctx) EVP_MAC_CTX_free(mac_ctx);
            if (mac) EVP_MAC_free(mac);
        }
    };

#endif
}

EXTERN_C MO_RESULT MOAPI K7BaseHashCreate(
    _Inout_ PK7_BASE_HASH_HANDLE HashHandle,
    _In_ K7_BASE_HASH_ALGORITHM_TYPE Algorithm,
    _In_opt_ MO_POINTER SecretBuffer,
    _In_ MO_UINT32 SecretSize)
{
    if (!HashHandle)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
    *HashHandle = nullptr;

    const MO_UINT32 digest_size = DigestSizeForAlgorithm(Algorithm);
    if (digest_size == 0)
    {
        return MO_RESULT_ERROR_NOT_IMPLEMENTED;
    }

    auto* ctx = new (std::nothrow) HashContext();
    if (!ctx)
    {
        return MO_RESULT_ERROR_OUT_OF_MEMORY;
    }
    ctx->algorithm = Algorithm;
    ctx->digest_size = digest_size;

#if defined(__APPLE__)
    if (!InitAppleContext(ctx, SecretBuffer, SecretSize))
    {
        delete ctx;
        return MO_RESULT_ERROR_NOT_IMPLEMENTED;
    }
#else
    ctx->is_hmac = (SecretBuffer != nullptr && SecretSize > 0);
    if (ctx->is_hmac)
    {
        const char* digest_name = DigestNameForAlgorithm(Algorithm);
        ctx->mac = EVP_MAC_fetch(nullptr, "HMAC", nullptr);
        if (!ctx->mac)
        {
            delete ctx;
            return MO_RESULT_ERROR_FAIL;
        }
        ctx->mac_ctx = EVP_MAC_CTX_new(ctx->mac);
        if (!ctx->mac_ctx)
        {
            delete ctx;
            return MO_RESULT_ERROR_OUT_OF_MEMORY;
        }
        OSSL_PARAM params[2];
        params[0] = OSSL_PARAM_construct_utf8_string("digest", const_cast<char*>(digest_name), 0);
        params[1] = OSSL_PARAM_construct_end();
        if (EVP_MAC_init(ctx->mac_ctx, static_cast<const unsigned char*>(SecretBuffer), SecretSize, params) != 1)
        {
            delete ctx;
            return MO_RESULT_ERROR_FAIL;
        }
    }
    else
    {
        const EVP_MD* md = EvpMdForAlgorithm(Algorithm);
        ctx->md_ctx = EVP_MD_CTX_new();
        if (!md || !ctx->md_ctx || EVP_DigestInit_ex(ctx->md_ctx, md, nullptr) != 1)
        {
            delete ctx;
            return MO_RESULT_ERROR_FAIL;
        }
    }
#endif

    *HashHandle = reinterpret_cast<K7_BASE_HASH_HANDLE>(ctx);
    return MO_RESULT_SUCCESS_OK;
}

EXTERN_C MO_RESULT MOAPI K7BaseHashDestroy(
    _Inout_opt_ K7_BASE_HASH_HANDLE HashHandle)
{
    if (!HashHandle)
    {
        return MO_RESULT_SUCCESS_OK;
    }
    delete reinterpret_cast<HashContext*>(HashHandle);
    return MO_RESULT_SUCCESS_OK;
}

EXTERN_C MO_RESULT MOAPI K7BaseHashUpdate(
    _Inout_ K7_BASE_HASH_HANDLE HashHandle,
    _In_ MO_POINTER InputBuffer,
    _In_ MO_UINT32 InputSize)
{
    if (!HashHandle)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
    if (InputSize == 0)
    {
        return MO_RESULT_SUCCESS_OK;
    }
    if (!InputBuffer)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }

    auto* ctx = reinterpret_cast<HashContext*>(HashHandle);
#if defined(__APPLE__)
    if (ctx->is_hmac)
    {
        CCHmacUpdate(&ctx->state.hmac, InputBuffer, InputSize);
        return MO_RESULT_SUCCESS_OK;
    }
    switch (ctx->algorithm)
    {
    case K7_BASE_HASH_ALGORITHM_MD5:
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_MD5_Update(&ctx->state.md5, InputBuffer, InputSize);
#pragma clang diagnostic pop
        return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA1:   CC_SHA1_Update(&ctx->state.sha1, InputBuffer, InputSize); return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA256: CC_SHA256_Update(&ctx->state.sha256, InputBuffer, InputSize); return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA384: CC_SHA384_Update(&ctx->state.sha384, InputBuffer, InputSize); return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA512: CC_SHA512_Update(&ctx->state.sha512, InputBuffer, InputSize); return MO_RESULT_SUCCESS_OK;
    default: return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
#else
    if (ctx->is_hmac)
    {
        return EVP_MAC_update(ctx->mac_ctx, static_cast<const unsigned char*>(InputBuffer), InputSize) == 1
            ? MO_RESULT_SUCCESS_OK : MO_RESULT_ERROR_FAIL;
    }
    return EVP_DigestUpdate(ctx->md_ctx, InputBuffer, InputSize) == 1
        ? MO_RESULT_SUCCESS_OK : MO_RESULT_ERROR_FAIL;
#endif
}

EXTERN_C MO_RESULT MOAPI K7BaseHashFinal(
    _Inout_ K7_BASE_HASH_HANDLE HashHandle,
    _Out_ MO_POINTER OutputBuffer,
    _In_ MO_UINT32 OutputSize)
{
    if (!HashHandle || !OutputBuffer)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
    auto* ctx = reinterpret_cast<HashContext*>(HashHandle);
    if (OutputSize < ctx->digest_size)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }

#if defined(__APPLE__)
    auto* out = static_cast<unsigned char*>(OutputBuffer);
    if (ctx->is_hmac)
    {
        CCHmacFinal(&ctx->state.hmac, out);
        return MO_RESULT_SUCCESS_OK;
    }
    switch (ctx->algorithm)
    {
    case K7_BASE_HASH_ALGORITHM_MD5:
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        CC_MD5_Final(out, &ctx->state.md5);
#pragma clang diagnostic pop
        return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA1:   CC_SHA1_Final(out, &ctx->state.sha1); return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA256: CC_SHA256_Final(out, &ctx->state.sha256); return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA384: CC_SHA384_Final(out, &ctx->state.sha384); return MO_RESULT_SUCCESS_OK;
    case K7_BASE_HASH_ALGORITHM_SHA512: CC_SHA512_Final(out, &ctx->state.sha512); return MO_RESULT_SUCCESS_OK;
    default: return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
#else
    if (ctx->is_hmac)
    {
        size_t out_len = OutputSize;
        return EVP_MAC_final(ctx->mac_ctx, static_cast<unsigned char*>(OutputBuffer), &out_len, OutputSize) == 1
            ? MO_RESULT_SUCCESS_OK : MO_RESULT_ERROR_FAIL;
    }
    unsigned int out_len = OutputSize;
    return EVP_DigestFinal_ex(ctx->md_ctx, static_cast<unsigned char*>(OutputBuffer), &out_len) == 1
        ? MO_RESULT_SUCCESS_OK : MO_RESULT_ERROR_FAIL;
#endif
}

EXTERN_C MO_RESULT MOAPI K7BaseHashGetSize(
    _In_ K7_BASE_HASH_HANDLE HashHandle,
    _Out_ PMO_UINT32 HashSize)
{
    if (!HashHandle || !HashSize)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
    auto* ctx = reinterpret_cast<HashContext*>(HashHandle);
    *HashSize = ctx->digest_size;
    return MO_RESULT_SUCCESS_OK;
}

EXTERN_C MO_RESULT MOAPI K7BaseHashDuplicate(
    _In_ K7_BASE_HASH_HANDLE SourceHashHandle,
    _Out_ PK7_BASE_HASH_HANDLE DestinationHashHandle)
{
    if (!SourceHashHandle || !DestinationHashHandle)
    {
        return MO_RESULT_ERROR_INVALID_PARAMETER;
    }
    *DestinationHashHandle = nullptr;
    auto* src = reinterpret_cast<HashContext*>(SourceHashHandle);
    auto* dst = new (std::nothrow) HashContext();
    if (!dst)
    {
        return MO_RESULT_ERROR_OUT_OF_MEMORY;
    }
    dst->algorithm = src->algorithm;
    dst->digest_size = src->digest_size;
    dst->is_hmac = src->is_hmac;

#if defined(__APPLE__)
    dst->state = src->state;
#else
    if (src->is_hmac)
    {
        dst->mac_ctx = EVP_MAC_CTX_dup(src->mac_ctx);
        if (!dst->mac_ctx)
        {
            delete dst;
            return MO_RESULT_ERROR_FAIL;
        }
    }
    else
    {
        dst->md_ctx = EVP_MD_CTX_new();
        if (!dst->md_ctx || EVP_MD_CTX_copy_ex(dst->md_ctx, src->md_ctx) != 1)
        {
            delete dst;
            return MO_RESULT_ERROR_FAIL;
        }
    }
#endif

    *DestinationHashHandle = reinterpret_cast<K7_BASE_HASH_HANDLE>(dst);
    return MO_RESULT_SUCCESS_OK;
}
