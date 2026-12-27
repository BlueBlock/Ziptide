/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.SevenZipEx.h
 * PURPOSE:    Supplemental 7-Zip COM interfaces for LPAC sandbox proxy/worker
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_SANDBOX_SEVENZIP_EX_H
#define ZIPTIDE_SANDBOX_SEVENZIP_EX_H

#include <Windows.h>
#include <NanaZip.Specification.SevenZip.h>

MIDL_INTERFACE("23170F69-40C1-278A-0000-000300060000")
IStreamGetSize : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetSize(
        _Out_ PUINT64 Size) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000300070000")
IOutStreamFinish : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE OutStreamFinish() = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000500100000")
ICryptoGetTextPassword : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(
        _Out_ BSTR* Password) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000500110000")
ICryptoGetTextPassword2 : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE CryptoGetTextPassword2(
        _Out_ INT32* PasswordIsDefined,
        _Out_ BSTR* Password) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600030000")
ISetProperties : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE SetProperties(
        _In_ const wchar_t* const* Names,
        _In_ const PROPVARIANT* Values,
        _In_ UINT32 NumProps) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600040000")
IArchiveKeepModeForNextOpen : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE KeepModeForNextOpen() = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600050000")
IArchiveAllowTail : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE AllowTail(
        _In_ INT32 AllowTail) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600220000")
IArchiveExtractCallbackMessage2 : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE ReportExtractResult(
        _In_ UINT32 IndexType,
        _In_ UINT32 Index,
        _In_ INT32 OpRes) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600500000")
IArchiveOpenSetSubArchiveName : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE SetSubArchiveName(
        _In_ const wchar_t* Name) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600610000")
IArchiveOpenSeq : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE OpenSeq(
        _In_ ISequentialInStream* Stream) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600700000")
IArchiveGetRawProps : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetParent(
        _In_ UINT32 Index,
        _Out_ PUINT32 Parent,
        _Out_ PUINT32 ParentType) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetRawProp(
        _In_ UINT32 Index,
        _In_ PROPID PropId,
        _Out_ const void** Data,
        _Out_ PUINT32 DataSize,
        _Out_ PUINT32 PropType) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetNumRawProps(
        _Out_ PUINT32 NumProps) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetRawPropInfo(
        _In_ UINT32 Index,
        _Out_ BSTR* Name,
        _Out_ PROPID* PropId) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600710000")
IArchiveGetRootProps : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetRootProp(
        _In_ PROPID PropId,
        _Inout_ LPPROPVARIANT Value) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetRootRawProp(
        _In_ PROPID PropId,
        _Out_ const void** Data,
        _Out_ PUINT32 DataSize,
        _Out_ PUINT32 PropType) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600800000")
IArchiveUpdateCallback : public IProgress
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetUpdateItemInfo(
        _In_ UINT32 Index,
        _Out_ INT32* NewData,
        _Out_ INT32* NewProps,
        _Out_ PUINT32 IndexInArchive) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetProperty(
        _In_ UINT32 Index,
        _In_ PROPID PropId,
        _Inout_ LPPROPVARIANT Value) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetStream(
        _In_ UINT32 Index,
        _Out_ ISequentialInStream** InStream) = 0;

    virtual HRESULT STDMETHODCALLTYPE SetOperationResult(
        _In_ INT32 OperationResult) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600820000")
IArchiveUpdateCallback2 : public IArchiveUpdateCallback
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetVolumeSize(
        _In_ UINT32 Index,
        _Out_ PUINT64 Size) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetVolumeStream(
        _In_ UINT32 Index,
        _Out_ ISequentialOutStream** VolumeStream) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600830000")
IArchiveUpdateCallbackFile : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE GetStream2(
        _In_ UINT32 Index,
        _Out_ ISequentialInStream** InStream,
        _In_ UINT32 NotifyOp) = 0;

    virtual HRESULT STDMETHODCALLTYPE ReportOperation(
        _In_ UINT32 IndexType,
        _In_ UINT32 Index,
        _In_ UINT32 NotifyOp) = 0;
};

MIDL_INTERFACE("23170F69-40C1-278A-0000-000600A00000")
IOutArchive : public IUnknown
{
public:
    virtual HRESULT STDMETHODCALLTYPE UpdateItems(
        _In_ ISequentialOutStream* OutStream,
        _In_ UINT32 NumItems,
        _In_ IArchiveUpdateCallback* UpdateCallback) = 0;

    virtual HRESULT STDMETHODCALLTYPE GetFileTimeType(
        _Out_ PUINT32 Type) = 0;
};

typedef HRESULT(WINAPI* PFN_CreateObject)(const GUID* clsid, const GUID* iid, void** outObject);
typedef HRESULT(WINAPI* PFN_GetNumberOfMethods)(UINT32* numMethods);
typedef HRESULT(WINAPI* PFN_GetMethodProperty)(UINT32 index, PROPID propId, PROPVARIANT* value);
typedef HRESULT(WINAPI* PFN_CreateDecoder)(UINT32 index, const GUID* iid, void** outObject);
typedef HRESULT(WINAPI* PFN_CreateEncoder)(UINT32 index, const GUID* iid, void** outObject);
typedef HRESULT(WINAPI* PFN_GetHashers)(IHashers** hashers);
typedef HRESULT(WINAPI* PFN_SetCodecs)(ICompressCodecsInfo* compressCodecsInfo);

#endif // ZIPTIDE_SANDBOX_SEVENZIP_EX_H
