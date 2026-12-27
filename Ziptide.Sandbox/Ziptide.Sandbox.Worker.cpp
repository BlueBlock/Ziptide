/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.Worker.cpp
 * PURPOSE:    Isolated LPAC/AppContainer archive parser worker process
 *
 * LICENSE:    The MIT License
 */

#include <Windows.h>
#include <OleAuto.h>

#include <K7Base.h>

#include "Ziptide.Sandbox.Protocol.h"
#include "Ziptide.Sandbox.SevenZipEx.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

using namespace Ziptide::Sandbox::Protocol;

namespace
{
    struct WorkerContext;

    // -------------------------------------------------------------------------
    // Local ICompressCodecsInfo + IHashers inside the LPAC worker
    // Loads NanaZip.Codecs.dll, NanaZip.ZS.Codecs.dll, and NanaZip.Core.dll
    // strictly from the worker executable's directory (no CWD search).
    // -------------------------------------------------------------------------
    class CWorkerCodecs final : public ICompressCodecsInfo, public IHashers
    {
    public:
        struct LoadedLib
        {
            HMODULE Module = nullptr;
            std::wstring FileName;
            PFN_CreateObject CreateObject = nullptr;
            PFN_GetMethodProperty GetMethodProperty = nullptr;
            PFN_CreateDecoder CreateDecoder = nullptr;
            PFN_CreateEncoder CreateEncoder = nullptr;
            PFN_SetCodecs SetCodecs = nullptr;
            IHashers* ComHashers = nullptr;
        };

        struct CodecEntry
        {
            size_t LibIndex = 0;
            UINT32 CodecIndex = 0;
        };

        struct HasherEntry
        {
            size_t LibIndex = 0;
            UINT32 HasherIndex = 0;
        };

        CWorkerCodecs() = default;

        ~CWorkerCodecs()
        {
            UnloadAll();
        }

        void UnloadAll()
        {
            for (auto& lib : m_Libs)
            {
                if (lib.SetCodecs)
                {
                    lib.SetCodecs(nullptr);
                }
            }
            for (auto& lib : m_Libs)
            {
                if (lib.ComHashers)
                {
                    lib.ComHashers->Release();
                    lib.ComHashers = nullptr;
                }
                if (lib.Module)
                {
                    ::FreeLibrary(lib.Module);
                    lib.Module = nullptr;
                }
            }
            m_Libs.clear();
            m_Codecs.clear();
            m_Hashers.clear();
        }

        static bool IsSafeRelativeDllName(const std::wstring& name)
        {
            if (name.empty() || name.size() > 260)
            {
                return false;
            }
            if (name.find(L"..") != std::wstring::npos ||
                name.find(L':') != std::wstring::npos ||
                name[0] == L'\\' || name[0] == L'/')
            {
                return false;
            }
            return true;
        }

        HMODULE LoadLibraryFromAppDir(const std::wstring& relName)
        {
            if (!IsSafeRelativeDllName(relName))
            {
                return nullptr;
            }
            for (const auto& lib : m_Libs)
            {
                if (_wcsicmp(lib.FileName.c_str(), relName.c_str()) == 0)
                {
                    return lib.Module;
                }
            }

            std::wstring fullPath = m_BaseDir + relName;
            HMODULE mod = ::LoadLibraryExW(
                fullPath.c_str(),
                nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
                LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!mod)
            {
                mod = ::LoadLibraryW(fullPath.c_str());
            }
            if (!mod)
            {
                return nullptr;
            }

            LoadedLib entry{};
            entry.Module = mod;
            entry.FileName = relName;
            entry.CreateObject = reinterpret_cast<PFN_CreateObject>(::GetProcAddress(mod, "CreateObject"));
            entry.GetMethodProperty = reinterpret_cast<PFN_GetMethodProperty>(::GetProcAddress(mod, "GetMethodProperty"));
            entry.CreateDecoder = reinterpret_cast<PFN_CreateDecoder>(::GetProcAddress(mod, "CreateDecoder"));
            entry.CreateEncoder = reinterpret_cast<PFN_CreateEncoder>(::GetProcAddress(mod, "CreateEncoder"));
            entry.SetCodecs = reinterpret_cast<PFN_SetCodecs>(::GetProcAddress(mod, "SetCodecs"));

            const size_t libIdx = m_Libs.size();
            m_Libs.push_back(entry);

            // Register allowed codecs from this library
            if (entry.GetMethodProperty)
            {
                UINT32 numMethods = 1;
                auto getNum = reinterpret_cast<PFN_GetNumberOfMethods>(
                    ::GetProcAddress(mod, "GetNumberOfMethods"));
                if (getNum)
                {
                    if (FAILED(getNum(&numMethods)))
                    {
                        numMethods = 0;
                    }
                }
                for (UINT32 i = 0; i < numMethods; ++i)
                {
                    PROPVARIANT nameProp{};
                    ::PropVariantInit(&nameProp);
                    bool allowed = true;
                    if (SUCCEEDED(entry.GetMethodProperty(i, SevenZipMethodName, &nameProp)) &&
                        nameProp.vt == VT_BSTR && nameProp.bstrVal)
                    {
                        std::string asciiName;
                        const wchar_t* ws = nameProp.bstrVal;
                        while (*ws)
                        {
                            asciiName.push_back((*ws < 0x80) ? static_cast<char>(*ws) : '?');
                            ++ws;
                        }
                        if (!::K7BaseGetAllowedCodecPolicy(asciiName.c_str()))
                        {
                            allowed = false;
                        }
                    }
                    ::PropVariantClear(&nameProp);
                    if (allowed)
                    {
                        m_Codecs.push_back(CodecEntry{ libIdx, i });
                    }
                }
            }

            auto getHashers = reinterpret_cast<PFN_GetHashers>(::GetProcAddress(mod, "GetHashers"));
            if (getHashers)
            {
                IHashers* hashers = nullptr;
                if (SUCCEEDED(getHashers(&hashers)) && hashers)
                {
                    m_Libs[libIdx].ComHashers = hashers;
                    const UINT32 numHashers = hashers->GetNumHashers();
                    for (UINT32 i = 0; i < numHashers; ++i)
                    {
                        m_Hashers.push_back(HasherEntry{ libIdx, i });
                    }
                }
            }

            return mod;
        }

        bool Initialize(const std::wstring& requestedDll)
        {
            wchar_t exePath[MAX_PATH * 4]{};
            DWORD len = ::GetModuleFileNameW(nullptr, exePath, ARRAYSIZE(exePath));
            if (len == 0 || len >= ARRAYSIZE(exePath))
            {
                return false;
            }
            std::wstring dir(exePath, len);
            const size_t slash = dir.find_last_of(L"\\/");
            if (slash == std::wstring::npos)
            {
                return false;
            }
            m_BaseDir = dir.substr(0, slash + 1);

            LoadLibraryFromAppDir(L"NanaZip.Codecs.dll");
            LoadLibraryFromAppDir(L"NanaZip.ZS.Codecs.dll");
            LoadLibraryFromAppDir(L"NanaZip.Core.dll");
            if (!requestedDll.empty())
            {
                LoadLibraryFromAppDir(requestedDll);
            }

            for (auto& lib : m_Libs)
            {
                if (lib.SetCodecs)
                {
                    lib.SetCodecs(static_cast<ICompressCodecsInfo*>(this));
                }
            }
            return !m_Libs.empty();
        }

        HRESULT CreateInArchiveFromDll(const std::wstring& dllName, const GUID& clsid, IInArchive** outArchive)
        {
            *outArchive = nullptr;
            for (auto& lib : m_Libs)
            {
                if (_wcsicmp(lib.FileName.c_str(), dllName.c_str()) == 0 && lib.CreateObject)
                {
                    HRESULT hr = lib.CreateObject(&clsid, &__uuidof(IInArchive), reinterpret_cast<void**>(outArchive));
                    if (SUCCEEDED(hr) && *outArchive)
                    {
                        ISetCompressCodecsInfo* setCodecs = nullptr;
                        if (SUCCEEDED((*outArchive)->QueryInterface(
                            __uuidof(ISetCompressCodecsInfo),
                            reinterpret_cast<void**>(&setCodecs))) && setCodecs)
                        {
                            setCodecs->SetCompressCodecsInfo(static_cast<ICompressCodecsInfo*>(this));
                            setCodecs->Release();
                        }
                    }
                    return hr;
                }
            }
            return CLASS_E_CLASSNOTAVAILABLE;
        }

        // IUnknown
        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(ICompressCodecsInfo))
            {
                *ppv = static_cast<ICompressCodecsInfo*>(this);
                AddRef();
                return S_OK;
            }
            if (riid == __uuidof(IHashers))
            {
                *ppv = static_cast<IHashers*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        // ICompressCodecsInfo
        HRESULT STDMETHODCALLTYPE GetNumMethods(PUINT32 NumMethods) override
        {
            *NumMethods = static_cast<UINT32>(m_Codecs.size());
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetProperty(UINT32 Index, PROPID PropId, LPPROPVARIANT Value) override
        {
            if (Index >= m_Codecs.size()) return E_INVALIDARG;
            const auto& c = m_Codecs[Index];
            const auto& lib = m_Libs[c.LibIndex];
            return lib.GetMethodProperty(c.CodecIndex, PropId, Value);
        }

        HRESULT STDMETHODCALLTYPE CreateDecoder(UINT32 Index, REFIID Iid, LPVOID* Coder) override
        {
            if (Index >= m_Codecs.size()) return E_INVALIDARG;
            const auto& c = m_Codecs[Index];
            const auto& lib = m_Libs[c.LibIndex];
            if (!lib.CreateDecoder) return S_OK;
            return lib.CreateDecoder(c.CodecIndex, &Iid, Coder);
        }

        HRESULT STDMETHODCALLTYPE CreateEncoder(UINT32 Index, REFIID Iid, LPVOID* Coder) override
        {
            if (Index >= m_Codecs.size()) return E_INVALIDARG;
            const auto& c = m_Codecs[Index];
            const auto& lib = m_Libs[c.LibIndex];
            if (!lib.CreateEncoder) return S_OK;
            return lib.CreateEncoder(c.CodecIndex, &Iid, Coder);
        }

        // IHashers
        UINT32 STDMETHODCALLTYPE GetNumHashers() override
        {
            return static_cast<UINT32>(m_Hashers.size());
        }

        HRESULT STDMETHODCALLTYPE GetHasherProp(UINT32 Index, PROPID PropId, LPPROPVARIANT Value) override
        {
            if (Index >= m_Hashers.size()) return E_INVALIDARG;
            const auto& h = m_Hashers[Index];
            return m_Libs[h.LibIndex].ComHashers->GetHasherProp(h.HasherIndex, PropId, Value);
        }

        HRESULT STDMETHODCALLTYPE CreateHasher(UINT32 Index, IHasher** Hasher) override
        {
            if (Index >= m_Hashers.size()) return E_INVALIDARG;
            const auto& h = m_Hashers[Index];
            return m_Libs[h.LibIndex].ComHashers->CreateHasher(h.HasherIndex, Hasher);
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        std::wstring m_BaseDir;
        std::vector<LoadedLib> m_Libs;
        std::vector<CodecEntry> m_Codecs;
        std::vector<HasherEntry> m_Hashers;
    };

    struct WorkerContext
    {
        HANDLE PipeIn = INVALID_HANDLE_VALUE;
        HANDLE PipeOut = INVALID_HANDLE_VALUE;
        std::recursive_mutex RpcMutex;
        DWORD MainThreadId = 0;
        bool ShutdownRequested = false;
        bool TransportBroken = false;

        CWorkerCodecs* Codecs = nullptr;
        IInArchive* Archive = nullptr;
        IArchiveOpenSeq* OpenSeq = nullptr;
        IArchiveAllowTail* AllowTail = nullptr;
        IArchiveKeepModeForNextOpen* KeepMode = nullptr;
        ISetProperties* SetProps = nullptr;
        IArchiveGetRawProps* RawProps = nullptr;
        IArchiveGetRootProps* RootProps = nullptr;
        IInArchiveGetStream* GetSubStream = nullptr;
        IOutArchive* OutArchive = nullptr;

        uint32_t NextSubStreamId = 1;
        std::unordered_map<uint32_t, ISequentialInStream*> SubStreams;

        // Throttling for secondary-thread advisory progress callbacks
        std::atomic<uint64_t> LastProgressTickMs{ 0 };

        void ReleaseArchive()
        {
            for (auto& kv : SubStreams)
            {
                if (kv.second) kv.second->Release();
            }
            SubStreams.clear();
            if (OutArchive) { OutArchive->Release(); OutArchive = nullptr; }
            if (GetSubStream) { GetSubStream->Release(); GetSubStream = nullptr; }
            if (RootProps) { RootProps->Release(); RootProps = nullptr; }
            if (RawProps) { RawProps->Release(); RawProps = nullptr; }
            if (SetProps) { SetProps->Release(); SetProps = nullptr; }
            if (KeepMode) { KeepMode->Release(); KeepMode = nullptr; }
            if (AllowTail) { AllowTail->Release(); AllowTail = nullptr; }
            if (OpenSeq) { OpenSeq->Release(); OpenSeq = nullptr; }
            if (Archive) { Archive->Release(); Archive = nullptr; }
        }

        bool DispatchIncomingOp(MsgType type, const std::vector<uint8_t>& payload);

        // Synchronous callback to Broker (supports re-entrant Op* from Broker on main thread!)
        bool CallBrokerCallback(MsgType cbType, const std::vector<uint8_t>& req, std::vector<uint8_t>& resp)
        {
            std::lock_guard<std::recursive_mutex> lock(RpcMutex);
            if (TransportBroken)
            {
                return false;
            }
            if (!SendFrame(PipeOut, cbType, req))
            {
                TransportBroken = true;
                return false;
            }
            for (;;)
            {
                MsgType rxType{};
                std::vector<uint8_t> rxPayload;
                if (!RecvFrame(PipeIn, rxType, rxPayload))
                {
                    TransportBroken = true;
                    return false;
                }
                if (rxType == MsgType::CallbackResponse)
                {
                    resp = std::move(rxPayload);
                    return true;
                }
                // Re-entrant Op* issued by Broker during our callback (e.g. GetProperty inside GetStream)
                if (!DispatchIncomingOp(rxType, rxPayload))
                {
                    TransportBroken = true;
                    return false;
                }
            }
        }

        // Advisory progress callback safe from secondary LZMA2/ZSTD worker threads
        bool TryCallBrokerProgress(MsgType cbType, const std::vector<uint8_t>& req, std::vector<uint8_t>& resp)
        {
            const uint64_t now = ::GetTickCount64();
            const uint64_t prev = LastProgressTickMs.load(std::memory_order_relaxed);
            const bool isMain = (::GetCurrentThreadId() == MainThreadId);
            if (!isMain && (now - prev) < 25)
            {
                return false;
            }
            std::unique_lock<std::recursive_mutex> lock(RpcMutex, std::try_to_lock);
            if (!lock.owns_lock())
            {
                return false;
            }
            LastProgressTickMs.store(now, std::memory_order_relaxed);
            return CallBrokerCallback(cbType, req, resp);
        }
    };

    // -------------------------------------------------------------------------
    // Proxy IInStream inside the Worker -> reads archive bytes from Broker over pipe
    // -------------------------------------------------------------------------
    class CWorkerInStream final : public IInStream, public IStreamGetSize
    {
    public:
        CWorkerInStream(WorkerContext* ctx, uint32_t streamId, bool seekable, bool notifyClose)
            : m_Ctx(ctx), m_StreamId(streamId), m_Seekable(seekable), m_NotifyClose(notifyClose)
        {
        }

        ~CWorkerInStream()
        {
            if (m_NotifyClose && m_Ctx && !m_Ctx->TransportBroken && !m_Ctx->ShutdownRequested)
            {
                WireWriter w;
                w.WriteU32(m_StreamId);
                std::vector<uint8_t> resp;
                m_Ctx->CallBrokerCallback(MsgType::CbInStreamClose, w.Data, resp);
            }
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(ISequentialInStream))
            {
                *ppv = static_cast<ISequentialInStream*>(this);
                AddRef();
                return S_OK;
            }
            if (m_Seekable && riid == __uuidof(IInStream))
            {
                *ppv = static_cast<IInStream*>(this);
                AddRef();
                return S_OK;
            }
            if (m_Seekable && riid == __uuidof(IStreamGetSize))
            {
                *ppv = static_cast<IStreamGetSize*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        HRESULT STDMETHODCALLTYPE Read(LPVOID Data, UINT32 Size, PUINT32 ProcessedSize) override
        {
            if (ProcessedSize) *ProcessedSize = 0;
            if (Size == 0) return S_OK;
            const UINT32 reqSize = (Size > kStreamChunkBytes) ? kStreamChunkBytes : Size;
            WireWriter w;
            w.WriteU32(m_StreamId);
            w.WriteU32(reqSize);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbInStreamRead, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            std::vector<uint8_t> bytes;
            if (!r.ReadHr(hr) || !r.ReadBytes(bytes, reqSize))
            {
                return E_FAIL;
            }
            if (!bytes.empty() && Data)
            {
                std::memcpy(Data, bytes.data(), bytes.size());
            }
            if (ProcessedSize)
            {
                *ProcessedSize = static_cast<UINT32>(bytes.size());
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE Seek(INT64 Offset, UINT32 SeekOrigin, PUINT64 NewPosition) override
        {
            WireWriter w;
            w.WriteU32(m_StreamId);
            w.WriteI64(Offset);
            w.WriteU32(SeekOrigin);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbInStreamSeek, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint64_t newPos = 0;
            if (!r.ReadHr(hr) || !r.ReadU64(newPos))
            {
                return E_FAIL;
            }
            if (NewPosition)
            {
                *NewPosition = newPos;
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetSize(PUINT64 Size) override
        {
            if (!Size) return E_POINTER;
            WireWriter w;
            w.WriteU32(m_StreamId);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbInStreamGetSize, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint64_t sz = 0;
            if (!r.ReadHr(hr) || !r.ReadU64(sz))
            {
                return E_FAIL;
            }
            *Size = sz;
            return hr;
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerContext* m_Ctx;
        uint32_t m_StreamId;
        bool m_Seekable;
        bool m_NotifyClose;
    };

    // -------------------------------------------------------------------------
    // Proxy IArchiveOpenCallback inside Worker
    // -------------------------------------------------------------------------
    class CWorkerOpenCallback final
        : public IArchiveOpenCallback
        , public IArchiveOpenVolumeCallback
        , public ICryptoGetTextPassword
        , public IArchiveOpenSetSubArchiveName
    {
    public:
        CWorkerOpenCallback(
            WorkerContext* ctx,
            bool hasVolume,
            bool hasPassword,
            bool hasSubArcName)
            : m_Ctx(ctx)
            , m_HasVolume(hasVolume)
            , m_HasPassword(hasPassword)
            , m_HasSubArcName(hasSubArcName)
        {
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IArchiveOpenCallback))
            {
                *ppv = static_cast<IArchiveOpenCallback*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasVolume && riid == __uuidof(IArchiveOpenVolumeCallback))
            {
                *ppv = static_cast<IArchiveOpenVolumeCallback*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasPassword && riid == __uuidof(ICryptoGetTextPassword))
            {
                *ppv = static_cast<ICryptoGetTextPassword*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasSubArcName && riid == __uuidof(IArchiveOpenSetSubArchiveName))
            {
                *ppv = static_cast<IArchiveOpenSetSubArchiveName*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        HRESULT STDMETHODCALLTYPE SetTotal(const PUINT64 Files, const PUINT64 Bytes) override
        {
            WireWriter w;
            w.WriteU8(Files ? 1 : 0);
            w.WriteU64(Files ? *Files : 0);
            w.WriteU8(Bytes ? 1 : 0);
            w.WriteU64(Bytes ? *Bytes : 0);
            std::vector<uint8_t> resp;
            if (!m_Ctx->TryCallBrokerProgress(MsgType::CbOpenSetTotal, w.Data, resp))
            {
                return S_OK;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetCompleted(const PUINT64 Files, const PUINT64 Bytes) override
        {
            WireWriter w;
            w.WriteU8(Files ? 1 : 0);
            w.WriteU64(Files ? *Files : 0);
            w.WriteU8(Bytes ? 1 : 0);
            w.WriteU64(Bytes ? *Bytes : 0);
            std::vector<uint8_t> resp;
            if (!m_Ctx->TryCallBrokerProgress(MsgType::CbOpenSetCompleted, w.Data, resp))
            {
                return S_OK;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetProperty(PROPID PropId, LPPROPVARIANT Value) override
        {
            if (!Value) return E_POINTER;
            ::PropVariantClear(Value);
            WireWriter w;
            w.WriteU32(PropId);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbOpenVolGetProp, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadPropVariant(*Value))
            {
                return E_FAIL;
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetStream(LPCWSTR Name, IInStream** InStream) override
        {
            if (!InStream) return E_POINTER;
            *InStream = nullptr;
            WireWriter w;
            w.WriteWString(Name ? std::wstring(Name) : std::wstring());
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbOpenVolGetStream, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t streamId = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(streamId))
            {
                return E_FAIL;
            }
            if (SUCCEEDED(hr) && streamId != 0)
            {
                *InStream = new CWorkerInStream(m_Ctx, streamId, true, true);
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(BSTR* Password) override
        {
            if (!Password) return E_POINTER;
            *Password = nullptr;
            std::vector<uint8_t> req;
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbCryptoGetPassword, req, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadBstr(*Password))
            {
                return E_FAIL;
            }
            if (!resp.empty())
            {
                ::SecureZeroMemory(resp.data(), resp.size());
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE SetSubArchiveName(const wchar_t* Name) override
        {
            WireWriter w;
            w.WriteWString(Name ? std::wstring(Name) : std::wstring());
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbOpenSetSubArcName, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerContext* m_Ctx;
        bool m_HasVolume;
        bool m_HasPassword;
        bool m_HasSubArcName;
    };

    // -------------------------------------------------------------------------
    // Proxy ISequentialOutStream inside Worker -> streams decompressed bytes to Broker
    // -------------------------------------------------------------------------
    class CWorkerExtractOutStream final : public ISequentialOutStream
    {
    public:
        explicit CWorkerExtractOutStream(WorkerContext* ctx)
            : m_Ctx(ctx)
        {
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(ISequentialOutStream))
            {
                *ppv = static_cast<ISequentialOutStream*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        HRESULT STDMETHODCALLTYPE Write(LPCVOID Data, UINT32 Size, PUINT32 ProcessedSize) override
        {
            if (ProcessedSize) *ProcessedSize = 0;
            if (Size == 0) return S_OK;
            const uint8_t* ptr = static_cast<const uint8_t*>(Data);
            UINT32 remaining = Size;
            UINT32 totalDone = 0;
            while (remaining > 0)
            {
                const UINT32 chunk = (remaining > kStreamChunkBytes) ? kStreamChunkBytes : remaining;
                WireWriter w;
                w.WriteBytes(ptr, chunk);
                std::vector<uint8_t> resp;
                if (!m_Ctx->CallBrokerCallback(MsgType::CbExtractWrite, w.Data, resp))
                {
                    if (ProcessedSize) *ProcessedSize = totalDone;
                    return E_ABORT;
                }
                WireReader r(resp);
                HRESULT hr = E_FAIL;
                uint32_t written = 0;
                if (!r.ReadHr(hr) || !r.ReadU32(written))
                {
                    if (ProcessedSize) *ProcessedSize = totalDone;
                    return E_FAIL;
                }
                if (written > chunk) written = chunk;
                ptr += written;
                remaining -= written;
                totalDone += written;
                if (FAILED(hr) || written == 0)
                {
                    if (ProcessedSize) *ProcessedSize = totalDone;
                    return FAILED(hr) ? hr : E_FAIL;
                }
            }
            if (ProcessedSize) *ProcessedSize = totalDone;
            return S_OK;
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerContext* m_Ctx;
    };

    // -------------------------------------------------------------------------
    // Proxy IArchiveExtractCallback inside Worker
    // -------------------------------------------------------------------------
    class CWorkerExtractCallback final
        : public IArchiveExtractCallback
        , public ICryptoGetTextPassword
        , public IArchiveExtractCallbackMessage2
        , public ICompressProgressInfo
    {
    public:
        CWorkerExtractCallback(
            WorkerContext* ctx,
            bool hasPassword,
            bool hasMessage2,
            bool hasCompressProgress)
            : m_Ctx(ctx)
            , m_HasPassword(hasPassword)
            , m_HasMessage2(hasMessage2)
            , m_HasCompressProgress(hasCompressProgress)
        {
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IProgress) ||
                riid == __uuidof(IArchiveExtractCallback))
            {
                *ppv = static_cast<IArchiveExtractCallback*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasPassword && riid == __uuidof(ICryptoGetTextPassword))
            {
                *ppv = static_cast<ICryptoGetTextPassword*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasMessage2 && riid == __uuidof(IArchiveExtractCallbackMessage2))
            {
                *ppv = static_cast<IArchiveExtractCallbackMessage2*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasCompressProgress && riid == __uuidof(ICompressProgressInfo))
            {
                *ppv = static_cast<ICompressProgressInfo*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        HRESULT STDMETHODCALLTYPE SetTotal(UINT64 Total) override
        {
            WireWriter w;
            w.WriteU64(Total);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbExtractSetTotal, w.Data, resp))
            {
                return E_ABORT;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE SetCompleted(const PUINT64 CompleteValue) override
        {
            WireWriter w;
            w.WriteU8(CompleteValue ? 1 : 0);
            w.WriteU64(CompleteValue ? *CompleteValue : 0);
            std::vector<uint8_t> resp;
            if (!m_Ctx->TryCallBrokerProgress(MsgType::CbExtractSetCompleted, w.Data, resp))
            {
                return S_OK;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetRatioInfo(const PUINT64 InSize, const PUINT64 OutSize) override
        {
            WireWriter w;
            w.WriteU8(InSize ? 1 : 0);
            w.WriteU64(InSize ? *InSize : 0);
            w.WriteU8(OutSize ? 1 : 0);
            w.WriteU64(OutSize ? *OutSize : 0);
            std::vector<uint8_t> resp;
            if (!m_Ctx->TryCallBrokerProgress(MsgType::CbExtractSetRatio, w.Data, resp))
            {
                return S_OK;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetStream(UINT32 Index, ISequentialOutStream** OutStream, INT32 AskExtractMode) override
        {
            if (!OutStream) return E_POINTER;
            *OutStream = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            w.WriteI32(AskExtractMode);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbExtractGetStream, w.Data, resp))
            {
                return E_ABORT;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint8_t hasOut = 0;
            if (!r.ReadHr(hr) || !r.ReadU8(hasOut))
            {
                return E_FAIL;
            }
            if (SUCCEEDED(hr) && hasOut)
            {
                *OutStream = new CWorkerExtractOutStream(m_Ctx);
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE PrepareOperation(INT32 AskExtractMode) override
        {
            WireWriter w;
            w.WriteI32(AskExtractMode);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbExtractPrepareOp, w.Data, resp))
            {
                return E_ABORT;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE SetOperationResult(INT32 OperationResult) override
        {
            WireWriter w;
            w.WriteI32(OperationResult);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbExtractSetOpResult, w.Data, resp))
            {
                return E_ABORT;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(BSTR* Password) override
        {
            if (!Password) return E_POINTER;
            *Password = nullptr;
            std::vector<uint8_t> req;
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbCryptoGetPassword, req, resp))
            {
                return E_ABORT;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadBstr(*Password))
            {
                return E_FAIL;
            }
            if (!resp.empty())
            {
                ::SecureZeroMemory(resp.data(), resp.size());
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE ReportExtractResult(UINT32 IndexType, UINT32 Index, INT32 OpRes) override
        {
            WireWriter w;
            w.WriteU32(IndexType);
            w.WriteU32(Index);
            w.WriteI32(OpRes);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbExtractReportResult, w.Data, resp))
            {
                return E_ABORT;
            }
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerContext* m_Ctx;
        bool m_HasPassword;
        bool m_HasMessage2;
        bool m_HasCompressProgress;
    };

    // -------------------------------------------------------------------------
    // Proxy IOutStream + IArchiveUpdateCallback for updating existing archives
    // -------------------------------------------------------------------------
    class CWorkerOutStream final : public IOutStream
    {
    public:
        CWorkerOutStream(WorkerContext* ctx, uint32_t streamId, bool seekable)
            : m_Ctx(ctx), m_StreamId(streamId), m_Seekable(seekable)
        {
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(ISequentialOutStream))
            {
                *ppv = static_cast<ISequentialOutStream*>(this);
                AddRef();
                return S_OK;
            }
            if (m_Seekable && riid == __uuidof(IOutStream))
            {
                *ppv = static_cast<IOutStream*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        HRESULT STDMETHODCALLTYPE Write(LPCVOID Data, UINT32 Size, PUINT32 ProcessedSize) override
        {
            if (ProcessedSize) *ProcessedSize = 0;
            if (Size == 0) return S_OK;
            const uint8_t* ptr = static_cast<const uint8_t*>(Data);
            UINT32 remaining = Size;
            UINT32 totalDone = 0;
            while (remaining > 0)
            {
                const UINT32 chunk = (remaining > kStreamChunkBytes) ? kStreamChunkBytes : remaining;
                WireWriter w;
                w.WriteU32(m_StreamId);
                w.WriteBytes(ptr, chunk);
                std::vector<uint8_t> resp;
                if (!m_Ctx->CallBrokerCallback(MsgType::CbOutStreamWrite, w.Data, resp))
                {
                    if (ProcessedSize) *ProcessedSize = totalDone;
                    return E_ABORT;
                }
                WireReader r(resp);
                HRESULT hr = E_FAIL;
                uint32_t written = 0;
                if (!r.ReadHr(hr) || !r.ReadU32(written))
                {
                    if (ProcessedSize) *ProcessedSize = totalDone;
                    return E_FAIL;
                }
                if (written > chunk) written = chunk;
                ptr += written;
                remaining -= written;
                totalDone += written;
                if (FAILED(hr) || written == 0)
                {
                    if (ProcessedSize) *ProcessedSize = totalDone;
                    return FAILED(hr) ? hr : E_FAIL;
                }
            }
            if (ProcessedSize) *ProcessedSize = totalDone;
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE Seek(INT64 Offset, UINT32 SeekOrigin, PUINT64 NewPosition) override
        {
            WireWriter w;
            w.WriteU32(m_StreamId);
            w.WriteI64(Offset);
            w.WriteU32(SeekOrigin);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbOutStreamSeek, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint64_t newPos = 0;
            if (!r.ReadHr(hr) || !r.ReadU64(newPos))
            {
                return E_FAIL;
            }
            if (NewPosition) *NewPosition = newPos;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE SetSize(UINT64 NewSize) override
        {
            WireWriter w;
            w.WriteU32(m_StreamId);
            w.WriteU64(NewSize);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbOutStreamSetSize, w.Data, resp))
            {
                return E_FAIL;
            }
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerContext* m_Ctx;
        uint32_t m_StreamId;
        bool m_Seekable;
    };

    class CWorkerUpdateCallback final
        : public IArchiveUpdateCallback2
        , public IArchiveUpdateCallbackFile
        , public ICryptoGetTextPassword2
        , public ICompressProgressInfo
    {
    public:
        CWorkerUpdateCallback(
            WorkerContext* ctx,
            bool hasPassword2,
            bool hasUpdateCb2,
            bool hasUpdateFile,
            bool hasCompressProgress)
            : m_Ctx(ctx)
            , m_HasPassword2(hasPassword2)
            , m_HasUpdateCb2(hasUpdateCb2)
            , m_HasUpdateFile(hasUpdateFile)
            , m_HasCompressProgress(hasCompressProgress)
        {
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IProgress) ||
                riid == __uuidof(IArchiveUpdateCallback))
            {
                *ppv = static_cast<IArchiveUpdateCallback*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasUpdateCb2 && riid == __uuidof(IArchiveUpdateCallback2))
            {
                *ppv = static_cast<IArchiveUpdateCallback2*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasUpdateFile && riid == __uuidof(IArchiveUpdateCallbackFile))
            {
                *ppv = static_cast<IArchiveUpdateCallbackFile*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasPassword2 && riid == __uuidof(ICryptoGetTextPassword2))
            {
                *ppv = static_cast<ICryptoGetTextPassword2*>(this);
                AddRef();
                return S_OK;
            }
            if (m_HasCompressProgress && riid == __uuidof(ICompressProgressInfo))
            {
                *ppv = static_cast<ICompressProgressInfo*>(this);
                AddRef();
                return S_OK;
            }
            return E_NOINTERFACE;
        }

        ULONG STDMETHODCALLTYPE AddRef() override { return ++m_RefCount; }
        ULONG STDMETHODCALLTYPE Release() override
        {
            ULONG c = --m_RefCount;
            if (c == 0) delete this;
            return c;
        }

        HRESULT STDMETHODCALLTYPE SetTotal(UINT64 Total) override
        {
            WireWriter w;
            w.WriteU64(Total);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateSetTotal, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE SetCompleted(const PUINT64 CompleteValue) override
        {
            WireWriter w;
            w.WriteU8(CompleteValue ? 1 : 0);
            w.WriteU64(CompleteValue ? *CompleteValue : 0);
            std::vector<uint8_t> resp;
            if (!m_Ctx->TryCallBrokerProgress(MsgType::CbUpdateSetCompleted, w.Data, resp)) return S_OK;
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetRatioInfo(const PUINT64 InSize, const PUINT64 OutSize) override
        {
            WireWriter w;
            w.WriteU8(InSize ? 1 : 0);
            w.WriteU64(InSize ? *InSize : 0);
            w.WriteU8(OutSize ? 1 : 0);
            w.WriteU64(OutSize ? *OutSize : 0);
            std::vector<uint8_t> resp;
            if (!m_Ctx->TryCallBrokerProgress(MsgType::CbUpdateSetRatio, w.Data, resp)) return S_OK;
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetUpdateItemInfo(UINT32 Index, INT32* NewData, INT32* NewProps, PUINT32 IndexInArchive) override
        {
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateGetItemInfo, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            int32_t nd = 0, np = 0;
            uint32_t idxInArc = 0;
            if (!r.ReadHr(hr) || !r.ReadI32(nd) || !r.ReadI32(np) || !r.ReadU32(idxInArc)) return E_FAIL;
            if (NewData) *NewData = nd;
            if (NewProps) *NewProps = np;
            if (IndexInArchive) *IndexInArchive = idxInArc;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetProperty(UINT32 Index, PROPID PropId, LPPROPVARIANT Value) override
        {
            if (!Value) return E_POINTER;
            ::PropVariantClear(Value);
            WireWriter w;
            w.WriteU32(Index);
            w.WriteU32(PropId);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateGetProp, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadPropVariant(*Value)) return E_FAIL;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetStream(UINT32 Index, ISequentialInStream** InStream) override
        {
            return GetStreamImpl(Index, InStream, false, 0);
        }

        HRESULT STDMETHODCALLTYPE GetStream2(UINT32 Index, ISequentialInStream** InStream, UINT32 NotifyOp) override
        {
            return GetStreamImpl(Index, InStream, true, NotifyOp);
        }

        HRESULT STDMETHODCALLTYPE SetOperationResult(INT32 OperationResult) override
        {
            WireWriter w;
            w.WriteI32(OperationResult);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateSetOpResult, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE ReportOperation(UINT32 IndexType, UINT32 Index, UINT32 NotifyOp) override
        {
            WireWriter w;
            w.WriteU32(IndexType);
            w.WriteU32(Index);
            w.WriteU32(NotifyOp);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateReportOp, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = S_OK;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE GetVolumeSize(UINT32 Index, PUINT64 Size) override
        {
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateGetVolSize, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint64_t sz = 0;
            if (!r.ReadHr(hr) || !r.ReadU64(sz)) return E_FAIL;
            if (Size) *Size = sz;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetVolumeStream(UINT32 Index, ISequentialOutStream** VolumeStream) override
        {
            if (!VolumeStream) return E_POINTER;
            *VolumeStream = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateGetVolStream, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t streamId = 0;
            uint8_t seekable = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(streamId) || !r.ReadU8(seekable)) return E_FAIL;
            if (SUCCEEDED(hr) && streamId != 0)
            {
                *VolumeStream = new CWorkerOutStream(m_Ctx, streamId, seekable != 0);
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword2(INT32* PasswordIsDefined, BSTR* Password) override
        {
            if (!PasswordIsDefined || !Password) return E_POINTER;
            *PasswordIsDefined = 0;
            *Password = nullptr;
            std::vector<uint8_t> req;
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbCryptoGetPassword2, req, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            int32_t defined = 0;
            if (!r.ReadHr(hr) || !r.ReadI32(defined) || !r.ReadBstr(*Password)) return E_FAIL;
            *PasswordIsDefined = defined;
            if (!resp.empty())
            {
                ::SecureZeroMemory(resp.data(), resp.size());
            }
            return hr;
        }

    private:
        HRESULT GetStreamImpl(UINT32 Index, ISequentialInStream** InStream, bool useV2, UINT32 notifyOp)
        {
            if (!InStream) return E_POINTER;
            *InStream = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            w.WriteU8(useV2 ? 1 : 0);
            w.WriteU32(notifyOp);
            std::vector<uint8_t> resp;
            if (!m_Ctx->CallBrokerCallback(MsgType::CbUpdateGetStream, w.Data, resp)) return E_ABORT;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t streamId = 0;
            uint8_t seekable = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(streamId) || !r.ReadU8(seekable)) return E_FAIL;
            if (SUCCEEDED(hr) && streamId != 0)
            {
                *InStream = new CWorkerInStream(m_Ctx, streamId, seekable != 0, true);
            }
            return hr;
        }

        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerContext* m_Ctx;
        bool m_HasPassword2;
        bool m_HasUpdateCb2;
        bool m_HasUpdateFile;
        bool m_HasCompressProgress;
    };

    // -------------------------------------------------------------------------
    // Main Worker Op Dispatcher
    // -------------------------------------------------------------------------
    bool WorkerContext::DispatchIncomingOp(MsgType type, const std::vector<uint8_t>& payload)
    {
        WireReader r(payload);
        WireWriter w;

        switch (type)
        {
        case MsgType::OpPing:
        {
            w.WriteHr(S_OK);
            w.WriteU32(kProtocolVersion);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpShutdown:
        {
            ShutdownRequested = true;
            ReleaseArchive();
            w.WriteHr(S_OK);
            SendFrame(PipeOut, MsgType::Response, w.Data);
            return false;
        }

        case MsgType::OpInit:
        {
            uint32_t ver = 0;
            std::wstring dllName;
            GUID clsid{};
            std::string allowH, blockH, allowC, blockC;
            if (!r.ReadU32(ver) || ver != kProtocolVersion ||
                !r.ReadWString(dllName) || !r.ReadGuid(clsid) ||
                !r.ReadString(allowH) || !r.ReadString(blockH) ||
                !r.ReadString(allowC) || !r.ReadString(blockC))
            {
                w.WriteHr(E_INVALIDARG);
                w.WriteU32(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }

            ::K7BaseSetPolicyOverridesForWorker(
                allowH.c_str(),
                blockH.c_str(),
                allowC.c_str(),
                blockC.c_str());

            ReleaseArchive();
            if (!Codecs)
            {
                Codecs = new CWorkerCodecs();
            }
            if (!Codecs->Initialize(dllName))
            {
                w.WriteHr(E_FAIL);
                w.WriteU32(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }

            // Lock down Win32k system calls permanently right after DLL initialization
            // and BEFORE any untrusted archive bytes are ever received over IPC.
            {
                PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY win32kPolicy{};
                win32kPolicy.DisallowWin32kSystemCalls = 1;
                ::SetProcessMitigationPolicy(
                    ProcessSystemCallDisablePolicy,
                    &win32kPolicy,
                    sizeof(win32kPolicy));
            }

            HRESULT hr = Codecs->CreateInArchiveFromDll(dllName, clsid, &Archive);
            uint32_t caps = 0;
            if (SUCCEEDED(hr) && Archive)
            {
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IArchiveOpenSeq), reinterpret_cast<void**>(&OpenSeq))) && OpenSeq)
                    caps |= kCapOpenSeq;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IArchiveAllowTail), reinterpret_cast<void**>(&AllowTail))) && AllowTail)
                    caps |= kCapAllowTail;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IArchiveKeepModeForNextOpen), reinterpret_cast<void**>(&KeepMode))) && KeepMode)
                    caps |= kCapKeepMode;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(ISetProperties), reinterpret_cast<void**>(&SetProps))) && SetProps)
                    caps |= kCapSetProperties;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IArchiveGetRawProps), reinterpret_cast<void**>(&RawProps))) && RawProps)
                    caps |= kCapGetRawProps;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IArchiveGetRootProps), reinterpret_cast<void**>(&RootProps))) && RootProps)
                    caps |= kCapGetRootProps;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IInArchiveGetStream), reinterpret_cast<void**>(&GetSubStream))) && GetSubStream)
                    caps |= kCapGetSubStream;
                if (SUCCEEDED(Archive->QueryInterface(__uuidof(IOutArchive), reinterpret_cast<void**>(&OutArchive))) && OutArchive)
                    caps |= kCapOutArchive;
            }
            w.WriteHr(hr);
            w.WriteU32(caps);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpSetProperties:
        {
            uint32_t numProps = 0;
            if (!r.ReadU32(numProps) || numProps > 4096)
            {
                w.WriteHr(E_INVALIDARG);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            std::vector<std::wstring> names(numProps);
            std::vector<const wchar_t*> namePtrs(numProps);
            std::vector<PROPVARIANT> values(numProps);
            bool ok = true;
            for (uint32_t i = 0; i < numProps; ++i)
            {
                ::PropVariantInit(&values[i]);
                if (!r.ReadWString(names[i]) || !r.ReadPropVariant(values[i]))
                {
                    ok = false;
                    break;
                }
                namePtrs[i] = names[i].c_str();
            }
            HRESULT hr = E_INVALIDARG;
            if (ok)
            {
                hr = SetProps
                    ? SetProps->SetProperties(
                        numProps ? namePtrs.data() : nullptr,
                        numProps ? values.data() : nullptr,
                        numProps)
                    : E_NOINTERFACE;
            }
            for (auto& pv : values) ::PropVariantClear(&pv);
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpAllowTail:
        {
            int32_t allow = 0;
            HRESULT hr = (r.ReadI32(allow) && AllowTail) ? AllowTail->AllowTail(allow) : E_NOINTERFACE;
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpKeepModeForNextOpen:
        {
            HRESULT hr = KeepMode ? KeepMode->KeepModeForNextOpen() : E_NOINTERFACE;
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpOpen:
        {
            uint32_t streamId = 0;
            uint8_t hasMaxCheck = 0;
            uint64_t maxCheckVal = 0;
            uint8_t hasOpenCb = 0, hasVolCb = 0, hasPwdCb = 0, hasSubArcCb = 0;
            if (!Archive || !r.ReadU32(streamId) || !r.ReadU8(hasMaxCheck) || !r.ReadU64(maxCheckVal) ||
                !r.ReadU8(hasOpenCb) || !r.ReadU8(hasVolCb) || !r.ReadU8(hasPwdCb) || !r.ReadU8(hasSubArcCb))
            {
                w.WriteHr(E_INVALIDARG);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            CWorkerInStream* inStream = new CWorkerInStream(this, streamId, true, false);
            CWorkerOpenCallback* openCb = hasOpenCb
                ? new CWorkerOpenCallback(this, hasVolCb != 0, hasPwdCb != 0, hasSubArcCb != 0)
                : nullptr;

            UINT64 maxCheckCopy = maxCheckVal;
            HRESULT hr = Archive->Open(inStream, hasMaxCheck ? &maxCheckCopy : nullptr, openCb);

            if (openCb) openCb->Release();
            inStream->Release();
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpOpenSeq:
        {
            uint32_t streamId = 0;
            if (!OpenSeq || !r.ReadU32(streamId))
            {
                w.WriteHr(E_NOINTERFACE);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            CWorkerInStream* seqStream = new CWorkerInStream(this, streamId, false, false);
            HRESULT hr = OpenSeq->OpenSeq(seqStream);
            seqStream->Release();
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpClose:
        {
            for (auto& kv : SubStreams)
            {
                if (kv.second) kv.second->Release();
            }
            SubStreams.clear();
            HRESULT hr = Archive ? Archive->Close() : S_OK;
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetNumberOfItems:
        {
            UINT32 num = 0;
            HRESULT hr = Archive ? Archive->GetNumberOfItems(&num) : E_FAIL;
            w.WriteHr(hr);
            w.WriteU32(num);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetProperty:
        {
            uint32_t index = 0;
            uint32_t propId = 0;
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            HRESULT hr = (Archive && r.ReadU32(index) && r.ReadU32(propId))
                ? Archive->GetProperty(index, propId, &pv)
                : E_INVALIDARG;
            w.WriteHr(hr);
            w.WritePropVariant(pv);
            ::PropVariantClear(&pv);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetArchiveProperty:
        {
            uint32_t propId = 0;
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            HRESULT hr = (Archive && r.ReadU32(propId))
                ? Archive->GetArchiveProperty(propId, &pv)
                : E_INVALIDARG;
            w.WriteHr(hr);
            w.WritePropVariant(pv);
            ::PropVariantClear(&pv);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetNumberOfProperties:
        {
            UINT32 num = 0;
            HRESULT hr = Archive ? Archive->GetNumberOfProperties(&num) : E_FAIL;
            w.WriteHr(hr);
            w.WriteU32(num);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetPropertyInfo:
        {
            uint32_t index = 0;
            BSTR name = nullptr;
            PROPID propId = 0;
            VARTYPE vt = VT_EMPTY;
            HRESULT hr = (Archive && r.ReadU32(index))
                ? Archive->GetPropertyInfo(index, &name, &propId, &vt)
                : E_INVALIDARG;
            w.WriteHr(hr);
            w.WriteBstr(name);
            w.WriteU32(propId);
            w.WriteU16(vt);
            if (name) ::SysFreeString(name);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetNumberOfArchiveProperties:
        {
            UINT32 num = 0;
            HRESULT hr = Archive ? Archive->GetNumberOfArchiveProperties(&num) : E_FAIL;
            w.WriteHr(hr);
            w.WriteU32(num);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetArchivePropertyInfo:
        {
            uint32_t index = 0;
            BSTR name = nullptr;
            PROPID propId = 0;
            VARTYPE vt = VT_EMPTY;
            HRESULT hr = (Archive && r.ReadU32(index))
                ? Archive->GetArchivePropertyInfo(index, &name, &propId, &vt)
                : E_INVALIDARG;
            w.WriteHr(hr);
            w.WriteBstr(name);
            w.WriteU32(propId);
            w.WriteU16(vt);
            if (name) ::SysFreeString(name);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetRawParent:
        {
            uint32_t index = 0;
            UINT32 parent = 0, parentType = 0;
            HRESULT hr = (RawProps && r.ReadU32(index))
                ? RawProps->GetParent(index, &parent, &parentType)
                : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WriteU32(parent);
            w.WriteU32(parentType);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetRawProp:
        {
            uint32_t index = 0, propId = 0;
            const void* data = nullptr;
            UINT32 dataSize = 0, propType = 0;
            HRESULT hr = (RawProps && r.ReadU32(index) && r.ReadU32(propId))
                ? RawProps->GetRawProp(index, propId, &data, &dataSize, &propType)
                : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WriteU32(propType);
            if (SUCCEEDED(hr) && data && dataSize > 0 && dataSize <= kMaxFrameBytes - 64)
            {
                w.WriteBytes(data, dataSize);
            }
            else
            {
                w.WriteU32(0);
            }
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetNumRawProps:
        {
            UINT32 num = 0;
            HRESULT hr = RawProps ? RawProps->GetNumRawProps(&num) : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WriteU32(num);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetRawPropInfo:
        {
            uint32_t index = 0;
            BSTR name = nullptr;
            PROPID propId = 0;
            HRESULT hr = (RawProps && r.ReadU32(index))
                ? RawProps->GetRawPropInfo(index, &name, &propId)
                : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WriteBstr(name);
            w.WriteU32(propId);
            if (name) ::SysFreeString(name);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetRootProp:
        {
            uint32_t propId = 0;
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            HRESULT hr = (RootProps && r.ReadU32(propId))
                ? RootProps->GetRootProp(propId, &pv)
                : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WritePropVariant(pv);
            ::PropVariantClear(&pv);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpGetRootRawProp:
        {
            uint32_t propId = 0;
            const void* data = nullptr;
            UINT32 dataSize = 0, propType = 0;
            HRESULT hr = (RootProps && r.ReadU32(propId))
                ? RootProps->GetRootRawProp(propId, &data, &dataSize, &propType)
                : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WriteU32(propType);
            if (SUCCEEDED(hr) && data && dataSize > 0 && dataSize <= kMaxFrameBytes - 64)
            {
                w.WriteBytes(data, dataSize);
            }
            else
            {
                w.WriteU32(0);
            }
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpSubStreamOpen:
        {
            uint32_t index = 0;
            if (!GetSubStream || !r.ReadU32(index))
            {
                w.WriteHr(E_NOINTERFACE);
                w.WriteU32(0);
                w.WriteU8(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            ISequentialInStream* sub = nullptr;
            HRESULT hr = GetSubStream->GetStream(index, &sub);
            uint32_t id = 0;
            uint8_t seekable = 0;
            if (SUCCEEDED(hr) && sub)
            {
                IInStream* testSeek = nullptr;
                if (SUCCEEDED(sub->QueryInterface(__uuidof(IInStream), reinterpret_cast<void**>(&testSeek))) && testSeek)
                {
                    seekable = 1;
                    testSeek->Release();
                }
                id = NextSubStreamId++;
                SubStreams[id] = sub;
            }
            w.WriteHr(hr);
            w.WriteU32(id);
            w.WriteU8(seekable);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpSubStreamRead:
        {
            uint32_t id = 0, maxSize = 0;
            if (!r.ReadU32(id) || !r.ReadU32(maxSize))
            {
                w.WriteHr(E_INVALIDARG);
                w.WriteU32(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            auto it = SubStreams.find(id);
            if (it == SubStreams.end() || !it->second)
            {
                w.WriteHr(E_HANDLE);
                w.WriteU32(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            if (maxSize > kStreamChunkBytes) maxSize = kStreamChunkBytes;
            std::vector<uint8_t> buf(maxSize);
            UINT32 processed = 0;
            HRESULT hr = it->second->Read(buf.data(), maxSize, &processed);
            if (processed > maxSize) processed = maxSize;
            w.WriteHr(hr);
            w.WriteBytes(buf.data(), processed);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpSubStreamSeek:
        {
            uint32_t id = 0, origin = 0;
            int64_t offset = 0;
            if (!r.ReadU32(id) || !r.ReadI64(offset) || !r.ReadU32(origin))
            {
                w.WriteHr(E_INVALIDARG);
                w.WriteU64(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            auto it = SubStreams.find(id);
            if (it == SubStreams.end() || !it->second)
            {
                w.WriteHr(E_HANDLE);
                w.WriteU64(0);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            IInStream* inStream = nullptr;
            HRESULT hr = it->second->QueryInterface(__uuidof(IInStream), reinterpret_cast<void**>(&inStream));
            UINT64 newPos = 0;
            if (SUCCEEDED(hr) && inStream)
            {
                hr = inStream->Seek(offset, origin, &newPos);
                inStream->Release();
            }
            w.WriteHr(hr);
            w.WriteU64(newPos);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpSubStreamClose:
        {
            uint32_t id = 0;
            if (r.ReadU32(id))
            {
                auto it = SubStreams.find(id);
                if (it != SubStreams.end())
                {
                    if (it->second) it->second->Release();
                    SubStreams.erase(it);
                }
            }
            w.WriteHr(S_OK);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpExtract:
        {
            uint32_t numItems = 0;
            int32_t testMode = 0;
            uint8_t hasPwd = 0, hasMsg2 = 0, hasCompProg = 0;
            if (!Archive || !r.ReadU32(numItems) || !r.ReadI32(testMode) ||
                !r.ReadU8(hasPwd) || !r.ReadU8(hasMsg2) || !r.ReadU8(hasCompProg))
            {
                w.WriteHr(E_INVALIDARG);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            std::vector<UINT32> indices;
            if (numItems != static_cast<uint32_t>(-1))
            {
                if (numItems > (kMaxFrameBytes / sizeof(UINT32)))
                {
                    w.WriteHr(E_INVALIDARG);
                    return SendFrame(PipeOut, MsgType::Response, w.Data);
                }
                indices.resize(numItems);
                if (numItems > 0 && !r.ReadRaw(indices.data(), static_cast<size_t>(numItems) * sizeof(UINT32)))
                {
                    w.WriteHr(E_INVALIDARG);
                    return SendFrame(PipeOut, MsgType::Response, w.Data);
                }
            }

            CWorkerExtractCallback* cb = new CWorkerExtractCallback(
                this, hasPwd != 0, hasMsg2 != 0, hasCompProg != 0);
            HRESULT hr = Archive->Extract(
                (numItems == static_cast<uint32_t>(-1)) ? nullptr : (indices.empty() ? nullptr : indices.data()),
                numItems,
                testMode != 0 ? TRUE : FALSE,
                cb);
            cb->Release();
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpOutGetFileTimeType:
        {
            UINT32 ftType = 0;
            HRESULT hr = OutArchive ? OutArchive->GetFileTimeType(&ftType) : E_NOINTERFACE;
            w.WriteHr(hr);
            w.WriteU32(ftType);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        case MsgType::OpOutUpdateItems:
        {
            uint32_t outStreamId = 0, numItems = 0;
            uint8_t seekableOut = 0, hasPwd2 = 0, hasCb2 = 0, hasFileCb = 0, hasCompProg = 0;
            if (!OutArchive || !r.ReadU32(outStreamId) || !r.ReadU8(seekableOut) || !r.ReadU32(numItems) ||
                !r.ReadU8(hasPwd2) || !r.ReadU8(hasCb2) || !r.ReadU8(hasFileCb) || !r.ReadU8(hasCompProg))
            {
                w.WriteHr(E_NOINTERFACE);
                return SendFrame(PipeOut, MsgType::Response, w.Data);
            }
            CWorkerOutStream* outStream = new CWorkerOutStream(this, outStreamId, seekableOut != 0);
            CWorkerUpdateCallback* cb = new CWorkerUpdateCallback(
                this, hasPwd2 != 0, hasCb2 != 0, hasFileCb != 0, hasCompProg != 0);
            HRESULT hr = OutArchive->UpdateItems(outStream, numItems, cb);
            cb->Release();
            outStream->Release();
            w.WriteHr(hr);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }

        default:
            w.WriteHr(E_NOTIMPL);
            return SendFrame(PipeOut, MsgType::Response, w.Data);
        }
    }

    bool ParseHexHandle(const wchar_t* text, HANDLE& outHandle)
    {
        if (!text || !*text) return false;
        wchar_t* end = nullptr;
        unsigned long long val = std::wcstoull(text, &end, 16);
        if (!end || *end != L'\0' || val == 0) return false;
        outHandle = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(val));
        return true;
    }
    std::vector<std::wstring> SplitSimpleArgs(const wchar_t* cmdLine)
    {
        std::vector<std::wstring> args;
        if (!cmdLine) return args;
        const wchar_t* p = cmdLine;
        while (*p)
        {
            while (*p == L' ' || *p == L'\t') ++p;
            if (!*p) break;
            std::wstring token;
            bool inQuotes = false;
            while (*p && (inQuotes || (*p != L' ' && *p != L'\t')))
            {
                if (*p == L'"')
                {
                    inQuotes = !inQuotes;
                }
                else
                {
                    token.push_back(*p);
                }
                ++p;
            }
            if (!token.empty())
            {
                args.push_back(std::move(token));
            }
        }
        return args;
    }
}

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR lpCmdLine, int)
{
    HANDLE pipeIn = INVALID_HANDLE_VALUE;
    HANDLE pipeOut = INVALID_HANDLE_VALUE;
    bool hasWorkerFlag = false;

    const std::vector<std::wstring> args = SplitSimpleArgs(lpCmdLine);
    for (const auto& arg : args)
    {
        if (arg == L"--ziptide-sandbox-worker")
        {
            hasWorkerFlag = true;
        }
        else if (arg.compare(0, 5, L"--in=") == 0)
        {
            ParseHexHandle(arg.c_str() + 5, pipeIn);
        }
        else if (arg.compare(0, 6, L"--out=") == 0)
        {
            ParseHexHandle(arg.c_str() + 6, pipeOut);
        }
    }

    if (!hasWorkerFlag || pipeIn == INVALID_HANDLE_VALUE || pipeOut == INVALID_HANDLE_VALUE)
    {
        return 2;
    }

    // Kernel mitigations (LPAC/AppContainer, ACG/ProhibitDynamicCode, NoChildProcess,
    // StrictHandleChecks, HeapTerminate, ImageLoadNoRemote/NoLowLabel, Job Object)
    // are already sealed at process creation time by the Broker.
    // Note: Do NOT call K7BaseInitialize() here because its DLL blocker uses Detours
    // (RWX patching), which kernel-enforced ACG intentionally prohibits.

    WorkerContext ctx{};
    ctx.PipeIn = pipeIn;
    ctx.PipeOut = pipeOut;
    ctx.MainThreadId = ::GetCurrentThreadId();

    for (;;)
    {
        MsgType type{};
        std::vector<uint8_t> payload;
        if (!RecvFrame(ctx.PipeIn, type, payload))
        {
            break;
        }
        if (!ctx.DispatchIncomingOp(type, payload))
        {
            break;
        }
    }

    ctx.ReleaseArchive();
    if (ctx.Codecs)
    {
        ctx.Codecs->UnloadAll();
        ctx.Codecs->Release();
        ctx.Codecs = nullptr;
    }
    ::CloseHandle(pipeIn);
    ::CloseHandle(pipeOut);
    return 0;
}
