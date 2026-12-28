/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.Broker.cpp
 * PURPOSE:    LPAC/AppContainer Sandbox Broker, IPC RPC engine, and Extraction Safety Gate
 *
 * LICENSE:    The MIT License
 */

#include "Ziptide.Sandbox.Broker.h"
#include "Ziptide.Sandbox.Protocol.h"
#include "Ziptide.Sandbox.RiskAnalyzer.h"
#include "Ziptide.Sandbox.SevenZipEx.h"

#include <K7Base.h>
#include <UserEnv.h>
#include <sddl.h>

#include <atomic>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

using namespace Ziptide::Sandbox;
using namespace Ziptide::Sandbox::Protocol;

namespace
{
    std::mutex g_DiagMutex;
    std::wstring g_LastBlockedReason;
    std::atomic<uint32_t> g_LastAchievedTier{ ZiptideSandboxTierInProcessGuarded };
    // Process-local cache of highest working isolation tier (0 = unknown/unprobed)
    std::atomic<uint32_t> g_CachedWorkingTier{ 0 };

    void RecordBlockedReason(const std::wstring& detail)
    {
        {
            std::lock_guard<std::mutex> lock(g_DiagMutex);
            g_LastBlockedReason = detail;
        }
        // Emit concise warning to stderr when attached (CLI / automated verification)
        HANDLE hErr = ::GetStdHandle(STD_ERROR_HANDLE);
        if (hErr && hErr != INVALID_HANDLE_VALUE)
        {
            std::wstring msg = L"Ziptide Security Policy: " + detail + L"\r\n";
            int utf8Len = ::WideCharToMultiByte(
                CP_UTF8, 0, msg.c_str(), static_cast<int>(msg.size()), nullptr, 0, nullptr, nullptr);
            if (utf8Len > 0)
            {
                std::string utf8(static_cast<size_t>(utf8Len), '\0');
                ::WideCharToMultiByte(
                    CP_UTF8, 0, msg.c_str(), static_cast<int>(msg.size()), utf8.data(), utf8Len, nullptr, nullptr);
                DWORD written = 0;
                ::WriteFile(hErr, utf8.data(), static_cast<DWORD>(utf8.size()), &written, nullptr);
            }
        }
    }

    std::string SerializeK7PolicyList(uint32_t kind)
    {
        UINT32 needed = ::K7BaseSerializePolicyListForWorker(kind, nullptr, 0);
        if (needed <= 1)
        {
            return {};
        }
        std::string buf(needed, '\0');
        ::K7BaseSerializePolicyListForWorker(kind, buf.data(), needed);
        if (!buf.empty() && buf.back() == '\0')
        {
            buf.pop_back();
        }
        return buf;
    }

    bool GetBrokerModuleDirectory(std::wstring& outDir)
    {
        HMODULE hSelf = nullptr;
        if (!::GetModuleHandleExW(
            GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            reinterpret_cast<LPCWSTR>(&GetBrokerModuleDirectory),
            &hSelf))
        {
            return false;
        }
        wchar_t path[MAX_PATH * 4]{};
        DWORD len = ::GetModuleFileNameW(hSelf, path, ARRAYSIZE(path));
        if (len == 0 || len >= ARRAYSIZE(path))
        {
            return false;
        }
        std::wstring full(path, len);
        const size_t slash = full.find_last_of(L"\\/");
        if (slash == std::wstring::npos)
        {
            return false;
        }
        outDir = full.substr(0, slash + 1);
        return true;
    }

    bool IsSafeVolumeFileName(const std::wstring& name)
    {
        if (name.empty() || name.size() > 260)
        {
            return false;
        }
        if (name == L"." || name == L".." || name.find(L"..") != std::wstring::npos)
        {
            return false;
        }
        for (wchar_t c : name)
        {
            if (c < 0x20u || c == L'\\' || c == L'/' || c == L':')
            {
                return false;
            }
        }
        return true;
    }

    uint64_t QueryStreamInputSize(IInStream* stream)
    {
        if (!stream)
        {
            return 0;
        }
        IStreamGetSize* getSize = nullptr;
        if (SUCCEEDED(stream->QueryInterface(__uuidof(IStreamGetSize), reinterpret_cast<void**>(&getSize))) && getSize)
        {
            UINT64 sz = 0;
            HRESULT hr = getSize->GetSize(&sz);
            getSize->Release();
            if (SUCCEEDED(hr))
            {
                return sz;
            }
        }
        UINT64 curPos = 0;
        if (FAILED(stream->Seek(0, STREAM_SEEK_CUR, &curPos)))
        {
            return 0;
        }
        UINT64 endPos = 0;
        HRESULT hr = stream->Seek(0, STREAM_SEEK_END, &endPos);
        stream->Seek(static_cast<INT64>(curPos), STREAM_SEEK_SET, nullptr);
        return SUCCEEDED(hr) ? endPos : 0;
    }

    ArchiveItemDescriptor QueryArchiveItemDescriptor(
        IInArchive* archive,
        IArchiveGetRawProps* rawProps,
        UINT32 index)
    {
        ArchiveItemDescriptor desc{};
        if (!archive)
        {
            return desc;
        }

        auto getBstrProp = [&](PROPID id, std::wstring& out, bool& nonEmpty)
        {
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            if (SUCCEEDED(archive->GetProperty(index, id, &pv)) && pv.vt == VT_BSTR && pv.bstrVal)
            {
                const UINT len = ::SysStringLen(pv.bstrVal);
                if (len > 0)
                {
                    out.assign(pv.bstrVal, len);
                    nonEmpty = true;
                }
            }
            ::PropVariantClear(&pv);
        };

        auto getBoolProp = [&](PROPID id, bool& out)
        {
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            if (SUCCEEDED(archive->GetProperty(index, id, &pv)) && pv.vt == VT_BOOL)
            {
                out = (pv.boolVal != VARIANT_FALSE);
            }
            ::PropVariantClear(&pv);
        };

        auto getU32Prop = [&](PROPID id, uint32_t& out)
        {
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            if (SUCCEEDED(archive->GetProperty(index, id, &pv)) && pv.vt == VT_UI4)
            {
                out = pv.ulVal;
            }
            ::PropVariantClear(&pv);
        };

        bool dummy = false;
        std::wstring linkBuf;
        getBstrProp(SevenZipArchivePath, desc.Path, dummy);
        getBoolProp(SevenZipArchiveIsDirectory, desc.IsDir);
        getBoolProp(SevenZipArchiveIsAlternateStream, desc.IsAltStream);
        getBstrProp(SevenZipArchiveSymbolicLink, linkBuf, desc.HasSymLink);
        linkBuf.clear();
        getBstrProp(SevenZipArchiveHardLink, linkBuf, desc.HasHardLink);
        linkBuf.clear();
        getBstrProp(SevenZipArchiveNtReparsePoint, linkBuf, desc.HasNtReparse);
        getU32Prop(SevenZipArchivePosixAttributes, desc.PosixAttrib);

        if (!desc.HasNtReparse && rawProps)
        {
            const void* rawData = nullptr;
            UINT32 rawSize = 0;
            UINT32 propType = 0;
            if (SUCCEEDED(rawProps->GetRawProp(index, SevenZipArchiveNtReparsePoint, &rawData, &rawSize, &propType)) &&
                rawData && rawSize > 0)
            {
                desc.HasNtReparse = true;
            }
        }
        return desc;
    }

    RiskVerdict EvaluateArchiveHeaderFromArchive(IInArchive* archive, const std::wstring& formatName, const RiskAnalyzer& analyzer)
    {
        if (!archive)
        {
            return {};
        }
        int64_t offset = 0;
        uint64_t tailSize = 0;
        {
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            if (SUCCEEDED(archive->GetArchiveProperty(SevenZipArchiveOffset, &pv)))
            {
                if (pv.vt == VT_UI8) offset = static_cast<int64_t>(pv.uhVal.QuadPart);
                else if (pv.vt == VT_I8) offset = pv.hVal.QuadPart;
                else if (pv.vt == VT_UI4) offset = static_cast<int64_t>(pv.ulVal);
                else if (pv.vt == VT_I4) offset = static_cast<int64_t>(pv.lVal);
            }
            ::PropVariantClear(&pv);
        }
        {
            PROPVARIANT pv{};
            ::PropVariantInit(&pv);
            if (SUCCEEDED(archive->GetArchiveProperty(SevenZipArchiveTailSize, &pv)))
            {
                if (pv.vt == VT_UI8) tailSize = pv.uhVal.QuadPart;
                else if (pv.vt == VT_UI4) tailSize = pv.ulVal;
            }
            ::PropVariantClear(&pv);
        }
        return analyzer.EvaluateArchiveHeader(formatName, offset, tailSize);
    }

    // -------------------------------------------------------------------------
    // Worker Process Handle Wrapper & 3-Tier Windows Isolation Launcher
    // -------------------------------------------------------------------------
    struct WorkerProcess
    {
        HANDLE Process = nullptr;
        HANDLE Job = nullptr;
        HANDLE PipeWrite = INVALID_HANDLE_VALUE; // Broker -> Worker
        HANDLE PipeRead = INVALID_HANDLE_VALUE;  // Worker -> Broker
        uint32_t Tier = ZiptideSandboxTierInProcessGuarded;

        WorkerProcess() = default;
        WorkerProcess(const WorkerProcess&) = delete;
        WorkerProcess& operator=(const WorkerProcess&) = delete;

        WorkerProcess(WorkerProcess&& other) noexcept
            : Process(other.Process)
            , Job(other.Job)
            , PipeWrite(other.PipeWrite)
            , PipeRead(other.PipeRead)
            , Tier(other.Tier)
        {
            other.Process = nullptr;
            other.Job = nullptr;
            other.PipeWrite = INVALID_HANDLE_VALUE;
            other.PipeRead = INVALID_HANDLE_VALUE;
            other.Tier = ZiptideSandboxTierInProcessGuarded;
        }

        WorkerProcess& operator=(WorkerProcess&& other) noexcept
        {
            if (this != &other)
            {
                TerminateAndClose();
                Process = other.Process;
                Job = other.Job;
                PipeWrite = other.PipeWrite;
                PipeRead = other.PipeRead;
                Tier = other.Tier;
                other.Process = nullptr;
                other.Job = nullptr;
                other.PipeWrite = INVALID_HANDLE_VALUE;
                other.PipeRead = INVALID_HANDLE_VALUE;
                other.Tier = ZiptideSandboxTierInProcessGuarded;
            }
            return *this;
        }

        ~WorkerProcess()
        {
            TerminateAndClose();
        }

        void TerminateAndClose()
        {
            if (PipeWrite != INVALID_HANDLE_VALUE)
            {
                ::CloseHandle(PipeWrite);
                PipeWrite = INVALID_HANDLE_VALUE;
            }
            if (PipeRead != INVALID_HANDLE_VALUE)
            {
                ::CloseHandle(PipeRead);
                PipeRead = INVALID_HANDLE_VALUE;
            }
            if (Job)
            {
                ::TerminateJobObject(Job, 1);
                ::CloseHandle(Job);
                Job = nullptr;
            }
            if (Process)
            {
                ::WaitForSingleObject(Process, 250);
                ::CloseHandle(Process);
                Process = nullptr;
            }
        }

        void GracefulShutdown()
        {
            if (PipeWrite != INVALID_HANDLE_VALUE && PipeRead != INVALID_HANDLE_VALUE)
            {
                std::vector<uint8_t> empty;
                SendFrame(PipeWrite, MsgType::OpShutdown, empty);
                MsgType rxType{};
                std::vector<uint8_t> rxPayload;
                RecvFrame(PipeRead, rxType, rxPayload);
            }
            if (Process)
            {
                ::WaitForSingleObject(Process, 500);
            }
            TerminateAndClose();
        }
    };

    bool AttachSandboxJobObject(HANDLE hProcess, uint32_t maxMemoryMB, HANDLE& outJob)
    {
        outJob = nullptr;
        HANDLE job = ::CreateJobObjectW(nullptr, nullptr);
        if (!job)
        {
            return false;
        }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.BasicLimitInformation.ActiveProcessLimit = 1;

        if (maxMemoryMB > 0)
        {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
            info.ProcessMemoryLimit = static_cast<SIZE_T>(maxMemoryMB) * 1024ull * 1024ull;
        }

        if (!::SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info, sizeof(info)) ||
            !::AssignProcessToJobObject(job, hProcess))
        {
            ::CloseHandle(job);
            return false;
        }
        outJob = job;
        return true;
    }

    bool LaunchWorkerAtTier(
        const std::wstring& workerExePath,
        const std::wstring& workDir,
        uint32_t tier,
        uint32_t maxMemoryMB,
        WorkerProcess& outWorker,
        DWORD& outError)
    {
        outError = ERROR_SUCCESS;
        outWorker.TerminateAndClose();

        SECURITY_ATTRIBUTES inheritableSa{};
        inheritableSa.nLength = sizeof(inheritableSa);
        inheritableSa.bInheritHandle = TRUE;

        HANDLE hChildIn = INVALID_HANDLE_VALUE;
        HANDLE hBrokerWrite = INVALID_HANDLE_VALUE;
        HANDLE hBrokerRead = INVALID_HANDLE_VALUE;
        HANDLE hChildOut = INVALID_HANDLE_VALUE;

        if (!::CreatePipe(&hChildIn, &hBrokerWrite, &inheritableSa, kStreamChunkBytes) ||
            !::CreatePipe(&hBrokerRead, &hChildOut, &inheritableSa, kStreamChunkBytes))
        {
            outError = ::GetLastError();
            if (hChildIn != INVALID_HANDLE_VALUE) ::CloseHandle(hChildIn);
            if (hBrokerWrite != INVALID_HANDLE_VALUE) ::CloseHandle(hBrokerWrite);
            if (hBrokerRead != INVALID_HANDLE_VALUE) ::CloseHandle(hBrokerRead);
            if (hChildOut != INVALID_HANDLE_VALUE) ::CloseHandle(hChildOut);
            return false;
        }

        // Prevent broker endpoints from being inherited
        ::SetHandleInformation(hBrokerWrite, HANDLE_FLAG_INHERIT, 0);
        ::SetHandleInformation(hBrokerRead, HANDLE_FLAG_INHERIT, 0);

        wchar_t cmdBuf[MAX_PATH * 4 + 128]{};
        ::swprintf_s(
            cmdBuf,
            L"\"%ls\" --ziptide-sandbox-worker --in=%llx --out=%llx",
            workerExePath.c_str(),
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hChildIn)),
            static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(hChildOut)));

        HANDLE inheritList[2] = { hChildIn, hChildOut };
        DWORD64 mitigationPolicy =
            PROCESS_CREATION_MITIGATION_POLICY_HEAP_TERMINATE_ALWAYS_ON |
            PROCESS_CREATION_MITIGATION_POLICY_STRICT_HANDLE_CHECKS_ALWAYS_ON |
            PROCESS_CREATION_MITIGATION_POLICY_PROHIBIT_DYNAMIC_CODE_ALWAYS_ON |
            PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_REMOTE_ALWAYS_ON |
            PROCESS_CREATION_MITIGATION_POLICY_IMAGE_LOAD_NO_LOW_LABEL_ALWAYS_ON;
        DWORD childProcPolicy = PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
        DWORD allAppPkgPolicy = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;

        PSID appContainerSid = nullptr;
        SECURITY_CAPABILITIES secCaps{};
        HANDLE restrictedToken = nullptr;

        DWORD attrCount = 3; // HANDLE_LIST + MITIGATION_POLICY + CHILD_PROCESS_POLICY
        if (tier == ZiptideSandboxTierLpac)
        {
            attrCount += 2; // SECURITY_CAPABILITIES + ALL_APPLICATION_PACKAGES_POLICY
        }
        else if (tier == ZiptideSandboxTierAppContainer)
        {
            attrCount += 1; // SECURITY_CAPABILITIES
        }

        SIZE_T attrSize = 0;
        ::InitializeProcThreadAttributeList(nullptr, attrCount, 0, &attrSize);
        std::vector<uint8_t> attrStorage(attrSize);
        LPPROC_THREAD_ATTRIBUTE_LIST attrList =
            reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrStorage.data());

        bool setupOk = (attrSize > 0) &&
            ::InitializeProcThreadAttributeList(attrList, attrCount, 0, &attrSize);

        if (setupOk)
        {
            setupOk =
                ::UpdateProcThreadAttribute(
                    attrList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                    inheritList, sizeof(inheritList), nullptr, nullptr) &&
                ::UpdateProcThreadAttribute(
                    attrList, 0, PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY,
                    &mitigationPolicy, sizeof(mitigationPolicy), nullptr, nullptr) &&
                ::UpdateProcThreadAttribute(
                    attrList, 0, PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,
                    &childProcPolicy, sizeof(childProcPolicy), nullptr, nullptr);
        }

        if (setupOk && (tier == ZiptideSandboxTierLpac || tier == ZiptideSandboxTierAppContainer))
        {
            HRESULT sidHr = ::CreateAppContainerProfile(
                L"BlueBlock.Ziptide.SandboxWorker",
                L"Ziptide LPAC Sandbox Worker",
                L"Zero-privilege isolated archive parser worker for Ziptide",
                nullptr,
                0,
                &appContainerSid);
            if (sidHr == HRESULT_FROM_WIN32(ERROR_ALREADY_EXISTS))
            {
                sidHr = ::DeriveAppContainerSidFromAppContainerName(
                    L"BlueBlock.Ziptide.SandboxWorker",
                    &appContainerSid);
            }
            if (FAILED(sidHr) || !appContainerSid)
            {
                setupOk = false;
                outError = static_cast<DWORD>(sidHr);
            }
            else
            {
                secCaps.AppContainerSid = appContainerSid;
                secCaps.Capabilities = nullptr;
                secCaps.CapabilityCount = 0;
                secCaps.Reserved = 0;
                setupOk = ::UpdateProcThreadAttribute(
                    attrList, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                    &secCaps, sizeof(secCaps), nullptr, nullptr) != FALSE;

                if (setupOk && tier == ZiptideSandboxTierLpac)
                {
                    setupOk = ::UpdateProcThreadAttribute(
                        attrList, 0, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
                        &allAppPkgPolicy, sizeof(allAppPkgPolicy), nullptr, nullptr) != FALSE;
                }
            }
        }
        else if (setupOk && tier == ZiptideSandboxTierRestrictedToken)
        {
            HANDLE curToken = nullptr;
            if (!::OpenProcessToken(
                ::GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
                &curToken))
            {
                setupOk = false;
                outError = ::GetLastError();
            }
            else
            {
                if (!::CreateRestrictedToken(
                    curToken,
                    DISABLE_MAX_PRIVILEGE | LUA_TOKEN,
                    0, nullptr, 0, nullptr, 0, nullptr,
                    &restrictedToken))
                {
                    setupOk = false;
                    outError = ::GetLastError();
                }
                ::CloseHandle(curToken);
            }

            if (setupOk && restrictedToken)
            {
                // Use Low Mandatory Integrity Level (S-1-16-4096) so ole32/oleaut32
                // initialize cleanly while blocking writes to Medium/High user objects.
                PSID lowIlSid = nullptr;
                if (::ConvertStringSidToSidW(L"S-1-16-4096", &lowIlSid))
                {
                    TOKEN_MANDATORY_LABEL tml{};
                    tml.Label.Attributes = SE_GROUP_INTEGRITY;
                    tml.Label.Sid = lowIlSid;
                    ::SetTokenInformation(
                        restrictedToken,
                        TokenIntegrityLevel,
                        &tml,
                        sizeof(tml) + ::GetLengthSid(lowIlSid));
                    ::LocalFree(lowIlSid);
                }
            }
        }

        PROCESS_INFORMATION pi{};
        BOOL created = FALSE;
        if (setupOk)
        {
            STARTUPINFOEXW si{};
            si.StartupInfo.cb = sizeof(si);
            si.lpAttributeList = attrList;

            const DWORD flags =
                CREATE_SUSPENDED |
                CREATE_NO_WINDOW |
                EXTENDED_STARTUPINFO_PRESENT;

            if (tier == ZiptideSandboxTierRestrictedToken && restrictedToken)
            {
                created = ::CreateProcessAsUserW(
                    restrictedToken,
                    workerExePath.c_str(),
                    cmdBuf,
                    nullptr,
                    nullptr,
                    TRUE,
                    flags,
                    nullptr,
                    workDir.c_str(),
                    &si.StartupInfo,
                    &pi);
            }
            else
            {
                created = ::CreateProcessW(
                    workerExePath.c_str(),
                    cmdBuf,
                    nullptr,
                    nullptr,
                    TRUE,
                    flags,
                    nullptr,
                    workDir.c_str(),
                    &si.StartupInfo,
                    &pi);
            }
            if (!created)
            {
                outError = ::GetLastError();
            }
        }
        else if (outError == ERROR_SUCCESS)
        {
            outError = ::GetLastError();
        }

        if (attrSize > 0) ::DeleteProcThreadAttributeList(attrList);
        if (appContainerSid) ::FreeSid(appContainerSid);
        if (restrictedToken) ::CloseHandle(restrictedToken);

        // Close broker's copy of child pipe handles immediately so broken pipes detect worker death
        ::CloseHandle(hChildIn);
        ::CloseHandle(hChildOut);

        if (!created)
        {
            ::CloseHandle(hBrokerWrite);
            ::CloseHandle(hBrokerRead);
            return false;
        }

        HANDLE job = nullptr;
        if (!AttachSandboxJobObject(pi.hProcess, maxMemoryMB, job))
        {
            outError = ::GetLastError();
            ::TerminateProcess(pi.hProcess, 1);
            ::CloseHandle(pi.hThread);
            ::CloseHandle(pi.hProcess);
            ::CloseHandle(hBrokerWrite);
            ::CloseHandle(hBrokerRead);
            return false;
        }

        ::ResumeThread(pi.hThread);
        ::CloseHandle(pi.hThread);

        outWorker.Process = pi.hProcess;
        outWorker.Job = job;
        outWorker.PipeWrite = hBrokerWrite;
        outWorker.PipeRead = hBrokerRead;
        outWorker.Tier = tier;

        // Verify worker initialized cleanly and can communicate over IPC.
        // Guard the initial OpPing reply with a bounded timeout so a worker stalled
        // during LPAC/AppContainer loader init (e.g., portable folder without LPAC ACL)
        // cleanly falls back to the next tier instead of hanging indefinitely.
        std::vector<uint8_t> empty;
        MsgType rxType{};
        std::vector<uint8_t> rxPayload;
        bool handshakeReady = false;
        if (SendFrame(outWorker.PipeWrite, MsgType::OpPing, empty))
        {
            constexpr ULONGLONG kStartupHandshakeTimeoutMs = 3000;
            const ULONGLONG startTick = ::GetTickCount64();
            while (true)
            {
                DWORD bytesAvail = 0;
                if (!::PeekNamedPipe(outWorker.PipeRead, nullptr, 0, nullptr, &bytesAvail, nullptr))
                {
                    break;
                }
                if (bytesAvail > 0)
                {
                    handshakeReady = true;
                    break;
                }
                if (::WaitForSingleObject(outWorker.Process, 0) == WAIT_OBJECT_0)
                {
                    break;
                }
                if (::GetTickCount64() - startTick >= kStartupHandshakeTimeoutMs)
                {
                    outError = ERROR_TIMEOUT;
                    break;
                }
                ::Sleep(10);
            }
        }

        if (!handshakeReady ||
            !RecvFrame(outWorker.PipeRead, rxType, rxPayload) ||
            rxType != MsgType::Response)
        {
            DWORD exitCode = ERROR_GEN_FAILURE;
            ::WaitForSingleObject(outWorker.Process, 250);
            ::GetExitCodeProcess(outWorker.Process, &exitCode);
            if (outError == ERROR_SUCCESS)
            {
                outError = (exitCode != 0 && exitCode != STILL_ACTIVE) ? exitCode : ERROR_BROKEN_PIPE;
            }
            outWorker.TerminateAndClose();
            return false;
        }

        WireReader r(rxPayload);
        HRESULT pingHr = E_FAIL;
        uint32_t ver = 0;
        if (!r.ReadHr(pingHr) || FAILED(pingHr) || !r.ReadU32(ver) || ver != kProtocolVersion)
        {
            outError = ERROR_INVALID_DATA;
            outWorker.TerminateAndClose();
            return false;
        }

        return true;
    }

    bool LaunchBestIsolatedWorker(
        uint32_t sandboxMode,
        uint32_t maxMemoryMB,
        WorkerProcess& outWorker,
        DWORD& outLastError)
    {
        outLastError = ERROR_SUCCESS;
        std::wstring baseDir;
        if (!GetBrokerModuleDirectory(baseDir))
        {
            outLastError = ERROR_MOD_NOT_FOUND;
            return false;
        }
        std::wstring workerPath = baseDir + L"Ziptide.Sandbox.Worker.exe";
        if (::GetFileAttributesW(workerPath.c_str()) == INVALID_FILE_ATTRIBUTES)
        {
            outLastError = ERROR_FILE_NOT_FOUND;
            return false;
        }

        // Candidate isolation tiers in descending order of strength.
        // Enforce mode strictly requires AppContainer or LPAC.
        std::vector<uint32_t> tiers;
        const uint32_t cached = g_CachedWorkingTier.load(std::memory_order_relaxed);
        if (sandboxMode == K7_BASE_SANDBOX_MODE_ENFORCE)
        {
            if (cached == ZiptideSandboxTierAppContainer)
            {
                tiers = { ZiptideSandboxTierAppContainer, ZiptideSandboxTierLpac };
            }
            else
            {
                tiers = { ZiptideSandboxTierLpac, ZiptideSandboxTierAppContainer };
            }
        }
        else
        {
            if (cached == ZiptideSandboxTierAppContainer)
            {
                tiers = { ZiptideSandboxTierAppContainer, ZiptideSandboxTierRestrictedToken };
            }
            else if (cached == ZiptideSandboxTierRestrictedToken)
            {
                tiers = { ZiptideSandboxTierRestrictedToken };
            }
            else
            {
                tiers = {
                    ZiptideSandboxTierLpac,
                    ZiptideSandboxTierAppContainer,
                    ZiptideSandboxTierRestrictedToken
                };
            }
        }

        for (uint32_t tier : tiers)
        {
            DWORD err = ERROR_SUCCESS;
            if (LaunchWorkerAtTier(workerPath, baseDir, tier, maxMemoryMB, outWorker, err))
            {
                g_CachedWorkingTier.store(tier, std::memory_order_relaxed);
                g_LastAchievedTier.store(tier, std::memory_order_relaxed);
                return true;
            }
            outLastError = err;
        }
        return false;
    }

    // -------------------------------------------------------------------------
    // Guarded In-Process Fallback (enforces exact same RiskAnalyzer & GPO gates)
    // -------------------------------------------------------------------------
    class CGuardedOutStream final : public ISequentialOutStream
    {
    public:
        CGuardedOutStream(
            ISequentialOutStream* inner,
            RiskAnalyzer* analyzer,
            bool* blockedFlag)
            : m_Inner(inner)
            , m_Analyzer(analyzer)
            , m_BlockedFlag(blockedFlag)
        {
            if (m_Inner) m_Inner->AddRef();
        }

        ~CGuardedOutStream()
        {
            if (m_Inner) m_Inner->Release();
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
            if (*m_BlockedFlag) return E_ACCESSDENIED;
            if (Size > 0)
            {
                RiskVerdict v = m_Analyzer->AccountExtractedBytes(Size);
                if (v.Blocked)
                {
                    *m_BlockedFlag = true;
                    RecordBlockedReason(v.Detail);
                    return E_ACCESSDENIED;
                }
            }
            return m_Inner->Write(Data, Size, ProcessedSize);
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        ISequentialOutStream* m_Inner;
        RiskAnalyzer* m_Analyzer;
        bool* m_BlockedFlag;
    };

    class CGuardedExtractCallback final
        : public IArchiveExtractCallback
        , public ICryptoGetTextPassword
        , public IArchiveExtractCallbackMessage2
        , public ICompressProgressInfo
    {
    public:
        CGuardedExtractCallback(
            IInArchive* archive,
            IArchiveGetRawProps* rawProps,
            IArchiveExtractCallback* inner,
            RiskAnalyzer* analyzer,
            bool testMode)
            : m_Archive(archive)
            , m_RawProps(rawProps)
            , m_Inner(inner)
            , m_Analyzer(analyzer)
            , m_TestMode(testMode)
        {
            if (m_Inner)
            {
                m_Inner->AddRef();
                m_Inner->QueryInterface(__uuidof(ICryptoGetTextPassword), reinterpret_cast<void**>(&m_Pwd));
                m_Inner->QueryInterface(__uuidof(IArchiveExtractCallbackMessage2), reinterpret_cast<void**>(&m_Msg2));
                m_Inner->QueryInterface(__uuidof(ICompressProgressInfo), reinterpret_cast<void**>(&m_CompProg));
            }
        }

        ~CGuardedExtractCallback()
        {
            if (m_CompProg) m_CompProg->Release();
            if (m_Msg2) m_Msg2->Release();
            if (m_Pwd) m_Pwd->Release();
            if (m_Inner) m_Inner->Release();
        }

        bool WasBlocked() const { return m_Blocked; }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IProgress) || riid == __uuidof(IArchiveExtractCallback))
            {
                *ppv = static_cast<IArchiveExtractCallback*>(this);
                AddRef();
                return S_OK;
            }
            if (m_Pwd && riid == __uuidof(ICryptoGetTextPassword))
            {
                *ppv = static_cast<ICryptoGetTextPassword*>(this);
                AddRef();
                return S_OK;
            }
            if (m_Msg2 && riid == __uuidof(IArchiveExtractCallbackMessage2))
            {
                *ppv = static_cast<IArchiveExtractCallbackMessage2*>(this);
                AddRef();
                return S_OK;
            }
            if (m_CompProg && riid == __uuidof(ICompressProgressInfo))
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
            return m_Inner ? m_Inner->SetTotal(Total) : S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetCompleted(const PUINT64 CompleteValue) override
        {
            if (m_Blocked) return E_ACCESSDENIED;
            return m_Inner ? m_Inner->SetCompleted(CompleteValue) : S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetRatioInfo(const PUINT64 InSize, const PUINT64 OutSize) override
        {
            if (m_Blocked) return E_ACCESSDENIED;
            return m_CompProg ? m_CompProg->SetRatioInfo(InSize, OutSize) : S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetStream(UINT32 Index, ISequentialOutStream** OutStream, INT32 AskExtractMode) override
        {
            if (!OutStream) return E_POINTER;
            *OutStream = nullptr;
            if (m_Blocked) return E_ACCESSDENIED;

            if (!m_TestMode && AskExtractMode == SevenZipExtractAskModeExtract)
            {
                ArchiveItemDescriptor desc = QueryArchiveItemDescriptor(m_Archive, m_RawProps, Index);
                RiskVerdict v = m_Analyzer->EvaluateItemForExtract(desc);
                if (v.Blocked)
                {
                    m_Blocked = true;
                    RecordBlockedReason(v.Detail);
                    return E_ACCESSDENIED;
                }
            }

            ISequentialOutStream* innerOut = nullptr;
            HRESULT hr = m_Inner->GetStream(Index, &innerOut, AskExtractMode);
            if (SUCCEEDED(hr) && innerOut)
            {
                if (!m_TestMode && AskExtractMode == SevenZipExtractAskModeExtract)
                {
                    *OutStream = new CGuardedOutStream(innerOut, m_Analyzer, &m_Blocked);
                    innerOut->Release();
                }
                else
                {
                    *OutStream = innerOut;
                }
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE PrepareOperation(INT32 AskExtractMode) override
        {
            if (m_Blocked) return E_ACCESSDENIED;
            return m_Inner->PrepareOperation(AskExtractMode);
        }

        HRESULT STDMETHODCALLTYPE SetOperationResult(INT32 OperationResult) override
        {
            if (m_Blocked) return E_ACCESSDENIED;
            return m_Inner->SetOperationResult(OperationResult);
        }

        HRESULT STDMETHODCALLTYPE CryptoGetTextPassword(BSTR* Password) override
        {
            return m_Pwd ? m_Pwd->CryptoGetTextPassword(Password) : E_NOTIMPL;
        }

        HRESULT STDMETHODCALLTYPE ReportExtractResult(UINT32 IndexType, UINT32 Index, INT32 OpRes) override
        {
            return m_Msg2 ? m_Msg2->ReportExtractResult(IndexType, Index, OpRes) : S_OK;
        }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        IInArchive* m_Archive;
        IArchiveGetRawProps* m_RawProps;
        IArchiveExtractCallback* m_Inner;
        ICryptoGetTextPassword* m_Pwd = nullptr;
        IArchiveExtractCallbackMessage2* m_Msg2 = nullptr;
        ICompressProgressInfo* m_CompProg = nullptr;
        RiskAnalyzer* m_Analyzer;
        bool m_TestMode;
        bool m_Blocked = false;
    };

    class CGuardedInArchive final
        : public IInArchive
        , public IArchiveOpenSeq
        , public IArchiveAllowTail
        , public IArchiveKeepModeForNextOpen
        , public ISetProperties
        , public ISetCompressCodecsInfo
        , public IArchiveGetRawProps
        , public IArchiveGetRootProps
        , public IInArchiveGetStream
        , public IOutArchive
    {
    public:
        CGuardedInArchive(IInArchive* inner, const std::wstring& formatName)
            : m_Inner(inner)
            , m_FormatName(formatName)
            , m_Analyzer(RiskAnalyzer::LoadFromK7BasePolicies())
        {
            if (m_Inner)
            {
                m_Inner->AddRef();
                m_Inner->QueryInterface(__uuidof(IArchiveOpenSeq), reinterpret_cast<void**>(&m_OpenSeq));
                m_Inner->QueryInterface(__uuidof(IArchiveAllowTail), reinterpret_cast<void**>(&m_AllowTail));
                m_Inner->QueryInterface(__uuidof(IArchiveKeepModeForNextOpen), reinterpret_cast<void**>(&m_KeepMode));
                m_Inner->QueryInterface(__uuidof(ISetProperties), reinterpret_cast<void**>(&m_SetProps));
                m_Inner->QueryInterface(__uuidof(ISetCompressCodecsInfo), reinterpret_cast<void**>(&m_SetCodecs));
                m_Inner->QueryInterface(__uuidof(IArchiveGetRawProps), reinterpret_cast<void**>(&m_RawProps));
                m_Inner->QueryInterface(__uuidof(IArchiveGetRootProps), reinterpret_cast<void**>(&m_RootProps));
                m_Inner->QueryInterface(__uuidof(IInArchiveGetStream), reinterpret_cast<void**>(&m_GetSubStream));
                m_Inner->QueryInterface(__uuidof(IOutArchive), reinterpret_cast<void**>(&m_OutArchive));
            }
        }

        ~CGuardedInArchive()
        {
            if (m_OutArchive) m_OutArchive->Release();
            if (m_GetSubStream) m_GetSubStream->Release();
            if (m_RootProps) m_RootProps->Release();
            if (m_RawProps) m_RawProps->Release();
            if (m_SetCodecs) m_SetCodecs->Release();
            if (m_SetProps) m_SetProps->Release();
            if (m_KeepMode) m_KeepMode->Release();
            if (m_AllowTail) m_AllowTail->Release();
            if (m_OpenSeq) m_OpenSeq->Release();
            if (m_Inner) m_Inner->Release();
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IInArchive))
            {
                *ppv = static_cast<IInArchive*>(this); AddRef(); return S_OK;
            }
            if (m_OpenSeq && riid == __uuidof(IArchiveOpenSeq))
            {
                *ppv = static_cast<IArchiveOpenSeq*>(this); AddRef(); return S_OK;
            }
            if (m_AllowTail && riid == __uuidof(IArchiveAllowTail))
            {
                *ppv = static_cast<IArchiveAllowTail*>(this); AddRef(); return S_OK;
            }
            if (m_KeepMode && riid == __uuidof(IArchiveKeepModeForNextOpen))
            {
                *ppv = static_cast<IArchiveKeepModeForNextOpen*>(this); AddRef(); return S_OK;
            }
            if (m_SetProps && riid == __uuidof(ISetProperties))
            {
                *ppv = static_cast<ISetProperties*>(this); AddRef(); return S_OK;
            }
            if (m_SetCodecs && riid == __uuidof(ISetCompressCodecsInfo))
            {
                *ppv = static_cast<ISetCompressCodecsInfo*>(this); AddRef(); return S_OK;
            }
            if (m_RawProps && riid == __uuidof(IArchiveGetRawProps))
            {
                *ppv = static_cast<IArchiveGetRawProps*>(this); AddRef(); return S_OK;
            }
            if (m_RootProps && riid == __uuidof(IArchiveGetRootProps))
            {
                *ppv = static_cast<IArchiveGetRootProps*>(this); AddRef(); return S_OK;
            }
            if (m_GetSubStream && riid == __uuidof(IInArchiveGetStream))
            {
                *ppv = static_cast<IInArchiveGetStream*>(this); AddRef(); return S_OK;
            }
            if (m_OutArchive && riid == __uuidof(IOutArchive))
            {
                *ppv = static_cast<IOutArchive*>(this); AddRef(); return S_OK;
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

        // IInArchive
        HRESULT STDMETHODCALLTYPE Open(IInStream* Stream, const PUINT64 MaxCheckStartPosition, IArchiveOpenCallback* OpenCallback) override
        {
            m_ArchiveInputBytes = QueryStreamInputSize(Stream);
            return m_Inner->Open(Stream, MaxCheckStartPosition, OpenCallback);
        }

        HRESULT STDMETHODCALLTYPE Close() override { return m_Inner->Close(); }
        HRESULT STDMETHODCALLTYPE GetNumberOfItems(PUINT32 NumItems) override { return m_Inner->GetNumberOfItems(NumItems); }
        HRESULT STDMETHODCALLTYPE GetProperty(UINT32 Index, PROPID PropId, LPPROPVARIANT Value) override { return m_Inner->GetProperty(Index, PropId, Value); }
        HRESULT STDMETHODCALLTYPE GetArchiveProperty(PROPID PropId, LPPROPVARIANT Value) override { return m_Inner->GetArchiveProperty(PropId, Value); }
        HRESULT STDMETHODCALLTYPE GetNumberOfProperties(PUINT32 NumProps) override { return m_Inner->GetNumberOfProperties(NumProps); }
        HRESULT STDMETHODCALLTYPE GetPropertyInfo(UINT32 Index, BSTR* Name, PROPID* PropId, VARTYPE* VarType) override { return m_Inner->GetPropertyInfo(Index, Name, PropId, VarType); }
        HRESULT STDMETHODCALLTYPE GetNumberOfArchiveProperties(PUINT32 NumProps) override { return m_Inner->GetNumberOfArchiveProperties(NumProps); }
        HRESULT STDMETHODCALLTYPE GetArchivePropertyInfo(UINT32 Index, BSTR* Name, PROPID* PropId, VARTYPE* VarType) override { return m_Inner->GetArchivePropertyInfo(Index, Name, PropId, VarType); }

        HRESULT STDMETHODCALLTYPE Extract(const PUINT32 Indices, UINT32 NumItems, BOOL TestMode, IArchiveExtractCallback* ExtractCallback) override
        {
            m_Analyzer.ResetExtractionState(m_ArchiveInputBytes);
            if (!TestMode)
            {
                RiskVerdict hv = EvaluateArchiveHeaderFromArchive(m_Inner, m_FormatName, m_Analyzer);
                if (hv.Blocked)
                {
                    RecordBlockedReason(hv.Detail);
                    return E_ACCESSDENIED;
                }
            }
            CGuardedExtractCallback* guardedCb = new CGuardedExtractCallback(
                m_Inner, m_RawProps, ExtractCallback, &m_Analyzer, TestMode != FALSE);
            HRESULT hr = m_Inner->Extract(Indices, NumItems, TestMode, guardedCb);
            const bool blocked = guardedCb->WasBlocked();
            guardedCb->Release();
            return blocked ? E_ACCESSDENIED : hr;
        }

        // Supplemental interfaces
        HRESULT STDMETHODCALLTYPE OpenSeq(ISequentialInStream* Stream) override { return m_OpenSeq->OpenSeq(Stream); }
        HRESULT STDMETHODCALLTYPE AllowTail(INT32 Allow) override { return m_AllowTail->AllowTail(Allow); }
        HRESULT STDMETHODCALLTYPE KeepModeForNextOpen() override { return m_KeepMode->KeepModeForNextOpen(); }
        HRESULT STDMETHODCALLTYPE SetProperties(const wchar_t* const* Names, const PROPVARIANT* Values, UINT32 NumProps) override { return m_SetProps->SetProperties(Names, Values, NumProps); }
        HRESULT STDMETHODCALLTYPE SetCompressCodecsInfo(ICompressCodecsInfo* Info) override { return m_SetCodecs->SetCompressCodecsInfo(Info); }
        HRESULT STDMETHODCALLTYPE GetParent(UINT32 Index, PUINT32 Parent, PUINT32 ParentType) override { return m_RawProps->GetParent(Index, Parent, ParentType); }
        HRESULT STDMETHODCALLTYPE GetRawProp(UINT32 Index, PROPID PropId, const void** Data, PUINT32 DataSize, PUINT32 PropType) override { return m_RawProps->GetRawProp(Index, PropId, Data, DataSize, PropType); }
        HRESULT STDMETHODCALLTYPE GetNumRawProps(PUINT32 NumProps) override { return m_RawProps->GetNumRawProps(NumProps); }
        HRESULT STDMETHODCALLTYPE GetRawPropInfo(UINT32 Index, BSTR* Name, PROPID* PropId) override { return m_RawProps->GetRawPropInfo(Index, Name, PropId); }
        HRESULT STDMETHODCALLTYPE GetRootProp(PROPID PropId, LPPROPVARIANT Value) override { return m_RootProps->GetRootProp(PropId, Value); }
        HRESULT STDMETHODCALLTYPE GetRootRawProp(PROPID PropId, const void** Data, PUINT32 DataSize, PUINT32 PropType) override { return m_RootProps->GetRootRawProp(PropId, Data, DataSize, PropType); }
        HRESULT STDMETHODCALLTYPE GetStream(UINT32 Index, ISequentialInStream** Stream) override { return m_GetSubStream->GetStream(Index, Stream); }
        HRESULT STDMETHODCALLTYPE UpdateItems(ISequentialOutStream* OutStream, UINT32 NumItems, IArchiveUpdateCallback* UpdateCallback) override { return m_OutArchive->UpdateItems(OutStream, NumItems, UpdateCallback); }
        HRESULT STDMETHODCALLTYPE GetFileTimeType(PUINT32 Type) override { return m_OutArchive->GetFileTimeType(Type); }

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        IInArchive* m_Inner = nullptr;
        IArchiveOpenSeq* m_OpenSeq = nullptr;
        IArchiveAllowTail* m_AllowTail = nullptr;
        IArchiveKeepModeForNextOpen* m_KeepMode = nullptr;
        ISetProperties* m_SetProps = nullptr;
        ISetCompressCodecsInfo* m_SetCodecs = nullptr;
        IArchiveGetRawProps* m_RawProps = nullptr;
        IArchiveGetRootProps* m_RootProps = nullptr;
        IInArchiveGetStream* m_GetSubStream = nullptr;
        IOutArchive* m_OutArchive = nullptr;
        std::wstring m_FormatName;
        uint64_t m_ArchiveInputBytes = 0;
        RiskAnalyzer m_Analyzer;
    };

    // -------------------------------------------------------------------------
    // LPAC / AppContainer Sandboxed Archive Proxy
    // -------------------------------------------------------------------------
    class CSandboxedInArchive;

    class CSandboxedSubStream final : public IInStream
    {
    public:
        CSandboxedSubStream(CSandboxedInArchive* owner, uint32_t subId, bool seekable);
        ~CSandboxedSubStream();

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(ISequentialInStream))
            {
                *ppv = static_cast<ISequentialInStream*>(this); AddRef(); return S_OK;
            }
            if (m_Seekable && riid == __uuidof(IInStream))
            {
                *ppv = static_cast<IInStream*>(this); AddRef(); return S_OK;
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

        HRESULT STDMETHODCALLTYPE Read(LPVOID Data, UINT32 Size, PUINT32 ProcessedSize) override;
        HRESULT STDMETHODCALLTYPE Seek(INT64 Offset, UINT32 SeekOrigin, PUINT64 NewPosition) override;

    private:
        std::atomic<ULONG> m_RefCount{ 1 };
        CSandboxedInArchive* m_Owner;
        uint32_t m_SubId;
        bool m_Seekable;
    };

    class CSandboxedInArchive final
        : public IInArchive
        , public IArchiveOpenSeq
        , public IArchiveAllowTail
        , public IArchiveKeepModeForNextOpen
        , public ISetProperties
        , public ISetCompressCodecsInfo
        , public IArchiveGetRawProps
        , public IArchiveGetRootProps
        , public IInArchiveGetStream
        , public IOutArchive
    {
    public:
        CSandboxedInArchive(
            WorkerProcess&& worker,
            uint32_t caps,
            const std::wstring& formatName)
            : m_Worker(std::move(worker))
            , m_Caps(caps)
            , m_FormatName(formatName)
            , m_Analyzer(RiskAnalyzer::LoadFromK7BasePolicies())
        {
        }

        ~CSandboxedInArchive()
        {
            ReleaseActiveStreams();
            m_Worker.GracefulShutdown();
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IInArchive))
            {
                *ppv = static_cast<IInArchive*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapOpenSeq) && riid == __uuidof(IArchiveOpenSeq))
            {
                *ppv = static_cast<IArchiveOpenSeq*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapAllowTail) && riid == __uuidof(IArchiveAllowTail))
            {
                *ppv = static_cast<IArchiveAllowTail*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapKeepMode) && riid == __uuidof(IArchiveKeepModeForNextOpen))
            {
                *ppv = static_cast<IArchiveKeepModeForNextOpen*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapSetProperties) && riid == __uuidof(ISetProperties))
            {
                *ppv = static_cast<ISetProperties*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(ISetCompressCodecsInfo))
            {
                *ppv = static_cast<ISetCompressCodecsInfo*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapGetRawProps) && riid == __uuidof(IArchiveGetRawProps))
            {
                *ppv = static_cast<IArchiveGetRawProps*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapGetRootProps) && riid == __uuidof(IArchiveGetRootProps))
            {
                *ppv = static_cast<IArchiveGetRootProps*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapGetSubStream) && riid == __uuidof(IInArchiveGetStream))
            {
                *ppv = static_cast<IInArchiveGetStream*>(this); AddRef(); return S_OK;
            }
            if ((m_Caps & kCapOutArchive) && riid == __uuidof(IOutArchive))
            {
                *ppv = static_cast<IOutArchive*>(this); AddRef(); return S_OK;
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

        // Public helpers for CSandboxedSubStream
        HRESULT SubStreamRead(uint32_t subId, LPVOID data, UINT32 size, PUINT32 processed)
        {
            if (processed) *processed = 0;
            if (size == 0) return S_OK;
            const UINT32 req = (size > kStreamChunkBytes) ? kStreamChunkBytes : size;
            WireWriter w;
            w.WriteU32(subId);
            w.WriteU32(req);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpSubStreamRead, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            std::vector<uint8_t> bytes;
            if (!r.ReadHr(hr) || !r.ReadBytes(bytes, req)) return E_FAIL;
            if (!bytes.empty() && data) std::memcpy(data, bytes.data(), bytes.size());
            if (processed) *processed = static_cast<UINT32>(bytes.size());
            return hr;
        }

        HRESULT SubStreamSeek(uint32_t subId, INT64 offset, UINT32 origin, PUINT64 newPos)
        {
            WireWriter w;
            w.WriteU32(subId);
            w.WriteI64(offset);
            w.WriteU32(origin);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpSubStreamSeek, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint64_t pos = 0;
            if (!r.ReadHr(hr) || !r.ReadU64(pos)) return E_FAIL;
            if (newPos) *newPos = pos;
            return hr;
        }

        void SubStreamClose(uint32_t subId)
        {
            if (m_Worker.PipeWrite == INVALID_HANDLE_VALUE) return;
            WireWriter w;
            w.WriteU32(subId);
            std::vector<uint8_t> resp;
            CallWorkerOp(MsgType::OpSubStreamClose, w.Data, resp);
        }

        // ISetCompressCodecsInfo: handled inside worker using Broker-forwarded codec policies
        HRESULT STDMETHODCALLTYPE SetCompressCodecsInfo(ICompressCodecsInfo*) override
        {
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetProperties(const wchar_t* const* Names, const PROPVARIANT* Values, UINT32 NumProps) override
        {
            WireWriter w;
            w.WriteU32(NumProps);
            for (UINT32 i = 0; i < NumProps; ++i)
            {
                w.WriteWString(Names && Names[i] ? std::wstring(Names[i]) : std::wstring());
                PROPVARIANT empty{};
                ::PropVariantInit(&empty);
                w.WritePropVariant(Values ? Values[i] : empty);
            }
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpSetProperties, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE AllowTail(INT32 Allow) override
        {
            WireWriter w;
            w.WriteI32(Allow);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpAllowTail, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE KeepModeForNextOpen() override
        {
            std::vector<uint8_t> empty, resp;
            if (!CallWorkerOp(MsgType::OpKeepModeForNextOpen, empty, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE Open(IInStream* Stream, const PUINT64 MaxCheckStartPosition, IArchiveOpenCallback* OpenCallback) override
        {
            if (!Stream) return E_INVALIDARG;
            ReleaseActiveStreams();
            m_RawPropCache.clear();
            m_RootRawPropCache.clear();

            m_ArchiveInputBytes = QueryStreamInputSize(Stream);
            const uint32_t streamId = RegisterInStream(Stream, true);

            m_OpenCb = OpenCallback;
            if (m_OpenCb)
            {
                m_OpenCb->AddRef();
                m_OpenCb->QueryInterface(__uuidof(IArchiveOpenVolumeCallback), reinterpret_cast<void**>(&m_OpenVolCb));
                m_OpenCb->QueryInterface(__uuidof(ICryptoGetTextPassword), reinterpret_cast<void**>(&m_OpenPwdCb));
                m_OpenCb->QueryInterface(__uuidof(IArchiveOpenSetSubArchiveName), reinterpret_cast<void**>(&m_OpenSubArcCb));
            }

            WireWriter w;
            w.WriteU32(streamId);
            w.WriteU8(MaxCheckStartPosition ? 1 : 0);
            w.WriteU64(MaxCheckStartPosition ? *MaxCheckStartPosition : 0);
            w.WriteU8(m_OpenCb ? 1 : 0);
            w.WriteU8(m_OpenVolCb ? 1 : 0);
            w.WriteU8(m_OpenPwdCb ? 1 : 0);
            w.WriteU8(m_OpenSubArcCb ? 1 : 0);

            std::vector<uint8_t> resp;
            bool ok = CallWorkerOp(MsgType::OpOpen, w.Data, resp);
            ReleaseOpenCallbacks();
            if (!ok) return E_FAIL;

            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE OpenSeq(ISequentialInStream* Stream) override
        {
            if (!Stream) return E_INVALIDARG;
            ReleaseActiveStreams();
            m_RawPropCache.clear();
            m_RootRawPropCache.clear();
            m_ArchiveInputBytes = 0;

            const uint32_t streamId = RegisterInStream(Stream, false);
            WireWriter w;
            w.WriteU32(streamId);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpOpenSeq, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        HRESULT STDMETHODCALLTYPE Close() override
        {
            m_RawPropCache.clear();
            m_RootRawPropCache.clear();
            if (m_Worker.PipeWrite == INVALID_HANDLE_VALUE)
            {
                ReleaseActiveStreams();
                return S_OK;
            }
            std::vector<uint8_t> empty, resp;
            HRESULT hr = S_OK;
            if (CallWorkerOp(MsgType::OpClose, empty, resp))
            {
                WireReader r(resp);
                r.ReadHr(hr);
            }
            ReleaseActiveStreams();
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetNumberOfItems(PUINT32 NumItems) override
        {
            if (!NumItems) return E_POINTER;
            *NumItems = 0;
            std::vector<uint8_t> empty, resp;
            if (!CallWorkerOp(MsgType::OpGetNumberOfItems, empty, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t n = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(n)) return E_FAIL;
            *NumItems = n;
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
            if (!CallWorkerOp(MsgType::OpGetProperty, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadPropVariant(*Value)) return E_FAIL;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetArchiveProperty(PROPID PropId, LPPROPVARIANT Value) override
        {
            if (!Value) return E_POINTER;
            ::PropVariantClear(Value);
            WireWriter w;
            w.WriteU32(PropId);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetArchiveProperty, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadPropVariant(*Value)) return E_FAIL;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetNumberOfProperties(PUINT32 NumProps) override
        {
            if (!NumProps) return E_POINTER;
            *NumProps = 0;
            std::vector<uint8_t> empty, resp;
            if (!CallWorkerOp(MsgType::OpGetNumberOfProperties, empty, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t n = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(n)) return E_FAIL;
            *NumProps = n;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetPropertyInfo(UINT32 Index, BSTR* Name, PROPID* PropId, VARTYPE* VarType) override
        {
            if (!Name || !PropId || !VarType) return E_POINTER;
            *Name = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetPropertyInfo, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t pid = 0;
            uint16_t vt = 0;
            if (!r.ReadHr(hr) || !r.ReadBstr(*Name) || !r.ReadU32(pid) || !r.ReadU16(vt)) return E_FAIL;
            *PropId = pid;
            *VarType = vt;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetNumberOfArchiveProperties(PUINT32 NumProps) override
        {
            if (!NumProps) return E_POINTER;
            *NumProps = 0;
            std::vector<uint8_t> empty, resp;
            if (!CallWorkerOp(MsgType::OpGetNumberOfArchiveProperties, empty, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t n = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(n)) return E_FAIL;
            *NumProps = n;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetArchivePropertyInfo(UINT32 Index, BSTR* Name, PROPID* PropId, VARTYPE* VarType) override
        {
            if (!Name || !PropId || !VarType) return E_POINTER;
            *Name = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetArchivePropertyInfo, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t pid = 0;
            uint16_t vt = 0;
            if (!r.ReadHr(hr) || !r.ReadBstr(*Name) || !r.ReadU32(pid) || !r.ReadU16(vt)) return E_FAIL;
            *PropId = pid;
            *VarType = vt;
            return hr;
        }

        // IArchiveGetRawProps
        HRESULT STDMETHODCALLTYPE GetParent(UINT32 Index, PUINT32 Parent, PUINT32 ParentType) override
        {
            if (!Parent || !ParentType) return E_POINTER;
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetRawParent, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t p = 0, pt = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(p) || !r.ReadU32(pt)) return E_FAIL;
            *Parent = p;
            *ParentType = pt;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetRawProp(UINT32 Index, PROPID PropId, const void** Data, PUINT32 DataSize, PUINT32 PropType) override
        {
            if (!Data || !DataSize || !PropType) return E_POINTER;
            *Data = nullptr;
            *DataSize = 0;
            *PropType = 0;
            WireWriter w;
            w.WriteU32(Index);
            w.WriteU32(PropId);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetRawProp, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t pt = 0;
            std::vector<uint8_t> bytes;
            if (!r.ReadHr(hr) || !r.ReadU32(pt) || !r.ReadBytes(bytes)) return E_FAIL;
            *PropType = pt;
            if (SUCCEEDED(hr) && !bytes.empty())
            {
                const uint64_t key = (static_cast<uint64_t>(Index) << 32) | static_cast<uint64_t>(PropId);
                auto& slot = m_RawPropCache[key];
                slot = std::move(bytes);
                *Data = slot.data();
                *DataSize = static_cast<UINT32>(slot.size());
            }
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetNumRawProps(PUINT32 NumProps) override
        {
            if (!NumProps) return E_POINTER;
            *NumProps = 0;
            std::vector<uint8_t> empty, resp;
            if (!CallWorkerOp(MsgType::OpGetNumRawProps, empty, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t n = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(n)) return E_FAIL;
            *NumProps = n;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetRawPropInfo(UINT32 Index, BSTR* Name, PROPID* PropId) override
        {
            if (!Name || !PropId) return E_POINTER;
            *Name = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetRawPropInfo, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t pid = 0;
            if (!r.ReadHr(hr) || !r.ReadBstr(*Name) || !r.ReadU32(pid)) return E_FAIL;
            *PropId = pid;
            return hr;
        }

        // IArchiveGetRootProps
        HRESULT STDMETHODCALLTYPE GetRootProp(PROPID PropId, LPPROPVARIANT Value) override
        {
            if (!Value) return E_POINTER;
            ::PropVariantClear(Value);
            WireWriter w;
            w.WriteU32(PropId);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetRootProp, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            if (!r.ReadHr(hr) || !r.ReadPropVariant(*Value)) return E_FAIL;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE GetRootRawProp(PROPID PropId, const void** Data, PUINT32 DataSize, PUINT32 PropType) override
        {
            if (!Data || !DataSize || !PropType) return E_POINTER;
            *Data = nullptr;
            *DataSize = 0;
            *PropType = 0;
            WireWriter w;
            w.WriteU32(PropId);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpGetRootRawProp, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t pt = 0;
            std::vector<uint8_t> bytes;
            if (!r.ReadHr(hr) || !r.ReadU32(pt) || !r.ReadBytes(bytes)) return E_FAIL;
            *PropType = pt;
            if (SUCCEEDED(hr) && !bytes.empty())
            {
                auto& slot = m_RootRawPropCache[PropId];
                slot = std::move(bytes);
                *Data = slot.data();
                *DataSize = static_cast<UINT32>(slot.size());
            }
            return hr;
        }

        // IInArchiveGetStream (nested archives like .tar.zst, .tar.gz)
        HRESULT STDMETHODCALLTYPE GetStream(UINT32 Index, ISequentialInStream** Stream) override
        {
            if (!Stream) return E_POINTER;
            *Stream = nullptr;
            WireWriter w;
            w.WriteU32(Index);
            std::vector<uint8_t> resp;
            if (!CallWorkerOp(MsgType::OpSubStreamOpen, w.Data, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t id = 0;
            uint8_t seekable = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(id) || !r.ReadU8(seekable)) return E_FAIL;
            if (SUCCEEDED(hr) && id != 0)
            {
                *Stream = new CSandboxedSubStream(this, id, seekable != 0);
            }
            return hr;
        }

        // IInArchive::Extract (Broker Security Gate + Zip-Bomb Circuit Breaker)
        HRESULT STDMETHODCALLTYPE Extract(const PUINT32 Indices, UINT32 NumItems, BOOL TestMode, IArchiveExtractCallback* ExtractCallback) override
        {
            m_ExtractTestMode = (TestMode != FALSE);
            m_ExtractBlocked = false;
            m_Analyzer.ResetExtractionState(m_ArchiveInputBytes);

            if (!m_ExtractTestMode)
            {
                RiskVerdict hv = EvaluateArchiveHeaderFromArchive(this, m_FormatName, m_Analyzer);
                if (hv.Blocked)
                {
                    RecordBlockedReason(hv.Detail);
                    return E_ACCESSDENIED;
                }
            }

            m_ExtractCb = ExtractCallback;
            if (m_ExtractCb)
            {
                m_ExtractCb->AddRef();
                m_ExtractCb->QueryInterface(__uuidof(ICryptoGetTextPassword), reinterpret_cast<void**>(&m_ExtractPwdCb));
                m_ExtractCb->QueryInterface(__uuidof(IArchiveExtractCallbackMessage2), reinterpret_cast<void**>(&m_ExtractMsg2Cb));
                m_ExtractCb->QueryInterface(__uuidof(ICompressProgressInfo), reinterpret_cast<void**>(&m_ExtractCompProgCb));
            }

            WireWriter w;
            w.WriteU32(NumItems);
            w.WriteI32(TestMode ? 1 : 0);
            w.WriteU8(m_ExtractPwdCb ? 1 : 0);
            w.WriteU8(m_ExtractMsg2Cb ? 1 : 0);
            w.WriteU8(m_ExtractCompProgCb ? 1 : 0);
            if (NumItems != static_cast<uint32_t>(-1) && NumItems > 0 && Indices)
            {
                w.WriteRaw(Indices, static_cast<size_t>(NumItems) * sizeof(UINT32));
            }

            std::vector<uint8_t> resp;
            bool ok = CallWorkerOp(MsgType::OpExtract, w.Data, resp);
            ReleaseExtractCallbacks();

            if (m_ExtractBlocked)
            {
                m_Worker.TerminateAndClose();
                return E_ACCESSDENIED;
            }
            if (!ok) return E_FAIL;

            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

        // IOutArchive (updating existing archives inside the LPAC worker)
        HRESULT STDMETHODCALLTYPE GetFileTimeType(PUINT32 Type) override
        {
            if (!Type) return E_POINTER;
            *Type = 0;
            std::vector<uint8_t> empty, resp;
            if (!CallWorkerOp(MsgType::OpOutGetFileTimeType, empty, resp)) return E_FAIL;
            WireReader r(resp);
            HRESULT hr = E_FAIL;
            uint32_t ft = 0;
            if (!r.ReadHr(hr) || !r.ReadU32(ft)) return E_FAIL;
            *Type = ft;
            return hr;
        }

        HRESULT STDMETHODCALLTYPE UpdateItems(ISequentialOutStream* OutStream, UINT32 NumItems, IArchiveUpdateCallback* UpdateCallback) override
        {
            if (!OutStream || !UpdateCallback) return E_INVALIDARG;
            const uint32_t outId = RegisterOutStream(OutStream);
            bool seekableOut = false;
            {
                IOutStream* testOut = nullptr;
                if (SUCCEEDED(OutStream->QueryInterface(__uuidof(IOutStream), reinterpret_cast<void**>(&testOut))) && testOut)
                {
                    seekableOut = true;
                    testOut->Release();
                }
            }

            m_UpdateCb = UpdateCallback;
            m_UpdateCb->AddRef();
            m_UpdateCb->QueryInterface(__uuidof(ICryptoGetTextPassword2), reinterpret_cast<void**>(&m_UpdatePwd2Cb));
            m_UpdateCb->QueryInterface(__uuidof(IArchiveUpdateCallback2), reinterpret_cast<void**>(&m_UpdateCb2));
            m_UpdateCb->QueryInterface(__uuidof(IArchiveUpdateCallbackFile), reinterpret_cast<void**>(&m_UpdateFileCb));
            m_UpdateCb->QueryInterface(__uuidof(ICompressProgressInfo), reinterpret_cast<void**>(&m_UpdateCompProgCb));

            WireWriter w;
            w.WriteU32(outId);
            w.WriteU8(seekableOut ? 1 : 0);
            w.WriteU32(NumItems);
            w.WriteU8(m_UpdatePwd2Cb ? 1 : 0);
            w.WriteU8(m_UpdateCb2 ? 1 : 0);
            w.WriteU8(m_UpdateFileCb ? 1 : 0);
            w.WriteU8(m_UpdateCompProgCb ? 1 : 0);

            std::vector<uint8_t> resp;
            bool ok = CallWorkerOp(MsgType::OpOutUpdateItems, w.Data, resp);
            ReleaseUpdateCallbacks();
            if (!ok) return E_FAIL;

            WireReader r(resp);
            HRESULT hr = E_FAIL;
            return r.ReadHr(hr) ? hr : E_FAIL;
        }

    private:
        struct TrackedInStream
        {
            ISequentialInStream* Seq = nullptr;
            IInStream* Seekable = nullptr;
        };

        struct TrackedOutStream
        {
            ISequentialOutStream* Seq = nullptr;
            IOutStream* Seekable = nullptr;
        };

        uint32_t RegisterInStream(ISequentialInStream* s, bool trySeekable)
        {
            TrackedInStream ts{};
            ts.Seq = s;
            ts.Seq->AddRef();
            if (trySeekable)
            {
                s->QueryInterface(__uuidof(IInStream), reinterpret_cast<void**>(&ts.Seekable));
            }
            const uint32_t id = m_NextStreamId++;
            m_InStreams[id] = ts;
            return id;
        }

        uint32_t RegisterOutStream(ISequentialOutStream* s)
        {
            TrackedOutStream ts{};
            ts.Seq = s;
            ts.Seq->AddRef();
            s->QueryInterface(__uuidof(IOutStream), reinterpret_cast<void**>(&ts.Seekable));
            const uint32_t id = m_NextStreamId++;
            m_OutStreams[id] = ts;
            return id;
        }

        void ReleaseOpenCallbacks()
        {
            if (m_OpenSubArcCb) { m_OpenSubArcCb->Release(); m_OpenSubArcCb = nullptr; }
            if (m_OpenPwdCb) { m_OpenPwdCb->Release(); m_OpenPwdCb = nullptr; }
            if (m_OpenVolCb) { m_OpenVolCb->Release(); m_OpenVolCb = nullptr; }
            if (m_OpenCb) { m_OpenCb->Release(); m_OpenCb = nullptr; }
        }

        void ReleaseExtractCallbacks()
        {
            if (m_ActiveExtractOut) { m_ActiveExtractOut->Release(); m_ActiveExtractOut = nullptr; }
            if (m_ExtractCompProgCb) { m_ExtractCompProgCb->Release(); m_ExtractCompProgCb = nullptr; }
            if (m_ExtractMsg2Cb) { m_ExtractMsg2Cb->Release(); m_ExtractMsg2Cb = nullptr; }
            if (m_ExtractPwdCb) { m_ExtractPwdCb->Release(); m_ExtractPwdCb = nullptr; }
            if (m_ExtractCb) { m_ExtractCb->Release(); m_ExtractCb = nullptr; }
        }

        void ReleaseUpdateCallbacks()
        {
            for (auto& kv : m_OutStreams)
            {
                if (kv.second.Seekable) kv.second.Seekable->Release();
                if (kv.second.Seq) kv.second.Seq->Release();
            }
            m_OutStreams.clear();
            if (m_UpdateCompProgCb) { m_UpdateCompProgCb->Release(); m_UpdateCompProgCb = nullptr; }
            if (m_UpdateFileCb) { m_UpdateFileCb->Release(); m_UpdateFileCb = nullptr; }
            if (m_UpdateCb2) { m_UpdateCb2->Release(); m_UpdateCb2 = nullptr; }
            if (m_UpdatePwd2Cb) { m_UpdatePwd2Cb->Release(); m_UpdatePwd2Cb = nullptr; }
            if (m_UpdateCb) { m_UpdateCb->Release(); m_UpdateCb = nullptr; }
        }

        void ReleaseActiveStreams()
        {
            ReleaseOpenCallbacks();
            ReleaseExtractCallbacks();
            ReleaseUpdateCallbacks();
            for (auto& kv : m_InStreams)
            {
                if (kv.second.Seekable) kv.second.Seekable->Release();
                if (kv.second.Seq) kv.second.Seq->Release();
            }
            m_InStreams.clear();
        }

        // Re-entrant RPC caller: handles Worker->Broker callbacks while awaiting Response
        bool CallWorkerOp(MsgType opType, const std::vector<uint8_t>& req, std::vector<uint8_t>& resp)
        {
            if (m_Worker.PipeWrite == INVALID_HANDLE_VALUE || m_Worker.PipeRead == INVALID_HANDLE_VALUE)
            {
                return false;
            }
            if (!SendFrame(m_Worker.PipeWrite, opType, req))
            {
                return false;
            }
            for (;;)
            {
                MsgType rxType{};
                std::vector<uint8_t> rxPayload;
                if (!RecvFrame(m_Worker.PipeRead, rxType, rxPayload))
                {
                    return false;
                }
                if (rxType == MsgType::Response)
                {
                    resp = std::move(rxPayload);
                    return true;
                }
                if (!HandleWorkerCallback(rxType, rxPayload))
                {
                    return false;
                }
            }
        }

        bool HandleWorkerCallback(MsgType cbType, const std::vector<uint8_t>& payload)
        {
            WireReader r(payload);
            WireWriter w;

            switch (cbType)
            {
            case MsgType::CbInStreamRead:
            {
                uint32_t id = 0, reqSize = 0;
                if (!r.ReadU32(id) || !r.ReadU32(reqSize)) return false;
                if (reqSize > kStreamChunkBytes) reqSize = kStreamChunkBytes;
                auto it = m_InStreams.find(id);
                if (it == m_InStreams.end() || !it->second.Seq)
                {
                    w.WriteHr(E_HANDLE);
                    w.WriteU32(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                std::vector<uint8_t> buf(reqSize);
                UINT32 got = 0;
                HRESULT hr = it->second.Seq->Read(buf.data(), reqSize, &got);
                if (got > reqSize) got = reqSize;
                w.WriteHr(hr);
                w.WriteBytes(buf.data(), got);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbInStreamSeek:
            {
                uint32_t id = 0, origin = 0;
                int64_t offset = 0;
                if (!r.ReadU32(id) || !r.ReadI64(offset) || !r.ReadU32(origin)) return false;
                auto it = m_InStreams.find(id);
                if (it == m_InStreams.end() || !it->second.Seekable)
                {
                    w.WriteHr(E_HANDLE);
                    w.WriteU64(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                UINT64 newPos = 0;
                HRESULT hr = it->second.Seekable->Seek(offset, origin, &newPos);
                w.WriteHr(hr);
                w.WriteU64(newPos);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbInStreamGetSize:
            {
                uint32_t id = 0;
                if (!r.ReadU32(id)) return false;
                auto it = m_InStreams.find(id);
                if (it == m_InStreams.end() || !it->second.Seekable)
                {
                    w.WriteHr(E_HANDLE);
                    w.WriteU64(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                UINT64 sz = QueryStreamInputSize(it->second.Seekable);
                w.WriteHr(S_OK);
                w.WriteU64(sz);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbInStreamClose:
            {
                uint32_t id = 0;
                if (r.ReadU32(id))
                {
                    auto it = m_InStreams.find(id);
                    if (it != m_InStreams.end())
                    {
                        if (it->second.Seekable) it->second.Seekable->Release();
                        if (it->second.Seq) it->second.Seq->Release();
                        m_InStreams.erase(it);
                    }
                }
                w.WriteHr(S_OK);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOpenSetTotal:
            {
                uint8_t hf = 0, hb = 0;
                uint64_t f = 0, b = 0;
                if (!r.ReadU8(hf) || !r.ReadU64(f) || !r.ReadU8(hb) || !r.ReadU64(b)) return false;
                UINT64 fv = f, bv = b;
                HRESULT hr = m_OpenCb ? m_OpenCb->SetTotal(hf ? &fv : nullptr, hb ? &bv : nullptr) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOpenSetCompleted:
            {
                uint8_t hf = 0, hb = 0;
                uint64_t f = 0, b = 0;
                if (!r.ReadU8(hf) || !r.ReadU64(f) || !r.ReadU8(hb) || !r.ReadU64(b)) return false;
                UINT64 fv = f, bv = b;
                HRESULT hr = m_OpenCb ? m_OpenCb->SetCompleted(hf ? &fv : nullptr, hb ? &bv : nullptr) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOpenVolGetProp:
            {
                uint32_t pid = 0;
                if (!r.ReadU32(pid)) return false;
                PROPVARIANT pv{};
                ::PropVariantInit(&pv);
                HRESULT hr = m_OpenVolCb ? m_OpenVolCb->GetProperty(pid, &pv) : E_NOTIMPL;
                w.WriteHr(hr);
                w.WritePropVariant(pv);
                ::PropVariantClear(&pv);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOpenVolGetStream:
            {
                std::wstring volName;
                if (!r.ReadWString(volName)) return false;
                // Security boundary: prevent a compromised worker from probing arbitrary paths via volume callback
                if (!IsSafeVolumeFileName(volName))
                {
                    RecordBlockedReason(L"Blocked unsafe sibling volume path requested by sandbox worker: " + volName);
                    w.WriteHr(E_ACCESSDENIED);
                    w.WriteU32(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                IInStream* volStream = nullptr;
                HRESULT hr = m_OpenVolCb ? m_OpenVolCb->GetStream(volName.c_str(), &volStream) : S_FALSE;
                uint32_t id = 0;
                if (SUCCEEDED(hr) && volStream)
                {
                    m_ArchiveInputBytes += QueryStreamInputSize(volStream);
                    id = RegisterInStream(volStream, true);
                    volStream->Release();
                }
                w.WriteHr(hr);
                w.WriteU32(id);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOpenSetSubArcName:
            {
                std::wstring name;
                if (!r.ReadWString(name)) return false;
                HRESULT hr = m_OpenSubArcCb ? m_OpenSubArcCb->SetSubArchiveName(name.c_str()) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbCryptoGetPassword:
            {
                ICryptoGetTextPassword* pwdCb = m_ExtractPwdCb ? m_ExtractPwdCb : m_OpenPwdCb;
                BSTR pwd = nullptr;
                HRESULT hr = pwdCb ? pwdCb->CryptoGetTextPassword(&pwd) : E_NOTIMPL;
                w.WriteHr(hr);
                w.WriteBstr(pwd);
                if (pwd)
                {
                    ::SecureZeroMemory(pwd, ::SysStringByteLen(pwd));
                    ::SysFreeString(pwd);
                }
                bool sent = SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                if (!w.Data.empty()) ::SecureZeroMemory(w.Data.data(), w.Data.size());
                return sent;
            }

            case MsgType::CbCryptoGetPassword2:
            {
                INT32 defined = 0;
                BSTR pwd = nullptr;
                HRESULT hr = m_UpdatePwd2Cb ? m_UpdatePwd2Cb->CryptoGetTextPassword2(&defined, &pwd) : E_NOTIMPL;
                w.WriteHr(hr);
                w.WriteI32(defined);
                w.WriteBstr(pwd);
                if (pwd)
                {
                    ::SecureZeroMemory(pwd, ::SysStringByteLen(pwd));
                    ::SysFreeString(pwd);
                }
                bool sent = SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                if (!w.Data.empty()) ::SecureZeroMemory(w.Data.data(), w.Data.size());
                return sent;
            }

            case MsgType::CbExtractSetTotal:
            {
                uint64_t total = 0;
                if (!r.ReadU64(total)) return false;
                HRESULT hr = m_ExtractCb ? m_ExtractCb->SetTotal(total) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractSetCompleted:
            {
                uint8_t hasVal = 0;
                uint64_t val = 0;
                if (!r.ReadU8(hasVal) || !r.ReadU64(val)) return false;
                UINT64 v = val;
                HRESULT hr = m_ExtractCb ? m_ExtractCb->SetCompleted(hasVal ? &v : nullptr) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractSetRatio:
            {
                uint8_t hi = 0, ho = 0;
                uint64_t iv = 0, ov = 0;
                if (!r.ReadU8(hi) || !r.ReadU64(iv) || !r.ReadU8(ho) || !r.ReadU64(ov)) return false;
                UINT64 inCopy = iv, outCopy = ov;
                HRESULT hr = m_ExtractCompProgCb
                    ? m_ExtractCompProgCb->SetRatioInfo(hi ? &inCopy : nullptr, ho ? &outCopy : nullptr)
                    : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractGetStream:
            {
                uint32_t index = 0;
                int32_t askMode = 0;
                if (!r.ReadU32(index) || !r.ReadI32(askMode)) return false;

                if (m_ActiveExtractOut)
                {
                    m_ActiveExtractOut->Release();
                    m_ActiveExtractOut = nullptr;
                }

                // Broker extraction security gate BEFORE caller opens any file on disk!
                if (!m_ExtractTestMode && askMode == SevenZipExtractAskModeExtract)
                {
                    IArchiveGetRawProps* rawIf = (m_Caps & kCapGetRawProps)
                        ? static_cast<IArchiveGetRawProps*>(this)
                        : nullptr;
                    ArchiveItemDescriptor desc = QueryArchiveItemDescriptor(this, rawIf, index);
                    RiskVerdict v = m_Analyzer.EvaluateItemForExtract(desc);
                    if (v.Blocked)
                    {
                        m_ExtractBlocked = true;
                        RecordBlockedReason(v.Detail);
                        w.WriteHr(E_ACCESSDENIED);
                        w.WriteU8(0);
                        SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                        return false;
                    }
                }

                ISequentialOutStream* outStream = nullptr;
                HRESULT hr = m_ExtractCb ? m_ExtractCb->GetStream(index, &outStream, askMode) : E_FAIL;
                if (SUCCEEDED(hr) && outStream)
                {
                    m_ActiveExtractOut = outStream;
                }
                w.WriteHr(hr);
                w.WriteU8(m_ActiveExtractOut ? 1 : 0);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractPrepareOp:
            {
                int32_t askMode = 0;
                if (!r.ReadI32(askMode)) return false;
                HRESULT hr = m_ExtractCb ? m_ExtractCb->PrepareOperation(askMode) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractWrite:
            {
                std::vector<uint8_t> bytes;
                if (!r.ReadBytes(bytes, kStreamChunkBytes)) return false;

                // Broker zip-bomb & cumulative extraction size circuit breaker!
                if (!m_ExtractTestMode && !bytes.empty())
                {
                    RiskVerdict v = m_Analyzer.AccountExtractedBytes(bytes.size());
                    if (v.Blocked)
                    {
                        m_ExtractBlocked = true;
                        RecordBlockedReason(v.Detail);
                        if (m_ActiveExtractOut)
                        {
                            m_ActiveExtractOut->Release();
                            m_ActiveExtractOut = nullptr;
                        }
                        w.WriteHr(E_ACCESSDENIED);
                        w.WriteU32(0);
                        SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                        return false;
                    }
                }

                if (!m_ActiveExtractOut)
                {
                    w.WriteHr(E_HANDLE);
                    w.WriteU32(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }

                UINT32 written = 0;
                HRESULT hr = S_OK;
                if (!bytes.empty())
                {
                    hr = m_ActiveExtractOut->Write(
                        bytes.data(),
                        static_cast<UINT32>(bytes.size()),
                        &written);
                }
                w.WriteHr(hr);
                w.WriteU32(written);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractSetOpResult:
            {
                int32_t opRes = 0;
                if (!r.ReadI32(opRes)) return false;
                if (m_ActiveExtractOut)
                {
                    m_ActiveExtractOut->Release();
                    m_ActiveExtractOut = nullptr;
                }
                HRESULT hr = m_ExtractCb ? m_ExtractCb->SetOperationResult(opRes) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbExtractReportResult:
            {
                uint32_t idxType = 0, idx = 0;
                int32_t opRes = 0;
                if (!r.ReadU32(idxType) || !r.ReadU32(idx) || !r.ReadI32(opRes)) return false;
                HRESULT hr = m_ExtractMsg2Cb ? m_ExtractMsg2Cb->ReportExtractResult(idxType, idx, opRes) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateSetTotal:
            {
                uint64_t total = 0;
                if (!r.ReadU64(total)) return false;
                HRESULT hr = m_UpdateCb ? m_UpdateCb->SetTotal(total) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateSetCompleted:
            {
                uint8_t hasVal = 0;
                uint64_t val = 0;
                if (!r.ReadU8(hasVal) || !r.ReadU64(val)) return false;
                UINT64 v = val;
                HRESULT hr = m_UpdateCb ? m_UpdateCb->SetCompleted(hasVal ? &v : nullptr) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateSetRatio:
            {
                uint8_t hi = 0, ho = 0;
                uint64_t iv = 0, ov = 0;
                if (!r.ReadU8(hi) || !r.ReadU64(iv) || !r.ReadU8(ho) || !r.ReadU64(ov)) return false;
                UINT64 inCopy = iv, outCopy = ov;
                HRESULT hr = m_UpdateCompProgCb
                    ? m_UpdateCompProgCb->SetRatioInfo(hi ? &inCopy : nullptr, ho ? &outCopy : nullptr)
                    : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateGetItemInfo:
            {
                uint32_t idx = 0;
                if (!r.ReadU32(idx)) return false;
                INT32 nd = 0, np = 0;
                UINT32 idxInArc = 0;
                HRESULT hr = m_UpdateCb ? m_UpdateCb->GetUpdateItemInfo(idx, &nd, &np, &idxInArc) : E_FAIL;
                w.WriteHr(hr);
                w.WriteI32(nd);
                w.WriteI32(np);
                w.WriteU32(idxInArc);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateGetProp:
            {
                uint32_t idx = 0, pid = 0;
                if (!r.ReadU32(idx) || !r.ReadU32(pid)) return false;
                PROPVARIANT pv{};
                ::PropVariantInit(&pv);
                HRESULT hr = m_UpdateCb ? m_UpdateCb->GetProperty(idx, pid, &pv) : E_FAIL;
                w.WriteHr(hr);
                w.WritePropVariant(pv);
                ::PropVariantClear(&pv);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateGetStream:
            {
                uint32_t idx = 0, notifyOp = 0;
                uint8_t useV2 = 0;
                if (!r.ReadU32(idx) || !r.ReadU8(useV2) || !r.ReadU32(notifyOp)) return false;
                ISequentialInStream* inStream = nullptr;
                HRESULT hr = E_FAIL;
                if (useV2 && m_UpdateFileCb)
                {
                    hr = m_UpdateFileCb->GetStream2(idx, &inStream, notifyOp);
                }
                else if (m_UpdateCb)
                {
                    hr = m_UpdateCb->GetStream(idx, &inStream);
                }
                uint32_t id = 0;
                uint8_t seekable = 0;
                if (SUCCEEDED(hr) && inStream)
                {
                    IInStream* testSeek = nullptr;
                    if (SUCCEEDED(inStream->QueryInterface(__uuidof(IInStream), reinterpret_cast<void**>(&testSeek))) && testSeek)
                    {
                        seekable = 1;
                        testSeek->Release();
                    }
                    id = RegisterInStream(inStream, seekable != 0);
                    inStream->Release();
                }
                w.WriteHr(hr);
                w.WriteU32(id);
                w.WriteU8(seekable);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateSetOpResult:
            {
                int32_t opRes = 0;
                if (!r.ReadI32(opRes)) return false;
                HRESULT hr = m_UpdateCb ? m_UpdateCb->SetOperationResult(opRes) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateReportOp:
            {
                uint32_t idxType = 0, idx = 0, notifyOp = 0;
                if (!r.ReadU32(idxType) || !r.ReadU32(idx) || !r.ReadU32(notifyOp)) return false;
                HRESULT hr = m_UpdateFileCb ? m_UpdateFileCb->ReportOperation(idxType, idx, notifyOp) : S_OK;
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateGetVolSize:
            {
                uint32_t idx = 0;
                if (!r.ReadU32(idx)) return false;
                UINT64 sz = 0;
                HRESULT hr = m_UpdateCb2 ? m_UpdateCb2->GetVolumeSize(idx, &sz) : E_NOTIMPL;
                w.WriteHr(hr);
                w.WriteU64(sz);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbUpdateGetVolStream:
            {
                uint32_t idx = 0;
                if (!r.ReadU32(idx)) return false;
                ISequentialOutStream* volStream = nullptr;
                HRESULT hr = m_UpdateCb2 ? m_UpdateCb2->GetVolumeStream(idx, &volStream) : E_NOTIMPL;
                uint32_t id = 0;
                uint8_t seekable = 0;
                if (SUCCEEDED(hr) && volStream)
                {
                    IOutStream* testOut = nullptr;
                    if (SUCCEEDED(volStream->QueryInterface(__uuidof(IOutStream), reinterpret_cast<void**>(&testOut))) && testOut)
                    {
                        seekable = 1;
                        testOut->Release();
                    }
                    id = RegisterOutStream(volStream);
                    volStream->Release();
                }
                w.WriteHr(hr);
                w.WriteU32(id);
                w.WriteU8(seekable);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOutStreamWrite:
            {
                uint32_t id = 0;
                std::vector<uint8_t> bytes;
                if (!r.ReadU32(id) || !r.ReadBytes(bytes, kStreamChunkBytes)) return false;
                auto it = m_OutStreams.find(id);
                if (it == m_OutStreams.end() || !it->second.Seq)
                {
                    w.WriteHr(E_HANDLE);
                    w.WriteU32(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                UINT32 written = 0;
                HRESULT hr = bytes.empty()
                    ? S_OK
                    : it->second.Seq->Write(bytes.data(), static_cast<UINT32>(bytes.size()), &written);
                w.WriteHr(hr);
                w.WriteU32(written);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOutStreamSeek:
            {
                uint32_t id = 0, origin = 0;
                int64_t offset = 0;
                if (!r.ReadU32(id) || !r.ReadI64(offset) || !r.ReadU32(origin)) return false;
                auto it = m_OutStreams.find(id);
                if (it == m_OutStreams.end() || !it->second.Seekable)
                {
                    w.WriteHr(E_HANDLE);
                    w.WriteU64(0);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                UINT64 newPos = 0;
                HRESULT hr = it->second.Seekable->Seek(offset, origin, &newPos);
                w.WriteHr(hr);
                w.WriteU64(newPos);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            case MsgType::CbOutStreamSetSize:
            {
                uint32_t id = 0;
                uint64_t newSize = 0;
                if (!r.ReadU32(id) || !r.ReadU64(newSize)) return false;
                auto it = m_OutStreams.find(id);
                if (it == m_OutStreams.end() || !it->second.Seekable)
                {
                    w.WriteHr(E_HANDLE);
                    return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
                }
                HRESULT hr = it->second.Seekable->SetSize(newSize);
                w.WriteHr(hr);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }

            default:
                w.WriteHr(E_NOTIMPL);
                return SendFrame(m_Worker.PipeWrite, MsgType::CallbackResponse, w.Data);
            }
        }

        std::atomic<ULONG> m_RefCount{ 1 };
        WorkerProcess m_Worker;
        uint32_t m_Caps = 0;
        std::wstring m_FormatName;
        uint64_t m_ArchiveInputBytes = 0;
        RiskAnalyzer m_Analyzer;

        uint32_t m_NextStreamId = 1;
        std::unordered_map<uint32_t, TrackedInStream> m_InStreams;
        std::unordered_map<uint32_t, TrackedOutStream> m_OutStreams;
        std::unordered_map<uint64_t, std::vector<uint8_t>> m_RawPropCache;
        std::unordered_map<PROPID, std::vector<uint8_t>> m_RootRawPropCache;

        // Transient callbacks scoped to Open / Extract / UpdateItems
        IArchiveOpenCallback* m_OpenCb = nullptr;
        IArchiveOpenVolumeCallback* m_OpenVolCb = nullptr;
        ICryptoGetTextPassword* m_OpenPwdCb = nullptr;
        IArchiveOpenSetSubArchiveName* m_OpenSubArcCb = nullptr;

        IArchiveExtractCallback* m_ExtractCb = nullptr;
        ICryptoGetTextPassword* m_ExtractPwdCb = nullptr;
        IArchiveExtractCallbackMessage2* m_ExtractMsg2Cb = nullptr;
        ICompressProgressInfo* m_ExtractCompProgCb = nullptr;
        ISequentialOutStream* m_ActiveExtractOut = nullptr;
        bool m_ExtractTestMode = false;
        bool m_ExtractBlocked = false;

        IArchiveUpdateCallback* m_UpdateCb = nullptr;
        IArchiveUpdateCallback2* m_UpdateCb2 = nullptr;
        IArchiveUpdateCallbackFile* m_UpdateFileCb = nullptr;
        ICryptoGetTextPassword2* m_UpdatePwd2Cb = nullptr;
        ICompressProgressInfo* m_UpdateCompProgCb = nullptr;
    };

    CSandboxedSubStream::CSandboxedSubStream(CSandboxedInArchive* owner, uint32_t subId, bool seekable)
        : m_Owner(owner), m_SubId(subId), m_Seekable(seekable)
    {
        if (m_Owner) m_Owner->AddRef();
    }

    CSandboxedSubStream::~CSandboxedSubStream()
    {
        if (m_Owner)
        {
            m_Owner->SubStreamClose(m_SubId);
            m_Owner->Release();
        }
    }

    HRESULT STDMETHODCALLTYPE CSandboxedSubStream::Read(LPVOID Data, UINT32 Size, PUINT32 ProcessedSize)
    {
        return m_Owner->SubStreamRead(m_SubId, Data, Size, ProcessedSize);
    }

    HRESULT STDMETHODCALLTYPE CSandboxedSubStream::Seek(INT64 Offset, UINT32 SeekOrigin, PUINT64 NewPosition)
    {
        return m_Owner->SubStreamSeek(m_SubId, Offset, SeekOrigin, NewPosition);
    }
    constexpr HRESULT kZiptideERustUnsupported = static_cast<HRESULT>(0x80047A01);

    typedef int (WINAPI* PFN_ZiptideRustIsFormatSupported)(LPCWSTR FormatName);
    typedef UINT32 (WINAPI* PFN_ZiptideRustGetSupportedFormats)(LPWSTR Buffer, UINT32 BufferChars);
    typedef HRESULT (WINAPI* PFN_ZiptideRustCreateInArchive)(LPCWSTR FormatName, void** OutArchive);

    struct RustCodecsApi
    {
        bool Loaded = false;
        HMODULE Module = nullptr;
        PFN_ZiptideRustIsFormatSupported IsFormatSupported = nullptr;
        PFN_ZiptideRustGetSupportedFormats GetSupportedFormats = nullptr;
        PFN_ZiptideRustCreateInArchive CreateInArchive = nullptr;
    };

    const RustCodecsApi& GetRustCodecsApi()
    {
        static RustCodecsApi s_Api{};
        static bool s_Init = false;
        static std::mutex s_InitMutex;
        std::lock_guard<std::mutex> lock(s_InitMutex);
        if (!s_Init)
        {
            s_Init = true;
            std::wstring baseDir;
            if (GetBrokerModuleDirectory(baseDir))
            {
                std::wstring dllPath = baseDir + L"Ziptide.RustCodecs.dll";
                HMODULE mod = ::LoadLibraryExW(
                    dllPath.c_str(),
                    nullptr,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
                    LOAD_LIBRARY_SEARCH_APPLICATION_DIR |
                    LOAD_LIBRARY_SEARCH_SYSTEM32);
                if (!mod)
                {
                    mod = ::LoadLibraryW(dllPath.c_str());
                }
                if (mod)
                {
                    auto pIsSupp = reinterpret_cast<PFN_ZiptideRustIsFormatSupported>(
                        ::GetProcAddress(mod, "ZiptideRustIsFormatSupported"));
                    auto pGetFmts = reinterpret_cast<PFN_ZiptideRustGetSupportedFormats>(
                        ::GetProcAddress(mod, "ZiptideRustGetSupportedFormats"));
                    auto pCreate = reinterpret_cast<PFN_ZiptideRustCreateInArchive>(
                        ::GetProcAddress(mod, "ZiptideRustCreateInArchive"));
                    if (pIsSupp && pCreate)
                    {
                        s_Api.Module = mod;
                        s_Api.IsFormatSupported = pIsSupp;
                        s_Api.GetSupportedFormats = pGetFmts;
                        s_Api.CreateInArchive = pCreate;
                        s_Api.Loaded = true;
                    }
                    else
                    {
                        ::FreeLibrary(mod);
                    }
                }
            }
        }
        return s_Api;
    }

    HRESULT CreateSandboxedOrGuardedBackend(
        const std::wstring& dllFileName,
        const GUID& clsid,
        const std::wstring& formatName,
        uint32_t sandboxMode,
        uint32_t maxWorkerMem,
        IUnknown* directArchive,
        IInArchive** outArchive);

    // -------------------------------------------------------------------------
    // Hybrid Pure-Rust -> LPAC Sandbox Proxy (CHybridRustInArchive)
    // Parses zip, tar, gzip, zstd in memory-safe pure Rust guarded by RiskAnalyzer,
    // transparently falling back to LPAC-sandboxed 7-Zip on exotic methods or IOutArchive
    // updates when RustParsersMode == Prefer (or failing closed in StrictOnly).
    // -------------------------------------------------------------------------
    class CHybridRustInArchive final
        : public IInArchive
        , public IArchiveOpenSeq
        , public IArchiveAllowTail
        , public IArchiveKeepModeForNextOpen
        , public ISetProperties
        , public ISetCompressCodecsInfo
        , public IArchiveGetRawProps
        , public IArchiveGetRootProps
        , public IInArchiveGetStream
        , public IOutArchive
    {
    public:
        CHybridRustInArchive(
            IInArchive* rustArc,
            const std::wstring& dllFileName,
            const GUID& clsid,
            const std::wstring& formatName,
            uint32_t rustMode,
            uint32_t sandboxMode,
            uint32_t maxWorkerMem,
            IUnknown* directFallback)
            : m_RustArc(rustArc)
            , m_DllFileName(dllFileName)
            , m_Clsid(clsid)
            , m_FormatName(formatName)
            , m_RustMode(rustMode)
            , m_SandboxMode(sandboxMode)
            , m_MaxWorkerMem(maxWorkerMem)
            , m_DirectFallback(directFallback)
            , m_Analyzer(RiskAnalyzer::LoadFromK7BasePolicies())
        {
            if (m_RustArc)
            {
                m_RustArc->AddRef();
                m_RustArc->QueryInterface(__uuidof(IInArchiveGetStream), reinterpret_cast<void**>(&m_RustGetStream));
            }
            if (m_DirectFallback)
            {
                m_DirectFallback->AddRef();
            }
        }

        ~CHybridRustInArchive()
        {
            ClearCachedProps();
            ReleaseFallback();
            ReleaseSavedOpenState();
            if (m_RustGetStream) { m_RustGetStream->Release(); m_RustGetStream = nullptr; }
            if (m_RustArc) { m_RustArc->Release(); m_RustArc = nullptr; }
            if (m_DirectFallback) { m_DirectFallback->Release(); m_DirectFallback = nullptr; }
        }

        HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override
        {
            if (!ppv) return E_POINTER;
            *ppv = nullptr;
            if (riid == __uuidof(IUnknown) || riid == __uuidof(IInArchive))
            {
                *ppv = static_cast<IInArchive*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(ISetProperties))
            {
                *ppv = static_cast<ISetProperties*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(ISetCompressCodecsInfo))
            {
                *ppv = static_cast<ISetCompressCodecsInfo*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(IArchiveAllowTail))
            {
                *ppv = static_cast<IArchiveAllowTail*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(IArchiveKeepModeForNextOpen))
            {
                *ppv = static_cast<IArchiveKeepModeForNextOpen*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(IArchiveOpenSeq))
            {
                *ppv = static_cast<IArchiveOpenSeq*>(this); AddRef(); return S_OK;
            }
            if (riid == __uuidof(IInArchiveGetStream))
            {
                if (m_FallbackArc ? (m_FallbackGetStream != nullptr) : (m_RustGetStream != nullptr))
                {
                    *ppv = static_cast<IInArchiveGetStream*>(this); AddRef(); return S_OK;
                }
                return E_NOINTERFACE;
            }
            if (riid == __uuidof(IArchiveGetRawProps))
            {
                if (m_FallbackRawProps)
                {
                    *ppv = static_cast<IArchiveGetRawProps*>(this); AddRef(); return S_OK;
                }
                return E_NOINTERFACE;
            }
            if (riid == __uuidof(IArchiveGetRootProps))
            {
                if (m_FallbackRootProps)
                {
                    *ppv = static_cast<IArchiveGetRootProps*>(this); AddRef(); return S_OK;
                }
                return E_NOINTERFACE;
            }
            if (riid == __uuidof(IOutArchive))
            {
                if (m_FallbackOutArc)
                {
                    *ppv = static_cast<IOutArchive*>(this); AddRef(); return S_OK;
                }
                // Writable formats (zip, tar) support lazy transition to LPAC worker on update
                if (m_RustMode != K7_BASE_RUST_PARSERS_STRICT_ONLY &&
                    (_wcsicmp(m_FormatName.c_str(), L"zip") == 0 ||
                     _wcsicmp(m_FormatName.c_str(), L"tar") == 0))
                {
                    *ppv = static_cast<IOutArchive*>(this); AddRef(); return S_OK;
                }
                return E_NOINTERFACE;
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

        HRESULT STDMETHODCALLTYPE SetCompressCodecsInfo(ICompressCodecsInfo* Info) override
        {
            if (m_FallbackSetCodecs) return m_FallbackSetCodecs->SetCompressCodecsInfo(Info);
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE SetProperties(const wchar_t* const* Names, const PROPVARIANT* Values, UINT32 NumProps) override
        {
            if (m_FallbackSetProps)
            {
                return m_FallbackSetProps->SetProperties(Names, Values, NumProps);
            }
            ClearCachedProps();
            m_CachedPropNames.reserve(NumProps);
            m_CachedPropValues.reserve(NumProps);
            for (UINT32 i = 0; i < NumProps; ++i)
            {
                m_CachedPropNames.push_back(Names && Names[i] ? std::wstring(Names[i]) : std::wstring());
                PROPVARIANT copy{};
                ::PropVariantInit(&copy);
                if (Values)
                {
                    ::PropVariantCopy(&copy, &Values[i]);
                }
                m_CachedPropValues.push_back(copy);
            }
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE AllowTail(INT32 Allow) override
        {
            m_HasAllowTail = true;
            m_AllowTailVal = Allow;
            if (m_FallbackAllowTail) return m_FallbackAllowTail->AllowTail(Allow);
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE KeepModeForNextOpen() override
        {
            m_HasKeepMode = true;
            if (m_FallbackKeepMode) return m_FallbackKeepMode->KeepModeForNextOpen();
            return S_OK;
        }

        HRESULT STDMETHODCALLTYPE Open(IInStream* Stream, const PUINT64 MaxCheckStartPosition, IArchiveOpenCallback* OpenCallback) override
        {
            if (!Stream) return E_INVALIDARG;
            ReleaseFallback();
            ReleaseSavedOpenState();

            UINT64 startPos = 0;
            Stream->Seek(0, STREAM_SEEK_CUR, &startPos);
            m_ArchiveInputBytes = QueryStreamInputSize(Stream);

            HRESULT hr = m_RustArc ? m_RustArc->Open(Stream, MaxCheckStartPosition, OpenCallback) : kZiptideERustUnsupported;
            if (hr == S_OK)
            {
                m_SavedStream = Stream;
                m_SavedStream->AddRef();
                m_SavedStartPos = startPos;
                m_SavedHasMaxCheck = (MaxCheckStartPosition != nullptr);
                m_SavedMaxCheck = MaxCheckStartPosition ? *MaxCheckStartPosition : 0;
                return S_OK;
            }
            if (hr == S_FALSE)
            {
                return S_FALSE;
            }

            // Valid archive signature but unsupported legacy/encrypted/exotic feature
            if (m_RustMode == K7_BASE_RUST_PARSERS_STRICT_ONLY)
            {
                RecordBlockedReason(
                    L"RustParsersMode=StrictOnly rejected fallback to legacy C++ parser for format '" +
                    m_FormatName + L"'.");
                return E_ACCESSDENIED;
            }

            // RustParsersMode == Prefer: rewind and delegate transparently to LPAC-sandboxed 7-Zip worker!
            Stream->Seek(static_cast<INT64>(startPos), STREAM_SEEK_SET, nullptr);
            hr = EnsureFallbackCreated();
            if (FAILED(hr))
            {
                return hr;
            }
            return m_FallbackArc->Open(Stream, MaxCheckStartPosition, OpenCallback);
        }

        HRESULT STDMETHODCALLTYPE OpenSeq(ISequentialInStream* Stream) override
        {
            if (m_RustMode == K7_BASE_RUST_PARSERS_STRICT_ONLY)
            {
                RecordBlockedReason(
                    L"RustParsersMode=StrictOnly rejected sequential fallback to legacy C++ parser for format '" +
                    m_FormatName + L"'.");
                return E_ACCESSDENIED;
            }
            HRESULT hr = EnsureFallbackCreated();
            if (FAILED(hr)) return hr;
            return m_FallbackOpenSeq ? m_FallbackOpenSeq->OpenSeq(Stream) : E_NOINTERFACE;
        }

        HRESULT STDMETHODCALLTYPE Close() override
        {
            ReleaseSavedOpenState();
            if (m_FallbackArc) return m_FallbackArc->Close();
            return m_RustArc ? m_RustArc->Close() : S_OK;
        }

        HRESULT STDMETHODCALLTYPE GetNumberOfItems(PUINT32 NumItems) override
        {
            return ActiveArc()->GetNumberOfItems(NumItems);
        }

        HRESULT STDMETHODCALLTYPE GetProperty(UINT32 Index, PROPID PropId, LPPROPVARIANT Value) override
        {
            return ActiveArc()->GetProperty(Index, PropId, Value);
        }

        HRESULT STDMETHODCALLTYPE GetArchiveProperty(PROPID PropId, LPPROPVARIANT Value) override
        {
            return ActiveArc()->GetArchiveProperty(PropId, Value);
        }

        HRESULT STDMETHODCALLTYPE GetNumberOfProperties(PUINT32 NumProps) override
        {
            return ActiveArc()->GetNumberOfProperties(NumProps);
        }

        HRESULT STDMETHODCALLTYPE GetPropertyInfo(UINT32 Index, BSTR* Name, PROPID* PropId, VARTYPE* VarType) override
        {
            return ActiveArc()->GetPropertyInfo(Index, Name, PropId, VarType);
        }

        HRESULT STDMETHODCALLTYPE GetNumberOfArchiveProperties(PUINT32 NumProps) override
        {
            return ActiveArc()->GetNumberOfArchiveProperties(NumProps);
        }

        HRESULT STDMETHODCALLTYPE GetArchivePropertyInfo(UINT32 Index, BSTR* Name, PROPID* PropId, VARTYPE* VarType) override
        {
            return ActiveArc()->GetArchivePropertyInfo(Index, Name, PropId, VarType);
        }

        HRESULT STDMETHODCALLTYPE Extract(const PUINT32 Indices, UINT32 NumItems, BOOL TestMode, IArchiveExtractCallback* ExtractCallback) override
        {
            if (m_FallbackArc)
            {
                return m_FallbackArc->Extract(Indices, NumItems, TestMode, ExtractCallback);
            }

            // Pure-Rust fast path guarded by the exact same RiskAnalyzer + zip-bomb/symlink/ADS gates!
            m_Analyzer.ResetExtractionState(m_ArchiveInputBytes);
            if (!TestMode)
            {
                RiskVerdict hv = EvaluateArchiveHeaderFromArchive(m_RustArc, m_FormatName, m_Analyzer);
                if (hv.Blocked)
                {
                    RecordBlockedReason(hv.Detail);
                    return E_ACCESSDENIED;
                }
            }
            CGuardedExtractCallback* guardedCb = new CGuardedExtractCallback(
                m_RustArc, nullptr, ExtractCallback, &m_Analyzer, TestMode != FALSE);
            HRESULT hr = m_RustArc->Extract(Indices, NumItems, TestMode, guardedCb);
            const bool blocked = guardedCb->WasBlocked();
            guardedCb->Release();
            return blocked ? E_ACCESSDENIED : hr;
        }

        HRESULT STDMETHODCALLTYPE GetStream(UINT32 Index, ISequentialInStream** Stream) override
        {
            if (m_FallbackGetStream) return m_FallbackGetStream->GetStream(Index, Stream);
            if (m_RustGetStream) return m_RustGetStream->GetStream(Index, Stream);
            return E_NOINTERFACE;
        }

        // IArchiveGetRawProps / IArchiveGetRootProps (delegated when fallback active)
        HRESULT STDMETHODCALLTYPE GetParent(UINT32 Index, PUINT32 Parent, PUINT32 ParentType) override
        {
            return m_FallbackRawProps ? m_FallbackRawProps->GetParent(Index, Parent, ParentType) : E_NOINTERFACE;
        }
        HRESULT STDMETHODCALLTYPE GetRawProp(UINT32 Index, PROPID PropId, const void** Data, PUINT32 DataSize, PUINT32 PropType) override
        {
            return m_FallbackRawProps ? m_FallbackRawProps->GetRawProp(Index, PropId, Data, DataSize, PropType) : E_NOINTERFACE;
        }
        HRESULT STDMETHODCALLTYPE GetNumRawProps(PUINT32 NumProps) override
        {
            return m_FallbackRawProps ? m_FallbackRawProps->GetNumRawProps(NumProps) : E_NOINTERFACE;
        }
        HRESULT STDMETHODCALLTYPE GetRawPropInfo(UINT32 Index, BSTR* Name, PROPID* PropId) override
        {
            return m_FallbackRawProps ? m_FallbackRawProps->GetRawPropInfo(Index, Name, PropId) : E_NOINTERFACE;
        }
        HRESULT STDMETHODCALLTYPE GetRootProp(PROPID PropId, LPPROPVARIANT Value) override
        {
            return m_FallbackRootProps ? m_FallbackRootProps->GetRootProp(PropId, Value) : E_NOINTERFACE;
        }
        HRESULT STDMETHODCALLTYPE GetRootRawProp(PROPID PropId, const void** Data, PUINT32 DataSize, PUINT32 PropType) override
        {
            return m_FallbackRootProps ? m_FallbackRootProps->GetRootRawProp(PropId, Data, DataSize, PropType) : E_NOINTERFACE;
        }

        // IOutArchive: lazily transition an existing Rust-opened archive to the LPAC worker for in-place updates
        HRESULT STDMETHODCALLTYPE GetFileTimeType(PUINT32 Type) override
        {
            HRESULT hr = EnsureFallbackOpenForUpdate();
            if (FAILED(hr)) return hr;
            return m_FallbackOutArc ? m_FallbackOutArc->GetFileTimeType(Type) : E_NOINTERFACE;
        }

        HRESULT STDMETHODCALLTYPE UpdateItems(ISequentialOutStream* OutStream, UINT32 NumItems, IArchiveUpdateCallback* UpdateCallback) override
        {
            HRESULT hr = EnsureFallbackOpenForUpdate();
            if (FAILED(hr)) return hr;
            return m_FallbackOutArc ? m_FallbackOutArc->UpdateItems(OutStream, NumItems, UpdateCallback) : E_NOINTERFACE;
        }

    private:
        IInArchive* ActiveArc() const { return m_FallbackArc ? m_FallbackArc : m_RustArc; }

        void ClearCachedProps()
        {
            for (auto& pv : m_CachedPropValues)
            {
                ::PropVariantClear(&pv);
            }
            m_CachedPropValues.clear();
            m_CachedPropNames.clear();
        }

        void ReleaseSavedOpenState()
        {
            if (m_SavedStream) { m_SavedStream->Release(); m_SavedStream = nullptr; }
            m_SavedStartPos = 0;
            m_SavedHasMaxCheck = false;
            m_SavedMaxCheck = 0;
        }

        void ReleaseFallback()
        {
            if (m_FallbackOutArc) { m_FallbackOutArc->Release(); m_FallbackOutArc = nullptr; }
            if (m_FallbackGetStream) { m_FallbackGetStream->Release(); m_FallbackGetStream = nullptr; }
            if (m_FallbackRootProps) { m_FallbackRootProps->Release(); m_FallbackRootProps = nullptr; }
            if (m_FallbackRawProps) { m_FallbackRawProps->Release(); m_FallbackRawProps = nullptr; }
            if (m_FallbackSetCodecs) { m_FallbackSetCodecs->Release(); m_FallbackSetCodecs = nullptr; }
            if (m_FallbackSetProps) { m_FallbackSetProps->Release(); m_FallbackSetProps = nullptr; }
            if (m_FallbackKeepMode) { m_FallbackKeepMode->Release(); m_FallbackKeepMode = nullptr; }
            if (m_FallbackAllowTail) { m_FallbackAllowTail->Release(); m_FallbackAllowTail = nullptr; }
            if (m_FallbackOpenSeq) { m_FallbackOpenSeq->Release(); m_FallbackOpenSeq = nullptr; }
            if (m_FallbackArc) { m_FallbackArc->Release(); m_FallbackArc = nullptr; }
        }

        HRESULT EnsureFallbackCreated()
        {
            if (m_FallbackArc) return S_OK;
            IInArchive* backend = nullptr;
            HRESULT hr = CreateSandboxedOrGuardedBackend(
                m_DllFileName, m_Clsid, m_FormatName,
                m_SandboxMode, m_MaxWorkerMem, m_DirectFallback, &backend);
            if (FAILED(hr) || !backend)
            {
                return FAILED(hr) ? hr : E_FAIL;
            }
            m_FallbackArc = backend;
            m_FallbackArc->QueryInterface(__uuidof(IArchiveOpenSeq), reinterpret_cast<void**>(&m_FallbackOpenSeq));
            m_FallbackArc->QueryInterface(__uuidof(IArchiveAllowTail), reinterpret_cast<void**>(&m_FallbackAllowTail));
            m_FallbackArc->QueryInterface(__uuidof(IArchiveKeepModeForNextOpen), reinterpret_cast<void**>(&m_FallbackKeepMode));
            m_FallbackArc->QueryInterface(__uuidof(ISetProperties), reinterpret_cast<void**>(&m_FallbackSetProps));
            m_FallbackArc->QueryInterface(__uuidof(ISetCompressCodecsInfo), reinterpret_cast<void**>(&m_FallbackSetCodecs));
            m_FallbackArc->QueryInterface(__uuidof(IArchiveGetRawProps), reinterpret_cast<void**>(&m_FallbackRawProps));
            m_FallbackArc->QueryInterface(__uuidof(IArchiveGetRootProps), reinterpret_cast<void**>(&m_FallbackRootProps));
            m_FallbackArc->QueryInterface(__uuidof(IInArchiveGetStream), reinterpret_cast<void**>(&m_FallbackGetStream));
            m_FallbackArc->QueryInterface(__uuidof(IOutArchive), reinterpret_cast<void**>(&m_FallbackOutArc));

            if (m_HasAllowTail && m_FallbackAllowTail)
            {
                m_FallbackAllowTail->AllowTail(m_AllowTailVal);
            }
            if (m_HasKeepMode && m_FallbackKeepMode)
            {
                m_FallbackKeepMode->KeepModeForNextOpen();
            }
            if (!m_CachedPropNames.empty() && m_FallbackSetProps)
            {
                std::vector<const wchar_t*> ptrs;
                ptrs.reserve(m_CachedPropNames.size());
                for (const auto& s : m_CachedPropNames) ptrs.push_back(s.c_str());
                m_FallbackSetProps->SetProperties(
                    ptrs.data(),
                    m_CachedPropValues.data(),
                    static_cast<UINT32>(ptrs.size()));
            }
            return S_OK;
        }

        HRESULT EnsureFallbackOpenForUpdate()
        {
            if (m_FallbackArc) return S_OK;
            if (m_RustMode == K7_BASE_RUST_PARSERS_STRICT_ONLY)
            {
                return E_ACCESSDENIED;
            }
            HRESULT hr = EnsureFallbackCreated();
            if (FAILED(hr)) return hr;
            if (m_SavedStream)
            {
                if (m_RustArc) m_RustArc->Close();
                m_SavedStream->Seek(static_cast<INT64>(m_SavedStartPos), STREAM_SEEK_SET, nullptr);
                UINT64 mc = m_SavedMaxCheck;
                hr = m_FallbackArc->Open(m_SavedStream, m_SavedHasMaxCheck ? &mc : nullptr, nullptr);
                if (FAILED(hr)) return hr;
            }
            return S_OK;
        }

        std::atomic<ULONG> m_RefCount{ 1 };
        IInArchive* m_RustArc = nullptr;
        IInArchiveGetStream* m_RustGetStream = nullptr;

        std::wstring m_DllFileName;
        GUID m_Clsid{};
        std::wstring m_FormatName;
        uint32_t m_RustMode = K7_BASE_RUST_PARSERS_PREFER;
        uint32_t m_SandboxMode = K7_BASE_SANDBOX_MODE_AUTO;
        uint32_t m_MaxWorkerMem = 0;
        IUnknown* m_DirectFallback = nullptr;
        uint64_t m_ArchiveInputBytes = 0;
        RiskAnalyzer m_Analyzer;

        // Cached open state for lazy IOutArchive transition
        IInStream* m_SavedStream = nullptr;
        UINT64 m_SavedStartPos = 0;
        bool m_SavedHasMaxCheck = false;
        UINT64 m_SavedMaxCheck = 0;
        bool m_HasAllowTail = false;
        INT32 m_AllowTailVal = 0;
        bool m_HasKeepMode = false;
        std::vector<std::wstring> m_CachedPropNames;
        std::vector<PROPVARIANT> m_CachedPropValues;

        // Lazy LPAC-sandboxed 7-Zip backend
        IInArchive* m_FallbackArc = nullptr;
        IArchiveOpenSeq* m_FallbackOpenSeq = nullptr;
        IArchiveAllowTail* m_FallbackAllowTail = nullptr;
        IArchiveKeepModeForNextOpen* m_FallbackKeepMode = nullptr;
        ISetProperties* m_FallbackSetProps = nullptr;
        ISetCompressCodecsInfo* m_FallbackSetCodecs = nullptr;
        IArchiveGetRawProps* m_FallbackRawProps = nullptr;
        IArchiveGetRootProps* m_FallbackRootProps = nullptr;
        IInArchiveGetStream* m_FallbackGetStream = nullptr;
        IOutArchive* m_FallbackOutArc = nullptr;
    };

    HRESULT CreateSandboxedOrGuardedBackend(
        const std::wstring& dllFileName,
        const GUID& clsid,
        const std::wstring& formatName,
        uint32_t sandboxMode,
        uint32_t maxWorkerMem,
        IUnknown* directArchive,
        IInArchive** outArchive)
    {
        *outArchive = nullptr;
        if (sandboxMode != K7_BASE_SANDBOX_MODE_DISABLED)
        {
            WorkerProcess worker;
            DWORD launchErr = ERROR_SUCCESS;
            if (LaunchBestIsolatedWorker(sandboxMode, maxWorkerMem, worker, launchErr))
            {
                WireWriter initReq;
                initReq.WriteU32(kProtocolVersion);
                initReq.WriteWString(dllFileName);
                initReq.WriteGuid(clsid);
                initReq.WriteString(SerializeK7PolicyList(K7_BASE_POLICY_LIST_ALLOWED_HANDLERS));
                initReq.WriteString(SerializeK7PolicyList(K7_BASE_POLICY_LIST_BLOCKED_HANDLERS));
                initReq.WriteString(SerializeK7PolicyList(K7_BASE_POLICY_LIST_ALLOWED_CODECS));
                initReq.WriteString(SerializeK7PolicyList(K7_BASE_POLICY_LIST_BLOCKED_CODECS));

                MsgType rxType{};
                std::vector<uint8_t> rxPayload;
                if (SendFrame(worker.PipeWrite, MsgType::OpInit, initReq.Data) &&
                    RecvFrame(worker.PipeRead, rxType, rxPayload) &&
                    rxType == MsgType::Response)
                {
                    WireReader r(rxPayload);
                    HRESULT initHr = E_FAIL;
                    uint32_t caps = 0;
                    if (r.ReadHr(initHr) && r.ReadU32(caps) && SUCCEEDED(initHr))
                    {
                        *outArchive = static_cast<IInArchive*>(
                            new CSandboxedInArchive(std::move(worker), caps, formatName));
                        return S_OK;
                    }
                }
                worker.TerminateAndClose();
                if (sandboxMode == K7_BASE_SANDBOX_MODE_ENFORCE)
                {
                    RecordBlockedReason(L"SandboxMode=Enforce failed closed: LPAC worker could not initialize handler.");
                    return E_ACCESSDENIED;
                }
            }
            else if (sandboxMode == K7_BASE_SANDBOX_MODE_ENFORCE)
            {
                RecordBlockedReason(
                    L"SandboxMode=Enforce failed closed: unable to establish LPAC/AppContainer sandbox (Win32 error " +
                    std::to_wstring(launchErr) + L").");
                return E_ACCESSDENIED;
            }
        }

        IInArchive* directIn = nullptr;
        if (directArchive)
        {
            HRESULT hr = directArchive->QueryInterface(__uuidof(IInArchive), reinterpret_cast<void**>(&directIn));
            if (FAILED(hr) || !directIn)
            {
                return FAILED(hr) ? hr : E_NOINTERFACE;
            }
        }
        else
        {
            std::wstring baseDir;
            if (!GetBrokerModuleDirectory(baseDir)) return E_FAIL;
            std::wstring fullDll = baseDir + dllFileName;
            HMODULE mod = ::LoadLibraryExW(
                fullDll.c_str(), nullptr,
                LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
            if (!mod) mod = ::LoadLibraryW(fullDll.c_str());
            if (!mod) return E_FAIL;
            auto pfnCreate = reinterpret_cast<PFN_CreateObject>(::GetProcAddress(mod, "CreateObject"));
            if (!pfnCreate) return E_FAIL;
            HRESULT hr = pfnCreate(&clsid, &__uuidof(IInArchive), reinterpret_cast<void**>(&directIn));
            if (FAILED(hr) || !directIn) return FAILED(hr) ? hr : E_FAIL;
        }
        g_LastAchievedTier.store(ZiptideSandboxTierInProcessGuarded, std::memory_order_relaxed);
        *outArchive = static_cast<IInArchive*>(new CGuardedInArchive(directIn, formatName));
        directIn->Release();
        return S_OK;
    }
}

// =============================================================================
// Exported C ABI
// =============================================================================

EXTERN_C HRESULT WINAPI ZiptideSandboxCreateInArchive(
    _In_ LPCWSTR DllFileName,
    _In_ const GUID* Clsid,
    _In_opt_ LPCWSTR FormatName,
    _In_opt_ IUnknown* DirectArchive,
    _Out_ void** OutArchive)
{
    if (!OutArchive || !Clsid || !DllFileName || !*DllFileName)
    {
        return E_INVALIDARG;
    }
    *OutArchive = nullptr;

    const std::wstring dllName(DllFileName);
    const std::wstring fmtName = FormatName ? std::wstring(FormatName) : std::wstring();
    const uint32_t sandboxMode = ::K7BaseGetSandboxModePolicy();
    const uint32_t maxWorkerMem = ::K7BaseGetMaxWorkerMemoryMBPolicy();
    const uint32_t rustMode = ::K7BaseGetRustParsersModePolicy();

    // Pure-Rust memory-safe fast path for everyday formats (zip, tar, gzip, zstd)
    if (rustMode != K7_BASE_RUST_PARSERS_DISABLED && !fmtName.empty())
    {
        const RustCodecsApi& rust = GetRustCodecsApi();
        if (rust.Loaded && rust.IsFormatSupported(fmtName.c_str()))
        {
            void* rustRaw = nullptr;
            if (SUCCEEDED(rust.CreateInArchive(fmtName.c_str(), &rustRaw)) && rustRaw)
            {
                IInArchive* rustArc = static_cast<IInArchive*>(rustRaw);
                *OutArchive = static_cast<IInArchive*>(new CHybridRustInArchive(
                    rustArc,
                    dllName,
                    *Clsid,
                    fmtName,
                    rustMode,
                    sandboxMode,
                    maxWorkerMem,
                    DirectArchive));
                rustArc->Release();
                return S_OK;
            }
            if (rustMode == K7_BASE_RUST_PARSERS_STRICT_ONLY)
            {
                RecordBlockedReason(L"RustParsersMode=StrictOnly failed closed: unable to instantiate Rust codec.");
                return E_ACCESSDENIED;
            }
        }
        else if (!rust.Loaded && rustMode == K7_BASE_RUST_PARSERS_STRICT_ONLY &&
                 (_wcsicmp(fmtName.c_str(), L"zip") == 0 ||
                  _wcsicmp(fmtName.c_str(), L"tar") == 0 ||
                  _wcsicmp(fmtName.c_str(), L"gzip") == 0 ||
                  _wcsicmp(fmtName.c_str(), L"zstd") == 0))
        {
            RecordBlockedReason(L"RustParsersMode=StrictOnly failed closed: Ziptide.RustCodecs.dll is not available.");
            return E_ACCESSDENIED;
        }
    }

    IInArchive* backend = nullptr;
    HRESULT hr = CreateSandboxedOrGuardedBackend(
        dllName, *Clsid, fmtName, sandboxMode, maxWorkerMem, DirectArchive, &backend);
    if (SUCCEEDED(hr) && backend)
    {
        *OutArchive = backend;
    }
    return hr;
}

EXTERN_C HRESULT WINAPI ZiptideSandboxProbeCapabilities(
    _Inout_ ZIPTIDE_SANDBOX_PROBE_INFO* OutInfo)
{
    if (!OutInfo || OutInfo->StructSize < offsetof(ZIPTIDE_SANDBOX_PROBE_INFO, RustParsersMode))
    {
        return E_INVALIDARG;
    }

    OutInfo->ActivePolicyMode = ::K7BaseGetSandboxModePolicy();
    OutInfo->AchievedTier = ZiptideSandboxTierInProcessGuarded;
    OutInfo->RiskPolicyMode = ::K7BaseGetRiskPolicyModePolicy();
    OutInfo->MaxWorkerMemoryMB = ::K7BaseGetMaxWorkerMemoryMBPolicy();
    OutInfo->MaxExtractionSizeMB = ::K7BaseGetMaxExtractionSizeMBPolicy();
    OutInfo->MaxExpansionRatio = ::K7BaseGetMaxExpansionRatioPolicy();
    OutInfo->BlockSymlinksOnExtract = ::K7BaseGetBlockSymlinksOnExtractPolicy() ? TRUE : FALSE;
    OutInfo->BlockAlternateDataStreamsOnExtract = ::K7BaseGetBlockAlternateDataStreamsOnExtractPolicy() ? TRUE : FALSE;
    OutInfo->LastWin32Error = ERROR_SUCCESS;

    if (OutInfo->StructSize >= sizeof(ZIPTIDE_SANDBOX_PROBE_INFO))
    {
        OutInfo->RustParsersMode = ::K7BaseGetRustParsersModePolicy();
        const RustCodecsApi& rust = GetRustCodecsApi();
        OutInfo->RustCodecsLoaded = rust.Loaded ? TRUE : FALSE;
        OutInfo->RustFormats[0] = L'\0';
        if (rust.Loaded && rust.GetSupportedFormats)
        {
            rust.GetSupportedFormats(OutInfo->RustFormats, ARRAYSIZE(OutInfo->RustFormats));
        }
    }

    if (OutInfo->ActivePolicyMode == K7_BASE_SANDBOX_MODE_DISABLED)
    {
        return S_OK;
    }

    // Force a fresh uncached probe so caller gets exact highest tier
    g_CachedWorkingTier.store(0, std::memory_order_relaxed);
    WorkerProcess worker;
    DWORD err = ERROR_SUCCESS;
    if (LaunchBestIsolatedWorker(
        OutInfo->ActivePolicyMode,
        OutInfo->MaxWorkerMemoryMB,
        worker,
        err))
    {
        OutInfo->AchievedTier = worker.Tier;
        worker.GracefulShutdown();
        return S_OK;
    }

    OutInfo->LastWin32Error = err;
    return (OutInfo->ActivePolicyMode == K7_BASE_SANDBOX_MODE_ENFORCE) ? E_ACCESSDENIED : S_OK;
}

EXTERN_C UINT32 WINAPI ZiptideSandboxGetLastBlockedReason(
    _Out_writes_opt_(BufferChars) LPWSTR Buffer,
    _In_ UINT32 BufferChars)
{
    std::lock_guard<std::mutex> lock(g_DiagMutex);
    const UINT32 len = static_cast<UINT32>(g_LastBlockedReason.size());
    if (Buffer && BufferChars > 0)
    {
        const UINT32 copyChars = (len < BufferChars - 1) ? len : (BufferChars - 1);
        if (copyChars > 0)
        {
            std::memcpy(Buffer, g_LastBlockedReason.data(), copyChars * sizeof(wchar_t));
        }
        Buffer[copyChars] = L'\0';
    }
    return len;
}

EXTERN_C UINT32 WINAPI ZiptideSandboxGetLastAchievedTier()
{
    return g_LastAchievedTier.load(std::memory_order_relaxed);
}
