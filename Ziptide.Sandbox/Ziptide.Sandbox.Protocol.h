/*
 * PROJECT:    Ziptide
 * FILE:       Ziptide.Sandbox.Protocol.h
 * PURPOSE:    Binary IPC framing and serialization for LPAC sandbox broker/worker
 *
 * LICENSE:    The MIT License
 */

#ifndef ZIPTIDE_SANDBOX_PROTOCOL_H
#define ZIPTIDE_SANDBOX_PROTOCOL_H

#include <Windows.h>
#include <OleAuto.h>

#include <cstdint>
#include <cstring>
#include <limits>
#include <string>
#include <vector>

namespace Ziptide::Sandbox::Protocol
{
    constexpr uint32_t kFrameMagic = 0x5450495Au; // "ZIPT"
    constexpr uint32_t kProtocolVersion = 1u;
    constexpr uint32_t kMaxFrameBytes = 16u * 1024u * 1024u; // 16 MiB hard ceiling
    constexpr uint32_t kStreamChunkBytes = 256u * 1024u;     // 256 KiB streaming chunk

    // Capability bits returned by OP_INIT
    constexpr uint32_t kCapOpenSeq         = 1u << 0;
    constexpr uint32_t kCapAllowTail       = 1u << 1;
    constexpr uint32_t kCapKeepMode        = 1u << 2;
    constexpr uint32_t kCapSetProperties   = 1u << 3;
    constexpr uint32_t kCapGetRawProps     = 1u << 4;
    constexpr uint32_t kCapGetRootProps    = 1u << 5;
    constexpr uint32_t kCapGetSubStream    = 1u << 6;
    constexpr uint32_t kCapOutArchive      = 1u << 7;

    enum class MsgType : uint32_t
    {
        // Broker -> Worker requests
        OpInit = 0x0001,
        OpSetProperties = 0x0002,
        OpAllowTail = 0x0003,
        OpKeepModeForNextOpen = 0x0004,
        OpOpen = 0x0005,
        OpOpenSeq = 0x0006,
        OpClose = 0x0007,
        OpGetNumberOfItems = 0x0008,
        OpGetProperty = 0x0009,
        OpGetArchiveProperty = 0x000A,
        OpGetNumberOfProperties = 0x000B,
        OpGetPropertyInfo = 0x000C,
        OpGetNumberOfArchiveProperties = 0x000D,
        OpGetArchivePropertyInfo = 0x000E,
        OpGetRawParent = 0x000F,
        OpGetRawProp = 0x0010,
        OpGetNumRawProps = 0x0011,
        OpGetRawPropInfo = 0x0012,
        OpGetRootProp = 0x0013,
        OpGetRootRawProp = 0x0014,
        OpSubStreamOpen = 0x0015,
        OpSubStreamRead = 0x0016,
        OpSubStreamSeek = 0x0017,
        OpSubStreamClose = 0x0018,
        OpExtract = 0x0019,
        OpOutGetFileTimeType = 0x001A,
        OpOutUpdateItems = 0x001B,
        OpPing = 0x00FE,
        OpShutdown = 0x00FF,

        // Worker -> Broker callbacks (nested during an in-flight Op)
        CbInStreamRead = 0x1001,
        CbInStreamSeek = 0x1002,
        CbInStreamGetSize = 0x1003,
        CbOpenSetTotal = 0x1004,
        CbOpenSetCompleted = 0x1005,
        CbOpenVolGetProp = 0x1006,
        CbOpenVolGetStream = 0x1007,
        CbOpenSetSubArcName = 0x1008,
        CbCryptoGetPassword = 0x1009,
        CbCryptoGetPassword2 = 0x100A,
        CbExtractSetTotal = 0x100B,
        CbExtractSetCompleted = 0x100C,
        CbExtractSetRatio = 0x100D,
        CbExtractGetStream = 0x100E,
        CbExtractPrepareOp = 0x100F,
        CbExtractWrite = 0x1010,
        CbExtractSetOpResult = 0x1011,
        CbExtractReportResult = 0x1012,
        CbUpdateSetTotal = 0x1013,
        CbUpdateSetCompleted = 0x1014,
        CbUpdateSetRatio = 0x1015,
        CbUpdateGetItemInfo = 0x1016,
        CbUpdateGetProp = 0x1017,
        CbUpdateGetStream = 0x1018,
        CbUpdateSetOpResult = 0x1019,
        CbUpdateReportOp = 0x101A,
        CbUpdateGetVolSize = 0x101B,
        CbUpdateGetVolStream = 0x101C,
        CbOutStreamWrite = 0x101D,
        CbOutStreamSeek = 0x101E,
        CbOutStreamSetSize = 0x101F,
        CbInStreamClose = 0x1020,

        // Responses
        Response = 0x2001,
        CallbackResponse = 0x2002,
    };

#pragma pack(push, 1)
    struct FrameHeader
    {
        uint32_t Magic;
        uint32_t Type;
        uint32_t PayloadSize;
    };
#pragma pack(pop)

    inline bool WriteExact(HANDLE Pipe, const void* Data, uint32_t Size)
    {
        const uint8_t* Ptr = static_cast<const uint8_t*>(Data);
        uint32_t Remaining = Size;
        while (Remaining > 0)
        {
            DWORD Written = 0;
            if (!::WriteFile(Pipe, Ptr, Remaining, &Written, nullptr) || Written == 0)
            {
                return false;
            }
            Ptr += Written;
            Remaining -= Written;
        }
        return true;
    }

    inline bool ReadExact(HANDLE Pipe, void* Data, uint32_t Size)
    {
        uint8_t* Ptr = static_cast<uint8_t*>(Data);
        uint32_t Remaining = Size;
        while (Remaining > 0)
        {
            DWORD ReadBytes = 0;
            if (!::ReadFile(Pipe, Ptr, Remaining, &ReadBytes, nullptr) || ReadBytes == 0)
            {
                return false;
            }
            Ptr += ReadBytes;
            Remaining -= ReadBytes;
        }
        return true;
    }

    inline bool SendFrame(HANDLE Pipe, MsgType Type, const std::vector<uint8_t>& Payload)
    {
        if (Payload.size() > kMaxFrameBytes)
        {
            return false;
        }
        FrameHeader Header{};
        Header.Magic = kFrameMagic;
        Header.Type = static_cast<uint32_t>(Type);
        Header.PayloadSize = static_cast<uint32_t>(Payload.size());
        if (!WriteExact(Pipe, &Header, sizeof(Header)))
        {
            return false;
        }
        if (!Payload.empty())
        {
            return WriteExact(Pipe, Payload.data(), Header.PayloadSize);
        }
        return true;
    }

    inline bool RecvFrame(HANDLE Pipe, MsgType& OutType, std::vector<uint8_t>& OutPayload)
    {
        FrameHeader Header{};
        if (!ReadExact(Pipe, &Header, sizeof(Header)))
        {
            return false;
        }
        if (Header.Magic != kFrameMagic || Header.PayloadSize > kMaxFrameBytes)
        {
            return false;
        }
        OutType = static_cast<MsgType>(Header.Type);
        OutPayload.resize(Header.PayloadSize);
        if (Header.PayloadSize > 0)
        {
            return ReadExact(Pipe, OutPayload.data(), Header.PayloadSize);
        }
        return true;
    }

    class WireWriter
    {
    public:
        std::vector<uint8_t> Data;

        void WriteRaw(const void* Src, size_t Len)
        {
            if (Len == 0)
            {
                return;
            }
            const size_t OldSize = Data.size();
            Data.resize(OldSize + Len);
            std::memcpy(Data.data() + OldSize, Src, Len);
        }

        void WriteU8(uint8_t v) { WriteRaw(&v, sizeof(v)); }
        void WriteU16(uint16_t v) { WriteRaw(&v, sizeof(v)); }
        void WriteU32(uint32_t v) { WriteRaw(&v, sizeof(v)); }
        void WriteI32(int32_t v) { WriteRaw(&v, sizeof(v)); }
        void WriteU64(uint64_t v) { WriteRaw(&v, sizeof(v)); }
        void WriteI64(int64_t v) { WriteRaw(&v, sizeof(v)); }
        void WriteHr(HRESULT hr) { WriteI32(static_cast<int32_t>(hr)); }
        void WriteGuid(const GUID& g) { WriteRaw(&g, sizeof(g)); }

        void WriteBytes(const void* Src, uint32_t Len)
        {
            WriteU32(Len);
            WriteRaw(Src, Len);
        }

        void WriteString(const std::string& s)
        {
            const uint32_t Len = static_cast<uint32_t>(s.size());
            WriteU32(Len);
            WriteRaw(s.data(), Len);
        }

        void WriteWString(const std::wstring& s)
        {
            const uint32_t Chars = static_cast<uint32_t>(s.size());
            WriteU32(Chars);
            WriteRaw(s.data(), static_cast<size_t>(Chars) * sizeof(wchar_t));
        }

        void WriteBstr(BSTR bstr)
        {
            if (!bstr)
            {
                WriteU8(0);
                return;
            }
            WriteU8(1);
            const uint32_t ByteLen = ::SysStringByteLen(bstr);
            WriteU32(ByteLen);
            WriteRaw(bstr, ByteLen);
        }

        void WritePropVariant(const PROPVARIANT& pv)
        {
            WriteU16(pv.vt);
            WriteU16(pv.wReserved1);
            WriteU16(pv.wReserved2);
            WriteU16(pv.wReserved3);
            switch (pv.vt)
            {
            case VT_EMPTY:
                break;
            case VT_BOOL:
                WriteI32(pv.boolVal != VARIANT_FALSE ? 1 : 0);
                break;
            case VT_UI1:
                WriteU8(pv.bVal);
                break;
            case VT_I2:
                WriteU16(static_cast<uint16_t>(pv.iVal));
                break;
            case VT_UI2:
                WriteU16(pv.uiVal);
                break;
            case VT_I4:
                WriteI32(pv.lVal);
                break;
            case VT_UI4:
                WriteU32(pv.ulVal);
                break;
            case VT_I8:
                WriteI64(pv.hVal.QuadPart);
                break;
            case VT_UI8:
                WriteU64(pv.uhVal.QuadPart);
                break;
            case VT_FILETIME:
                WriteU32(pv.filetime.dwLowDateTime);
                WriteU32(pv.filetime.dwHighDateTime);
                break;
            case VT_BSTR:
                WriteBstr(pv.bstrVal);
                break;
            default:
                // Unsupported VARTYPE degrades to VT_EMPTY safely
                break;
            }
        }
    };

    class WireReader
    {
    public:
        WireReader(const uint8_t* Buf, size_t Size)
            : m_Buf(Buf), m_Size(Size), m_Pos(0)
        {
        }

        explicit WireReader(const std::vector<uint8_t>& Vec)
            : m_Buf(Vec.data()), m_Size(Vec.size()), m_Pos(0)
        {
        }

        size_t Remaining() const { return m_Size - m_Pos; }

        bool ReadRaw(void* Dst, size_t Len)
        {
            if (Len > m_Size - m_Pos)
            {
                return false;
            }
            if (Len > 0)
            {
                std::memcpy(Dst, m_Buf + m_Pos, Len);
                m_Pos += Len;
            }
            return true;
        }

        bool ReadU8(uint8_t& v) { return ReadRaw(&v, sizeof(v)); }
        bool ReadU16(uint16_t& v) { return ReadRaw(&v, sizeof(v)); }
        bool ReadU32(uint32_t& v) { return ReadRaw(&v, sizeof(v)); }
        bool ReadI32(int32_t& v) { return ReadRaw(&v, sizeof(v)); }
        bool ReadU64(uint64_t& v) { return ReadRaw(&v, sizeof(v)); }
        bool ReadI64(int64_t& v) { return ReadRaw(&v, sizeof(v)); }
        bool ReadGuid(GUID& g) { return ReadRaw(&g, sizeof(g)); }

        bool ReadHr(HRESULT& hr)
        {
            int32_t raw = 0;
            if (!ReadI32(raw))
            {
                return false;
            }
            hr = static_cast<HRESULT>(raw);
            return true;
        }

        bool ReadBytes(std::vector<uint8_t>& Out, uint32_t MaxBytes = kMaxFrameBytes)
        {
            uint32_t Len = 0;
            if (!ReadU32(Len) || Len > MaxBytes || Len > Remaining())
            {
                return false;
            }
            Out.resize(Len);
            return ReadRaw(Out.data(), Len);
        }

        bool ReadString(std::string& Out, uint32_t MaxBytes = 1024u * 1024u)
        {
            uint32_t Len = 0;
            if (!ReadU32(Len) || Len > MaxBytes || Len > Remaining())
            {
                return false;
            }
            Out.resize(Len);
            return ReadRaw(Out.data(), Len);
        }

        bool ReadWString(std::wstring& Out, uint32_t MaxChars = 512u * 1024u)
        {
            uint32_t Chars = 0;
            if (!ReadU32(Chars) || Chars > MaxChars)
            {
                return false;
            }
            const size_t ByteLen = static_cast<size_t>(Chars) * sizeof(wchar_t);
            if (ByteLen > Remaining())
            {
                return false;
            }
            Out.resize(Chars);
            return ReadRaw(Out.data(), ByteLen);
        }

        bool ReadBstr(BSTR& Out)
        {
            Out = nullptr;
            uint8_t Present = 0;
            if (!ReadU8(Present))
            {
                return false;
            }
            if (!Present)
            {
                return true;
            }
            uint32_t ByteLen = 0;
            if (!ReadU32(ByteLen) || ByteLen > kMaxFrameBytes || ByteLen > Remaining())
            {
                return false;
            }
            Out = ::SysAllocStringByteLen(
                ByteLen > 0 ? reinterpret_cast<LPCSTR>(m_Buf + m_Pos) : "",
                ByteLen);
            if (!Out)
            {
                return false;
            }
            m_Pos += ByteLen;
            return true;
        }

        bool ReadPropVariant(PROPVARIANT& Out)
        {
            ::PropVariantClear(&Out);
            uint16_t vt = 0;
            uint16_t r1 = 0;
            uint16_t r2 = 0;
            uint16_t r3 = 0;
            if (!ReadU16(vt) || !ReadU16(r1) || !ReadU16(r2) || !ReadU16(r3))
            {
                return false;
            }
            Out.vt = vt;
            Out.wReserved1 = r1;
            Out.wReserved2 = r2;
            Out.wReserved3 = r3;

            switch (vt)
            {
            case VT_EMPTY:
                return true;
            case VT_BOOL:
            {
                int32_t b = 0;
                if (!ReadI32(b)) return false;
                Out.boolVal = b ? VARIANT_TRUE : VARIANT_FALSE;
                return true;
            }
            case VT_UI1:
                return ReadU8(Out.bVal);
            case VT_I2:
            {
                uint16_t v = 0;
                if (!ReadU16(v)) return false;
                Out.iVal = static_cast<SHORT>(v);
                return true;
            }
            case VT_UI2:
                return ReadU16(Out.uiVal);
            case VT_I4:
            {
                int32_t v = 0;
                if (!ReadI32(v)) return false;
                Out.lVal = v;
                return true;
            }
            case VT_UI4:
            {
                uint32_t v = 0;
                if (!ReadU32(v)) return false;
                Out.ulVal = v;
                return true;
            }
            case VT_I8:
                return ReadI64(Out.hVal.QuadPart);
            case VT_UI8:
                return ReadU64(Out.uhVal.QuadPart);
            case VT_FILETIME:
            {
                uint32_t lo = 0;
                uint32_t hi = 0;
                if (!ReadU32(lo) || !ReadU32(hi)) return false;
                Out.filetime.dwLowDateTime = lo;
                Out.filetime.dwHighDateTime = hi;
                return true;
            }
            case VT_BSTR:
                return ReadBstr(Out.bstrVal);
            default:
                Out.vt = VT_EMPTY;
                return true;
            }
        }

    private:
        const uint8_t* m_Buf;
        size_t m_Size;
        size_t m_Pos;
    };
}

#endif // ZIPTIDE_SANDBOX_PROTOCOL_H
