using System.Runtime.InteropServices;
using System.Text;

namespace Ziptide.App.Interop;

/// <summary>
/// Zero-SDK native Windows 10/11 .msix packing (System32\AppxPackaging.dll) and Authenticode
/// signing (System32\mssign32.dll::SignerSignEx2 + System32\AppxSip.dll).
///
/// Uses only OS-bundled Win32 COM and cryptography APIs so end-user workstations never need
/// the Windows SDK (makeappx.exe / signtool.exe) or Developer Mode to register Ziptide's
/// Windows 11 top-level File Explorer context menu.
/// </summary>
public static unsafe class NativeMsixPackager
{
    private static readonly Guid ClsidAppxFactory = new("5842a140-ff9f-4166-8f5c-62f5b7b0c781");
    private static readonly Guid IidIAppxFactory = new("beb94909-e451-438b-b5a7-d79e767b75d8");

    private const uint ClsctxInprocServer = 0x1;
    private const uint CoinitApartmentThreaded = 0x2;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    private const uint StgmRead = 0x00000000;
    private const uint StgmWrite = 0x00000001;
    private const uint StgmShareExclusive = 0x00000010;
    private const uint StgmShareDenyWrite = 0x00000020;
    private const uint StgmCreate = 0x00001000;
    private const uint FileAttributeNormal = 0x80;
    private const uint UriCreateCanonicalize = 0x00000002;
    private const uint AppxCompressionOptionNone = 0;

    private const uint CertStoreProvSystemW = 10;
    private const uint CertStoreReadOnlyFlag = 0x00008000;
    private const uint CertSystemStoreCurrentUser = 1 << 16;
    private const uint CertSystemStoreLocalMachine = 2 << 16;
    private const uint X509AsnEncoding = 0x00000001;
    private const uint Pkcs7AsnEncoding = 0x00010000;
    private const uint CertFindSha1Hash = 0x00010000;

    private const uint SignerSubjectFile = 0x01;
    private const uint SignerCertStore = 0x02;
    private const uint SignerCertPolicyChain = 0x02;
    private const uint SignerNoAttr = 0x00;
    private const uint CalgSha256 = 0x0000800c;

    /// <summary>
    /// Packs a sparse .msix directly via OS-bundled IAppxFactory / IAppxPackageWriter.
    /// </summary>
    public static void PackSparseMsixNative(
        string msixPath,
        string manifestXml,
        IReadOnlyList<(string PackageRelativePath, string ContentType, byte[] Bytes)> assets)
    {
        string? parent = Path.GetDirectoryName(msixPath);
        if (!string.IsNullOrEmpty(parent))
        {
            Directory.CreateDirectory(parent);
        }

        using ComScope comScope = ComScope.Enter();

        Guid clsid = ClsidAppxFactory;
        Guid iid = IidIAppxFactory;
        int hr = CoCreateInstance(ref clsid, IntPtr.Zero, ClsctxInprocServer, ref iid, out IntPtr factoryPtr);
        ThrowIfFailed(hr, "CoCreateInstance(AppxFactory)");

        IntPtr hashUriPtr = IntPtr.Zero;
        IntPtr outStreamPtr = IntPtr.Zero;
        IntPtr writerPtr = IntPtr.Zero;
        try
        {
            hr = CreateUri("http://www.w3.org/2001/04/xmlenc#sha256", UriCreateCanonicalize, 0, out hashUriPtr);
            ThrowIfFailed(hr, "CreateUri(SHA256)");

            hr = SHCreateStreamOnFileEx(
                msixPath,
                StgmCreate | StgmWrite | StgmShareExclusive,
                FileAttributeNormal,
                fCreate: true,
                IntPtr.Zero,
                out outStreamPtr);
            ThrowIfFailed(hr, $"SHCreateStreamOnFileEx({msixPath})");

            AppxPackageSettings settings = new()
            {
                ForceZip32 = 0,
                HashMethod = hashUriPtr,
            };

            // IAppxFactory::CreatePackageWriter is vtable slot 3
            void** factoryVtbl = *(void***)factoryPtr;
            var createWriter = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, AppxPackageSettings*, IntPtr*, int>)factoryVtbl[3];
            hr = createWriter(factoryPtr, outStreamPtr, &settings, &writerPtr);
            ThrowIfFailed(hr, "IAppxFactory::CreatePackageWriter");

            void** writerVtbl = *(void***)writerPtr;
            var addPayloadFile = (delegate* unmanaged[Stdcall]<IntPtr, char*, char*, uint, IntPtr, int>)writerVtbl[3];
            var closeWriter = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, int>)writerVtbl[4];

            foreach ((string relName, string contentType, byte[] bytes) in assets)
            {
                IntPtr memStream = CreateMemStream(bytes, relName);
                try
                {
                    fixed (char* pName = relName)
                    fixed (char* pCt = contentType)
                    {
                        hr = addPayloadFile(writerPtr, pName, pCt, AppxCompressionOptionNone, memStream);
                        ThrowIfFailed(hr, $"IAppxPackageWriter::AddPayloadFile({relName})");
                    }
                }
                finally
                {
                    ReleaseCom(memStream);
                }
            }

            byte[] manifestBytes = Encoding.UTF8.GetBytes(manifestXml);
            IntPtr manifestStream = CreateMemStream(manifestBytes, "AppxManifest.xml");
            try
            {
                hr = closeWriter(writerPtr, manifestStream);
                ThrowIfFailed(hr, "IAppxPackageWriter::Close");
            }
            finally
            {
                ReleaseCom(manifestStream);
            }
        }
        finally
        {
            ReleaseCom(writerPtr);
            ReleaseCom(outStreamPtr);
            ReleaseCom(hashUriPtr);
            ReleaseCom(factoryPtr);
        }
    }

    /// <summary>
    /// Reads back an .msix via Windows' own IAppxFactory::CreatePackageReader to verify package
    /// compliance and extract the manifest package name &amp; publisher DN.
    /// </summary>
    public static (string PackageName, string Publisher) InspectMsixPackageNative(string msixPath)
    {
        using ComScope comScope = ComScope.Enter();

        Guid clsid = ClsidAppxFactory;
        Guid iid = IidIAppxFactory;
        int hr = CoCreateInstance(ref clsid, IntPtr.Zero, ClsctxInprocServer, ref iid, out IntPtr factoryPtr);
        ThrowIfFailed(hr, "CoCreateInstance(AppxFactory)");

        IntPtr inStreamPtr = IntPtr.Zero;
        IntPtr readerPtr = IntPtr.Zero;
        IntPtr manifestPtr = IntPtr.Zero;
        IntPtr pkgIdPtr = IntPtr.Zero;
        IntPtr namePtr = IntPtr.Zero;
        IntPtr pubPtr = IntPtr.Zero;
        try
        {
            hr = SHCreateStreamOnFileEx(
                msixPath,
                StgmRead | StgmShareDenyWrite,
                FileAttributeNormal,
                fCreate: false,
                IntPtr.Zero,
                out inStreamPtr);
            ThrowIfFailed(hr, $"SHCreateStreamOnFileEx({msixPath})");

            // IAppxFactory::CreatePackageReader is vtable slot 4
            void** factoryVtbl = *(void***)factoryPtr;
            var createReader = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr, IntPtr*, int>)factoryVtbl[4];
            hr = createReader(factoryPtr, inStreamPtr, &readerPtr);
            ThrowIfFailed(hr, "IAppxFactory::CreatePackageReader");

            // IAppxPackageReader::GetManifest is vtable slot 7
            void** readerVtbl = *(void***)readerPtr;
            var getManifest = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)readerVtbl[7];
            hr = getManifest(readerPtr, &manifestPtr);
            ThrowIfFailed(hr, "IAppxPackageReader::GetManifest");

            // IAppxManifestReader::GetPackageId is vtable slot 3
            void** manifestVtbl = *(void***)manifestPtr;
            var getPackageId = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)manifestVtbl[3];
            hr = getPackageId(manifestPtr, &pkgIdPtr);
            ThrowIfFailed(hr, "IAppxManifestReader::GetPackageId");

            // IAppxManifestPackageId::GetName is slot 3, GetPublisher is slot 5
            void** pkgIdVtbl = *(void***)pkgIdPtr;
            var getName = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)pkgIdVtbl[3];
            var getPublisher = (delegate* unmanaged[Stdcall]<IntPtr, IntPtr*, int>)pkgIdVtbl[5];

            hr = getName(pkgIdPtr, &namePtr);
            ThrowIfFailed(hr, "IAppxManifestPackageId::GetName");
            hr = getPublisher(pkgIdPtr, &pubPtr);
            ThrowIfFailed(hr, "IAppxManifestPackageId::GetPublisher");

            string pkgName = Marshal.PtrToStringUni(namePtr) ?? string.Empty;
            string publisher = Marshal.PtrToStringUni(pubPtr) ?? string.Empty;
            return (pkgName, publisher);
        }
        finally
        {
            if (pubPtr != IntPtr.Zero) Marshal.FreeCoTaskMem(pubPtr);
            if (namePtr != IntPtr.Zero) Marshal.FreeCoTaskMem(namePtr);
            ReleaseCom(pkgIdPtr);
            ReleaseCom(manifestPtr);
            ReleaseCom(readerPtr);
            ReleaseCom(inStreamPtr);
            ReleaseCom(factoryPtr);
        }
    }

    /// <summary>
    /// Signs an .msix package in-place with SHA-256 via built-in mssign32.dll::SignerSignEx2 and
    /// AppxSip.dll using a certificate located by SHA-1 thumbprint in CurrentUser\My or LocalMachine\My.
    /// </summary>
    public static void SignMsixNative(string msixPath, string sha1Thumbprint)
    {
        using ComScope comScope = ComScope.Enter();
        byte[] sha1Bytes = DecodeSha1Hex(sha1Thumbprint);

        IntPtr foundStore = IntPtr.Zero;
        IntPtr foundCert = IntPtr.Zero;
        try
        {
            fixed (byte* pHash = sha1Bytes)
            {
                CryptIntegerBlob hashBlob = new()
                {
                    CbData = (uint)sha1Bytes.Length,
                    PbData = pHash,
                };

                foreach (uint storeFlag in new[] { CertSystemStoreCurrentUser, CertSystemStoreLocalMachine })
                {
                    IntPtr hStore = CertOpenStore(
                        (IntPtr)CertStoreProvSystemW,
                        0,
                        IntPtr.Zero,
                        storeFlag | CertStoreReadOnlyFlag,
                        "My");
                    if (hStore == IntPtr.Zero)
                    {
                        continue;
                    }

                    IntPtr certPtr = CertFindCertificateInStore(
                        hStore,
                        X509AsnEncoding | Pkcs7AsnEncoding,
                        0,
                        CertFindSha1Hash,
                        &hashBlob,
                        IntPtr.Zero);
                    if (certPtr != IntPtr.Zero)
                    {
                        foundStore = hStore;
                        foundCert = certPtr;
                        break;
                    }

                    CertCloseStore(hStore, 0);
                }
            }

            if (foundCert == IntPtr.Zero)
            {
                throw new InvalidOperationException(
                    $"Signing certificate '{sha1Thumbprint}' was not found in CurrentUser\\My or LocalMachine\\My.");
            }

            fixed (char* pMsixPath = msixPath)
            {
                SignerFileInfo fileInfo = new()
                {
                    CbSize = (uint)sizeof(SignerFileInfo),
                    PwszFileName = pMsixPath,
                    HFile = IntPtr.Zero,
                };

                uint idx = 0;
                SignerSubjectInfo subjectInfo = new()
                {
                    CbSize = (uint)sizeof(SignerSubjectInfo),
                    PdwIndex = &idx,
                    DwSubjectChoice = SignerSubjectFile,
                    PSignerFileInfo = &fileInfo,
                };

                SignerCertStoreInfo storeInfo = new()
                {
                    CbSize = (uint)sizeof(SignerCertStoreInfo),
                    PSigningCert = foundCert,
                    DwCertPolicy = SignerCertPolicyChain,
                    HCertStore = IntPtr.Zero,
                };

                SignerCert signerCert = new()
                {
                    CbSize = (uint)sizeof(SignerCert),
                    DwCertChoice = SignerCertStore,
                    PCertStoreInfo = &storeInfo,
                    Hwnd = IntPtr.Zero,
                };

                SignerSignatureInfo sigInfo = new()
                {
                    CbSize = (uint)sizeof(SignerSignatureInfo),
                    AlgidHash = CalgSha256,
                    DwAttrChoice = SignerNoAttr,
                    PAttrAuthcode = IntPtr.Zero,
                    PsAuthenticated = IntPtr.Zero,
                    PsUnauthenticated = IntPtr.Zero,
                };

                IntPtr signerCtx = IntPtr.Zero;
                SignerSignEx2Params signParams = new()
                {
                    DwFlags = 0,
                    PSubjectInfo = &subjectInfo,
                    PSigningCert = &signerCert,
                    PSignatureInfo = &sigInfo,
                    PProviderInfo = IntPtr.Zero,
                    DwTimestampFlags = 0,
                    PszAlgorithmOid = IntPtr.Zero,
                    PwszTimestampUrl = IntPtr.Zero,
                    PCryptAttrs = IntPtr.Zero,
                    PSipData = IntPtr.Zero,
                    PSignerContext = &signerCtx,
                    PCryptoPolicy = IntPtr.Zero,
                    PReserved = IntPtr.Zero,
                };

                AppxSipClientData sipData = new()
                {
                    PSignerParams = &signParams,
                    PAppxSipState = IntPtr.Zero,
                };
                signParams.PSipData = (IntPtr)(&sipData);

                int hr = SignerSignEx2(
                    0,
                    &subjectInfo,
                    &signerCert,
                    &sigInfo,
                    IntPtr.Zero,
                    0,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    &sipData,
                    &signerCtx,
                    IntPtr.Zero,
                    IntPtr.Zero);

                if (sipData.PAppxSipState != IntPtr.Zero)
                {
                    ReleaseCom(sipData.PAppxSipState);
                }

                if (signerCtx != IntPtr.Zero)
                {
                    _ = SignerFreeSignerContext(signerCtx);
                }

                ThrowIfFailed(hr, $"SignerSignEx2({msixPath})");
            }
        }
        finally
        {
            if (foundCert != IntPtr.Zero) CertFreeCertificateContext(foundCert);
            if (foundStore != IntPtr.Zero) CertCloseStore(foundStore, 0);
        }
    }

    private static byte[] DecodeSha1Hex(string raw)
    {
        char[] clean = raw.Where(c => !char.IsWhiteSpace(c) && c != ':' && c != '-').ToArray();
        if (clean.Length != 40)
        {
            throw new ArgumentException($"Expected 40-character SHA-1 thumbprint, got {clean.Length} characters.");
        }

        return Convert.FromHexString(clean);
    }

    private static IntPtr CreateMemStream(byte[] bytes, string label)
    {
        fixed (byte* pBytes = bytes)
        {
            IntPtr stream = SHCreateMemStream(pBytes, (uint)bytes.Length);
            if (stream == IntPtr.Zero)
            {
                throw new InvalidOperationException($"SHCreateMemStream failed for {label}.");
            }

            return stream;
        }
    }

    private static void ReleaseCom(IntPtr ptr)
    {
        if (ptr != IntPtr.Zero)
        {
            void** vtbl = *(void***)ptr;
            var release = (delegate* unmanaged[Stdcall]<IntPtr, uint>)vtbl[2];
            release(ptr);
        }
    }

    private static void ThrowIfFailed(int hr, string operation)
    {
        if (hr < 0)
        {
            throw new InvalidOperationException($"{operation} failed (HRESULT 0x{unchecked((uint)hr):X8}).");
        }
    }

    private readonly struct ComScope : IDisposable
    {
        private readonly bool _shouldUninit;

        private ComScope(bool shouldUninit) => _shouldUninit = shouldUninit;

        public static ComScope Enter()
        {
            int hr = CoInitializeEx(IntPtr.Zero, CoinitApartmentThreaded);
            if (hr >= 0)
            {
                return new ComScope(true);
            }

            if (hr == RpcEChangedMode)
            {
                return new ComScope(false);
            }

            throw new InvalidOperationException($"CoInitializeEx failed (HRESULT 0x{unchecked((uint)hr):X8}).");
        }

        public void Dispose()
        {
            if (_shouldUninit)
            {
                CoUninitialize();
            }
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AppxPackageSettings
    {
        public int ForceZip32;
        public IntPtr HashMethod;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CryptIntegerBlob
    {
        public uint CbData;
        public byte* PbData;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerFileInfo
    {
        public uint CbSize;
        public char* PwszFileName;
        public IntPtr HFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerSubjectInfo
    {
        public uint CbSize;
        public uint* PdwIndex;
        public uint DwSubjectChoice;
        public SignerFileInfo* PSignerFileInfo;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerCertStoreInfo
    {
        public uint CbSize;
        public IntPtr PSigningCert;
        public uint DwCertPolicy;
        public IntPtr HCertStore;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerCert
    {
        public uint CbSize;
        public uint DwCertChoice;
        public SignerCertStoreInfo* PCertStoreInfo;
        public IntPtr Hwnd;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerSignatureInfo
    {
        public uint CbSize;
        public uint AlgidHash;
        public uint DwAttrChoice;
        public IntPtr PAttrAuthcode;
        public IntPtr PsAuthenticated;
        public IntPtr PsUnauthenticated;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SignerSignEx2Params
    {
        public uint DwFlags;
        public SignerSubjectInfo* PSubjectInfo;
        public SignerCert* PSigningCert;
        public SignerSignatureInfo* PSignatureInfo;
        public IntPtr PProviderInfo;
        public uint DwTimestampFlags;
        public IntPtr PszAlgorithmOid;
        public IntPtr PwszTimestampUrl;
        public IntPtr PCryptAttrs;
        public IntPtr PSipData;
        public IntPtr* PSignerContext;
        public IntPtr PCryptoPolicy;
        public IntPtr PReserved;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct AppxSipClientData
    {
        public SignerSignEx2Params* PSignerParams;
        public IntPtr PAppxSipState;
    }

    [DllImport("ole32.dll")]
    private static extern int CoInitializeEx(IntPtr pvReserved, uint dwCoInit);

    [DllImport("ole32.dll")]
    private static extern void CoUninitialize();

    [DllImport("ole32.dll")]
    private static extern int CoCreateInstance(
        ref Guid rclsid,
        IntPtr pUnkOuter,
        uint dwClsContext,
        ref Guid riid,
        out IntPtr ppv);

    [DllImport("urlmon.dll", CharSet = CharSet.Unicode)]
    private static extern int CreateUri(
        string pwzURI,
        uint dwFlags,
        nuint dwReserved,
        out IntPtr ppURI);

    [DllImport("shlwapi.dll", CharSet = CharSet.Unicode)]
    private static extern int SHCreateStreamOnFileEx(
        string pszFile,
        uint grfMode,
        uint dwAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool fCreate,
        IntPtr pstmTemplate,
        out IntPtr ppstm);

    [DllImport("shlwapi.dll")]
    private static extern IntPtr SHCreateMemStream(byte* pInit, uint cbInit);

    [DllImport("crypt32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CertOpenStore(
        IntPtr lpszStoreProvider,
        uint dwEncodingType,
        IntPtr hCryptProv,
        uint dwFlags,
        string pvPara);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertFindCertificateInStore(
        IntPtr hCertStore,
        uint dwCertEncodingType,
        uint dwFindFlags,
        uint dwFindType,
        CryptIntegerBlob* pvFindPara,
        IntPtr pPrevCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertFreeCertificateContext(IntPtr pCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);

    [DllImport("mssign32.dll")]
    private static extern int SignerSignEx2(
        uint dwFlags,
        SignerSubjectInfo* pSubjectInfo,
        SignerCert* pSignerCert,
        SignerSignatureInfo* pSignatureInfo,
        IntPtr pProviderInfo,
        uint dwTimestampFlags,
        IntPtr pszAlgorithmOid,
        IntPtr pwszTimestampUrl,
        IntPtr pCryptAttrs,
        AppxSipClientData* pSipData,
        IntPtr* ppSignerContext,
        IntPtr pCryptoPolicy,
        IntPtr pReserved);

    [DllImport("mssign32.dll")]
    private static extern int SignerFreeSignerContext(IntPtr pSignerContext);
}
