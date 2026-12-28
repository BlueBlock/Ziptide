using System.Runtime.InteropServices;
using Ziptide.App.Core.Models;

namespace Ziptide.App.Interop;

/// <summary>
/// Dynamically loads Ziptide.Sandbox.Broker.dll from the discovered Ziptide binary directory
/// and invokes ZiptideSandboxProbeCapabilities to report live LPAC, Pure-Rust, and GPO state.
/// </summary>
public static class SandboxBrokerNative
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private unsafe struct NativeSandboxProbeInfo
    {
        public uint StructSize;
        public uint ActivePolicyMode;
        public uint AchievedTier;
        public uint RiskPolicyMode;
        public uint MaxWorkerMemoryMB;
        public uint MaxExtractionSizeMB;
        public uint MaxExpansionRatio;
        public int BlockSymlinksOnExtract;
        public int BlockAlternateDataStreamsOnExtract;
        public uint LastWin32Error;
        public uint RustParsersMode;
        public int RustCodecsLoaded;
        public fixed char RustFormats[64];
    }

    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int ProbeCapabilitiesDelegate(ref NativeSandboxProbeInfo outInfo);

    public static unsafe SandboxCapabilities Probe(string? engineDirectory)
    {
        if (string.IsNullOrWhiteSpace(engineDirectory))
        {
            return SandboxCapabilities.Unavailable("Ziptide engine directory not found.");
        }

        string brokerPath = Path.Combine(engineDirectory, "Ziptide.Sandbox.Broker.dll");
        if (!File.Exists(brokerPath))
        {
            return SandboxCapabilities.Unavailable($"Broker DLL not found at {brokerPath}");
        }

        IntPtr hModule = IntPtr.Zero;
        try
        {
            // Load with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | DEFAULT_DIRS so K7Base.dll resolves cleanly next to it
            hModule = NativeLibrary.Load(brokerPath);
            if (!NativeLibrary.TryGetExport(hModule, "ZiptideSandboxProbeCapabilities", out IntPtr procAddr))
            {
                return SandboxCapabilities.Unavailable("ZiptideSandboxProbeCapabilities export missing.");
            }

            ProbeCapabilitiesDelegate probeFn = Marshal.GetDelegateForFunctionPointer<ProbeCapabilitiesDelegate>(procAddr);
            NativeSandboxProbeInfo info = new()
            {
                StructSize = (uint)Marshal.SizeOf<NativeSandboxProbeInfo>(),
            };

            int hr = probeFn(ref info);
            if (hr < 0)
            {
                return SandboxCapabilities.Unavailable($"Broker probe returned HRESULT 0x{hr:X8}");
            }

            string formatsRaw = new(info.RustFormats);
            string[] formats = formatsRaw
                .Split([',', ' ', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            return new SandboxCapabilities(
                (SandboxPolicyMode)info.ActivePolicyMode,
                (SandboxTier)info.AchievedTier,
                (RiskPolicyMode)info.RiskPolicyMode,
                info.MaxWorkerMemoryMB,
                info.MaxExtractionSizeMB,
                info.MaxExpansionRatio,
                info.BlockSymlinksOnExtract != 0,
                info.BlockAlternateDataStreamsOnExtract != 0,
                (RustParsersPolicyMode)info.RustParsersMode,
                info.RustCodecsLoaded != 0,
                formats,
                true);
        }
        catch (Exception ex)
        {
            return SandboxCapabilities.Unavailable(ex.Message);
        }
        finally
        {
            if (hModule != IntPtr.Zero)
            {
                NativeLibrary.Free(hModule);
            }
        }
    }
}
