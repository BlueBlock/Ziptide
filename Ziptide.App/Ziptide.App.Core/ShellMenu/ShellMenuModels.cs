using System.Security;
using System.Text.Json.Serialization;

namespace Ziptide.App.Core.ShellMenu;

[JsonConverter(typeof(JsonStringEnumConverter<MenuScope>))]
public enum MenuScope
{
    User,
    Machine,
}

[JsonConverter(typeof(JsonStringEnumConverter<SparseSigningMode>))]
public enum SparseSigningMode
{
    DevMode,
    SelfSign,
    CertThumbprint,
}

public sealed record Win11PackageStatus(
    bool Installed,
    string? PackageName,
    string? PackageFullName,
    string? InstallLocation,
    string? SignatureKind,
    bool IsDevelopmentMode,
    bool IsSparsePackage);

public sealed record ShellMenuStatus(
    Win11PackageStatus Win11TopLevel,
    bool ClassicHklmRegistered,
    bool ClassicHkcuRegistered,
    bool DeveloperModeEnabled,
    bool NativeMsixPackaging,
    string? MakeAppxPath,
    string? SignToolPath,
    string? EngineDirectory,
    bool ShellExtensionDllFound);

public sealed record ShellMenuActionResult(
    string Action,
    string Mode,
    bool DryRun,
    string Message,
    IReadOnlyList<string> Steps);

public sealed record SparseInstallOptions(
    string BinDirectory,
    string StageDirectory,
    SparseSigningMode Mode,
    string? CertThumbprint,
    bool DryRun);

/// <summary>
/// Pure-C# Sparse MSIX AppxManifest.xml builder and thumbprint normalizer for Ziptide's
/// Windows 11 top-level IExplorerCommand shell integration.
/// </summary>
public static class SparseManifestBuilder
{
    /// <summary>
    /// Package identity name for Ziptide's Sparse Shell Extension package (distinct from Full MSIX
    /// <c>BlueBlock.Ziptide</c> so both deployment paths are cleanly distinguishable).
    /// </summary>
    public const string SparsePackageName = "BlueBlock.Ziptide.Shell";

    /// <summary>
    /// Full MSIX stable &amp; preview package identities checked so Sparse registration never duplicates a Full MSIX install.
    /// </summary>
    public static readonly string[] FullMsixPackageNames = ["BlueBlock.Ziptide", "BlueBlock.ZiptidePreview"];

    /// <summary>
    /// Dedicated COM CLSID accepted by NanaZip.ShellExtension.dll in both Stable and Preview builds for Sparse MSIX registration.
    /// </summary>
    public const string SparseShellClsid = "8B6D2E41-5C9A-4F18-93E7-2A1D6F8C4E39";

    /// <summary>
    /// Classic registry ExplorerCommandHandler COM CLSID registered by the MSI and classic HKCU/HKLM modes.
    /// </summary>
    public const string ClassicShellClsid = "{E7B3C914-8D2A-4F65-B1C8-3E5A90D4F217}";

    public const string DevPublisher = "CN=BlueBlock";
    public const string SelfSignSubject = "CN=Ziptide Local Shell Extension";

    public static string NormalizeThumbprint(string raw)
    {
        char[] chars = raw
            .Where(c => !char.IsWhiteSpace(c) && c != ':' && c != '-')
            .Select(char.ToUpperInvariant)
            .ToArray();
        return new string(chars);
    }

    public static string NormalizeFourPartVersion(string raw)
    {
        string clean = raw.Trim();
        if (clean.Length > 0 && (clean[0] == 'v' || clean[0] == 'V'))
        {
            clean = clean[1..];
        }

        int dash = clean.IndexOf('-');
        if (dash >= 0)
        {
            clean = clean[..dash];
        }

        int plus = clean.IndexOf('+');
        if (plus >= 0)
        {
            clean = clean[..plus];
        }

        string[] parts = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length switch
        {
            2 => $"{parts[0]}.{parts[1]}.0.0",
            3 => $"{parts[0]}.{parts[1]}.{parts[2]}.0",
            4 => clean,
            _ => "1.0.0.0",
        };
    }

    public static string RenderSparseAppxManifest(
        string publisher,
        string version,
        string architecture,
        string executableRelativePath = @"App\Ziptide.App.exe")
    {
        string arch = string.Equals(architecture, "arm64", StringComparison.OrdinalIgnoreCase) ? "arm64" : "x64";
        string ver4 = NormalizeFourPartVersion(version);
        string escapedPublisher = SecurityElement.Escape(publisher) ?? publisher;
        string escapedExe = SecurityElement.Escape(executableRelativePath) ?? executableRelativePath;

        return $"""
            <?xml version="1.0" encoding="utf-8"?>
            <Package
                xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
                xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
                xmlns:uap10="http://schemas.microsoft.com/appx/manifest/uap/windows10/10"
                xmlns:desktop="http://schemas.microsoft.com/appx/manifest/desktop/windows10"
                xmlns:desktop4="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4"
                xmlns:desktop5="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5"
                xmlns:desktop10="http://schemas.microsoft.com/appx/manifest/desktop/windows10/10"
                xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10"
                xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
                IgnorableNamespaces="uap uap10 desktop desktop4 desktop5 desktop10 com rescap">

              <Identity
                  Name="{SparsePackageName}"
                  Publisher="{escapedPublisher}"
                  Version="{ver4}"
                  ProcessorArchitecture="{arch}" />

              <Properties>
                <DisplayName>Ziptide Shell Integration</DisplayName>
                <PublisherDisplayName>BlueBlock</PublisherDisplayName>
                <Logo>Assets\StoreLogo.png</Logo>
                <uap10:AllowExternalContent>true</uap10:AllowExternalContent>
              </Properties>

              <Dependencies>
                <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.19041.0" MaxVersionTested="10.0.26100.0" />
              </Dependencies>

              <Resources>
                <Resource Language="en-us" />
              </Resources>

              <Capabilities>
                <rescap:Capability Name="runFullTrust" />
              </Capabilities>

              <Applications>
                <Application
                    Id="ZiptideShell"
                    Executable="{escapedExe}"
                    uap10:RuntimeBehavior="win32App"
                    uap10:TrustLevel="mediumIL">
                  <uap:VisualElements
                      DisplayName="Ziptide"
                      Description="Zero-telemetry, LPAC-sandboxed archive utility"
                      BackgroundColor="transparent"
                      Square150x150Logo="Assets\Square150x150Logo.png"
                      Square44x44Logo="Assets\Square44x44Logo.png"
                      AppListEntry="none" />

                  <Extensions>
                    <desktop4:Extension Category="windows.fileExplorerContextMenus">
                      <desktop4:FileExplorerContextMenus>
                        <desktop4:ItemType Type="*">
                          <desktop4:Verb Id="0000ZiptideShellExtension" Clsid="{SparseShellClsid}" />
                        </desktop4:ItemType>
                        <desktop5:ItemType Type="Directory">
                          <desktop5:Verb Id="0000ZiptideShellExtension" Clsid="{SparseShellClsid}" />
                        </desktop5:ItemType>
                        <desktop10:ItemType Type="Drive">
                          <desktop10:Verb Id="0000ZiptideShellExtension" Clsid="{SparseShellClsid}" />
                        </desktop10:ItemType>
                      </desktop4:FileExplorerContextMenus>
                    </desktop4:Extension>

                    <com:Extension Category="windows.comServer">
                      <com:ComServer>
                        <com:SurrogateServer DisplayName="Ziptide File Explorer Context Menu">
                          <com:Class
                              Id="{SparseShellClsid}"
                              Path="NanaZip.ShellExtension.dll"
                              ThreadingModel="STA" />
                        </com:SurrogateServer>
                      </com:ComServer>
                    </com:Extension>
                  </Extensions>
                </Application>
              </Applications>
            </Package>
            """;
    }
}
