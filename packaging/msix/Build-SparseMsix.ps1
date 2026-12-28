#Requires -Version 5.1
<#
.SYNOPSIS
    Build a lightweight Sparse MSIX package for Ziptide's Windows 11 top-level File Explorer context menu.
.DESCRIPTION
    Packages packaging/msix/AppxManifest.sparse.template.xml and Ziptide's visual logo assets into a
    tiny Sparse MSIX (AllowExternalContent=true) intended to pair with an MSI or portable install via:
      Add-AppxPackage -Path .\Ziptide-<ver>-x64-sparse.msix -ExternalLocation "C:\Program Files\Ziptide"

    When -CertThumbprint (SHA-256 or SHA-1), -PfxPath, or -SelfSign is provided, Publisher is automatically
    templated from the signing certificate's exact Subject DN and signed with SHA-256.
    Zero outbound network requests are made unless -TimestampUrl is explicitly provided.
.EXAMPLE
    .\packaging\msix\Build-SparseMsix.ps1 -Arch x64 -Version 1.0.0
.EXAMPLE
    .\packaging\msix\Build-SparseMsix.ps1 -Arch x64 -CertThumbprint <SHA256_OR_SHA1>
.EXAMPLE
    .\packaging\msix\Build-SparseMsix.ps1 -Arch x64 -SelfSign
#>
[CmdletBinding()]
param(
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",

    [string]$Version = "",
    [string]$Publisher = "",
    [string]$Executable = "App\Ziptide.App.exe",
    [string]$OutFile = "",

    [string]$CertThumbprint = "",
    [string]$PfxPath = "",
    [SecureString]$PfxPassword,
    [switch]$SelfSign,
    [string]$TimestampUrl = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Find-WindowsSdkTool {
    param([Parameter(Mandatory)][string]$ToolName)

    $fromPath = Get-Command $ToolName -ErrorAction SilentlyContinue
    if ($fromPath) {
        return $fromPath.Source
    }

    $kitsBin = "C:\Program Files (x86)\Windows Kits\10\bin"
    if (Test-Path -LiteralPath $kitsBin) {
        $verDirs = Get-ChildItem -LiteralPath $kitsBin -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending
        foreach ($dir in $verDirs) {
            $candidate = Join-Path $dir.FullName "x64\$ToolName"
            if (Test-Path -LiteralPath $candidate) {
                return $candidate
            }
        }
    }

    throw "Windows SDK tool '$ToolName' not found in PATH or '$kitsBin'. Install the Windows 10/11 SDK."
}

function ConvertTo-XmlEscaped {
    param([Parameter(Mandatory)][string]$Text)
    return [System.Security.SecurityElement]::Escape($Text)
}

function Resolve-SigningCertificate {
    param(
        [string]$Thumbprint,
        [string]$PfxFile,
        [SecureString]$PfxPass,
        [switch]$CreateSelfSigned
    )

    $signModes = 0
    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) { $signModes++ }
    if (-not [string]::IsNullOrWhiteSpace($PfxFile)) { $signModes++ }
    if ($CreateSelfSigned) { $signModes++ }
    if ($signModes -gt 1) {
        throw "Specify at most one signing option: -CertThumbprint, -PfxPath, or -SelfSign."
    }
    if ($signModes -eq 0) {
        return $null
    }

    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
        $clean = ($Thumbprint -replace '[\s:-]', '').ToUpperInvariant()
        $cert = Get-ChildItem Cert:\LocalMachine\My, Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
            Where-Object {
                $_.HasPrivateKey -and (
                    $_.Thumbprint -eq $clean -or
                    (([BitConverter]::ToString($_.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)) -replace '-', '') -eq $clean)
                )
            } |
            Select-Object -First 1
        if (-not $cert) {
            throw "Signing certificate matching '$clean' with private key not found in LocalMachine\My or CurrentUser\My."
        }
        $isMachine = $cert.PSPath -match 'LocalMachine'
        return [pscustomobject]@{
            Kind         = "Store"
            Subject      = $cert.Subject
            Sha1         = $cert.Thumbprint
            MachineStore = $isMachine
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($PfxFile)) {
        $resolvedPfx = (Resolve-Path -LiteralPath $PfxFile).Path
        $plainPass = ""
        if ($PfxPass) {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPass)
            try { $plainPass = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
            finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
        } elseif (-not [string]::IsNullOrWhiteSpace($env:MSIX_PFX_PASSWORD)) {
            $plainPass = $env:MSIX_PFX_PASSWORD
        }
        $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::EphemeralKeySet
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($resolvedPfx, $plainPass, $flags)
        try {
            $subj = $cert.Subject
        } finally {
            $cert.Dispose()
        }
        return [pscustomobject]@{
            Kind     = "Pfx"
            Subject  = $subj
            PfxPath  = $resolvedPfx
            Password = $plainPass
        }
    }

    $selfSubject = "CN=Ziptide Local Shell Extension"
    $cert = Get-ChildItem Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $selfSubject -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
    if (-not $cert) {
        Write-Host "Creating local self-signed Code Signing certificate ($selfSubject) in CurrentUser\My..."
        $cert = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $selfSubject `
            -KeyUsage DigitalSignature `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') `
            -CertStoreLocation Cert:\CurrentUser\My `
            -FriendlyName "Ziptide Local Shell Signing"
    }
    return [pscustomobject]@{
        Kind         = "Store"
        Subject      = $cert.Subject
        Sha1         = $cert.Thumbprint
        MachineStore = $false
    }
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$templatePath = Join-Path $PSScriptRoot "AppxManifest.sparse.template.xml"
$assetsDir = Join-Path $repoRoot "Assets\PackageAssets"

if ([string]::IsNullOrWhiteSpace($Version)) {
    $verProps = [xml](Get-Content (Join-Path $repoRoot "NanaZip.Project\NanaZip.Project.Version.props"))
    $major = $verProps.Project.PropertyGroup.NanaZipMajorVersion
    $minor = $verProps.Project.PropertyGroup.NanaZipMinorVersion
    $Version = "$major.$minor.0"
}

$cleanVer = ($Version -replace '^v', '') -replace '[-+].*$', ''
$parts = $cleanVer.Split('.')
if ($parts.Count -eq 2) {
    $msixVersion = "$cleanVer.0.0"
} elseif ($parts.Count -eq 3) {
    $msixVersion = "$cleanVer.0"
} elseif ($parts.Count -eq 4) {
    $msixVersion = $cleanVer
} else {
    throw "Invalid version '$Version' (expected Major.Minor.Patch or Major.Minor.Patch.Revision)."
}

$signingInfo = Resolve-SigningCertificate `
    -Thumbprint $CertThumbprint `
    -PfxFile $PfxPath `
    -PfxPass $PfxPassword `
    -CreateSelfSigned:$SelfSign

if ($signingInfo) {
    if (-not [string]::IsNullOrWhiteSpace($Publisher) -and $Publisher -ne $signingInfo.Subject) {
        throw "Explicit -Publisher '$Publisher' does not match signing certificate Subject '$($signingInfo.Subject)'."
    }
    $Publisher = $signingInfo.Subject
} elseif ([string]::IsNullOrWhiteSpace($Publisher)) {
    $Publisher = "CN=BlueBlock"
}

if ([string]::IsNullOrWhiteSpace($OutFile)) {
    $distDir = Join-Path $repoRoot "Output\MSIX"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null
    $OutFile = Join-Path $distDir "Ziptide-$cleanVer-$Arch-sparse.msix"
} else {
    $outParent = Split-Path -Parent $OutFile
    if (-not [string]::IsNullOrWhiteSpace($outParent)) {
        New-Item -ItemType Directory -Force -Path $outParent | Out-Null
    }
    $OutFile = [System.IO.Path]::GetFullPath($OutFile)
}

$makeAppx = Find-WindowsSdkTool -ToolName "makeappx.exe"
$signTool = if ($signingInfo) { Find-WindowsSdkTool -ToolName "signtool.exe" } else { $null }

$stageDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ziptide-sparse-msix-" + [System.Guid]::NewGuid().ToString("N"))
$stageAssets = Join-Path $stageDir "Assets"
New-Item -ItemType Directory -Force -Path $stageAssets | Out-Null

try {
    $manifest = Get-Content -Raw -LiteralPath $templatePath
    $manifest = $manifest.Replace("{{PUBLISHER}}", (ConvertTo-XmlEscaped $Publisher))
    $manifest = $manifest.Replace("{{VERSION}}", $msixVersion)
    $manifest = $manifest.Replace("{{ARCH}}", $Arch)
    $manifest = $manifest.Replace("{{EXECUTABLE}}", (ConvertTo-XmlEscaped $Executable))
    [System.IO.File]::WriteAllText((Join-Path $stageDir "AppxManifest.xml"), $manifest, [System.Text.UTF8Encoding]::new($false))

    $assetMap = @{
        "StoreLogo.scale-100.png"       = "StoreLogo.png"
        "Square44x44Logo.scale-100.png" = "Square44x44Logo.png"
        "Square150x150Logo.scale-100.png" = "Square150x150Logo.png"
    }
    foreach ($kv in $assetMap.GetEnumerator()) {
        $src = Join-Path $assetsDir $kv.Key
        if (-not (Test-Path -LiteralPath $src)) {
            throw "Missing required MSIX asset: $src"
        }
        Copy-Item -LiteralPath $src -Destination (Join-Path $stageAssets $kv.Value)
    }

    Write-Host "Packing Sparse MSIX (Version=$msixVersion, Arch=$Arch, Publisher=$Publisher)..."
    & $makeAppx pack /o /nv /d $stageDir /p $OutFile
    if ($LASTEXITCODE -ne 0) {
        throw "makeappx.exe failed with exit code $LASTEXITCODE"
    }

    if ($signingInfo) {
        $signArgs = [System.Collections.Generic.List[string]]::new()
        $signArgs.Add("sign")
        $signArgs.Add("/fd")
        $signArgs.Add("SHA256")
        if ($signingInfo.Kind -eq "Store") {
            $signArgs.Add("/sha1")
            $signArgs.Add($signingInfo.Sha1)
            if ($signingInfo.MachineStore) {
                $signArgs.Add("/sm")
            }
        } else {
            $signArgs.Add("/f")
            $signArgs.Add($signingInfo.PfxPath)
            if (-not [string]::IsNullOrWhiteSpace($signingInfo.Password)) {
                $signArgs.Add("/p")
                $signArgs.Add($signingInfo.Password)
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
            $signArgs.Add("/tr")
            $signArgs.Add($TimestampUrl)
            $signArgs.Add("/td")
            $signArgs.Add("SHA256")
        }
        $signArgs.Add($OutFile)

        Write-Host "Signing Sparse MSIX with signtool.exe (Subject=$($signingInfo.Subject))..."
        & $signTool @signArgs
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed with exit code $LASTEXITCODE"
        }
        if ($SelfSign) {
            Write-Host "Note: Before installing a self-signed Sparse MSIX, trust cert ($($signingInfo.Sha1)) in LocalMachine\TrustedPeople."
        }
    } else {
        Write-Host "Built unsigned Sparse MSIX (ready for BYOC AD CS signing or Sign-ZiptideMsix.ps1)."
    }

    $msixInfo = Get-Item -LiteralPath $OutFile
    Write-Host ("Built Sparse MSIX successfully: {0} ({1:N0} bytes)" -f $msixInfo.FullName, $msixInfo.Length)
} finally {
    Remove-Item -LiteralPath $stageDir -Recurse -Force -ErrorAction SilentlyContinue
}
