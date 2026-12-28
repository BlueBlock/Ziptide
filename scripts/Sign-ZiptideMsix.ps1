<#
.SYNOPSIS
    Repacks (matching Publisher DN) and signs a Ziptide .msixbundle or single .msix (Full or Sparse)
    for internal AD CS, enterprise code-signing, or local self-signed deployment.

.DESCRIPTION
    Windows requires the <Identity Publisher="..." /> attribute in every MSIX manifest to match the
    exact Subject Distinguished Name (DN) of the code-signing certificate. This script automatically:
      1. Resolves the signing certificate's exact Subject DN from -Thumbprint (SHA-256 or SHA-1 in
         LocalMachine\My or CurrentUser\My), from -PfxPath, or by creating/reusing a local self-signed
         cert with -SelfSign.
      2. Unbundles .msixbundle (or unpacks a single .msix / sparse .msix) with makeappx.exe, updates
         Publisher when needed, cleans stale signature/blockmap metadata, and repacks cleanly.
      3. Signs the final package with SHA-256 (and optional RFC 3161 timestamp) using signtool.exe.
      4. Safely writes to -OutputPath (or updates the input file in place only after pack + sign succeed).
      5. Optionally verifies the signed package when -Verify is specified.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [Alias('PackagePath', 'MsixPath')]
    [string]$MsixBundlePath,

    [string]$OutputPath = '',

    [string]$Thumbprint = '',

    [string]$PfxPath = '',

    [securestring]$PfxPassword,

    [switch]$SelfSign,

    [switch]$TrustLocalCert,

    [string]$TimestampUrl = '',

    [switch]$SkipRepack,

    [switch]$Verify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Find-WindowsSdkTool {
    param(
        [Parameter(Mandatory)]
        [string]$ToolName
    )

    $kitsRoot = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
    if (-not (Test-Path -LiteralPath $kitsRoot)) {
        return $null
    }

    $candidates = Get-ChildItem -Path (Join-Path $kitsRoot "*\x64\$ToolName") -ErrorAction SilentlyContinue |
        Sort-Object -Descending -Property {
            $verDir = Split-Path (Split-Path $_.DirectoryName -Parent) -Leaf
            try { [version]$verDir } catch { [version]'0.0.0.0' }
        }

    return ($candidates | Select-Object -First 1 -ExpandProperty FullName)
}

function Invoke-ExternalTool {
    param(
        [Parameter(Mandatory)]
        [string]$FilePath,

        [Parameter(Mandatory)]
        [string[]]$Arguments,

        [Parameter(Mandatory)]
        [string]$ToolLabel
    )

    & $FilePath @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$ToolLabel failed with exit code $LASTEXITCODE."
    }
}

function Remove-StalePackageMetadata {
    param(
        [Parameter(Mandatory)]
        [string]$Directory,

        [switch]$IsBundleRoot
    )

    $pathsToRemove = @(
        (Join-Path $Directory 'AppxSignature.p7x'),
        (Join-Path $Directory 'AppxBlockMap.xml'),
        (Join-Path $Directory '[Content_Types].xml'),
        (Join-Path $Directory 'AppxMetadata\CodeIntegrity.cat')
    )

    if ($IsBundleRoot) {
        $pathsToRemove += (Join-Path $Directory 'AppxMetadata')
    }

    foreach ($item in $pathsToRemove) {
        if (Test-Path -LiteralPath $item) {
            Remove-Item -LiteralPath $item -Recurse -Force
        }
    }
}

function Get-BundleVersionFromManifest {
    param(
        [Parameter(Mandatory)]
        [string]$UnbundleDir
    )

    $bundleManifest = Join-Path $UnbundleDir 'AppxMetadata\AppxBundleManifest.xml'
    if (-not (Test-Path -LiteralPath $bundleManifest)) {
        return $null
    }

    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $true
    $xml.Load($bundleManifest)

    $identityNode = $xml.DocumentElement.GetElementsByTagName('Identity') | Select-Object -First 1
    if ($null -ne $identityNode) {
        $ver = $identityNode.GetAttribute('Version')
        if (-not [string]::IsNullOrWhiteSpace($ver)) {
            return $ver
        }
    }

    return $null
}

function Update-AppxManifestPublisher {
    param(
        [Parameter(Mandatory)]
        [string]$ManifestPath,

        [Parameter(Mandatory)]
        [string]$PublisherSubject
    )

    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "AppxManifest.xml not found at: $ManifestPath"
    }

    $xml = New-Object System.Xml.XmlDocument
    $xml.PreserveWhitespace = $true
    $xml.Load($ManifestPath)

    $identityNode = $xml.DocumentElement.GetElementsByTagName('Identity') | Select-Object -First 1
    if ($null -eq $identityNode) {
        throw "No <Identity> element found in $ManifestPath"
    }

    $currentPublisher = $identityNode.GetAttribute('Publisher')
    if ($currentPublisher -ceq $PublisherSubject) {
        return [pscustomobject]@{
            Changed = $false
            OldPublisher = $currentPublisher
            NewPublisher = $PublisherSubject
        }
    }

    $identityNode.SetAttribute('Publisher', $PublisherSubject)

    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $writerSettings = New-Object System.Xml.XmlWriterSettings
    $writerSettings.Encoding = $utf8NoBom
    $writerSettings.Indent = $false
    $writerSettings.NewLineHandling = [System.Xml.NewLineHandling]::None

    $writer = [System.Xml.XmlWriter]::Create($ManifestPath, $writerSettings)
    try {
        $xml.Save($writer)
    } finally {
        $writer.Dispose()
    }

    return [pscustomobject]@{
        Changed = $true
        OldPublisher = $currentPublisher
        NewPublisher = $PublisherSubject
    }
}

# Validate inputs
if (-not (Test-Path -LiteralPath $MsixBundlePath)) {
    throw "MSIX package or bundle not found: $MsixBundlePath"
}

$hasThumbprint = -not [string]::IsNullOrWhiteSpace($Thumbprint)
$hasPfx = -not [string]::IsNullOrWhiteSpace($PfxPath)
$signModeCount = ([int]$hasThumbprint) + ([int]$hasPfx) + ([int]$SelfSign.IsPresent)
if ($signModeCount -ne 1) {
    throw "Provide exactly one signing option: -Thumbprint (SHA-256 or SHA-1), -PfxPath, or -SelfSign."
}

$resolvedInputPath = (Resolve-Path -LiteralPath $MsixBundlePath).Path
$isBundle = [System.IO.Path]::GetExtension($resolvedInputPath).Equals('.msixbundle', [System.StringComparison]::OrdinalIgnoreCase) -or
            [System.IO.Path]::GetExtension($resolvedInputPath).Equals('.appxbundle', [System.StringComparison]::OrdinalIgnoreCase)
if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $resolvedOutputPath = $resolvedInputPath
} else {
    $outParent = Split-Path -Path $OutputPath -Parent
    if (-not [string]::IsNullOrWhiteSpace($outParent) -and -not (Test-Path -LiteralPath $outParent)) {
        New-Item -ItemType Directory -Path $outParent -Force | Out-Null
    }
    $resolvedOutputPath = [System.IO.Path]::GetFullPath($OutputPath)
}

# Locate Windows SDK tools
$signtool = Find-WindowsSdkTool -ToolName 'signtool.exe'
if ([string]::IsNullOrWhiteSpace($signtool)) {
    throw "signtool.exe not found. Install the Windows 10/11 SDK."
}

$makeappx = $null
if (-not $SkipRepack) {
    $makeappx = Find-WindowsSdkTool -ToolName 'makeappx.exe'
    if ([string]::IsNullOrWhiteSpace($makeappx)) {
        throw "makeappx.exe not found. Install the Windows 10/11 SDK (or pass -SkipRepack if the Publisher already matches)."
    }
}

# Resolve signing certificate exact Subject DN
$publisherSubject = ''
$useMachineStore = $false
$normalizedThumbprint = ''
$resolvedPfxPath = ''

if ($hasThumbprint) {
    $cleanInput = ($Thumbprint -replace '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ([string]::IsNullOrWhiteSpace($cleanInput)) {
        throw "Thumbprint '$Thumbprint' does not contain valid hexadecimal characters."
    }

    $cert = Get-ChildItem -Path Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
        Where-Object {
            $_.HasPrivateKey -and (
                $_.Thumbprint -eq $cleanInput -or
                (([BitConverter]::ToString($_.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)) -replace '-', '') -eq $cleanInput)
            )
        } | Select-Object -First 1
    if ($null -ne $cert) {
        $useMachineStore = $true
        $normalizedThumbprint = $cert.Thumbprint
        Write-Host "Found certificate in Cert:\LocalMachine\My (SHA-1: $normalizedThumbprint)"
    } else {
        $cert = Get-ChildItem -Path Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
            Where-Object {
                $_.HasPrivateKey -and (
                    $_.Thumbprint -eq $cleanInput -or
                    (([BitConverter]::ToString($_.GetCertHash([System.Security.Cryptography.HashAlgorithmName]::SHA256)) -replace '-', '') -eq $cleanInput)
                )
            } | Select-Object -First 1
        if ($null -ne $cert) {
            $useMachineStore = $false
            $normalizedThumbprint = $cert.Thumbprint
            Write-Host "Found certificate in Cert:\CurrentUser\My (SHA-1: $normalizedThumbprint)"
        } else {
            throw "Certificate matching '$cleanInput' with private key was not found in Cert:\LocalMachine\My or Cert:\CurrentUser\My."
        }
    }

    $publisherSubject = $cert.Subject
} elseif ($SelfSign) {
    $selfSubject = 'CN=Ziptide Local Shell Extension'
    $cert = Get-ChildItem -Path Cert:\CurrentUser\My -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $selfSubject -and $_.HasPrivateKey } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
    if ($null -eq $cert) {
        Write-Host "Creating local self-signed Code Signing certificate ($selfSubject) in Cert:\CurrentUser\My..."
        $cert = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $selfSubject `
            -KeyUsage DigitalSignature `
            -TextExtension @('2.5.29.37={text}1.3.6.1.5.5.7.3.3', '2.5.29.19={text}') `
            -CertStoreLocation Cert:\CurrentUser\My `
            -FriendlyName 'Ziptide Local Shell Signing'
    }
    $useMachineStore = $false
    $normalizedThumbprint = $cert.Thumbprint
    $publisherSubject = $cert.Subject
    Write-Host "Using local self-signed certificate (SHA-1: $normalizedThumbprint)"

    if ($TrustLocalCert -and -not (Test-Path "Cert:\LocalMachine\TrustedPeople\$normalizedThumbprint")) {
        $cerTmp = Join-Path ([System.IO.Path]::GetTempPath()) "Ziptide-Local-Shell.cer"
        Export-Certificate -Cert $cert -FilePath $cerTmp -Force | Out-Null
        Import-Certificate -FilePath $cerTmp -CertStoreLocation Cert:\LocalMachine\TrustedPeople | Out-Null
        Remove-Item -LiteralPath $cerTmp -Force -ErrorAction SilentlyContinue
        Write-Host "Trusted certificate in Cert:\LocalMachine\TrustedPeople."
    }
} else {
    if (-not (Test-Path -LiteralPath $PfxPath)) {
        throw "PFX file not found: $PfxPath"
    }
    $resolvedPfxPath = (Resolve-Path -LiteralPath $PfxPath).Path

    $certObj = $null
    try {
        if ($null -ne $PfxPassword) {
            $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
                $resolvedPfxPath,
                $PfxPassword,
                [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
            )
        } else {
            $certObj = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
                $resolvedPfxPath,
                '',
                [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
            )
        }

        if (-not $certObj.HasPrivateKey) {
            throw "PFX '$resolvedPfxPath' does not contain a private key."
        }

        $publisherSubject = $certObj.Subject
    } finally {
        if ($null -ne $certObj) {
            $certObj.Dispose()
        }
    }
}

if ([string]::IsNullOrWhiteSpace($publisherSubject)) {
    throw "Could not resolve Subject DN from signing certificate."
}
Write-Host "Certificate Subject DN: $publisherSubject"

# Process bundle inside an isolated temporary workspace
$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("ZiptideMsixSign_" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null

try {
    $stagedBundlePath = Join-Path $tempRoot ([System.IO.Path]::GetFileName($resolvedOutputPath))

    if ($SkipRepack) {
        Write-Host "Skipping Publisher repack (-SkipRepack specified)."
        Copy-Item -LiteralPath $resolvedInputPath -Destination $stagedBundlePath -Force
    } elseif (-not $isBundle) {
        $pkgWorkDir = Join-Path $tempRoot 'single_pkg'
        New-Item -ItemType Directory -Path $pkgWorkDir -Force | Out-Null

        Write-Host "Unpacking single MSIX $resolvedInputPath..."
        Invoke-ExternalTool -FilePath $makeappx -ToolLabel 'makeappx unpack' -Arguments @(
            'unpack', '/p', $resolvedInputPath, '/d', $pkgWorkDir, '/o'
        )

        $manifestPath = Join-Path $pkgWorkDir 'AppxManifest.xml'
        $updateResult = Update-AppxManifestPublisher -ManifestPath $manifestPath -PublisherSubject $publisherSubject
        if ($updateResult.Changed) {
            Write-Host "  Updated Publisher: '$($updateResult.OldPublisher)' -> '$($updateResult.NewPublisher)'"
            Remove-StalePackageMetadata -Directory $pkgWorkDir
            Invoke-ExternalTool -FilePath $makeappx -ToolLabel 'makeappx pack' -Arguments @(
                'pack', '/d', $pkgWorkDir, '/p', $stagedBundlePath, '/o', '/nv'
            )
        } else {
            Write-Host "  Publisher already matches certificate Subject DN."
            Copy-Item -LiteralPath $resolvedInputPath -Destination $stagedBundlePath -Force
        }
    } else {
        $unbundleDir = Join-Path $tempRoot 'unbundle'
        $packagesWorkRoot = Join-Path $tempRoot 'packages'
        New-Item -ItemType Directory -Path $unbundleDir, $packagesWorkRoot -Force | Out-Null

        Write-Host "Unbundling $resolvedInputPath..."
        Invoke-ExternalTool -FilePath $makeappx -ToolLabel 'makeappx unbundle' -Arguments @(
            'unbundle', '/p', $resolvedInputPath, '/d', $unbundleDir, '/o'
        )

        $bundleVersion = Get-BundleVersionFromManifest -UnbundleDir $unbundleDir
        $innerPackages = @(Get-ChildItem -LiteralPath $unbundleDir -File -Recurse |
            Where-Object { $_.Extension -in @('.msix', '.appx') })

        if ($innerPackages.Count -eq 0) {
            throw "No inner .msix or .appx packages were found inside $resolvedInputPath."
        }

        $repackedCount = 0
        $pkgIndex = 0
        foreach ($innerPkg in $innerPackages) {
            $pkgIndex++
            $pkgWorkDir = Join-Path $packagesWorkRoot ("pkg_$pkgIndex")
            New-Item -ItemType Directory -Path $pkgWorkDir -Force | Out-Null

            Write-Host "Inspecting inner package: $($innerPkg.Name)"
            Invoke-ExternalTool -FilePath $makeappx -ToolLabel "makeappx unpack ($($innerPkg.Name))" -Arguments @(
                'unpack', '/p', $innerPkg.FullName, '/d', $pkgWorkDir, '/o'
            )

            $manifestPath = Join-Path $pkgWorkDir 'AppxManifest.xml'
            $updateResult = Update-AppxManifestPublisher -ManifestPath $manifestPath -PublisherSubject $publisherSubject

            if ($updateResult.Changed) {
                Write-Host "  Updated Publisher: '$($updateResult.OldPublisher)' -> '$($updateResult.NewPublisher)'"
                Remove-StalePackageMetadata -Directory $pkgWorkDir

                Invoke-ExternalTool -FilePath $makeappx -ToolLabel "makeappx pack ($($innerPkg.Name))" -Arguments @(
                    'pack', '/d', $pkgWorkDir, '/p', $innerPkg.FullName, '/o', '/nv'
                )
                $repackedCount++
            } else {
                Write-Host "  Publisher already matches certificate Subject DN."
            }
        }

        if ($repackedCount -gt 0) {
            Write-Host "Rebundling $repackedCount repacked package(s)..."
            Remove-StalePackageMetadata -Directory $unbundleDir -IsBundleRoot

            $bundleArgs = @('bundle', '/d', $unbundleDir, '/p', $stagedBundlePath, '/o')
            if (-not [string]::IsNullOrWhiteSpace($bundleVersion)) {
                Write-Host "Preserving bundle version: $bundleVersion"
                $bundleArgs += @('/bv', $bundleVersion)
            }

            Invoke-ExternalTool -FilePath $makeappx -ToolLabel 'makeappx bundle' -Arguments $bundleArgs
        } else {
            Write-Host "All inner packages already match Publisher; skipping rebundle."
            Copy-Item -LiteralPath $resolvedInputPath -Destination $stagedBundlePath -Force
        }
    }

    # Sign the staged bundle
    $signArgs = @('sign', '/fd', 'SHA256', '/v')
    $bstr = [IntPtr]::Zero
    try {
        if ($hasPfx) {
            $signArgs += @('/f', $resolvedPfxPath)
            if ($null -ne $PfxPassword) {
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
                $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                $signArgs += @('/p', $plainPassword)
            }
        } else {
            $signArgs += @('/sha1', $normalizedThumbprint)
            if ($useMachineStore) {
                $signArgs += '/sm'
            }
        }

        if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
            $signArgs += @('/tr', $TimestampUrl, '/td', 'SHA256')
        }

        $signArgs += $stagedBundlePath
        Write-Host "Signing bundle with SHA-256..."
        Invoke-ExternalTool -FilePath $signtool -ToolLabel 'signtool sign' -Arguments $signArgs
    } finally {
        if ($bstr -ne [IntPtr]::Zero) {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }

    # Commit the signed bundle to its final destination only after all steps succeeded
    Copy-Item -LiteralPath $stagedBundlePath -Destination $resolvedOutputPath -Force
    Write-Host "Successfully signed $resolvedOutputPath"
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($Verify) {
    Write-Host "Verifying signature on $resolvedOutputPath..."
    $authSig = Get-AuthenticodeSignature -LiteralPath $resolvedOutputPath
    Write-Host "  Authenticode Status : $($authSig.Status)"
    if ($null -ne $authSig.SignerCertificate) {
        Write-Host "  Signer Subject      : $($authSig.SignerCertificate.Subject)"
        Write-Host "  Signer Thumbprint   : $($authSig.SignerCertificate.Thumbprint)"
    }
    if ($null -ne $authSig.TimeStamperCertificate) {
        Write-Host "  Timestamper Subject : $($authSig.TimeStamperCertificate.Subject)"
    }

    & $signtool verify /pa /v $resolvedOutputPath
    if ($LASTEXITCODE -ne 0) {
        if ($authSig.Status -in @('NotSigned', 'HashMismatch')) {
            throw "Signature verification failed: Authenticode status is $($authSig.Status)."
        }

        Write-Warning ("signtool verify /pa returned exit code $LASTEXITCODE (Authenticode status: $($authSig.Status) - $($authSig.StatusMessage)). " +
            "This is expected if the internal AD CS Root CA is not installed in the Trusted Root store on this signing host; " +
            "ensure target endpoints trust the issuing CA via Group Policy before deploying.")
    } else {
        Write-Host "Signature verified cleanly (signtool verify /pa succeeded)."
    }
}
