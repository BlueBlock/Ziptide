[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$MsixBundlePath,
    [string]$Thumbprint = '',
    [string]$PfxPath = '',
    [securestring]$PfxPassword,
    [string]$TimestampUrl = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path $MsixBundlePath)) {
    throw "MSIX bundle not found: $MsixBundlePath"
}

$signtool = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending |
    Select-Object -First 1 -ExpandProperty FullName

if ([string]::IsNullOrWhiteSpace($signtool)) {
    throw "signtool.exe not found. Install the Windows 10/11 SDK."
}

$signArgs = @('sign', '/fd', 'SHA256', '/v')
if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
    $signArgs += @('/f', $PfxPath)
    if ($null -ne $PfxPassword) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
        try {
            $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
            $signArgs += @('/p', $plain)
        } finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
} elseif (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
    $signArgs += @('/sha1', $Thumbprint, '/sm')
} else {
    throw "Provide either -Thumbprint (from LocalMachine certificate store, e.g. AD CS) or -PfxPath."
}

if (-not [string]::IsNullOrWhiteSpace($TimestampUrl)) {
    $signArgs += @('/tr', $TimestampUrl, '/td', 'SHA256')
}

$signArgs += $MsixBundlePath
& $signtool @signArgs
if ($LASTEXITCODE -ne 0) {
    throw "signtool.exe failed with exit code $LASTEXITCODE"
}

Write-Host "Successfully signed $MsixBundlePath"
