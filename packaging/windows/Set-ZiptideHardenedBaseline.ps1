<#
.SYNOPSIS
    Applies, inspects, or removes the Ziptide High-Security Workstation policy baseline.

.DESCRIPTION
    Idempotently configures HKLM:\SOFTWARE\Policies\BlueBlock\Ziptide with:
      - AllowDynamicCodeGeneration         = 0    (REG_DWORD)
      - AllowChildProcessCreation          = 0    (REG_DWORD)
      - WriteZoneIdExtract                 = 1    (REG_DWORD, propagate MOTW to all extracted files)
      - SandboxMode                        = 2    (REG_DWORD, Enforce LPAC/AppContainer isolation)
      - RiskPolicyMode                     = 2    (REG_DWORD, BlockSuspicious structural risk checks)
      - RustParsersMode                    = 1    (REG_DWORD, Prefer pure-Rust parsers for zip/tar/gzip/zstd)
      - MaxWorkerMemoryMB                  = 1024 (REG_DWORD, 1 GB Job Object cap per worker)
      - MaxExtractionSizeMB                = 4096 (REG_DWORD, 4 GB cumulative extraction cap)
      - MaxExpansionRatio                  = 100  (REG_DWORD, 100:1 zip-bomb circuit breaker)
      - BlockSymlinksOnExtract             = 1    (REG_DWORD, block symlinks/hardlinks/reparse points)
      - BlockAlternateDataStreamsOnExtract = 1    (REG_DWORD, block embedded NTFS ADS)
      - AllowedHandlers                    = 7z, brotli, bzip2, Cab, gzip, lz4, tar, xz, zip, zstd (REG_MULTI_SZ)
        plus any additional case-sensitive handlers passed via -ExtraAllowedHandlers.

.EXAMPLE
    .\packaging\windows\Set-ZiptideHardenedBaseline.ps1

.EXAMPLE
    .\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -ExtraAllowedHandlers @('Rar', 'Rar5', 'Iso')

.EXAMPLE
    .\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -ShowStatus

.EXAMPLE
    .\packaging\windows\Set-ZiptideHardenedBaseline.ps1 -Remove
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [switch]$Remove,

    [string[]]$ExtraAllowedHandlers = @(),

    [switch]$ShowStatus
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$policyKeyPath = 'HKLM:\SOFTWARE\Policies\BlueBlock\Ziptide'
$defaultAllowedHandlers = @(
    '7z',
    'brotli',
    'bzip2',
    'Cab',
    'gzip',
    'lz4',
    'tar',
    'xz',
    'zip',
    'zstd'
)
$baselineValueNames = @(
    'AllowDynamicCodeGeneration',
    'AllowChildProcessCreation',
    'WriteZoneIdExtract',
    'SandboxMode',
    'RiskPolicyMode',
    'RustParsersMode',
    'MaxWorkerMemoryMB',
    'MaxExtractionSizeMB',
    'MaxExpansionRatio',
    'BlockSymlinksOnExtract',
    'BlockAlternateDataStreamsOnExtract',
    'AllowedHandlers'
)

function Test-IsAdministrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Show-ZiptidePolicyStatus {
    if (-not (Test-Path -LiteralPath $policyKeyPath)) {
        Write-Host "Policy key not present: $policyKeyPath (Ziptide defaults apply)."
        return
    }

    $props = Get-ItemProperty -LiteralPath $policyKeyPath
    Write-Host "Active policy values under $policyKeyPath`:"
    foreach ($name in @(
        'AllowDynamicCodeGeneration',
        'AllowChildProcessCreation',
        'WriteZoneIdExtract',
        'SandboxMode',
        'RiskPolicyMode',
        'RustParsersMode',
        'MaxWorkerMemoryMB',
        'MaxExtractionSizeMB',
        'MaxExpansionRatio',
        'BlockSymlinksOnExtract',
        'BlockAlternateDataStreamsOnExtract',
        'AllowedHandlers',
        'BlockedHandlers',
        'AllowedCodecs',
        'BlockedCodecs'
    )) {
        if ($props.PSObject.Properties.Name -contains $name) {
            $val = $props.$name
            if ($val -is [System.Array]) {
                Write-Host ("  {0,-36} = {1}" -f $name, ($val -join ', '))
            } else {
                Write-Host ("  {0,-36} = {1}" -f $name, $val)
            }
        } else {
            Write-Host ("  {0,-36} = <not configured>" -f $name)
        }
    }
}

if ($ShowStatus) {
    Show-ZiptidePolicyStatus
    return
}

if (-not (Test-IsAdministrator)) {
    throw "Administrator privileges are required to modify $policyKeyPath. Re-run in an elevated PowerShell session (or pass -ShowStatus to inspect read-only)."
}

if ($Remove) {
    if (-not (Test-Path -LiteralPath $policyKeyPath)) {
        Write-Host "Policy key $policyKeyPath does not exist; nothing to remove."
        return
    }

    if ($PSCmdlet.ShouldProcess($policyKeyPath, 'Remove Ziptide High-Security Workstation baseline policy values')) {
        $existingProps = Get-ItemProperty -LiteralPath $policyKeyPath
        foreach ($name in $baselineValueNames) {
            if ($existingProps.PSObject.Properties.Name -contains $name) {
                Remove-ItemProperty -LiteralPath $policyKeyPath -Name $name -Force
            }
        }

        $remaining = Get-Item -LiteralPath $policyKeyPath
        if ($remaining.ValueCount -eq 0 -and $remaining.SubKeyCount -eq 0) {
            Remove-Item -LiteralPath $policyKeyPath -Force
            Write-Host "Removed baseline policy values and empty key $policyKeyPath."
        } else {
            Write-Host "Removed baseline policy values; preserved other configured values under $policyKeyPath."
        }
    }
    return
}

# Build deduplicated, case-sensitive handler allowlist preserving baseline order
$handlerList = New-Object System.Collections.Generic.List[string]
$seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)

foreach ($h in $defaultAllowedHandlers) {
    if ($seen.Add($h)) {
        $handlerList.Add($h)
    }
}

foreach ($raw in $ExtraAllowedHandlers) {
    if ([string]::IsNullOrWhiteSpace($raw)) {
        continue
    }
    $trimmed = $raw.Trim()
    if ($seen.Add($trimmed)) {
        $handlerList.Add($trimmed)
    }
}

$allowedHandlers = $handlerList.ToArray()

if ($PSCmdlet.ShouldProcess($policyKeyPath, 'Apply Ziptide High-Security Workstation policy baseline')) {
    if (-not (Test-Path -LiteralPath $policyKeyPath)) {
        New-Item -Path $policyKeyPath -Force | Out-Null
    }

    New-ItemProperty -LiteralPath $policyKeyPath -Name 'AllowDynamicCodeGeneration' -PropertyType DWord -Value 0 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'AllowChildProcessCreation' -PropertyType DWord -Value 0 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'WriteZoneIdExtract' -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'SandboxMode' -PropertyType DWord -Value 2 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'RiskPolicyMode' -PropertyType DWord -Value 2 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'RustParsersMode' -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'MaxWorkerMemoryMB' -PropertyType DWord -Value 1024 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'MaxExtractionSizeMB' -PropertyType DWord -Value 4096 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'MaxExpansionRatio' -PropertyType DWord -Value 100 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'BlockSymlinksOnExtract' -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'BlockAlternateDataStreamsOnExtract' -PropertyType DWord -Value 1 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyKeyPath -Name 'AllowedHandlers' -PropertyType MultiString -Value $allowedHandlers -Force | Out-Null

    Write-Host "Applied Ziptide High-Security Workstation policy baseline."
    Show-ZiptidePolicyStatus
}
