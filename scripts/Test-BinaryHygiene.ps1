#Requires -Version 7.0
<#
.SYNOPSIS
    Static binary hygiene audit for Ziptide Windows PE binaries (.exe, .dll, .sfx).
.DESCRIPTION
    Recursively scans target paths for PE binaries and verifies Ziptide's zero-network
    and zero-Store invariants without requiring Visual Studio tools (dumpbin.exe):
      1. Parses PE32/PE32+ Import Directory (DataDirectory[1]) and Delay-Load Import
         Directory (DataDirectory[13]) in pure PowerShell/.NET.
      2. Fails if any imported or delay-loaded DLL matches a forbidden network library.
      3. Scans raw binary bytes (both UTF-8/ASCII and UTF-16LE, case-insensitive) for
         forbidden Microsoft Store, Sponsor, and upstream link strings.
.PARAMETER Paths
    One or more file or directory paths to scan. Directories are scanned recursively
    for *.exe, *.dll, and *.sfx files.
.EXAMPLE
    pwsh -File scripts/Test-BinaryHygiene.ps1 -Paths Output\Binaries\Root\Binaries\x64, Output\Binaries\Release\x64\NanaZip.exe
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0, ValueFromRemainingArguments = $true)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Paths,

    [switch]$AllowUpdateClient
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ForbiddenDlls = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$blockedDllList = if ($AllowUpdateClient) {
    @(
        'wininet.dll',
        'ws2_32.dll',
        'wsock32.dll',
        'mswsock.dll'
    )
} else {
    @(
        'winhttp.dll',
        'wininet.dll',
        'urlmon.dll',
        'ws2_32.dll',
        'wsock32.dll',
        'mswsock.dll'
    )
}
foreach ($dll in $blockedDllList) {
    [void]$ForbiddenDlls.Add($dll)
}

$ForbiddenStrings = @(
    'Windows.Services.Store',
    'StoreContext',
    '9N9DNPT6D6Z9',
    'K7ModernShowSponsorDialog',
    'M2Team/NanaZip'
)

$Latin1 = [System.Text.Encoding]::Latin1
$StringPatterns = foreach ($pattern in $ForbiddenStrings) {
    $utf16Bytes = [System.Text.Encoding]::Unicode.GetBytes($pattern)
    [pscustomobject]@{
        Label  = $pattern
        Ascii  = $pattern
        Utf16  = $Latin1.GetString($utf16Bytes)
    }
}

function Read-UInt16LE {
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset -lt 0 -or ($Offset + 2) -gt $Bytes.Length) {
        throw "Unexpected EOF reading UInt16 at offset 0x$($Offset.ToString('X'))."
    }
    return [System.BitConverter]::ToUInt16($Bytes, $Offset)
}

function Read-UInt32LE {
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset -lt 0 -or ($Offset + 4) -gt $Bytes.Length) {
        throw "Unexpected EOF reading UInt32 at offset 0x$($Offset.ToString('X'))."
    }
    return [System.BitConverter]::ToUInt32($Bytes, $Offset)
}

function Read-UInt64LE {
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset -lt 0 -or ($Offset + 8) -gt $Bytes.Length) {
        throw "Unexpected EOF reading UInt64 at offset 0x$($Offset.ToString('X'))."
    }
    return [System.BitConverter]::ToUInt64($Bytes, $Offset)
}

function Read-NullTerminatedAscii {
    param([byte[]]$Bytes, [int]$Offset)
    if ($Offset -lt 0 -or $Offset -ge $Bytes.Length) {
        return $null
    }
    $end = $Offset
    $maxEnd = [Math]::Min($Bytes.Length, $Offset + 512)
    while ($end -lt $maxEnd -and $Bytes[$end] -ne 0) {
        $end++
    }
    if ($end -eq $Offset) {
        return ''
    }
    return [System.Text.Encoding]::ASCII.GetString($Bytes, $Offset, $end - $Offset)
}

function Convert-RvaToFileOffset {
    param(
        [uint64]$Rva,
        [object[]]$Sections,
        [int]$FileLength
    )
    foreach ($sec in $Sections) {
        $span = [Math]::Max([uint64]$sec.VirtualSize, [uint64]$sec.SizeOfRawData)
        if ($span -eq 0) {
            continue
        }
        $secStart = [uint64]$sec.VirtualAddress
        $secEnd = $secStart + $span
        if ($Rva -ge $secStart -and $Rva -lt $secEnd) {
            $delta = $Rva - $secStart
            if ($delta -ge [uint64]$sec.SizeOfRawData) {
                return -1
            }
            $fileOffset = [uint64]$sec.PointerToRawData + $delta
            if ($fileOffset -ge [uint64]$FileLength) {
                return -1
            }
            return [int]$fileOffset
        }
    }
    return -1
}

function Get-PeImportInfo {
    param([byte[]]$Bytes, [string]$FilePath)

    if ($Bytes.Length -lt 0x40) {
        throw "File too small to be a valid PE binary: $FilePath"
    }

    $dosMagic = Read-UInt16LE $Bytes 0
    if ($dosMagic -ne 0x5A4D) {
        throw "Missing MZ DOS signature in PE binary: $FilePath"
    }

    $peOffset = [int](Read-UInt32LE $Bytes 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 24) -gt $Bytes.Length) {
        throw "Invalid e_lfanew (0x$($peOffset.ToString('X'))) in PE binary: $FilePath"
    }

    $peSig = Read-UInt32LE $Bytes $peOffset
    if ($peSig -ne 0x00004550) {
        throw "Missing PE\0\0 signature in PE binary: $FilePath"
    }

    $coffOffset = $peOffset + 4
    $machine = Read-UInt16LE $Bytes $coffOffset
    $numberOfSections = [int](Read-UInt16LE $Bytes ($coffOffset + 2))
    $sizeOfOptionalHeader = [int](Read-UInt16LE $Bytes ($coffOffset + 16))

    $arch = switch ($machine) {
        0x8664 { 'x64' }
        0xAA64 { 'arm64' }
        0x014C { 'x86' }
        default { "0x$($machine.ToString('X4'))" }
    }

    $optOffset = $coffOffset + 20
    if (($optOffset + $sizeOfOptionalHeader) -gt $Bytes.Length -or $sizeOfOptionalHeader -lt 96) {
        throw "Invalid Optional Header size ($sizeOfOptionalHeader) in PE binary: $FilePath"
    }

    $optMagic = Read-UInt16LE $Bytes $optOffset
    if ($optMagic -eq 0x010B) {
        # PE32
        $imageBase = [uint64](Read-UInt32LE $Bytes ($optOffset + 28))
        $numRvaAndSizes = [int](Read-UInt32LE $Bytes ($optOffset + 92))
        $dataDirOffset = $optOffset + 96
    }
    elseif ($optMagic -eq 0x020B) {
        # PE32+
        $imageBase = Read-UInt64LE $Bytes ($optOffset + 24)
        $numRvaAndSizes = [int](Read-UInt32LE $Bytes ($optOffset + 108))
        $dataDirOffset = $optOffset + 112
    }
    else {
        throw "Unsupported PE Optional Header magic 0x$($optMagic.ToString('X4')) in: $FilePath"
    }

    # Parse section table
    $sectionTableOffset = $optOffset + $sizeOfOptionalHeader
    $sections = [System.Collections.Generic.List[object]]::new($numberOfSections)
    for ($i = 0; $i -lt $numberOfSections; $i++) {
        $secOff = $sectionTableOffset + ($i * 40)
        if (($secOff + 40) -gt $Bytes.Length) {
            throw "Truncated section table in PE binary: $FilePath"
        }
        $sections.Add([pscustomobject]@{
            VirtualSize      = Read-UInt32LE $Bytes ($secOff + 8)
            VirtualAddress   = Read-UInt32LE $Bytes ($secOff + 12)
            SizeOfRawData    = Read-UInt32LE $Bytes ($secOff + 16)
            PointerToRawData = Read-UInt32LE $Bytes ($secOff + 20)
        })
    }
    $sectionArray = $sections.ToArray()

    # Standard Import Directory (DataDirectory[1])
    $imports = [System.Collections.Generic.List[string]]::new()
    if ($numRvaAndSizes -gt 1 -and ($dataDirOffset + 16) -le ($optOffset + $sizeOfOptionalHeader)) {
        $importRva = [uint64](Read-UInt32LE $Bytes ($dataDirOffset + 8))
        if ($importRva -ne 0) {
            $descOff = Convert-RvaToFileOffset -Rva $importRva -Sections $sectionArray -FileLength $Bytes.Length
            while ($descOff -ge 0 -and ($descOff + 20) -le $Bytes.Length) {
                $origFirstThunk = Read-UInt32LE $Bytes $descOff
                $timeDateStamp  = Read-UInt32LE $Bytes ($descOff + 4)
                $forwarderChain = Read-UInt32LE $Bytes ($descOff + 8)
                $nameRva        = Read-UInt32LE $Bytes ($descOff + 12)
                $firstThunk     = Read-UInt32LE $Bytes ($descOff + 16)

                if ($origFirstThunk -eq 0 -and $timeDateStamp -eq 0 -and $forwarderChain -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) {
                    break
                }

                if ($nameRva -ne 0) {
                    $nameOff = Convert-RvaToFileOffset -Rva ([uint64]$nameRva) -Sections $sectionArray -FileLength $Bytes.Length
                    if ($nameOff -ge 0) {
                        $dllName = Read-NullTerminatedAscii $Bytes $nameOff
                        if (-not [string]::IsNullOrEmpty($dllName)) {
                            $imports.Add($dllName)
                        }
                    }
                }
                $descOff += 20
            }
        }
    }

    # Delay-Load Import Directory (DataDirectory[13])
    $delayImports = [System.Collections.Generic.List[string]]::new()
    if ($numRvaAndSizes -gt 13 -and ($dataDirOffset + (14 * 8)) -le ($optOffset + $sizeOfOptionalHeader)) {
        $delayRva = [uint64](Read-UInt32LE $Bytes ($dataDirOffset + (13 * 8)))
        if ($delayRva -ne 0) {
            $descOff = Convert-RvaToFileOffset -Rva $delayRva -Sections $sectionArray -FileLength $Bytes.Length
            while ($descOff -ge 0 -and ($descOff + 32) -le $Bytes.Length) {
                $attrs      = Read-UInt32LE $Bytes $descOff
                $dllNameVal = Read-UInt32LE $Bytes ($descOff + 4)
                $modHandle  = Read-UInt32LE $Bytes ($descOff + 8)
                $iatVal     = Read-UInt32LE $Bytes ($descOff + 12)
                $intVal     = Read-UInt32LE $Bytes ($descOff + 16)

                if ($attrs -eq 0 -and $dllNameVal -eq 0 -and $modHandle -eq 0 -and $iatVal -eq 0 -and $intVal -eq 0) {
                    break
                }

                if ($dllNameVal -ne 0) {
                    # Bit 0 of Attributes (dlattrRva): 1 = RVA, 0 = legacy VA
                    [uint64]$nameRva = if (($attrs -band 1) -ne 0) {
                        [uint64]$dllNameVal
                    }
                    elseif ([uint64]$dllNameVal -ge $imageBase) {
                        [uint64]$dllNameVal - $imageBase
                    }
                    else {
                        [uint64]$dllNameVal
                    }

                    $nameOff = Convert-RvaToFileOffset -Rva $nameRva -Sections $sectionArray -FileLength $Bytes.Length
                    if ($nameOff -ge 0) {
                        $dllName = Read-NullTerminatedAscii $Bytes $nameOff
                        if (-not [string]::IsNullOrEmpty($dllName)) {
                            $delayImports.Add($dllName)
                        }
                    }
                }
                $descOff += 32
            }
        }
    }

    return [pscustomobject]@{
        Arch         = $arch
        Imports      = $imports.ToArray()
        DelayImports = $delayImports.ToArray()
    }
}

# Collect unique target PE binaries
$AllowedExtensions = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($ext in @('.exe', '.dll', '.sfx')) {
    [void]$AllowedExtensions.Add($ext)
}

$seenPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$targetFiles = [System.Collections.Generic.List[System.IO.FileInfo]]::new()

foreach ($inputPath in $Paths) {
    if (-not (Test-Path -LiteralPath $inputPath)) {
        throw "Target path does not exist: $inputPath"
    }

    $item = Get-Item -LiteralPath $inputPath
    if ($item.PSIsContainer) {
        $found = Get-ChildItem -LiteralPath $item.FullName -Recurse -File |
            Where-Object { $AllowedExtensions.Contains($_.Extension) }
        foreach ($f in $found) {
            if ($seenPaths.Add($f.FullName)) {
                $targetFiles.Add($f)
            }
        }
    }
    else {
        if (-not $AllowedExtensions.Contains($item.Extension)) {
            throw "Target file is not a supported PE binary (.exe, .dll, .sfx): $($item.FullName)"
        }
        if ($seenPaths.Add($item.FullName)) {
            $targetFiles.Add($item)
        }
    }
}

if ($targetFiles.Count -eq 0) {
    throw "No PE binaries (*.exe, *.dll, *.sfx) found in specified paths."
}

$results = [System.Collections.Generic.List[object]]::new()
$totalViolations = 0

foreach ($file in ($targetFiles | Sort-Object FullName)) {
    $bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    $peInfo = Get-PeImportInfo -Bytes $bytes -FilePath $file.FullName
    $violations = [System.Collections.Generic.List[string]]::new()

    foreach ($imp in $peInfo.Imports) {
        $dllBase = [System.IO.Path]::GetFileName($imp)
        if ($ForbiddenDlls.Contains($dllBase)) {
            $violations.Add("Forbidden import: $imp")
        }
    }

    foreach ($dimp in $peInfo.DelayImports) {
        $dllBase = [System.IO.Path]::GetFileName($dimp)
        if ($ForbiddenDlls.Contains($dllBase)) {
            $violations.Add("Forbidden delay-load import: $dimp")
        }
    }

    # Single Latin-1 view preserves 1:1 raw bytes for fast ordinal case-insensitive ASCII & UTF-16LE matching
    $rawView = $Latin1.GetString($bytes)
    foreach ($pat in $StringPatterns) {
        $asciiHit = $rawView.IndexOf($pat.Ascii, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
        $utf16Hit = $rawView.IndexOf($pat.Utf16, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
        if ($asciiHit -or $utf16Hit) {
            $encodings = @()
            if ($asciiHit) { $encodings += 'UTF-8/ASCII' }
            if ($utf16Hit) { $encodings += 'UTF-16LE' }
            $violations.Add("Forbidden string '$($pat.Label)' ($($encodings -join '+'))")
        }
    }

    $status = if ($violations.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $totalViolations += $violations.Count

    Write-Verbose ("{0} [{1}] Imports({2}): {3} | DelayImports({4}): {5}" -f `
        $file.Name, $peInfo.Arch, $peInfo.Imports.Count, ($peInfo.Imports -join ', '), `
        $peInfo.DelayImports.Count, ($peInfo.DelayImports -join ', '))

    $results.Add([pscustomobject]@{
        Binary       = $file.Name
        Arch         = $peInfo.Arch
        Imports      = $peInfo.Imports.Count
        DelayImports = $peInfo.DelayImports.Count
        Status       = $status
        Violations   = if ($violations.Count -eq 0) { '-' } else { $violations -join '; ' }
        FullPath     = $file.FullName
    })
}

Write-Host ""
Write-Host "=== Ziptide Binary Hygiene Audit ($($results.Count) PE binaries scanned) ==="
$results | Select-Object Binary, Arch, Imports, DelayImports, Status, Violations | Format-Table -AutoSize | Out-String | Write-Host

if ($totalViolations -gt 0) {
    Write-Host "BINARY HYGIENE AUDIT FAILED with $totalViolations violation(s):" -ForegroundColor Red
    foreach ($r in ($results | Where-Object { $_.Status -eq 'FAIL' })) {
        Write-Host "  [FAIL] $($r.FullPath): $($r.Violations)" -ForegroundColor Red
    }
    exit 1
}

Write-Host "BINARY HYGIENE AUDIT PASSED: $($results.Count) binaries verified clean (zero forbidden network imports or Store/Sponsor/upstream strings)." -ForegroundColor Green
exit 0
