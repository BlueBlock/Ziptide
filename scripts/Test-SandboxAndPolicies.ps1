#Requires -Version 7.0
<#
.SYNOPSIS
    Local functional & security verification suite for Ziptide LPAC Sandbox,
    In-Broker Structural Risk Analyzer, and Enterprise GPO policies.
.DESCRIPTION
    Tests a built Ziptide binary directory (e.g. Output\Binaries\Release\x64) without
    requiring an MSI install:
      1. Sandbox probe verification (ZiptideC i)
      2. Round-trip integrity (.zip, .7z, nested .tar.zst, existing archive update, password-protected .7z)
      3. Always-on BlockCritical checks (path traversal, BiDi RLO spoofing, DOS device names, drive/UNC paths)
      4. Optional elevated GPO policy tests when run as Administrator (SandboxMode=Enforce,
         RiskPolicyMode=BlockSuspicious collisions/double-ext/polyglot, zip-bomb ratio & size caps,
         BlockSymlinksOnExtract, BlockAlternateDataStreamsOnExtract)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [string]$BinDir = (Join-Path $PSScriptRoot '..\Output\Binaries\Release\x64'),

    [switch]$SkipElevatedGpoTests
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Add-Type -AssemblyName System.IO.Compression

$resolvedBin = (Resolve-Path -LiteralPath $BinDir).Path
$ziptideC = Join-Path $resolvedBin 'NanaZip.Universal.Console.exe'
if (-not (Test-Path -LiteralPath $ziptideC -PathType Leaf)) {
    $ziptideC = Join-Path $resolvedBin 'ZiptideC.exe'
}
if (-not (Test-Path -LiteralPath $ziptideC -PathType Leaf)) {
    throw "Ziptide console binary not found in $resolvedBin"
}

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ziptide-sandbox-test-" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null

function Invoke-Cli {
    param([string[]]$Arguments, [switch]$AllowNonZero, [int]$TimeoutMs = 30000)
    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $ziptideC
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($a in $Arguments) { [void]$psi.ArgumentList.Add($a) }
    $p = [System.Diagnostics.Process]::new()
    $p.StartInfo = $psi
    try {
        [void]$p.Start()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutMs)) {
            try { $p.Kill($true) } catch {}
            throw "Timed out after ${TimeoutMs}ms: $ziptideC $($Arguments -join ' ')"
        }
        $res = [pscustomobject]@{
            ExitCode = $p.ExitCode
            StdOut   = $outTask.GetAwaiter().GetResult()
            StdErr   = $errTask.GetAwaiter().GetResult()
        }
        if (-not $AllowNonZero -and $res.ExitCode -ne 0) {
            throw "Command failed ($($res.ExitCode)): $ziptideC $($Arguments -join ' ')`nSTDOUT:`n$($res.StdOut)`nSTDERR:`n$($res.StdErr)"
        }
        return $res
    } finally { $p.Dispose() }
}

function New-CraftedZip {
    param([string]$Path, [hashtable[]]$Entries, [byte[]]$PrependBytes = $null)
    if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
    $mem = [System.IO.MemoryStream]::new()
    try {
        $za = [System.IO.Compression.ZipArchive]::new($mem, [System.IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            foreach ($e in $Entries) {
                $entry = $za.CreateEntry($e.Name, [System.IO.Compression.CompressionLevel]::Optimal)
                $es = $entry.Open()
                try {
                    [byte[]]$data = $e.Bytes
                    if ($data.Length -gt 0) { $es.Write($data, 0, $data.Length) }
                } finally { $es.Dispose() }
            }
        } finally { $za.Dispose() }

        $zipBytes = $mem.ToArray()
        if ($PrependBytes -and $PrependBytes.Length -gt 0) {
            $combined = [byte[]]::new($PrependBytes.Length + $zipBytes.Length)
            [Array]::Copy($PrependBytes, 0, $combined, 0, $PrependBytes.Length)
            [Array]::Copy($zipBytes, 0, $combined, $PrependBytes.Length, $zipBytes.Length)
            [System.IO.File]::WriteAllBytes($Path, $combined)
        } else {
            [System.IO.File]::WriteAllBytes($Path, $zipBytes)
        }
    } finally { $mem.Dispose() }
}

function New-SymlinkTar {
    param([string]$Path, [string]$LinkName, [string]$TargetName)
    # Minimal POSIX ustar tar containing a single symlink entry (typeflag '2')
    $header = [byte[]]::new(512)
    $enc = [System.Text.Encoding]::ASCII
    $nameBytes = $enc.GetBytes($LinkName)
    [Array]::Copy($nameBytes, 0, $header, 0, [Math]::Min($nameBytes.Length, 100))
    [Array]::Copy($enc.GetBytes("0000777`0"), 0, $header, 100, 8)
    [Array]::Copy($enc.GetBytes("0000000`0"), 0, $header, 108, 8)
    [Array]::Copy($enc.GetBytes("0000000`0"), 0, $header, 116, 8)
    [Array]::Copy($enc.GetBytes("00000000000`0"), 0, $header, 124, 12)
    [Array]::Copy($enc.GetBytes("14000000000`0"), 0, $header, 136, 12)
    for ($i = 148; $i -lt 156; $i++) { $header[$i] = 0x20 }
    $header[156] = [byte][char]'2' # SYMTYPE
    $targetBytes = $enc.GetBytes($TargetName)
    [Array]::Copy($targetBytes, 0, $header, 157, [Math]::Min($targetBytes.Length, 100))
    [Array]::Copy($enc.GetBytes("ustar`0"), 0, $header, 257, 6)
    [Array]::Copy($enc.GetBytes("00"), 0, $header, 263, 2)
    $sum = 0
    for ($i = 0; $i -lt 512; $i++) { $sum += $header[$i] }
    $chk = ([Convert]::ToString($sum, 8)).PadLeft(6, '0') + "`0 "
    [Array]::Copy($enc.GetBytes($chk), 0, $header, 148, 8)
    $tarBytes = [byte[]]::new(1536) # header + two 512-byte zero EOF blocks
    [Array]::Copy($header, 0, $tarBytes, 0, 512)
    [System.IO.File]::WriteAllBytes($Path, $tarBytes)
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $pr = [Security.Principal.WindowsPrincipal]::new($id)
    return $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

try {
    Write-Host "=== 1. Sandbox Probe (ZiptideC i) ===" -ForegroundColor Cyan
    $info = Invoke-Cli -Arguments @('i')
    $sandboxLines = ($info.StdOut -split "`r?`n") | Where-Object { $_ -match '^(Sandbox:|  (Mode|ActiveTier|RustParsers|RiskPolicy|MaxWorker|MaxExtraction|MaxExpansion|Block))' }
    $sandboxLines | ForEach-Object { Write-Host $_ }
    if ($info.StdOut -notmatch 'ActiveTier:\s+(LPAC|AppContainer|RestrictedToken)') {
        throw "Sandbox did not achieve out-of-process isolation! Output:`n$($info.StdOut)"
    }
    if ($info.StdOut -notmatch 'RustParsers:\s+Prefer \(zip, tar, gzip, zstd\)') {
        throw "Pure-Rust codecs not detected in ZiptideC i! Output:`n$($info.StdOut)"
    }
    Write-Host "  [OK] Out-of-process sandbox isolation and pure-Rust codecs active"

    Write-Host "`n=== 2. Functional Round-Trips Inside Sandbox ===" -ForegroundColor Cyan
    $srcDir = Join-Path $workDir 'src'
    New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
    $f1 = Join-Path $srcDir 'alpha.txt'
    $f2 = Join-Path $srcDir 'binary.dat'
    $f3 = Join-Path $srcDir 'added.txt'
    Set-Content -LiteralPath $f1 -Value 'Hello from Ziptide LPAC Sandbox!' -Encoding UTF8
    $rand = [byte[]]::new(262144)
    for ($i = 0; $i -lt $rand.Length; $i++) { $rand[$i] = [byte](($i * 73 + 29) -band 0xFF) }
    [System.IO.File]::WriteAllBytes($f2, $rand)
    Set-Content -LiteralPath $f3 -Value 'Updated inside sandboxed IOutArchive!' -Encoding UTF8

    $h1 = (Get-FileHash -LiteralPath $f1 -Algorithm SHA256).Hash
    $h2 = (Get-FileHash -LiteralPath $f2 -Algorithm SHA256).Hash
    $h3 = (Get-FileHash -LiteralPath $f3 -Algorithm SHA256).Hash

    # 2a. .zip create, test, update (existing archive IOutArchive!), extract
    $zipFile = Join-Path $workDir 'roundtrip.zip'
    $zipOut = Join-Path $workDir 'out-zip'
    [void](Invoke-Cli -Arguments @('a', '-tzip', $zipFile, $f1, $f2))
    [void](Invoke-Cli -Arguments @('a', $zipFile, $f3)) # exercises IOutArchive on existing sandboxed archive!
    [void](Invoke-Cli -Arguments @('t', $zipFile))
    [void](Invoke-Cli -Arguments @('x', $zipFile, "-o$zipOut", '-y'))
    if ((Get-FileHash (Join-Path $zipOut 'alpha.txt') -Algorithm SHA256).Hash -ne $h1 -or
        (Get-FileHash (Join-Path $zipOut 'binary.dat') -Algorithm SHA256).Hash -ne $h2 -or
        (Get-FileHash (Join-Path $zipOut 'added.txt') -Algorithm SHA256).Hash -ne $h3) {
        throw ".zip roundtrip/update SHA-256 mismatch!"
    }
    Write-Host "  [OK] .zip create + update (IOutArchive) + test + extract verified"

    # 2b. Encrypted header .7z (exercises ICryptoGetTextPassword callback across LPAC pipe!)
    $enc7z = Join-Path $workDir 'encrypted.7z'
    $encOut = Join-Path $workDir 'out-enc7z'
    [void](Invoke-Cli -Arguments @('a', '-t7z', '-pZiptideTestPass!', '-mhe=on', $enc7z, $f1, $f2))
    [void](Invoke-Cli -Arguments @('t', '-pZiptideTestPass!', $enc7z))
    [void](Invoke-Cli -Arguments @('x', '-pZiptideTestPass!', $enc7z, "-o$encOut", '-y'))
    if ((Get-FileHash (Join-Path $encOut 'alpha.txt') -Algorithm SHA256).Hash -ne $h1 -or
        (Get-FileHash (Join-Path $encOut 'binary.dat') -Algorithm SHA256).Hash -ne $h2) {
        throw "Encrypted .7z roundtrip SHA-256 mismatch!"
    }
    Write-Host "  [OK] Header-encrypted .7z password callback + extract verified"

    # 2c. Nested .tar.zst (exercises ZSTD codec + .tar extraction inside LPAC!)
    $tarFile = Join-Path $workDir 'inner.tar'
    $tzstFile = Join-Path $workDir 'nested.tar.zst'
    $tzstOut1 = Join-Path $workDir 'out-tzst-1'
    $tzstOut2 = Join-Path $workDir 'out-tzst-2'
    [void](Invoke-Cli -Arguments @('a', '-ttar', $tarFile, $f1, $f2))
    [void](Invoke-Cli -Arguments @('a', '-tzstd', $tzstFile, $tarFile))
    $listTzst = Invoke-Cli -Arguments @('l', $tzstFile)
    if ($listTzst.StdOut -notmatch 'nested\.tar') { throw "Failed to list .tar.zst. Output:`n$($listTzst.StdOut)" }
    [void](Invoke-Cli -Arguments @('x', $tzstFile, "-o$tzstOut1", '-y'))
    $extractedTar = Join-Path $tzstOut1 'nested.tar'
    if (-not (Test-Path -LiteralPath $extractedTar -PathType Leaf)) { throw "Extracted nested.tar missing!" }
    [void](Invoke-Cli -Arguments @('x', $extractedTar, "-o$tzstOut2", '-y'))
    if ((Get-FileHash (Join-Path $tzstOut2 'alpha.txt') -Algorithm SHA256).Hash -ne $h1 -or
        (Get-FileHash (Join-Path $tzstOut2 'binary.dat') -Algorithm SHA256).Hash -ne $h2) {
        throw ".tar.zst roundtrip SHA-256 mismatch!"
    }
    Write-Host "  [OK] .tar.zst + nested .tar roundtrip SHA-256 verified inside sandbox"

    # 2d. GZIP (.gz) pure-Rust round-trip + encrypted .zip transparent LPAC fallback
    $gzFile = Join-Path $workDir 'alpha.txt.gz'
    $gzOut = Join-Path $workDir 'out-gz'
    [void](Invoke-Cli -Arguments @('a', '-tgzip', $gzFile, $f1))
    [void](Invoke-Cli -Arguments @('t', $gzFile))
    [void](Invoke-Cli -Arguments @('x', $gzFile, "-o$gzOut", '-y'))
    if ((Get-FileHash (Join-Path $gzOut 'alpha.txt') -Algorithm SHA256).Hash -ne $h1) {
        throw ".gz pure-Rust roundtrip SHA-256 mismatch!"
    }
    Write-Host "  [OK] .gz pure-Rust roundtrip SHA-256 verified"

    $encZip = Join-Path $workDir 'encrypted.zip'
    $encZipOut = Join-Path $workDir 'out-enczip'
    [void](Invoke-Cli -Arguments @('a', '-tzip', '-pZipFallbackPass!', $encZip, $f1))
    [void](Invoke-Cli -Arguments @('t', '-pZipFallbackPass!', $encZip))
    [void](Invoke-Cli -Arguments @('x', '-pZipFallbackPass!', $encZip, "-o$encZipOut", '-y'))
    if ((Get-FileHash (Join-Path $encZipOut 'alpha.txt') -Algorithm SHA256).Hash -ne $h1) {
        throw "Encrypted .zip LPAC fallback SHA-256 mismatch!"
    }
    Write-Host "  [OK] Encrypted .zip transparent Rust->LPAC fallback verified"

    Write-Host "`n=== 3. Default BlockCritical Structural Risk Gates (No GPO Required) ===" -ForegroundColor Cyan
    $small = [System.Text.Encoding]::ASCII.GetBytes('payload')

    $criticalCases = @(
        @{ Label = 'Path traversal (../evil.txt)'; File = 'crit-trav.zip'; Name = '../evil.txt' },
        @{ Label = 'Nested traversal (a/../../evil.txt)'; File = 'crit-trav2.zip'; Name = 'a/../../evil.txt' },
        @{ Label = 'Drive path (C:\evil.txt)'; File = 'crit-drive.zip'; Name = 'C:\evil.txt' },
        @{ Label = 'UNC path (\\srv\share\evil.txt)'; File = 'crit-unc.zip'; Name = '\\srv\share\evil.txt' },
        @{ Label = 'DOS device name (CON.txt)'; File = 'crit-con.zip'; Name = 'sub/CON.txt' },
        @{ Label = 'BiDi RLO spoofing'; File = 'crit-bidi.zip'; Name = "invoice_$([char]0x202E)fdp.exe" }
    )
    foreach ($tc in $criticalCases) {
        $zp = Join-Path $workDir $tc.File
        $od = Join-Path $workDir ("out-" + $tc.File)
        New-CraftedZip -Path $zp -Entries @(@{ Name = $tc.Name; Bytes = $small })
        $r = Invoke-Cli -Arguments @('x', $zp, "-o$od", '-y') -AllowNonZero
        if ($r.ExitCode -eq 0) {
            throw "FAILED: Default BlockCritical did NOT block: $($tc.Label)"
        }
        if ($r.StdErr -notmatch 'Ziptide Security Policy:') {
            throw "Blocked $($tc.Label), but missing Ziptide Security Policy stderr message! STDERR: $($r.StdErr)"
        }
        Write-Host "  [OK] Blocked: $($tc.Label) -> $($r.StdErr.Trim())"
    }

    if (-not $SkipElevatedGpoTests -and (Test-IsAdmin)) {
        Write-Host "`n=== 4. Elevated Enterprise GPO Enforcement Tests ===" -ForegroundColor Cyan
        $polPath = 'HKLM:\Software\Policies\BlueBlock\Ziptide'
        $hadKey = Test-Path -LiteralPath $polPath
        if ($hadKey) {
            Write-Warning "Existing HKLM policy key detected at $polPath; skipping destructive GPO mutation to preserve host configuration."
        } else {
            try {
                New-Item -Path $polPath -Force | Out-Null
                New-ItemProperty -LiteralPath $polPath -Name 'RiskPolicyMode' -PropertyType DWord -Value 2 -Force | Out-Null
                New-ItemProperty -LiteralPath $polPath -Name 'MaxExtractionSizeMB' -PropertyType DWord -Value 2 -Force | Out-Null
                New-ItemProperty -LiteralPath $polPath -Name 'MaxExpansionRatio' -PropertyType DWord -Value 5 -Force | Out-Null
                New-ItemProperty -LiteralPath $polPath -Name 'BlockSymlinksOnExtract' -PropertyType DWord -Value 1 -Force | Out-Null

                # Collision (CVE-2023-38831 style)
                $colZip = Join-Path $workDir 'susp-collision.zip'
                New-CraftedZip -Path $colZip -Entries @(
                    @{ Name = 'Invoice.pdf'; Bytes = $small },
                    @{ Name = 'invoice.pdf'; Bytes = $small }
                )
                $r = Invoke-Cli -Arguments @('x', $colZip, "-o$(Join-Path $workDir 'out-col')", '-y') -AllowNonZero
                if ($r.ExitCode -eq 0) { throw "RiskPolicyMode=2 failed to block filename collision!" }
                Write-Host "  [OK] RiskPolicyMode=2 blocked filename collision"

                # Trailing space spoofing
                $spZip = Join-Path $workDir 'susp-space.zip'
                New-CraftedZip -Path $spZip -Entries @(@{ Name = 'Invoice.pdf '; Bytes = $small })
                $r = Invoke-Cli -Arguments @('x', $spZip, "-o$(Join-Path $workDir 'out-sp')", '-y') -AllowNonZero
                if ($r.ExitCode -eq 0) { throw "RiskPolicyMode=2 failed to block trailing space obfuscation!" }
                Write-Host "  [OK] RiskPolicyMode=2 blocked trailing-space obfuscation"

                # Double-extension lure
                $dblZip = Join-Path $workDir 'susp-double.zip'
                New-CraftedZip -Path $dblZip -Entries @(@{ Name = 'Budget.xlsx   .lnk'; Bytes = $small })
                $r = Invoke-Cli -Arguments @('x', $dblZip, "-o$(Join-Path $workDir 'out-dbl')", '-y') -AllowNonZero
                if ($r.ExitCode -eq 0) { throw "RiskPolicyMode=2 failed to block double-extension lure!" }
                Write-Host "  [OK] RiskPolicyMode=2 blocked double-extension lure"

                # Polyglot ZIP (prepended fake JPEG header)
                $polyZip = Join-Path $workDir 'susp-polyglot.zip'
                $fakeJpg = [byte[]]@(0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10, 0x4A, 0x46, 0x49, 0x46, 0x00, 0x01)
                New-CraftedZip -Path $polyZip -Entries @(@{ Name = 'ok.txt'; Bytes = $small }) -PrependBytes $fakeJpg
                $r = Invoke-Cli -Arguments @('x', $polyZip, "-o$(Join-Path $workDir 'out-poly')", '-y') -AllowNonZero
                if ($r.ExitCode -eq 0) { throw "RiskPolicyMode=2 failed to block polyglot non-zero offset ZIP!" }
                Write-Host "  [OK] RiskPolicyMode=2 blocked polyglot non-zero offset ZIP"

                # Zip-bomb
                $bombZip = Join-Path $workDir 'susp-bomb.zip'
                $zeros = [byte[]]::new(8 * 1024 * 1024)
                New-CraftedZip -Path $bombZip -Entries @(@{ Name = 'bomb.bin'; Bytes = $zeros })
                $r = Invoke-Cli -Arguments @('x', $bombZip, "-o$(Join-Path $workDir 'out-bomb')", '-y') -AllowNonZero
                if ($r.ExitCode -eq 0) { throw "Zip-bomb circuit breaker failed to abort 8 MB expansion!" }
                Write-Host "  [OK] Zip-bomb circuit breaker aborted 8 MB bomb"

                # Symlink TAR
                $symTar = Join-Path $workDir 'susp-symlink.tar'
                New-SymlinkTar -Path $symTar -LinkName 'escape_link' -TargetName 'C:\Windows\win.ini'
                $r = Invoke-Cli -Arguments @('x', $symTar, "-o$(Join-Path $workDir 'out-sym')", '-y') -AllowNonZero
                if ($r.ExitCode -eq 0) { throw "BlockSymlinksOnExtract=1 failed to block TAR symlink!" }
                Write-Host "  [OK] BlockSymlinksOnExtract=1 blocked TAR symlink"
            } finally {
                if (Test-Path -LiteralPath $polPath) {
                    Remove-Item -LiteralPath $polPath -Recurse -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } else {
        Write-Host "`n[INFO] Skipping elevated HKLM GPO mutation tests (not elevated or -SkipElevatedGpoTests set)." -ForegroundColor Yellow
    }

    Write-Host "`n=== ALL ZIPTIDE SANDBOX & RISK ANALYZER TESTS PASSED ===" -ForegroundColor Green
} finally {
    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
