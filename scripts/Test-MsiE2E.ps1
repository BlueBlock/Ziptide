#Requires -Version 7.0
<#
.SYNOPSIS
    End-to-end Windows MSI installation, functional, registry, GPO policy, and uninstall test suite for Ziptide.
.DESCRIPTION
    Executes a 6-step verification against a built Ziptide MSI package:
      1. Silent per-machine install (msiexec /i /qn) and payload inventory assertions.
      2. Machine PATH registry verification and CLI launch via refreshed machine PATH.
      3. Archive round-trip SHA-256 verification (.zip, .7z, .tar + .zst) and ZiptideG.exe smoke test.
      4. Registry verification for File Associations (RegisteredApplications, Capabilities, ProgId)
         and Explorer Context Menu (CLSID InprocServer32 + ExplorerCommandHandler).
      5. Enterprise GPO policy enforcement (BlockedHandlers and WriteZoneIdExtract MOTW ADS propagation).
      6. Clean silent uninstall (msiexec /x /qn) and zero-leftover file/registry verification.
.PARAMETER MsiPath
    Path to the Ziptide .msi installer to test.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$MsiPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $MsiPath -PathType Leaf)) {
    throw "MSI file not found: $MsiPath"
}

$resolvedMsi = (Resolve-Path -LiteralPath $MsiPath).Path
$installDir = Join-Path $env:ProgramFiles 'Ziptide'
$expectedClsid = '{E7B3C914-8D2A-4F65-B1C8-3E5A90D4F217}'
$policyRegPath = 'HKLM:\Software\Policies\BlueBlock\Ziptide'

$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("ziptide-msi-e2e-" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Path $workDir -Force | Out-Null

$installLog = Join-Path $workDir 'ziptide-install.log'
$uninstallLog = Join-Path $workDir 'ziptide-uninstall.log'
$installed = $false
$hadPreExistingPolicyKey = Test-Path -LiteralPath $policyRegPath

function Write-Step {
    param([string]$Message)
    Write-Host ""
    Write-Host ">>> $Message" -ForegroundColor Cyan
}

function Show-LogTail {
    param([string]$LogPath, [string]$Label)
    if (Test-Path -LiteralPath $LogPath) {
        Write-Host "--- $Label (last 120 lines of $LogPath) ---" -ForegroundColor Yellow
        Get-Content -LiteralPath $LogPath -Tail 120 | ForEach-Object { Write-Host $_ }
        Write-Host "--- End of $Label ---" -ForegroundColor Yellow
    }
}

function Invoke-ProcessChecked {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [Parameter(Mandatory = $true)][string[]]$ArgumentList,
        [int]$TimeoutMs = 60000,
        [switch]$AllowNonZero,
        [hashtable]$EnvironmentOverrides
    )

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = $FilePath
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    foreach ($arg in $ArgumentList) {
        [void]$psi.ArgumentList.Add($arg)
    }
    if ($EnvironmentOverrides) {
        foreach ($kv in $EnvironmentOverrides.GetEnumerator()) {
            $psi.Environment[$kv.Key] = [string]$kv.Value
        }
    }

    $proc = [System.Diagnostics.Process]::new()
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
        $stderrTask = $proc.StandardError.ReadToEndAsync()

        if (-not $proc.WaitForExit($TimeoutMs)) {
            try { $proc.Kill($true) } catch {}
            throw "Process timed out after ${TimeoutMs}ms: $FilePath $($ArgumentList -join ' ')"
        }

        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $exitCode = $proc.ExitCode

        if (-not $AllowNonZero -and $exitCode -ne 0) {
            throw "Process failed with exit code ${exitCode}: $FilePath $($ArgumentList -join ' ')`nSTDOUT:`n$stdout`nSTDERR:`n$stderr"
        }

        return [pscustomobject]@{
            ExitCode = $exitCode
            StdOut   = $stdout
            StdErr   = $stderr
        }
    }
    finally {
        $proc.Dispose()
    }
}

function Assert-Equal {
    param(
        [string]$Label,
        $Actual,
        $Expected,
        [switch]$CaseInsensitive
    )
    $match = if ($CaseInsensitive) {
        [string]::Equals([string]$Actual, [string]$Expected, [System.StringComparison]::OrdinalIgnoreCase)
    }
    else {
        [string]::Equals([string]$Actual, [string]$Expected, [System.StringComparison]::Ordinal)
    }
    if (-not $match) {
        throw "Assertion failed for ${Label}: expected '$Expected', got '$Actual'."
    }
}

function Assert-HashesMatch {
    param(
        [string]$SourceDir,
        [string]$ExtractedDir,
        [hashtable]$ExpectedHashes,
        [string]$Label
    )
    foreach ($relName in $ExpectedHashes.Keys) {
        $extractedFile = Join-Path $ExtractedDir $relName
        if (-not (Test-Path -LiteralPath $extractedFile -PathType Leaf)) {
            throw "[$Label] Expected extracted file missing: $extractedFile"
        }
        $actualHash = (Get-FileHash -LiteralPath $extractedFile -Algorithm SHA256).Hash
        if ($actualHash -ne $ExpectedHashes[$relName]) {
            throw "[$Label] SHA-256 mismatch for ${relName}: expected $($ExpectedHashes[$relName]), got $actualHash"
        }
    }
    Write-Host "  [OK] $Label round-trip SHA-256 verified ($($ExpectedHashes.Count) files)"
}

try {
    # =========================================================================
    # Step 1: Silent Install & Payload Verification
    # =========================================================================
    Write-Step "Step 1: Silent MSI install ($resolvedMsi)"
    $installProc = Start-Process -FilePath 'msiexec.exe' `
        -ArgumentList @('/i', "`"$resolvedMsi`"", '/qn', '/norestart', '/l*v', "`"$installLog`"") `
        -Wait -PassThru
    if ($installProc.ExitCode -ne 0) {
        throw "MSI silent install failed with exit code $($installProc.ExitCode)."
    }
    $installed = $true
    Write-Host "  [OK] msiexec /i exited 0"

    $requiredFiles = @(
        'Ziptide.exe',
        'ZiptideC.exe',
        'ZiptideG.exe',
        'NanaZip.ShellExtension.dll',
        'K7Base.dll',
        'K7User.dll',
        'NanaZip.Core.dll',
        'NanaZip.Codecs.dll',
        'NanaZip.ZS.Codecs.dll',
        'Ziptide.Sandbox.Broker.dll',
        'Ziptide.Sandbox.Worker.exe',
        'Ziptide.RustCodecs.dll',
        'App\Ziptide.App.exe',
        'App\Ziptide.App.dll',
        'App\Ziptide.App.Core.dll',
        'App\Ziptide.App.Interop.dll',
        'App\ZiptideCtl.exe',
        'App\ZiptideCtl.dll'
    )
    foreach ($fileName in $requiredFiles) {
        $fullPath = Join-Path $installDir $fileName
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            throw "Required installed file missing: $fullPath"
        }
    }
    Write-Host "  [OK] All $($requiredFiles.Count) required payload binaries present in $installDir"

    $forbiddenFiles = @(
        'NanaZip.Modern.dll',
        'resources.pri',
        'Mile.Xaml.Styles.SunValley.xbf'
    )
    foreach ($deadFile in $forbiddenFiles) {
        $fullPath = Join-Path $installDir $deadFile
        if (Test-Path -LiteralPath $fullPath) {
            throw "Dead Modern file must NOT be present in Classic MSI install: $fullPath"
        }
    }
    Write-Host "  [OK] Confirmed dead Modern files are absent ($($forbiddenFiles -join ', '))"

    # =========================================================================
    # Step 2: Machine PATH & CLI Launch
    # =========================================================================
    Write-Step "Step 2: Machine PATH registration and ZiptideC.exe launch"
    $envRegPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment'
    $machinePath = (Get-ItemProperty -LiteralPath $envRegPath -Name 'Path').Path
    $pathEntries = $machinePath -split ';' | ForEach-Object { $_.Trim().TrimEnd('\') } | Where-Object { $_ -ne '' }
    $normalizedInstallDir = $installDir.TrimEnd('\')
    if (-not ($pathEntries | Where-Object { [string]::Equals($_, $normalizedInstallDir, [System.StringComparison]::OrdinalIgnoreCase) })) {
        throw "Machine PATH does not contain '$installDir'. Current machine PATH: $machinePath"
    }
    Write-Host "  [OK] Machine PATH contains $installDir"

    # Launch ZiptideC.exe via cmd.exe using ONLY the refreshed machine PATH so lookup proves PATH works
    # Note: 7-Zip/Ziptide CLI prints the version banner & supported formats via 'i' (not '--version')
    $cliCheck = Invoke-ProcessChecked -FilePath 'cmd.exe' `
        -ArgumentList @('/c', 'ZiptideC.exe', 'i') `
        -EnvironmentOverrides @{ 'PATH' = $machinePath }
    if ($cliCheck.StdOut -notmatch 'Ziptide') {
        throw "ZiptideC.exe output did not contain 'Ziptide'. Output:`n$($cliCheck.StdOut)"
    }
    $bannerLine = ($cliCheck.StdOut -split "`r?`n" | Where-Object { $_ -match 'Ziptide' } | Select-Object -First 1).Trim()
    Write-Host "  [OK] ZiptideC.exe resolved from refreshed machine PATH: $bannerLine"

    if ($cliCheck.StdOut -notmatch 'ActiveTier:\s+(LPAC|AppContainer)') {
        throw "Expected MSI-installed Ziptide to achieve LPAC or AppContainer sandbox isolation. Output:`n$($cliCheck.StdOut)"
    }
    $tierLine = ($cliCheck.StdOut -split "`r?`n" | Where-Object { $_ -match 'ActiveTier:' } | Select-Object -First 1).Trim()
    Write-Host "  [OK] Sandbox isolation probe verified: $tierLine"

    if ($cliCheck.StdOut -notmatch 'RustParsers:\s+Prefer \(zip, tar, gzip, zstd\)') {
        throw "Expected Ziptide.RustCodecs.dll loaded in Prefer mode. Output:`n$($cliCheck.StdOut)"
    }
    Write-Host "  [OK] Pure-Rust codecs verified: RustParsers: Prefer (zip, tar, gzip, zstd)"

    # Verify ZiptideCtl.exe is on machine PATH and reports policy/doctor/shell-menu JSON cleanly
    $ctlPolicy = Invoke-ProcessChecked -FilePath 'cmd.exe' `
        -ArgumentList @('/c', 'ZiptideCtl.exe', 'policy', '--json') `
        -EnvironmentOverrides @{ 'PATH' = $machinePath }
    $policyObj = $ctlPolicy.StdOut | ConvertFrom-Json
    if ($policyObj.registry_path -notmatch 'BlueBlock\\Ziptide') {
        throw "Unexpected ZiptideCtl policy JSON output: $($ctlPolicy.StdOut)"
    }
    $ctlDoctor = Invoke-ProcessChecked -FilePath 'cmd.exe' `
        -ArgumentList @('/c', 'ZiptideCtl.exe', 'doctor', '--json') `
        -EnvironmentOverrides @{ 'PATH' = $machinePath }
    $doctorObj = $ctlDoctor.StdOut | ConvertFrom-Json
    if ($doctorObj.overall_status -ne 'ok') {
        throw "ZiptideCtl doctor did not return overall_status=ok: $($ctlDoctor.StdOut)"
    }
    $ctlShellDry = Invoke-ProcessChecked -FilePath 'cmd.exe' `
        -ArgumentList @('/c', 'ZiptideCtl.exe', 'shell-menu', 'install', '--mode', 'sparse', '--self-sign', '--dry-run', '--json') `
        -EnvironmentOverrides @{ 'PATH' = $machinePath }
    $shellDryObj = $ctlShellDry.StdOut | ConvertFrom-Json
    if (-not $shellDryObj.dry_run) {
        throw "ZiptideCtl shell-menu dry-run failed: $($ctlShellDry.StdOut)"
    }
    Write-Host "  [OK] ZiptideCtl.exe verified on machine PATH (policy, doctor, shell-menu dry-run)"

    # =========================================================================
    # Step 3: Functional Archive Round-Trip (.zip, .7z, .tar + .zst) & ZiptideG.exe
    # =========================================================================
    Write-Step "Step 3: Functional archive round-trips & ZiptideG.exe smoke test"
    $ziptideC = Join-Path $installDir 'ZiptideC.exe'
    $ziptideG = Join-Path $installDir 'ZiptideG.exe'

    $sampleDir = Join-Path $workDir 'sample'
    New-Item -ItemType Directory -Path $sampleDir -Force | Out-Null

    $textFile = Join-Path $sampleDir 'hello.txt'
    Set-Content -LiteralPath $textFile -Value "Ziptide E2E verification payload`r`nLine 2: zero-telemetry archive integrity check." -Encoding UTF8

    $binFile = Join-Path $sampleDir 'deterministic.bin'
    $binBytes = [byte[]]::new(65536)
    for ($i = 0; $i -lt $binBytes.Length; $i++) {
        $binBytes[$i] = [byte](($i * 31 + 17) -band 0xFF)
    }
    [System.IO.File]::WriteAllBytes($binFile, $binBytes)

    $expectedHashes = @{
        'hello.txt'         = (Get-FileHash -LiteralPath $textFile -Algorithm SHA256).Hash
        'deterministic.bin' = (Get-FileHash -LiteralPath $binFile -Algorithm SHA256).Hash
    }

    # .zip round-trip
    $zipPath = Join-Path $workDir 'test.zip'
    $zipOut = Join-Path $workDir 'out-zip'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('a', '-tzip', $zipPath, $textFile, $binFile))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('t', $zipPath))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $zipPath, "-o$zipOut", '-y'))
    Assert-HashesMatch -SourceDir $sampleDir -ExtractedDir $zipOut -ExpectedHashes $expectedHashes -Label '.zip'

    # .7z round-trip
    $sevenZPath = Join-Path $workDir 'test.7z'
    $sevenZOut = Join-Path $workDir 'out-7z'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('a', '-t7z', $sevenZPath, $textFile, $binFile))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('t', $sevenZPath))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $sevenZPath, "-o$sevenZOut", '-y'))
    Assert-HashesMatch -SourceDir $sampleDir -ExtractedDir $sevenZOut -ExpectedHashes $expectedHashes -Label '.7z'

    # .tar + .zst two-stage round-trip
    $tarPath = Join-Path $workDir 'test.tar'
    $zstPath = Join-Path $workDir 'test.tar.zst'
    $zstStage1 = Join-Path $workDir 'out-zst-stage1'
    $zstStage2 = Join-Path $workDir 'out-zst-stage2'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('a', '-ttar', $tarPath, $textFile, $binFile))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('a', '-tzstd', $zstPath, $tarPath))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('t', $zstPath))
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $zstPath, "-o$zstStage1", '-y'))
    $extractedTar = Join-Path $zstStage1 'test.tar'
    if (-not (Test-Path -LiteralPath $extractedTar -PathType Leaf)) {
        throw "Extracted intermediate tar missing: $extractedTar"
    }
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $extractedTar, "-o$zstStage2", '-y'))
    Assert-HashesMatch -SourceDir $sampleDir -ExtractedDir $zstStage2 -ExpectedHashes $expectedHashes -Label '.tar.zst'

    # ZiptideG.exe non-interactive extraction smoke test (15s timeout guard)
    $guiOut = Join-Path $workDir 'out-gui'
    [void](Invoke-ProcessChecked -FilePath $ziptideG -ArgumentList @('x', $zipPath, "-o$guiOut", '-y') -TimeoutMs 15000)
    Assert-HashesMatch -SourceDir $sampleDir -ExtractedDir $guiOut -ExpectedHashes $expectedHashes -Label 'ZiptideG.exe'

    # =========================================================================
    # Step 4: Registry Verification (File Associations & Explorer Context Menu)
    # =========================================================================
    Write-Step "Step 4: Registry verification for File Associations and Explorer Context Menu"

    $regAppsVal = (Get-ItemProperty -LiteralPath 'HKLM:\Software\RegisteredApplications' -Name 'Ziptide').Ziptide
    Assert-Equal -Label 'RegisteredApplications\Ziptide' -Actual $regAppsVal -Expected 'Software\BlueBlock\Ziptide\Capabilities' -CaseInsensitive

    $fileAssocPath = 'HKLM:\Software\BlueBlock\Ziptide\Capabilities\FileAssociations'
    $fileAssocProps = Get-ItemProperty -LiteralPath $fileAssocPath
    foreach ($ext in @('.7z', '.zip', '.zst')) {
        Assert-Equal -Label "FileAssociations\$ext" -Actual $fileAssocProps.$ext -Expected 'Ziptide.Archive'
    }
    Write-Host "  [OK] RegisteredApplications and FileAssociations (.7z, .zip, .zst) verified"

    $openCmd = (Get-ItemProperty -LiteralPath 'HKLM:\Software\Classes\Ziptide.Archive\shell\open\command').'(default)'
    if ([string]::IsNullOrWhiteSpace($openCmd) -or $openCmd -notmatch 'Ziptide\.App\.exe') {
        throw "HKLM:\Software\Classes\Ziptide.Archive\shell\open\command does not point to Ziptide.App.exe: '$openCmd'"
    }
    Write-Host "  [OK] ProgId open command verified: $openCmd"

    $inprocPath = "HKLM:\Software\Classes\CLSID\$expectedClsid\InprocServer32"
    $inprocProps = Get-ItemProperty -LiteralPath $inprocPath
    $expectedShellDll = Join-Path $installDir 'NanaZip.ShellExtension.dll'
    if ([string]::IsNullOrWhiteSpace($inprocProps.'(default)') -or
        -not [string]::Equals($inprocProps.'(default)'.Trim('"'), $expectedShellDll, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "CLSID InprocServer32 does not point to '$expectedShellDll': '$($inprocProps.'(default)')'"
    }
    Assert-Equal -Label 'CLSID ThreadingModel' -Actual $inprocProps.ThreadingModel -Expected 'Apartment' -CaseInsensitive
    Write-Host "  [OK] CLSID $expectedClsid InprocServer32 & ThreadingModel=Apartment verified"

    foreach ($shellScope in @('*', 'Directory', 'Drive')) {
        $shellKey = "HKLM:\Software\Classes\$shellScope\shell\Ziptide"
        $handlerVal = (Get-ItemProperty -LiteralPath $shellKey -Name 'ExplorerCommandHandler').ExplorerCommandHandler
        Assert-Equal -Label "$shellScope\shell\Ziptide ExplorerCommandHandler" -Actual $handlerVal -Expected $expectedClsid -CaseInsensitive
    }
    Write-Host "  [OK] ExplorerCommandHandler verified for *, Directory, and Drive"

    # =========================================================================
    # Step 5: Enterprise GPO Policy Enforcement Tests
    # =========================================================================
    Write-Step "Step 5: Enterprise GPO Policy enforcement (BlockedHandlers + MOTW WriteZoneIdExtract)"

    if (-not (Test-Path -LiteralPath $policyRegPath)) {
        New-Item -Path $policyRegPath -Force | Out-Null
    }

    # 5a: BlockedHandlers = ['zip'] blocks .zip while allowing .7z
    New-ItemProperty -LiteralPath $policyRegPath -Name 'BlockedHandlers' -PropertyType MultiString -Value @('zip') -Force | Out-Null
    $blockedZipResult = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('t', $zipPath) -AllowNonZero
    if ($blockedZipResult.ExitCode -eq 0) {
        throw "GPO BlockedHandlers=['zip'] FAILED: ZiptideC.exe unexpectedly succeeded (exit 0) testing $zipPath!"
    }
    Write-Host "  [OK] BlockedHandlers=['zip'] blocked test.zip (exit code $($blockedZipResult.ExitCode))"

    $allowed7zResult = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('t', $sevenZPath)
    Write-Host "  [OK] BlockedHandlers=['zip'] still permitted test.7z (exit code $($allowed7zResult.ExitCode))"

    # 5b: WriteZoneIdExtract = 1 propagates NTFS Zone.Identifier ADS (ZoneId=3)
    Remove-ItemProperty -LiteralPath $policyRegPath -Name 'BlockedHandlers' -Force
    New-ItemProperty -LiteralPath $policyRegPath -Name 'WriteZoneIdExtract' -PropertyType DWord -Value 1 -Force | Out-Null

    $motwZip = Join-Path $workDir 'motw-test.zip'
    Copy-Item -LiteralPath $zipPath -Destination $motwZip -Force
    Set-Content -Path "${motwZip}:Zone.Identifier" -Value "[ZoneTransfer]`r`nZoneId=3" -Encoding ASCII

    $srcAds = Get-Content -Path "${motwZip}:Zone.Identifier" -Raw
    if ($srcAds -notmatch 'ZoneId=3') {
        throw "Failed to attach Zone.Identifier ADS to test archive: $motwZip"
    }

    $motwOut = Join-Path $workDir 'out-motw'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $motwZip, "-o$motwOut", '-y'))

    $extractedMotwFile = Join-Path $motwOut 'hello.txt'
    if (-not (Test-Path -LiteralPath $extractedMotwFile -PathType Leaf)) {
        throw "MOTW extraction target missing: $extractedMotwFile"
    }
    $dstAds = Get-Content -Path "${extractedMotwFile}:Zone.Identifier" -Raw -ErrorAction Stop
    if ($dstAds -notmatch 'ZoneId=3') {
        throw "MOTW Zone.Identifier ADS did not propagate ZoneId=3 onto extracted file! Actual ADS:`n$dstAds"
    }
    Write-Host "  [OK] WriteZoneIdExtract=1 propagated Zone.Identifier (ZoneId=3) onto extracted file"

    # 5c: SandboxMode=2 (Enforce) + RiskPolicyMode=2 (BlockSuspicious) + Zip-Bomb & Symlink gates
    New-ItemProperty -LiteralPath $policyRegPath -Name 'SandboxMode' -PropertyType DWord -Value 2 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyRegPath -Name 'RiskPolicyMode' -PropertyType DWord -Value 2 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyRegPath -Name 'MaxExtractionSizeMB' -PropertyType DWord -Value 2 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyRegPath -Name 'MaxExpansionRatio' -PropertyType DWord -Value 5 -Force | Out-Null
    New-ItemProperty -LiteralPath $policyRegPath -Name 'BlockSymlinksOnExtract' -PropertyType DWord -Value 1 -Force | Out-Null

    $enforcedInfo = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('i')
    if ($enforcedInfo.StdOut -notmatch 'Mode:\s+Enforce' -or $enforcedInfo.StdOut -notmatch 'ActiveTier:\s+(LPAC|AppContainer)') {
        throw "Expected SandboxMode=Enforce with LPAC/AppContainer tier. Output:`n$($enforcedInfo.StdOut)"
    }
    $enforcedOut = Join-Path $workDir 'out-enforced'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $zipPath, "-o$enforcedOut", '-y'))
    Assert-HashesMatch -SourceDir $sampleDir -ExtractedDir $enforcedOut -ExpectedHashes $expectedHashes -Label 'SandboxMode=Enforce'

    Add-Type -AssemblyName System.IO.Compression

    # Craft malicious archives for Broker RiskAnalyzer + Zip-Bomb + Symlink tests
    function New-CraftedZip {
        param([string]$Path, [hashtable[]]$Entries)
        if (Test-Path -LiteralPath $Path) { Remove-Item -LiteralPath $Path -Force }
        $fs = [System.IO.File]::Create($Path)
        try {
            $za = [System.IO.Compression.ZipArchive]::new($fs, [System.IO.Compression.ZipArchiveMode]::Create, $false)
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
        } finally { $fs.Dispose() }
    }

    $payloadBytes = [System.Text.Encoding]::ASCII.GetBytes('test')

    # Path traversal
    $travZip = Join-Path $workDir 'evil-traversal.zip'
    New-CraftedZip -Path $travZip -Entries @(@{ Name = '../escape.txt'; Bytes = $payloadBytes })
    $travRes = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $travZip, "-o$(Join-Path $workDir 'out-trav')", '-y') -AllowNonZero
    if ($travRes.ExitCode -eq 0) { throw "RiskAnalyzer failed to block path traversal archive!" }
    Write-Host "  [OK] RiskAnalyzer blocked path traversal ('../escape.txt')"

    # BiDi RLO spoofing
    $bidiZip = Join-Path $workDir 'evil-bidi.zip'
    $rlo = [char]0x202E
    New-CraftedZip -Path $bidiZip -Entries @(@{ Name = "invoice_${rlo}fdp.exe"; Bytes = $payloadBytes })
    $bidiRes = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $bidiZip, "-o$(Join-Path $workDir 'out-bidi')", '-y') -AllowNonZero
    if ($bidiRes.ExitCode -eq 0) { throw "RiskAnalyzer failed to block Unicode BiDi RLO spoofing!" }
    Write-Host "  [OK] RiskAnalyzer blocked Unicode BiDi RLO spoofing"

    # Double-extension lure
    $dblZip = Join-Path $workDir 'evil-double-ext.zip'
    New-CraftedZip -Path $dblZip -Entries @(@{ Name = 'Q4_Report.pdf.exe'; Bytes = $payloadBytes })
    $dblRes = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $dblZip, "-o$(Join-Path $workDir 'out-dbl')", '-y') -AllowNonZero
    if ($dblRes.ExitCode -eq 0) { throw "RiskPolicyMode=2 failed to block double-extension executable lure!" }
    Write-Host "  [OK] RiskPolicyMode=2 blocked double-extension lure ('Q4_Report.pdf.exe')"

    # Windows case collision (CVE-2023-38831 style)
    $colZip = Join-Path $workDir 'evil-collision.zip'
    New-CraftedZip -Path $colZip -Entries @(
        @{ Name = 'invoice.pdf'; Bytes = $payloadBytes },
        @{ Name = 'INVOICE.PDF'; Bytes = $payloadBytes }
    )
    $colRes = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $colZip, "-o$(Join-Path $workDir 'out-col')", '-y') -AllowNonZero
    if ($colRes.ExitCode -eq 0) { throw "RiskPolicyMode=2 failed to block Windows case-insensitive filename collision!" }
    Write-Host "  [OK] RiskPolicyMode=2 blocked Windows filename collision"

    # Zip-bomb (8 MB zero buffer compressed to ~8 KB -> exceeds MaxExtractionSizeMB=2 & MaxExpansionRatio=5)
    $bombZip = Join-Path $workDir 'evil-bomb.zip'
    $zeros = [byte[]]::new(8 * 1024 * 1024)
    New-CraftedZip -Path $bombZip -Entries @(@{ Name = 'zeros.bin'; Bytes = $zeros })
    $bombRes = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $bombZip, "-o$(Join-Path $workDir 'out-bomb')", '-y') -AllowNonZero
    if ($bombRes.ExitCode -eq 0) { throw "Zip-bomb circuit breaker failed to abort 8 MB expansion under MaxExtractionSizeMB=2!" }
    Write-Host "  [OK] Broker zip-bomb circuit breaker terminated worker and aborted extraction"

    # 5d: Encrypted ZIP fallback in Prefer vs fail-closed in StrictOnly (RustParsersMode=2)
    $encZip = Join-Path $workDir 'encrypted.zip'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('a', '-tzip', '-pTestPass123!', $encZip, $textFile))
    $encZipOut = Join-Path $workDir 'out-enc-zip-prefer'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', '-pTestPass123!', $encZip, "-o$encZipOut", '-y'))
    if ((Get-FileHash -LiteralPath (Join-Path $encZipOut 'hello.txt') -Algorithm SHA256).Hash -ne $expectedHashes['hello.txt']) {
        throw "RustParsersMode=Prefer LPAC fallback failed for encrypted .zip!"
    }
    Write-Host "  [OK] RustParsersMode=Prefer seamlessly fell back to LPAC worker for encrypted .zip"

    New-ItemProperty -LiteralPath $policyRegPath -Name 'RustParsersMode' -PropertyType DWord -Value 2 -Force | Out-Null
    $strictEncRes = Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', '-pTestPass123!', $encZip, "-o$(Join-Path $workDir 'out-enc-zip-strict')", '-y') -AllowNonZero
    if ($strictEncRes.ExitCode -eq 0) {
        throw "RustParsersMode=StrictOnly FAILED to reject legacy encrypted .zip fallback!"
    }
    Write-Host "  [OK] RustParsersMode=StrictOnly failed closed on encrypted .zip fallback"

    # Standard unencrypted .zip still succeeds in StrictOnly pure-Rust mode
    $strictOkOut = Join-Path $workDir 'out-zip-strict-ok'
    [void](Invoke-ProcessChecked -FilePath $ziptideC -ArgumentList @('x', $zipPath, "-o$strictOkOut", '-y'))
    Assert-HashesMatch -SourceDir $sampleDir -ExtractedDir $strictOkOut -ExpectedHashes $expectedHashes -Label 'RustParsersMode=StrictOnly .zip'

    # 5e: DisableUpdateCheck=1 blocks ZiptideCtl update cleanly with exit code 2 (zero network)
    New-ItemProperty -LiteralPath $policyRegPath -Name 'DisableUpdateCheck' -PropertyType DWord -Value 1 -Force | Out-Null
    $updBlocked = Invoke-ProcessChecked -FilePath 'cmd.exe' `
        -ArgumentList @('/c', 'ZiptideCtl.exe', 'update', '--json') `
        -AllowNonZero `
        -EnvironmentOverrides @{ 'PATH' = $machinePath }
    if ($updBlocked.ExitCode -ne 2) {
        throw "Expected ZiptideCtl update to exit 2 under DisableUpdateCheck=1, got $($updBlocked.ExitCode): $($updBlocked.StdOut)"
    }
    $updObj = $updBlocked.StdOut | ConvertFrom-Json
    if ($updObj.status -ne 'DisabledByPolicy') {
        throw "Expected DisabledByPolicy status under DisableUpdateCheck=1, got: $($updBlocked.StdOut)"
    }
    Write-Host "  [OK] GPO DisableUpdateCheck=1 blocked ZiptideCtl update cleanly (exit 2, zero network)"

    # Clean up GPO policy before uninstall
    Remove-Item -LiteralPath $policyRegPath -Recurse -Force

    # =========================================================================
    # Step 6: Clean Silent Uninstall & Zero-Leftover Verification
    # =========================================================================
    Write-Step "Step 6: Clean silent MSI uninstall & zero-leftover verification"
    $uninstallProc = Start-Process -FilePath 'msiexec.exe' `
        -ArgumentList @('/x', "`"$resolvedMsi`"", '/qn', '/norestart', '/l*v', "`"$uninstallLog`"") `
        -Wait -PassThru
    if ($uninstallProc.ExitCode -ne 0) {
        throw "MSI silent uninstall failed with exit code $($uninstallProc.ExitCode)."
    }
    $installed = $false
    Write-Host "  [OK] msiexec /x exited 0"

    if (Test-Path -LiteralPath $installDir) {
        $remaining = Get-ChildItem -LiteralPath $installDir -Recurse -Force -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
        throw "Install directory still exists after uninstall: $installDir`nRemaining items: $($remaining -join ', ')"
    }
    Write-Host "  [OK] $installDir removed cleanly"

    $mustBeRemovedKeys = @(
        'HKLM:\Software\Classes\Ziptide.Archive',
        "HKLM:\Software\Classes\CLSID\$expectedClsid",
        'HKLM:\Software\Classes\*\shell\Ziptide',
        'HKLM:\Software\Classes\Directory\shell\Ziptide',
        'HKLM:\Software\Classes\Drive\shell\Ziptide',
        'HKLM:\Software\BlueBlock\Ziptide'
    )
    foreach ($regKey in $mustBeRemovedKeys) {
        if (Test-Path -LiteralPath $regKey) {
            throw "Leftover registry key remained after uninstall: $regKey"
        }
    }

    $regAppsAfter = Get-ItemProperty -LiteralPath 'HKLM:\Software\RegisteredApplications' -ErrorAction SilentlyContinue
    if ($null -ne $regAppsAfter -and $regAppsAfter.PSObject.Properties.Name -contains 'Ziptide') {
        throw "Leftover RegisteredApplications\Ziptide value remained after uninstall."
    }
    Write-Host "  [OK] All Ziptide registry keys and RegisteredApplications entry removed cleanly"

    Write-Host ""
    Write-Host "=== ALL ZIPTIDE MSI E2E CHECKS PASSED ===" -ForegroundColor Green
    $global:LASTEXITCODE = 0
}
catch {
    Write-Host ""
    Write-Host "MSI E2E TEST FAILED: $($_.Exception.Message)" -ForegroundColor Red
    Show-LogTail -LogPath $installLog -Label 'MSI Install Log'
    Show-LogTail -LogPath $uninstallLog -Label 'MSI Uninstall Log'
    throw
}
finally {
    # Always remove test GPO policy key if we created it
    if (-not $hadPreExistingPolicyKey -and (Test-Path -LiteralPath $policyRegPath)) {
        try {
            Remove-Item -LiteralPath $policyRegPath -Recurse -Force -ErrorAction SilentlyContinue
        }
        catch {
            Write-Warning "Failed to clean up test policy registry key ${policyRegPath}: $($_.Exception.Message)"
        }
    }

    # Best-effort uninstall if an intermediate test step failed while MSI was installed
    if ($installed) {
        try {
            Write-Warning "Attempting cleanup uninstall of $resolvedMsi after test failure..."
            [void](Start-Process -FilePath 'msiexec.exe' `
                -ArgumentList @('/x', "`"$resolvedMsi`"", '/qn', '/norestart') `
                -Wait -PassThru)
        }
        catch {
            Write-Warning "Best-effort uninstall failed: $($_.Exception.Message)"
        }
    }

    if (Test-Path -LiteralPath $workDir) {
        Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
