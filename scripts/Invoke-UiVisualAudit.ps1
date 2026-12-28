<#
.SYNOPSIS
    Runs Ziptide.App automated visual captures (Dark + Light modes) and generates a self-contained offline index.html gallery.
.DESCRIPTION
    Works both locally on Windows 11 and inside an isolated Windows UI Test VM (Console Session 1).
    Zero third-party CDNs; embeds inline CSS/JS with Dark/Light filters and full-size lightbox inspection.
#>
[CmdletBinding()]
param(
    [string]$AppExe = '',
    [string]$OutputDir = '',
    [string[]]$Themes = @('dark', 'light')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($AppExe)) {
    $candidates = @(
        (Join-Path $repoRoot 'Ziptide.App\Ziptide.App.WinUI\bin\x64\Release\net11.0-windows10.0.26100.0\win-x64\Ziptide.App.exe'),
        (Join-Path $repoRoot 'Ziptide.App\Ziptide.App.WinUI\bin\Release\net11.0-windows10.0.26100.0\win-x64\Ziptide.App.exe')
    )
    $AppExe = $candidates | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if ([string]::IsNullOrWhiteSpace($AppExe)) {
        throw "Could not find built Ziptide.App.exe. Pass -AppExe explicitly."
    }
}

if ([string]::IsNullOrWhiteSpace($OutputDir)) {
    $OutputDir = Join-Path $repoRoot 'Output\UiAudit'
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null

# Build a realistic sample archive with nested folders and varied file types
$sampleWork = Join-Path ([System.IO.Path]::GetTempPath()) ('ziptide-ui-sample-' + [guid]::NewGuid().ToString('N'))
$sampleSrc = Join-Path $sampleWork 'payload'
$sampleZip = Join-Path $sampleWork 'Ziptide-Demo-Bundle.zip'
New-Item -ItemType Directory -Path (Join-Path $sampleSrc 'src\codecs'), (Join-Path $sampleSrc 'docs\policies'), (Join-Path $sampleSrc 'assets') -Force | Out-Null

Set-Content -Path (Join-Path $sampleSrc 'README.md') -Value ("# Ziptide Enterprise Archive`r`n" + ("Zero-telemetry LPAC-sandboxed archive utility with pure-Rust codecs.`r`n" * 40))
Set-Content -Path (Join-Path $sampleSrc 'SECURITY.md') -Value ("# Security Architecture`r`n" + ("LPAC AppContainer + Structural Risk Gate + Pure-Rust codecs.`r`n" * 35))
Set-Content -Path (Join-Path $sampleSrc 'manifest.json') -Value ('{"name":"Ziptide","version":"1.0.0","sandbox":"LPAC","rustCodecs":["zip","tar","gzip","zstd"]}' + ("`r`n" * 20))
Set-Content -Path (Join-Path $sampleSrc 'src\codecs\handler_zip.rs') -Value ("// Pure-Rust ZIP IInArchive handler`r`n" + ("pub fn decode_entry() -> Result<(), ()> { Ok(()) }`r`n" * 60))
Set-Content -Path (Join-Path $sampleSrc 'src\codecs\handler_zstd.rs') -Value ("// Pure-Rust Zstandard frame decoder`r`n" + ("pub fn decode_frame() -> Result<(), ()> { Ok(()) }`r`n" * 45))
Set-Content -Path (Join-Path $sampleSrc 'docs\policies\Ziptide.admx') -Value ("<policyDefinitions>`r`n" + ("  <policy name='SandboxMode' class='Machine' />`r`n" * 50) + "</policyDefinitions>")
[System.IO.File]::WriteAllBytes((Join-Path $sampleSrc 'assets\preview.png'), [byte[]](0..255 | ForEach-Object { $_ } | ForEach-Object { $_ }))

Compress-Archive -Path (Join-Path $sampleSrc '*') -DestinationPath $sampleZip -Force

$sw = [System.Diagnostics.Stopwatch]::StartNew()
try {
    foreach ($theme in $Themes) {
        Write-Host "Capturing Ziptide.App UI screenshots (theme=$theme)..."
        $p = Start-Process -FilePath $AppExe -ArgumentList @(
            '--ui-capture-dir', $OutputDir,
            '--capture-archive', $sampleZip,
            '--theme', $theme
        ) -PassThru -Wait
        if ($p.ExitCode -ne 0) {
            throw "Ziptide.App exited with code $($p.ExitCode) during theme=$theme capture."
        }
    }
} finally {
    Remove-Item -LiteralPath $sampleWork -Recurse -Force -ErrorAction SilentlyContinue
}
$sw.Stop()

$pngs = @(Get-ChildItem -LiteralPath $OutputDir -Filter '*.png' | Sort-Object Name)
if ($pngs.Count -eq 0) {
    throw "No PNG screenshots were produced in $OutputDir."
}

$cardsHtml = foreach ($img in $pngs) {
    $themeTag = if ($img.Name -match '^(dark|light)-') { $Matches[1] } else { 'other' }
    $label = ($img.BaseName -replace '^(dark|light)-\d+-', '' -replace '-', ' ')
    $sizeKb = [Math]::Round($img.Length / 1024.0, 1)
    @"
    <article class="card" data-theme="$themeTag" onclick="openLightbox('$($img.Name)', '$($img.Name)')">
      <div class="thumb-wrap"><img src="$($img.Name)" alt="$($img.Name)" loading="lazy" /></div>
      <div class="meta">
        <span class="badge $themeTag">$($themeTag.ToUpperInvariant())</span>
        <span class="title">$label</span>
        <span class="size">${sizeKb} KB</span>
      </div>
    </article>
"@
}

$timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$elapsed = [Math]::Round($sw.Elapsed.TotalSeconds, 1)

$html = @"
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Ziptide WinUI 3 Visual Audit Gallery</title>
<style>
  :root { --bg:#0f1419; --card:#182028; --border:#2b3642; --fg:#e6edf3; --muted:#93a1b1; --accent:#2dd4bf; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:'Segoe UI Variable', 'Segoe UI', system-ui, sans-serif; background:var(--bg); color:var(--fg); }
  header { padding:20px 28px; border-bottom:1px solid var(--border); display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px; }
  h1 { margin:0; font-size:20px; font-weight:600; }
  .metrics { color:var(--muted); font-size:13px; }
  .filters { display:flex; gap:8px; }
  .filters button { background:var(--card); color:var(--fg); border:1px solid var(--border); padding:6px 14px; border-radius:8px; cursor:pointer; font-size:13px; }
  .filters button.active { border-color:var(--accent); color:var(--accent); }
  main { padding:24px 28px; display:grid; grid-template-columns:repeat(auto-fill, minmax(420px, 1fr)); gap:20px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:12px; overflow:hidden; cursor:pointer; transition:transform .12s ease, border-color .12s ease; }
  .card:hover { transform:translateY(-2px); border-color:var(--accent); }
  .thumb-wrap { background:#090d11; aspect-ratio:16/10; display:flex; align-items:center; justify-content:center; overflow:hidden; }
  .thumb-wrap img { width:100%; height:100%; object-fit:contain; }
  .meta { padding:12px 14px; display:flex; align-items:center; gap:10px; }
  .badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:999px; }
  .badge.dark { background:#1e293b; color:#38bdf8; }
  .badge.light { background:#f1f5f9; color:#0f172a; }
  .title { font-weight:600; text-transform:capitalize; flex:1; }
  .size { color:var(--muted); font-size:12px; }
  #lightbox { position:fixed; inset:0; background:rgba(5,8,12,.92); display:none; flex-direction:column; align-items:center; justify-content:center; padding:24px; z-index:99; }
  #lightbox.open { display:flex; }
  #lightbox img { max-width:95vw; max-height:86vh; border-radius:10px; border:1px solid var(--border); box-shadow:0 24px 64px rgba(0,0,0,.6); }
  #lightbox .cap { margin-top:12px; color:var(--muted); font-size:13px; }
</style>
</head>
<body>
<header>
  <div>
    <h1>Ziptide WinUI 3 (.NET 11) Visual Audit</h1>
    <div class="metrics">Captured $($pngs.Count) screenshots in ${elapsed}s • $timestamp • 100% Offline Gallery</div>
  </div>
  <div class="filters">
    <button class="active" onclick="filterTheme('all', this)">All ($($pngs.Count))</button>
    <button onclick="filterTheme('dark', this)">Dark</button>
    <button onclick="filterTheme('light', this)">Light</button>
  </div>
</header>
<main>
$($cardsHtml -join "`n")
</main>
<div id="lightbox" onclick="this.classList.remove('open')">
  <img id="lb-img" src="" alt="" />
  <div id="lb-cap" class="cap"></div>
</div>
<script>
function filterTheme(t, btn) {
  document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  document.querySelectorAll('.card').forEach(c => {
    c.style.display = (t === 'all' || c.dataset.theme === t) ? '' : 'none';
  });
}
function openLightbox(src, cap) {
  document.getElementById('lb-img').src = src;
  document.getElementById('lb-cap').textContent = cap + ' (click anywhere or press Esc to close)';
  document.getElementById('lightbox').classList.add('open');
}
document.addEventListener('keydown', e => { if (e.key === 'Escape') document.getElementById('lightbox').classList.remove('open'); });
</script>
</body>
</html>
"@

$indexPath = Join-Path $OutputDir 'index.html'
Set-Content -LiteralPath $indexPath -Value $html -Encoding UTF8
Write-Host "Visual audit gallery ready: $indexPath ($($pngs.Count) PNGs)"
