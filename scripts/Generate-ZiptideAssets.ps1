[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$AppSourcePath,
    [Parameter(Mandatory)] [string]$PreviewSourcePath,
    [Parameter(Mandatory)] [string]$ArchiveSourcePath,
    [string]$RepoRoot = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($RepoRoot)) {
    $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
}

Add-Type -AssemblyName System.Drawing

Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @"
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Imaging;
using System.IO;
using System.Runtime.InteropServices;

public static class ZiptideIconProcessor
{
    public static Bitmap RemoveOuterWhiteBackgroundAndCrop(string inputPath)
    {
        using (var srcRaw = new Bitmap(inputPath))
        using (var bmp = new Bitmap(srcRaw.Width, srcRaw.Height, PixelFormat.Format32bppArgb))
        {
            using (var g = Graphics.FromImage(bmp))
            {
                g.DrawImage(srcRaw, 0, 0, srcRaw.Width, srcRaw.Height);
            }

            int w = bmp.Width;
            int h = bmp.Height;
            var rect = new Rectangle(0, 0, w, h);
            var data = bmp.LockBits(rect, ImageLockMode.ReadWrite, PixelFormat.Format32bppArgb);
            int bytes = Math.Abs(data.Stride) * h;
            byte[] buf = new byte[bytes];
            Marshal.Copy(data.Scan0, buf, 0, bytes);
            int stride = data.Stride;

            bool[] visited = new bool[w * h];
            var queue = new Queue<int>();

            Action<int, int> tryEnqueue = (x, y) =>
            {
                if (x < 0 || y < 0 || x >= w || y >= h) return;
                int idx = y * w + x;
                if (visited[idx]) return;
                int off = y * stride + x * 4;
                byte b = buf[off];
                byte g = buf[off + 1];
                byte r = buf[off + 2];
                int minC = Math.Min(r, Math.Min(g, b));
                int maxC = Math.Max(r, Math.Max(g, b));
                if (minC >= 235 && (maxC - minC) <= 20)
                {
                    visited[idx] = true;
                    queue.Enqueue(idx);
                }
            };

            for (int x = 0; x < w; x++) { tryEnqueue(x, 0); tryEnqueue(x, h - 1); }
            for (int y = 0; y < h; y++) { tryEnqueue(0, y); tryEnqueue(w - 1, y); }

            while (queue.Count > 0)
            {
                int idx = queue.Dequeue();
                int x = idx % w;
                int y = idx / w;
                int off = y * stride + x * 4;
                buf[off + 3] = 0;

                tryEnqueue(x - 1, y);
                tryEnqueue(x + 1, y);
                tryEnqueue(x, y - 1);
                tryEnqueue(x, y + 1);
            }

            // Soften 1px anti-aliased fringe adjacent to transparent background
            for (int y = 1; y < h - 1; y++)
            {
                for (int x = 1; x < w - 1; x++)
                {
                    int idx = y * w + x;
                    if (visited[idx]) continue;
                    bool nearBg = visited[idx - 1] || visited[idx + 1] || visited[idx - w] || visited[idx + w];
                    if (!nearBg) continue;
                    int off = y * stride + x * 4;
                    byte b = buf[off];
                    byte g = buf[off + 1];
                    byte r = buf[off + 2];
                    int minC = Math.Min(r, Math.Min(g, b));
                    int maxC = Math.Max(r, Math.Max(g, b));
                    if (minC >= 210 && (maxC - minC) <= 28)
                    {
                        int alpha = Math.Max(0, Math.Min(255, (250 - minC) * 6));
                        buf[off + 3] = (byte)alpha;
                    }
                }
            }

            int minX = w, minY = h, maxX = 0, maxY = 0;
            for (int y = 0; y < h; y++)
            {
                for (int x = 0; x < w; x++)
                {
                    if (buf[y * stride + x * 4 + 3] > 20)
                    {
                        if (x < minX) minX = x;
                        if (y < minY) minY = y;
                        if (x > maxX) maxX = x;
                        if (y > maxY) maxY = y;
                    }
                }
            }

            Marshal.Copy(buf, 0, data.Scan0, bytes);
            bmp.UnlockBits(data);

            int cropW = Math.Max(1, maxX - minX + 1);
            int cropH = Math.Max(1, maxY - minY + 1);
            int side = Math.Max(cropW, cropH);
            int pad = (int)Math.Round(side * 0.06);
            int canvas = side + pad * 2;

            var output = new Bitmap(1024, 1024, PixelFormat.Format32bppArgb);
            using (var g = Graphics.FromImage(output))
            {
                g.Clear(Color.Transparent);
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;

                float scale = 1024.0f / canvas;
                float drawW = cropW * scale;
                float drawH = cropH * scale;
                float drawX = (1024.0f - drawW) / 2.0f;
                float drawY = (1024.0f - drawH) / 2.0f;

                g.DrawImage(
                    bmp,
                    new RectangleF(drawX, drawY, drawW, drawH),
                    new RectangleF(minX, minY, cropW, cropH),
                    GraphicsUnit.Pixel);
            }

            return output;
        }
    }

    public static void RenderToFile(Bitmap source, int width, int height, string outputPath)
    {
        using (var dst = new Bitmap(width, height, PixelFormat.Format32bppArgb))
        {
            using (var g = Graphics.FromImage(dst))
            {
                g.Clear(Color.Transparent);
                g.CompositingQuality = CompositingQuality.HighQuality;
                g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                g.SmoothingMode = SmoothingMode.HighQuality;
                g.PixelOffsetMode = PixelOffsetMode.HighQuality;

                int minSide = Math.Min(width, height);
                int drawSize = (width == height) ? minSide : (int)Math.Round(minSide * 0.78);
                int x = (width - drawSize) / 2;
                int y = (height - drawSize) / 2;
                g.DrawImage(source, x, y, drawSize, drawSize);
            }

            dst.Save(outputPath, ImageFormat.Png);
        }
    }

    public static void SaveMultiResIco(Bitmap source, string icoPath)
    {
        int[] sizes = new[] { 16, 24, 32, 48, 64, 128, 256 };
        var pngBlobs = new List<byte[]>();

        foreach (int sz in sizes)
        {
            using (var bmp = new Bitmap(sz, sz, PixelFormat.Format32bppArgb))
            using (var ms = new MemoryStream())
            {
                using (var g = Graphics.FromImage(bmp))
                {
                    g.Clear(Color.Transparent);
                    g.CompositingQuality = CompositingQuality.HighQuality;
                    g.InterpolationMode = InterpolationMode.HighQualityBicubic;
                    g.SmoothingMode = SmoothingMode.HighQuality;
                    g.PixelOffsetMode = PixelOffsetMode.HighQuality;
                    g.DrawImage(source, 0, 0, sz, sz);
                }
                bmp.Save(ms, ImageFormat.Png);
                pngBlobs.Add(ms.ToArray());
            }
        }

        using (var fs = File.Create(icoPath))
        using (var bw = new BinaryWriter(fs))
        {
            bw.Write((ushort)0);
            bw.Write((ushort)1);
            bw.Write((ushort)sizes.Length);

            int offset = 6 + sizes.Length * 16;
            for (int i = 0; i < sizes.Length; i++)
            {
                int sz = sizes[i];
                bw.Write((byte)(sz >= 256 ? 0 : sz));
                bw.Write((byte)(sz >= 256 ? 0 : sz));
                bw.Write((byte)0);
                bw.Write((byte)0);
                bw.Write((ushort)1);
                bw.Write((ushort)32);
                bw.Write((uint)pngBlobs[i].Length);
                bw.Write((uint)offset);
                offset += pngBlobs[i].Length;
            }

            foreach (byte[] blob in pngBlobs)
            {
                bw.Write(blob);
            }
        }
    }
}
"@

$assetsRoot = Join-Path $RepoRoot 'Assets'
$sourcesDir = Join-Path $assetsRoot 'ZiptideSources'
New-Item -ItemType Directory -Path $sourcesDir -Force | Out-Null

$appBmp = [ZiptideIconProcessor]::RemoveOuterWhiteBackgroundAndCrop($AppSourcePath)
$previewBmp = [ZiptideIconProcessor]::RemoveOuterWhiteBackgroundAndCrop($PreviewSourcePath)
$archiveBmp = [ZiptideIconProcessor]::RemoveOuterWhiteBackgroundAndCrop($ArchiveSourcePath)

try {
    $appBmp.Save((Join-Path $sourcesDir 'ziptide-app.png'), [System.Drawing.Imaging.ImageFormat]::Png)
    $previewBmp.Save((Join-Path $sourcesDir 'ziptide-preview.png'), [System.Drawing.Imaging.ImageFormat]::Png)
    $archiveBmp.Save((Join-Path $sourcesDir 'ziptide-archive.png'), [System.Drawing.Imaging.ImageFormat]::Png)

    foreach ($pkgSet in @(
        @{ Dir = (Join-Path $assetsRoot 'PackageAssets'); App = $appBmp; Archive = $archiveBmp },
        @{ Dir = (Join-Path $assetsRoot 'PreviewPackageAssets'); App = $previewBmp; Archive = $archiveBmp }
    )) {
        $files = Get-ChildItem -Path $pkgSet.Dir -Filter '*.png'
        Write-Host "Regenerating $($files.Count) PNGs in $($pkgSet.Dir)..."
        foreach ($file in $files) {
            $img = [System.Drawing.Image]::FromFile($file.FullName)
            $w = $img.Width
            $h = $img.Height
            $img.Dispose()

            $src = if ($file.Name.StartsWith('ArchiveFile', [System.StringComparison]::OrdinalIgnoreCase)) {
                $pkgSet.Archive
            } else {
                $pkgSet.App
            }

            [ZiptideIconProcessor]::RenderToFile($src, $w, $h, $file.FullName)
        }
    }

    # Replace root ICOs and PNGs
    [ZiptideIconProcessor]::SaveMultiResIco($appBmp, (Join-Path $assetsRoot 'NanaZip.ico'))
    [ZiptideIconProcessor]::SaveMultiResIco($appBmp, (Join-Path $assetsRoot 'NanaZipSfx.ico'))
    [ZiptideIconProcessor]::SaveMultiResIco($previewBmp, (Join-Path $assetsRoot 'NanaZipPreview.ico'))
    [ZiptideIconProcessor]::SaveMultiResIco($previewBmp, (Join-Path $assetsRoot 'NanaZipPreviewSfx.ico'))
    [ZiptideIconProcessor]::SaveMultiResIco($appBmp, (Join-Path $assetsRoot 'Ziptide.ico'))

    [ZiptideIconProcessor]::RenderToFile($appBmp, 64, 64, (Join-Path $assetsRoot 'NanaZip.png'))
    [ZiptideIconProcessor]::RenderToFile($previewBmp, 64, 64, (Join-Path $assetsRoot 'NanaZipPreview.png'))
    [ZiptideIconProcessor]::RenderToFile($appBmp, 128, 128, (Join-Path $assetsRoot 'Ziptide.png'))
} finally {
    $appBmp.Dispose()
    $previewBmp.Dispose()
    $archiveBmp.Dispose()
}

# Remove 100% of upstream CC BY-ND OriginalAssets
foreach ($oldDir in @('OriginalAssets', 'OriginalAssetsOptimized')) {
    $full = Join-Path $assetsRoot $oldDir
    if (Test-Path $full) {
        Remove-Item -Recurse -Force $full
        Write-Host "Removed upstream artwork directory: $full"
    }
}

Write-Host "Ziptide icon assets generated successfully."
