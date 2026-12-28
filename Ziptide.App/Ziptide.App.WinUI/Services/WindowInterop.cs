using System.Runtime.InteropServices;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics.Imaging;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.Storage.Streams;
using WinRT.Interop;
using Ziptide.App.Core.Updates;

namespace Ziptide.App.WinUI.Services;

public static partial class WindowInterop
{
    private const uint PW_RENDERFULLCONTENT = 0x00000002;

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PrintWindow(IntPtr hwnd, IntPtr hdcBlt, uint nFlags);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr CreateCompatibleDC(IntPtr hdc);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr CreateCompatibleBitmap(IntPtr hdc, int nWidth, int nHeight);

    [LibraryImport("gdi32.dll")]
    private static partial IntPtr SelectObject(IntPtr hdc, IntPtr hgdiobj);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteObject(IntPtr hObject);

    [LibraryImport("gdi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DeleteDC(IntPtr hdc);

    [LibraryImport("user32.dll")]
    private static partial IntPtr GetDC(IntPtr hWnd);

    [LibraryImport("user32.dll")]
    private static partial int ReleaseDC(IntPtr hWnd, IntPtr hDC);

    [StructLayout(LayoutKind.Sequential)]
    private struct BITMAPINFOHEADER
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [LibraryImport("gdi32.dll")]
    private static partial int GetDIBits(
        IntPtr hdc,
        IntPtr hbm,
        uint start,
        uint cLines,
        [Out] byte[] lpvBits,
        ref BITMAPINFOHEADER lpbmi,
        uint usage);

    [LibraryImport("user32.dll")]
    private static partial uint GetDpiForWindow(IntPtr hwnd);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int RegisterApplicationRestart(string? pwzCommandline, uint dwFlags);

    /// <summary>
    /// Registers Ziptide.App with Windows Restart Manager so external MSI / WinGet
    /// upgrades automatically reopen the app (and its active archive) only when it
    /// was already running during installation.
    /// </summary>
    public static void RegisterForUpdateRestart(string? openArchivePath)
    {
        string cmdLine = UpdateRelaunchHelper.BuildRestartManagerCommandLine(openArchivePath);
        _ = RegisterApplicationRestart(cmdLine, UpdateRelaunchHelper.RestartOnUpdateOnlyFlags);
    }

    public static AppWindow GetAppWindow(Window window)
    {
        IntPtr hwnd = WindowNative.GetWindowHandle(window);
        WindowId id = Win32Interop.GetWindowIdFromWindow(hwnd);
        return AppWindow.GetFromWindowId(id);
    }

    public static void ResizeWindowLogical(Window window, int logicalWidth, int logicalHeight)
    {
        IntPtr hwnd = WindowNative.GetWindowHandle(window);
        AppWindow appWin = GetAppWindow(window);
        uint dpi = GetDpiForWindow(hwnd);
        double scale = dpi > 0 ? dpi / 96.0 : 1.0;

        int targetW = (int)Math.Round(logicalWidth * scale);
        int targetH = (int)Math.Round(logicalHeight * scale);

        DisplayArea? display = DisplayArea.GetFromWindowId(appWin.Id, DisplayAreaFallback.Primary);
        if (display is not null)
        {
            int maxW = (int)Math.Round(display.WorkArea.Width * 0.92);
            int maxH = (int)Math.Round(display.WorkArea.Height * 0.90);
            targetW = Math.Min(targetW, maxW);
            targetH = Math.Min(targetH, maxH);
        }

        appWin.Resize(new Windows.Graphics.SizeInt32(targetW, targetH));
        if (display is not null)
        {
            int x = display.WorkArea.X + Math.Max(0, (display.WorkArea.Width - targetW) / 2);
            int y = display.WorkArea.Y + Math.Max(0, (display.WorkArea.Height - targetH) / 2);
            appWin.Move(new Windows.Graphics.PointInt32(x, y));
        }
    }

    public static async Task<string?> PickOpenArchiveAsync(Window window)
    {
        FileOpenPicker picker = new();
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(window));
        picker.ViewMode = PickerViewMode.List;
        picker.SuggestedStartLocation = PickerLocationId.Downloads;
        string[] exts = [".zip", ".7z", ".tar", ".gz", ".zst", ".rar", ".xz", ".bz2", ".cab", ".iso", ".wim", ".tgz", ".tzst", "*"];
        foreach (string ext in exts)
        {
            picker.FileTypeFilter.Add(ext);
        }

        StorageFile? file = await picker.PickSingleFileAsync();
        return file?.Path;
    }

    public static async Task<IReadOnlyList<string>> PickInputFilesAsync(Window window)
    {
        FileOpenPicker picker = new();
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(window));
        picker.FileTypeFilter.Add("*");
        IReadOnlyList<StorageFile> files = await picker.PickMultipleFilesAsync();
        return files.Select(f => f.Path).ToArray();
    }

    public static async Task<string?> PickFolderAsync(Window window)
    {
        FolderPicker picker = new();
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(window));
        picker.FileTypeFilter.Add("*");
        StorageFolder? folder = await picker.PickSingleFolderAsync();
        return folder?.Path;
    }

    public static async Task<string?> PickSaveArchiveAsync(Window window, string suggestedName, string extension)
    {
        FileSavePicker picker = new();
        InitializeWithWindow.Initialize(picker, WindowNative.GetWindowHandle(window));
        picker.SuggestedFileName = suggestedName;
        picker.FileTypeChoices.Add($"{extension.TrimStart('.').ToUpperInvariant()} Archive", [extension]);
        StorageFile? file = await picker.PickSaveFileAsync();
        return file?.Path;
    }

    /// <summary>
    /// Captures the full window (including custom extended titlebar and XAML content) to a PNG file.
    /// Falls back cleanly to WinUI RenderTargetBitmap if PrintWindow fails under software rendering.
    /// </summary>
    public static async Task<bool> CaptureWindowPngAsync(Window window, UIElement fallbackRoot, string outputPath)
    {
        string? dir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        IntPtr hwnd = WindowNative.GetWindowHandle(window);
        if (GetWindowRect(hwnd, out RECT rect))
        {
            int width = rect.Right - rect.Left;
            int height = rect.Bottom - rect.Top;
            if (width > 32 && height > 32)
            {
                IntPtr hdcScreen = GetDC(IntPtr.Zero);
                IntPtr hdcMem = CreateCompatibleDC(hdcScreen);
                IntPtr hBitmap = CreateCompatibleBitmap(hdcScreen, width, height);
                IntPtr oldObj = SelectObject(hdcMem, hBitmap);
                try
                {
                    if (PrintWindow(hwnd, hdcMem, PW_RENDERFULLCONTENT))
                    {
                        BITMAPINFOHEADER bmi = new()
                        {
                            biSize = (uint)Marshal.SizeOf<BITMAPINFOHEADER>(),
                            biWidth = width,
                            biHeight = -height, // top-down DIB
                            biPlanes = 1,
                            biBitCount = 32,
                            biCompression = 0, // BI_RGB
                        };

                        byte[] pixels = new byte[width * height * 4];
                        int lines = GetDIBits(hdcMem, hBitmap, 0, (uint)height, pixels, ref bmi, 0);
                        if (lines > 0)
                        {
                            // Force alpha channel opaque for clean PNG output
                            for (int i = 3; i < pixels.Length; i += 4)
                            {
                                pixels[i] = 255;
                            }

                            using FileStream fs = File.Create(outputPath);
                            using IRandomAccessStream ras = fs.AsRandomAccessStream();
                            BitmapEncoder encoder = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, ras);
                            encoder.SetPixelData(
                                BitmapPixelFormat.Bgra8,
                                BitmapAlphaMode.Ignore,
                                (uint)width,
                                (uint)height,
                                96,
                                96,
                                pixels);
                            await encoder.FlushAsync();
                            return true;
                        }
                    }
                }
                finally
                {
                    _ = SelectObject(hdcMem, oldObj);
                    _ = DeleteObject(hBitmap);
                    _ = DeleteDC(hdcMem);
                    _ = ReleaseDC(IntPtr.Zero, hdcScreen);
                }
            }
        }

        // Fallback: WinUI RenderTargetBitmap of root visual
        RenderTargetBitmap rtb = new();
        await rtb.RenderAsync(fallbackRoot);
        IBuffer pixelBuf = await rtb.GetPixelsAsync();
        byte[] bytes = new byte[pixelBuf.Length];
        using (DataReader dr = DataReader.FromBuffer(pixelBuf))
        {
            dr.ReadBytes(bytes);
        }

        using FileStream outFs = File.Create(outputPath);
        using IRandomAccessStream outRas = outFs.AsRandomAccessStream();
        BitmapEncoder enc = await BitmapEncoder.CreateAsync(BitmapEncoder.PngEncoderId, outRas);
        enc.SetPixelData(
            BitmapPixelFormat.Bgra8,
            BitmapAlphaMode.Premultiplied,
            (uint)rtb.PixelWidth,
            (uint)rtb.PixelHeight,
            96,
            96,
            bytes);
        await enc.FlushAsync();
        return true;
    }
}
