using System.Collections.ObjectModel;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;
using Windows.ApplicationModel.DataTransfer;
using Windows.Graphics;
using Windows.Storage;
using Windows.UI;
using Ziptide.App.Core.Engine;
using Ziptide.App.Core.Formatting;
using Ziptide.App.Core.Models;
using Ziptide.App.Core.Security;
using Ziptide.App.Core.ShellMenu;
using Ziptide.App.Core.Updates;
using Ziptide.App.Core.Vfs;
using Ziptide.App.Interop;
using Ziptide.App.WinUI.Dialogs;
using Ziptide.App.WinUI.Models;
using Ziptide.App.WinUI.Services;

namespace Ziptide.App.WinUI;

public sealed partial class ZiptideMainWindow : Window, IDisposable
{
    private sealed record RecentDisplayItem(string Path, string FileName, string SizeText);

    private readonly LaunchOptions _launchOptions;
    private readonly ZiptideProcessEngine _engine;
    private readonly UiPreferencesStore _prefsStore = new();
    private readonly UiPreferencesStore.UiState _uiState;

    private SandboxCapabilities _capabilities = SandboxCapabilities.Unavailable("Probing…");
    private UpdatePolicySettings _updatePolicy = EnterprisePolicyReader.ReadUpdatePolicy(includeUserPreference: false);
    private UpdateCheckResult? _lastUpdateResult;
    private ArchiveSnapshot? _currentArchive;
    private ArchiveVirtualFileSystem? _currentVfs;
    private SecurityPosture? _currentPosture;
    private string? _currentPassword;
    private string _currentFolder = string.Empty;
    private SortColumn _sortColumn = SortColumn.Name;
    private bool _sortAscending = true;
    private CancellationTokenSource? _activeOpCts;

    private readonly ObservableCollection<FileRowViewModel> _displayedRows = [];
    private readonly ObservableCollection<BreadcrumbSegment> _breadcrumbs = [];
    private readonly ObservableCollection<SecurityFindingViewModel> _securityFindings = [];

    public ZiptideMainWindow(LaunchOptions launchOptions)
    {
        _launchOptions = launchOptions;
        _engine = new ZiptideProcessEngine();
        _uiState = _prefsStore.Load();

        InitializeComponent();

        ArchiveEntriesList.ItemsSource = _displayedRows;
        ArchiveBreadcrumbBar.ItemsSource = _breadcrumbs;
        SecurityFindingsList.ItemsSource = _securityFindings;

        ConfigureWindowChrome();
        ApplyThemePreference(_launchOptions.ForcedTheme ?? _uiState.ThemePreference);
        SetInspectorVisible(_uiState.ShowInspector);
        RefreshRecentList();

        RootGrid.Loaded += RootGrid_Loaded;
        Closed += (_, _) => Dispose();
    }

    public void Dispose()
    {
        _activeOpCts?.Cancel();
        _activeOpCts?.Dispose();
        _activeOpCts = null;
    }

    private void ConfigureWindowChrome()
    {
        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        AppWindow appWin = WindowInterop.GetAppWindow(this);
        WindowInterop.ResizeWindowLogical(this, 1280, 800);

        string icoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "Ziptide.ico");
        if (File.Exists(icoPath))
        {
            appWin.SetIcon(icoPath);
        }

        string pngPath = Path.Combine(AppContext.BaseDirectory, "Assets", "Ziptide.png");
        if (File.Exists(pngPath))
        {
            Microsoft.UI.Xaml.Media.Imaging.BitmapImage bmp = new(new Uri(pngPath));
            TitleBarLogoImage.Source = bmp;
            WelcomeLogoImage.Source = bmp;
        }

        if (appWin.Presenter is OverlappedPresenter presenter)
        {
            presenter.IsResizable = true;
            presenter.IsMaximizable = true;
        }
    }

    private void ApplyThemePreference(string pref)
    {
        ElementTheme target = pref.ToLowerInvariant() switch
        {
            "dark" => ElementTheme.Dark,
            "light" => ElementTheme.Light,
            _ => ElementTheme.Default,
        };

        RootGrid.RequestedTheme = target;
        bool isDark = target == ElementTheme.Dark ||
                      (target == ElementTheme.Default && Application.Current.RequestedTheme == ApplicationTheme.Dark);
        ThemeToggleIcon.Glyph = isDark ? "\uE706" : "\uE708";

        AppWindow appWin = WindowInterop.GetAppWindow(this);
        if (AppWindowTitleBar.IsCustomizationSupported())
        {
            appWin.TitleBar.ButtonBackgroundColor = Colors.Transparent;
            appWin.TitleBar.ButtonInactiveBackgroundColor = Colors.Transparent;
            appWin.TitleBar.ButtonForegroundColor = isDark ? Colors.White : Color.FromArgb(255, 24, 24, 27);
            appWin.TitleBar.ButtonHoverForegroundColor = isDark ? Colors.White : Colors.Black;
            appWin.TitleBar.ButtonHoverBackgroundColor = isDark
                ? Color.FromArgb(30, 255, 255, 255)
                : Color.FromArgb(20, 0, 0, 0);
        }
    }

    private async void RootGrid_Loaded(object sender, RoutedEventArgs e)
    {
        RootGrid.Loaded -= RootGrid_Loaded;

        BottomRightStatusText.Text = $"Ziptide v{WinHttpUpdateClient.CurrentAppVersion} (.NET 11 • WinUI 3)";
        _updatePolicy = EnterprisePolicyReader.ReadUpdatePolicy(includeUserPreference: false);
        CheckUpdatesFooterButton.Visibility = _updatePolicy.DisableUpdateCheck ? Visibility.Collapsed : Visibility.Visible;
        if (_updatePolicy.DisableUpdateCheck)
        {
            BottomLeftStatusText.Text = "Ready • Offline policy active";
        }

        _capabilities = await _engine.ProbeCapabilitiesAsync();
        UpdateCapabilitiesUi();

        if (!string.IsNullOrWhiteSpace(_launchOptions.UiCaptureDirectory))
        {
            await RunAutomatedVisualCaptureAsync(_launchOptions.UiCaptureDirectory, _launchOptions.CaptureArchivePath);
            return;
        }

        WindowInterop.RegisterForUpdateRestart(null);

        if (!_updatePolicy.DisableUpdateCheck && _uiState.CheckForUpdatesAutomatically)
        {
            _ = RunPassiveUpdateCheckAsync();
        }

        if (!string.IsNullOrWhiteSpace(_launchOptions.InitialArchivePath) && File.Exists(_launchOptions.InitialArchivePath))
        {
            await OpenArchiveCoreAsync(_launchOptions.InitialArchivePath);
        }
    }

    private async Task RunPassiveUpdateCheckAsync()
    {
        try
        {
            UpdateCheckResult res = await WinHttpUpdateClient.CheckForUpdatesAsync(_updatePolicy, forceRefresh: false);
            ApplyUpdateBadge(res);
        }
        catch
        {
            // Passive update checks are strictly non-fatal
        }
    }

    private void ApplyUpdateBadge(UpdateCheckResult result)
    {
        _lastUpdateResult = result;
        if (!_updatePolicy.DisableUpdateCheck && result.UpdateAvailable && !string.IsNullOrWhiteSpace(result.LatestVersion))
        {
            UpdatePillText.Text = $"Update: v{result.LatestVersion}";
            UpdatePillButton.Visibility = Visibility.Visible;
        }
        else
        {
            UpdatePillButton.Visibility = Visibility.Collapsed;
        }
    }

    private void UpdateCapabilitiesUi()
    {
        WelcomeTierValue.Text = _capabilities.TierDisplayName;
        WelcomeTierSub.Text = _capabilities.AchievedTier is SandboxTier.Lpac or SandboxTier.AppContainer
            ? "Zero-capability out-of-process worker active"
            : _capabilities.ProbeError ?? "In-process guarded fallback";

        WelcomeRustValue.Text = _capabilities.RustCodecsLoaded
            ? $"{_capabilities.RustParsersDisplayName}"
            : "Unavailable";
        WelcomeRustSub.Text = _capabilities.RustCodecsLoaded
            ? string.Join(", ", _capabilities.RustFormats) + " (zero C deps)"
            : "Ziptide.RustCodecs.dll not found";

        WelcomeRiskValue.Text = _capabilities.RiskPolicyDisplayName;
        WelcomeRiskSub.Text = _capabilities.RiskPolicy == RiskPolicyMode.BlockSuspicious
            ? "Critical + symlinks, polyglots & double-extensions"
            : "Path traversal, BiDi & DOS device names blocked";

        if (_currentArchive is null)
        {
            string shieldLabel = _capabilities.RustCodecsLoaded && _capabilities.RustParsersMode != RustParsersPolicyMode.Disabled
                ? $"{_capabilities.TierDisplayName} • Pure Rust"
                : _capabilities.TierDisplayName;
            ApplyShieldStyling(
                _capabilities.AchievedTier is SandboxTier.Lpac or SandboxTier.AppContainer
                    ? SecuritySeverity.Safe
                    : SecuritySeverity.Warning,
                shieldLabel);
        }
    }

    private void ApplyShieldStyling(SecuritySeverity severity, string label)
    {
        SecurityShieldText.Text = label;
        (string bgKey, string borderKey, string fgKey, string glyph) = severity switch
        {
            SecuritySeverity.Safe => ("ZiptideShieldSafeBg", "ZiptideShieldSafeBorder", "ZiptideShieldSafeFg", "\uEA18"),
            SecuritySeverity.Info => ("ZiptideShieldInfoBg", "ZiptideShieldInfoBorder", "ZiptideShieldInfoFg", "\uE946"),
            SecuritySeverity.Warning => ("ZiptideShieldWarnBg", "ZiptideShieldWarnBorder", "ZiptideShieldWarnFg", "\uE7BA"),
            _ => ("ZiptideShieldBlockedBg", "ZiptideShieldBlockedBorder", "ZiptideShieldBlockedFg", "\uEA39"),
        };

        if (Application.Current.Resources.TryGetValue(bgKey, out object? bg) && bg is Brush bgBrush)
        {
            SecurityShieldButton.Background = bgBrush;
            InspectorParserPill.Background = bgBrush;
        }

        if (Application.Current.Resources.TryGetValue(borderKey, out object? bd) && bd is Brush bdBrush)
        {
            SecurityShieldButton.BorderBrush = bdBrush;
            InspectorParserPill.BorderBrush = bdBrush;
        }

        if (Application.Current.Resources.TryGetValue(fgKey, out object? fg) && fg is Brush fgBrush)
        {
            SecurityShieldText.Foreground = fgBrush;
            SecurityShieldIcon.Foreground = fgBrush;
            InspectorShieldIcon.Foreground = fgBrush;
            InspectorParserTitle.Foreground = fgBrush;
        }

        SecurityShieldIcon.Glyph = glyph;
        InspectorShieldIcon.Glyph = glyph;
    }

    private async Task OpenArchiveCoreAsync(string archivePath, string? password = null)
    {
        StatusInfoBar.IsOpen = false;
        BottomLeftStatusText.Text = $"Opening {Path.GetFileName(archivePath)} in {_capabilities.TierDisplayName}…";

        try
        {
            ArchiveSnapshot snapshot = await _engine.OpenArchiveAsync(archivePath, password);
            _currentArchive = snapshot;
            _currentVfs = new ArchiveVirtualFileSystem(snapshot);
            _currentPosture = ArchiveSecurityEvaluator.Evaluate(snapshot, _capabilities);
            _currentPassword = password;
            _currentFolder = string.Empty;
            SearchBox.Text = string.Empty;

            if (string.IsNullOrWhiteSpace(_launchOptions.UiCaptureDirectory))
            {
                _prefsStore.RecordOpened(_uiState, archivePath);
                RefreshRecentList();
                WindowInterop.RegisterForUpdateRestart(archivePath);
            }

            WelcomeView.Visibility = Visibility.Collapsed;
            BrowserView.Visibility = Visibility.Visible;

            ExtractPrimaryButton.IsEnabled = true;
            AddFilesButton.IsEnabled = true;
            TestArchiveButton.IsEnabled = true;
            HashButton.IsEnabled = true;
            SearchBox.IsEnabled = true;
            DeleteEntriesButton.IsEnabled = false;

            TitleBarArchiveText.Text = $"— {Path.GetFileName(archivePath)}";
            ApplyShieldStyling(_currentPosture.OverallSeverity, _currentPosture.BadgeTitle);
            UpdateInspectorSummary();
            RefreshCurrentFolderView();
        }
        catch (UnauthorizedAccessException policyEx)
        {
            ShowBanner(InfoBarSeverity.Error, "Blocked by Ziptide Security Policy", policyEx.Message);
            ApplyShieldStyling(SecuritySeverity.Blocked, "Blocked by Risk Gate");
            BottomLeftStatusText.Text = "Archive blocked by Ziptide Security Policy.";
        }
        catch (InvalidOperationException ex) when (ex.Message.StartsWith("PASSWORD_REQUIRED:", StringComparison.Ordinal))
        {
            ContentDialog pwdDlg = ZiptideDialogs.BuildPasswordPromptDialog(
                RootGrid.XamlRoot,
                RootGrid.RequestedTheme,
                Path.GetFileName(archivePath),
                out Func<string> getPwd);

            if (await pwdDlg.ShowAsync() == ContentDialogResult.Primary)
            {
                string entered = getPwd();
                if (!string.IsNullOrEmpty(entered))
                {
                    await OpenArchiveCoreAsync(archivePath, entered);
                }
            }
        }
        catch (Exception ex)
        {
            ShowBanner(InfoBarSeverity.Error, "Could not open archive", ex.Message);
            BottomLeftStatusText.Text = "Ready";
        }
    }

    private void RefreshCurrentFolderView()
    {
        if (_currentArchive is null || _currentVfs is null)
        {
            return;
        }

        _breadcrumbs.Clear();
        _breadcrumbs.Add(new BreadcrumbSegment
        {
            Label = Path.GetFileName(_currentArchive.Metadata.ArchivePath),
            Path = string.Empty,
        });

        string built = string.Empty;
        foreach (string seg in _currentVfs.GetBreadcrumbs(_currentFolder))
        {
            built = string.IsNullOrEmpty(built) ? seg : $"{built}/{seg}";
            _breadcrumbs.Add(new BreadcrumbSegment { Label = seg, Path = built });
        }

        UpFolderButton.IsEnabled = !string.IsNullOrEmpty(_currentFolder);

        IReadOnlyList<ArchiveTreeItem> items = _currentVfs.ListDirectory(
            _currentFolder,
            SearchBox.Text,
            _sortColumn,
            _sortAscending);

        _displayedRows.Clear();
        foreach (ArchiveTreeItem item in items)
        {
            _displayedRows.Add(new FileRowViewModel(item));
        }

        string ratioText = ByteSizeFormatter.FormatRatio(
            _currentArchive.TotalUncompressedBytes,
            _currentArchive.TotalPackedBytes);
        ArchiveHeaderSummary.Text =
            $"{_currentArchive.FileCount} {(_currentArchive.FileCount == 1 ? "file" : "files")} • " +
            $"{ByteSizeFormatter.Format(_currentArchive.TotalUncompressedBytes)} → " +
            $"{ByteSizeFormatter.Format(_currentArchive.Metadata.PhysicalSize)} ({ratioText})";

        BottomLeftStatusText.Text = string.IsNullOrWhiteSpace(SearchBox.Text)
            ? $"{_displayedRows.Count} item(s) in view • {_currentPosture?.ParserLabel}"
            : $"{_displayedRows.Count} match(es) for \"{SearchBox.Text}\"";
    }

    private void UpdateInspectorSummary()
    {
        if (_currentArchive is null || _currentPosture is null)
        {
            return;
        }

        InspectorParserTitle.Text = _currentPosture.ParserLabel;
        InspectorPolicySubtitle.Text = $"Risk Gate: {_capabilities.RiskPolicyDisplayName} • Zero network";

        _securityFindings.Clear();
        foreach (SecurityFinding finding in _currentPosture.Findings)
        {
            _securityFindings.Add(SecurityFindingViewModel.From(finding));
        }

        InspectorFormatText.Text = string.IsNullOrWhiteSpace(_currentArchive.Metadata.FormatType)
            ? "Archive"
            : _currentArchive.Metadata.FormatType.ToUpperInvariant() + (_currentArchive.Metadata.IsSolid ? " (Solid)" : string.Empty);

        InspectorUncompressedText.Text = ByteSizeFormatter.Format(_currentArchive.TotalUncompressedBytes);
        InspectorPackedText.Text = ByteSizeFormatter.Format(_currentArchive.Metadata.PhysicalSize);
        InspectorExpansionText.Text = ByteSizeFormatter.FormatExpansionRatio(_currentPosture.ExpansionRatio);
        int folderTotal = Math.Max(_currentArchive.FolderCount, _currentVfs?.TotalFolderCount ?? 0);
        InspectorCountsText.Text = $"{_currentArchive.FileCount} {(_currentArchive.FileCount == 1 ? "file" : "files")}, {folderTotal} {(folderTotal == 1 ? "folder" : "folders")}";

        if (_currentArchive.TotalUncompressedBytes > 0)
        {
            double packedPct = Math.Clamp(
                (double)_currentArchive.Metadata.PhysicalSize / _currentArchive.TotalUncompressedBytes * 100.0,
                0,
                100);
            CompressionRatioBar.Value = packedPct;
            double savedPct = Math.Max(0, 100.0 - packedPct);
            CompressionRatioCaption.Text = $"{savedPct:0}% space saved ({packedPct:0}% of original size)";
        }
        else
        {
            CompressionRatioBar.Value = 0;
            CompressionRatioCaption.Text = "Empty or header-only archive";
        }
    }

    private void RefreshRecentList()
    {
        List<RecentDisplayItem> recents = _uiState.RecentArchives
            .Where(r => File.Exists(r.Path))
            .Take(5)
            .Select(r => new RecentDisplayItem(r.Path, r.FileName, ByteSizeFormatter.Format(r.SizeBytes)))
            .ToList();

        RecentArchivesList.ItemsSource = recents;
        RecentArchivesCard.Visibility = recents.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void SetInspectorVisible(bool visible)
    {
        InspectorToggleButton.IsChecked = visible;
        InspectorPanel.Visibility = visible ? Visibility.Visible : Visibility.Collapsed;
        InspectorColumn.Width = visible ? new GridLength(304) : new GridLength(0);
    }

    private void ShowBanner(InfoBarSeverity severity, string title, string message)
    {
        StatusInfoBar.Severity = severity;
        StatusInfoBar.Title = title;
        StatusInfoBar.Message = message;
        StatusInfoBar.IsOpen = true;
    }

    private async Task RunOperationWithProgressAsync(
        string verb,
        Func<IProgress<ArchiveOperationProgress>, CancellationToken, Task<ArchiveOperationResult>> action)
    {
        _activeOpCts?.Cancel();
        _activeOpCts?.Dispose();
        _activeOpCts = new CancellationTokenSource();

        ProgressPanel.Visibility = Visibility.Visible;
        ProgressStatusText.Text = $"{verb}…";
        OperationProgressBar.IsIndeterminate = true;
        OperationProgressBar.Value = 0;

        Progress<ArchiveOperationProgress> progress = new(p =>
        {
            OperationProgressBar.IsIndeterminate = p.IsIndeterminate;
            OperationProgressBar.Value = p.Percent;
            ProgressStatusText.Text = p.StatusText;
        });

        try
        {
            ArchiveOperationResult res = await action(progress, _activeOpCts.Token);
            if (res.Succeeded)
            {
                ShowBanner(InfoBarSeverity.Success, $"{verb} succeeded", res.Summary);
            }
            else if (!string.IsNullOrEmpty(res.BlockedByPolicyReason))
            {
                ShowBanner(InfoBarSeverity.Error, "Blocked by Ziptide Security Policy", res.BlockedByPolicyReason);
                ApplyShieldStyling(SecuritySeverity.Blocked, "Blocked by Risk Gate");
            }
            else
            {
                ShowBanner(InfoBarSeverity.Error, $"{verb} failed", res.StdErr ?? res.Summary);
            }
        }
        catch (OperationCanceledException)
        {
            ShowBanner(InfoBarSeverity.Warning, $"{verb} cancelled", "The active operation was cancelled.");
        }
        finally
        {
            ProgressPanel.Visibility = Visibility.Collapsed;
        }
    }

    // -------------------------------------------------------------------------
    // UI Event Handlers
    // -------------------------------------------------------------------------

    private async void OpenArchiveButton_Click(object sender, RoutedEventArgs e)
    {
        string? picked = await WindowInterop.PickOpenArchiveAsync(this);
        if (!string.IsNullOrWhiteSpace(picked))
        {
            await OpenArchiveCoreAsync(picked);
        }
    }

    private async void ExtractSplitButton_Click(SplitButton sender, SplitButtonClickEventArgs args)
    {
        await ShowExtractDialogAsync();
    }

    private async void ExtractButton_Click(object sender, RoutedEventArgs e)
    {
        await ShowExtractDialogAsync();
    }

    private async void QuickExtractSubfolder_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is null)
        {
            return;
        }

        string destDir = Path.GetDirectoryName(_currentArchive.Metadata.ArchivePath)
            ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        ExtractOptions opts = new(
            _currentArchive.Metadata.ArchivePath,
            destDir,
            null,
            OverwriteMode.OverwriteAll,
            CreateSubfolder: true,
            Password: _currentPassword);
        await RunOperationWithProgressAsync("Extracting to subfolder", (prog, ct) => _engine.ExtractAsync(opts, prog, ct));
    }

    private async void QuickExtractHere_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is null)
        {
            return;
        }

        string destDir = Path.GetDirectoryName(_currentArchive.Metadata.ArchivePath)
            ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        ExtractOptions opts = new(
            _currentArchive.Metadata.ArchivePath,
            destDir,
            null,
            OverwriteMode.OverwriteAll,
            CreateSubfolder: false,
            Password: _currentPassword);
        await RunOperationWithProgressAsync("Extracting here", (prog, ct) => _engine.ExtractAsync(opts, prog, ct));
    }

    private async Task ShowExtractDialogAsync()
    {
        if (_currentArchive is null)
        {
            return;
        }

        List<string>? selected = ArchiveEntriesList.SelectedItems
            .OfType<FileRowViewModel>()
            .Select(r => r.FullPath)
            .ToList();
        if (selected.Count == 0)
        {
            selected = null;
        }

        ContentDialog dlg = ZiptideDialogs.BuildExtractDialog(
            this,
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            _currentArchive.Metadata.ArchivePath,
            selected,
            _currentArchive.ContainsEncryptedEntries,
            out Func<ExtractOptions> buildOpts);

        if (await dlg.ShowAsync() == ContentDialogResult.Primary)
        {
            ExtractOptions opts = buildOpts();
            if (opts.Password is null && _currentPassword is not null)
            {
                opts = opts with { Password = _currentPassword };
            }

            await RunOperationWithProgressAsync(
                "Extracting archive",
                (prog, ct) => _engine.ExtractAsync(opts, prog, ct));
        }
    }

    private async void CreateArchiveButton_Click(object sender, RoutedEventArgs e)
    {
        await ShowCreateArchiveDialogAsync(null);
    }

    private async Task ShowCreateArchiveDialogAsync(IReadOnlyList<string>? initialInputs)
    {
        ContentDialog dlg = ZiptideDialogs.BuildCreateArchiveDialog(
            this,
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            initialInputs,
            out Func<CreateArchiveOptions?> buildOpts);

        if (await dlg.ShowAsync() == ContentDialogResult.Primary)
        {
            CreateArchiveOptions? opts = buildOpts();
            if (opts is null)
            {
                ShowBanner(InfoBarSeverity.Warning, "Nothing to compress", "Select at least one file or folder first.");
                return;
            }

            await RunOperationWithProgressAsync(
                "Creating archive",
                (prog, ct) => _engine.CreateArchiveAsync(opts, prog, ct));

            if (File.Exists(opts.OutputArchivePath))
            {
                await OpenArchiveCoreAsync(opts.OutputArchivePath, opts.Password);
            }
        }
    }

    private async void AddFilesButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is null)
        {
            return;
        }

        IReadOnlyList<string> picked = await WindowInterop.PickInputFilesAsync(this);
        if (picked.Count == 0)
        {
            return;
        }

        string path = _currentArchive.Metadata.ArchivePath;
        await RunOperationWithProgressAsync(
            "Adding files",
            (prog, ct) => _engine.AddFilesAsync(path, picked, _currentPassword, prog, ct));

        await OpenArchiveCoreAsync(path, _currentPassword);
    }

    private async void TestArchiveButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is null)
        {
            return;
        }

        string path = _currentArchive.Metadata.ArchivePath;
        await RunOperationWithProgressAsync(
            "Testing integrity",
            (prog, ct) => _engine.TestArchiveAsync(path, _currentPassword, prog, ct));
    }

    private async void DeleteEntriesButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is null)
        {
            return;
        }

        List<string> selected = ArchiveEntriesList.SelectedItems
            .OfType<FileRowViewModel>()
            .Select(r => r.FullPath)
            .ToList();
        if (selected.Count == 0)
        {
            return;
        }

        string path = _currentArchive.Metadata.ArchivePath;
        await RunOperationWithProgressAsync(
            "Removing entries",
            (prog, ct) => _engine.DeleteEntriesAsync(path, selected, _currentPassword, prog, ct));

        await OpenArchiveCoreAsync(path, _currentPassword);
    }

    private async void HashButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is null)
        {
            return;
        }

        BottomLeftStatusText.Text = "Computing SHA-256 & CRC-32…";
        FileHashResult hash = await _engine.ComputeArchiveFileHashAsync(_currentArchive.Metadata.ArchivePath);
        BottomLeftStatusText.Text = "Ready";
        if (hash.Succeeded)
        {
            ContentDialog dlg = ZiptideDialogs.BuildHashDialog(
                RootGrid.XamlRoot,
                RootGrid.RequestedTheme,
                hash,
                CopyTextToClipboard);
            await dlg.ShowAsync();
        }
        else
        {
            ShowBanner(InfoBarSeverity.Error, "Checksum failed", hash.ErrorMessage ?? "Unknown error.");
        }
    }

    private static void CopyTextToClipboard(string text)
    {
        DataPackage dp = new();
        dp.SetText(text);
        Clipboard.SetContent(dp);
    }

    private void SearchBox_TextChanged(AutoSuggestBox sender, AutoSuggestBoxTextChangedEventArgs args)
    {
        RefreshCurrentFolderView();
    }

    private void InspectorToggleButton_Click(object sender, RoutedEventArgs e)
    {
        bool show = InspectorToggleButton.IsChecked == true;
        _uiState.ShowInspector = show;
        _prefsStore.Save(_uiState);
        SetInspectorVisible(show);
    }

    private void SecurityShieldButton_Click(object sender, RoutedEventArgs e)
    {
        if (_currentArchive is not null)
        {
            bool next = InspectorPanel.Visibility != Visibility.Visible;
            _uiState.ShowInspector = next;
            _prefsStore.Save(_uiState);
            SetInspectorVisible(next);
        }
        else
        {
            SettingsButton_Click(sender, e);
        }
    }

    private void ThemeToggleButton_Click(object sender, RoutedEventArgs e)
    {
        bool currentlyDark = RootGrid.RequestedTheme == ElementTheme.Dark ||
                             (RootGrid.RequestedTheme == ElementTheme.Default &&
                              Application.Current.RequestedTheme == ApplicationTheme.Dark);
        string next = currentlyDark ? "Light" : "Dark";
        _uiState.ThemePreference = next;
        _prefsStore.Save(_uiState);
        ApplyThemePreference(next);
    }

    private async void UpdatePillButton_Click(object sender, RoutedEventArgs e)
    {
        await ShowUpdateDialogAsync();
    }

    private async Task ShowUpdateDialogAsync()
    {
        _updatePolicy = EnterprisePolicyReader.ReadUpdatePolicy(includeUserPreference: false);
        ContentDialog dlg = ZiptideDialogs.BuildUpdateDialog(
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            _updatePolicy,
            _lastUpdateResult,
            ApplyUpdateBadge,
            CopyTextToClipboard,
            Close,
            Environment.ProcessPath,
            _currentArchive?.Metadata.ArchivePath);
        await dlg.ShowAsync();
    }

    private async void SettingsButton_Click(object sender, RoutedEventArgs e)
    {
        _updatePolicy = EnterprisePolicyReader.ReadUpdatePolicy(includeUserPreference: false);
        ShellMenuStatus shellStatus = await ShellMenuManager.GetStatusAsync();
        bool openUpdatesAfter = false;

        ContentDialog dlg = ZiptideDialogs.BuildSettingsAndPoliciesDialog(
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            _uiState.ThemePreference,
            _uiState.CheckForUpdatesAutomatically,
            _capabilities,
            _updatePolicy,
            shellStatus,
            _engine.ConsoleExecutablePath,
            ZiptideEngineLocator.Locate()?.EngineDirectory,
            selectedTheme =>
            {
                _uiState.ThemePreference = selectedTheme;
                _prefsStore.Save(_uiState);
                ApplyThemePreference(selectedTheme);
            },
            autoCheck =>
            {
                _uiState.CheckForUpdatesAutomatically = autoCheck;
                _prefsStore.Save(_uiState);
                if (!autoCheck)
                {
                    UpdatePillButton.Visibility = Visibility.Collapsed;
                }
            },
            () => openUpdatesAfter = true);
        await dlg.ShowAsync();

        if (openUpdatesAfter)
        {
            await ShowUpdateDialogAsync();
        }
    }

    private void CancelOperationButton_Click(object sender, RoutedEventArgs e)
    {
        _activeOpCts?.Cancel();
    }

    private void CloseArchiveButton_Click(object sender, RoutedEventArgs e)
    {
        _currentArchive = null;
        _currentVfs = null;
        _currentPosture = null;
        _currentPassword = null;
        _currentFolder = string.Empty;
        _displayedRows.Clear();
        WindowInterop.RegisterForUpdateRestart(null);

        BrowserView.Visibility = Visibility.Collapsed;
        WelcomeView.Visibility = Visibility.Visible;

        ExtractPrimaryButton.IsEnabled = false;
        AddFilesButton.IsEnabled = false;
        TestArchiveButton.IsEnabled = false;
        DeleteEntriesButton.IsEnabled = false;
        HashButton.IsEnabled = false;
        SearchBox.IsEnabled = false;
        TitleBarArchiveText.Text = string.Empty;
        BottomLeftStatusText.Text = _updatePolicy.DisableUpdateCheck
            ? "Ready • Offline policy active"
            : "Ready • Archive engine strictly offline";
        UpdateCapabilitiesUi();
    }

    private void UpFolderButton_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrEmpty(_currentFolder))
        {
            return;
        }

        int slash = _currentFolder.LastIndexOf('/');
        _currentFolder = slash >= 0 ? _currentFolder[..slash] : string.Empty;
        RefreshCurrentFolderView();
    }

    private void ArchiveBreadcrumbBar_ItemClicked(BreadcrumbBar sender, BreadcrumbBarItemClickedEventArgs args)
    {
        if (args.Item is BreadcrumbSegment seg)
        {
            _currentFolder = seg.Path;
            RefreshCurrentFolderView();
        }
    }

    private void ColumnHeader_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button btn && btn.Tag is string tag && Enum.TryParse(tag, out SortColumn col))
        {
            if (_sortColumn == col)
            {
                _sortAscending = !_sortAscending;
            }
            else
            {
                _sortColumn = col;
                _sortAscending = true;
            }

            RefreshCurrentFolderView();
        }
    }

    private async void ArchiveEntriesList_DoubleTapped(object sender, DoubleTappedRoutedEventArgs e)
    {
        await OpenOrPreviewSelectedRowAsync();
    }

    private async void ArchiveEntriesList_KeyDown(object sender, KeyRoutedEventArgs e)
    {
        switch (e.Key)
        {
            case Windows.System.VirtualKey.Enter:
                e.Handled = true;
                await OpenOrPreviewSelectedRowAsync();
                break;
            case Windows.System.VirtualKey.Back:
                e.Handled = true;
                UpFolderButton_Click(sender, e);
                break;
            case Windows.System.VirtualKey.Delete:
                if (DeleteEntriesButton.IsEnabled)
                {
                    e.Handled = true;
                    DeleteEntriesButton_Click(sender, e);
                }
                break;
            case Windows.System.VirtualKey.F5:
                if (_currentArchive is not null)
                {
                    e.Handled = true;
                    await OpenArchiveCoreAsync(_currentArchive.Metadata.ArchivePath, _currentPassword);
                }
                break;
        }
    }

    private void ArchiveEntriesList_RightTapped(object sender, RightTappedRoutedEventArgs e)
    {
        if (e.OriginalSource is FrameworkElement fe && fe.DataContext is FileRowViewModel row)
        {
            if (!ArchiveEntriesList.SelectedItems.Contains(row))
            {
                ArchiveEntriesList.SelectedItem = row;
            }

            CtxPreviewOrOpen.Text = row.IsDirectory ? "Open folder" : "Safe text preview";
        }
    }

    private async void CtxPreviewOrOpen_Click(object sender, RoutedEventArgs e)
    {
        await OpenOrPreviewSelectedRowAsync();
    }

    private void CtxCopyPath_Click(object sender, RoutedEventArgs e)
    {
        if (ArchiveEntriesList.SelectedItem is FileRowViewModel row)
        {
            CopyTextToClipboard(row.FullPath);
            BottomLeftStatusText.Text = $"Copied path: {row.FullPath}";
        }
    }

    private async Task OpenOrPreviewSelectedRowAsync()
    {
        if (_currentArchive is null || ArchiveEntriesList.SelectedItem is not FileRowViewModel row)
        {
            return;
        }

        if (row.IsDirectory)
        {
            _currentFolder = row.FullPath;
            RefreshCurrentFolderView();
            return;
        }

        BottomLeftStatusText.Text = $"Safely previewing {row.DisplayName} inside LPAC sandbox…";
        (bool ok, string content, bool truncated, string? error) = await _engine.PreviewTextEntryAsync(
            _currentArchive.Metadata.ArchivePath,
            row.FullPath,
            _currentPassword);
        BottomLeftStatusText.Text = $"{_displayedRows.Count} item(s) in view • {_currentPosture?.ParserLabel}";

        if (!ok)
        {
            ShowBanner(InfoBarSeverity.Informational, $"Cannot text-preview {row.DisplayName}", error ?? "Binary or protected file.");
            return;
        }

        ContentDialog previewDlg = ZiptideDialogs.BuildSafeTextPreviewDialog(
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            row.FullPath,
            content,
            truncated);
        await previewDlg.ShowAsync();
    }

    private void ArchiveEntriesList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        int selCount = ArchiveEntriesList.SelectedItems.Count;
        DeleteEntriesButton.IsEnabled = selCount > 0;

        if (selCount == 1 && ArchiveEntriesList.SelectedItem is FileRowViewModel row)
        {
            SelectedItemName.Text = row.FullPath;
            SelectedItemDetails.Text =
                $"Size: {row.SizeText}  •  Packed: {row.PackedSizeText} ({row.RatioText})\n" +
                $"Modified: {row.ModifiedText}\n" +
                $"Method: {row.MethodText}  •  CRC: {(string.IsNullOrEmpty(row.Item.Crc) ? "—" : row.Item.Crc)}\n" +
                $"Attributes: {row.AttributesText}" +
                (string.IsNullOrEmpty(row.Item.SymlinkTarget) ? string.Empty : $"\nSymlink → {row.Item.SymlinkTarget}");
        }
        else if (selCount > 1)
        {
            ulong sum = 0;
            foreach (FileRowViewModel r in ArchiveEntriesList.SelectedItems.OfType<FileRowViewModel>())
            {
                sum += r.Item.Size;
            }

            SelectedItemName.Text = $"{selCount} items selected";
            SelectedItemDetails.Text = $"Combined uncompressed size: {ByteSizeFormatter.Format(sum)}";
        }
        else
        {
            SelectedItemName.Text = "Select a file or folder to inspect";
            SelectedItemDetails.Text = string.Empty;
        }
    }

    private async void RecentArchivesList_ItemClick(object sender, ItemClickEventArgs e)
    {
        if (e.ClickedItem is RecentDisplayItem item && File.Exists(item.Path))
        {
            await OpenArchiveCoreAsync(item.Path);
        }
    }

    private void RootGrid_DragOver(object sender, DragEventArgs e)
    {
        if (e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            e.AcceptedOperation = DataPackageOperation.Copy;
            e.DragUIOverride.Caption = _currentArchive is null ? "Open or compress with Ziptide" : "Add to archive";
            e.DragUIOverride.IsCaptionVisible = true;
        }
    }

    private async void RootGrid_Drop(object sender, DragEventArgs e)
    {
        if (!e.DataView.Contains(StandardDataFormats.StorageItems))
        {
            return;
        }

        IReadOnlyList<IStorageItem> items = await e.DataView.GetStorageItemsAsync();
        List<string> paths = items.Select(i => i.Path).Where(p => !string.IsNullOrWhiteSpace(p)).ToList();
        if (paths.Count == 0)
        {
            return;
        }

        if (_currentArchive is not null)
        {
            string arc = _currentArchive.Metadata.ArchivePath;
            await RunOperationWithProgressAsync(
                "Adding dropped files",
                (prog, ct) => _engine.AddFilesAsync(arc, paths, _currentPassword, prog, ct));
            await OpenArchiveCoreAsync(arc, _currentPassword);
            return;
        }

        if (paths.Count == 1 && File.Exists(paths[0]) && IsLikelyArchive(paths[0]))
        {
            await OpenArchiveCoreAsync(paths[0]);
        }
        else
        {
            await ShowCreateArchiveDialogAsync(paths);
        }
    }

    private static bool IsLikelyArchive(string path)
    {
        string ext = Path.GetExtension(path).ToLowerInvariant();
        return ext is ".zip" or ".7z" or ".tar" or ".gz" or ".tgz" or ".zst" or ".tzst" or ".rar"
            or ".xz" or ".txz" or ".bz2" or ".cab" or ".iso" or ".wim" or ".br" or ".lz4" or ".zipx" or ".001";
    }

    // -------------------------------------------------------------------------
    // Automated Visual Capture Mode (for winui-test-01 & local visual audits)
    // -------------------------------------------------------------------------

    private async Task RunAutomatedVisualCaptureAsync(string outDir, string? sampleArchive)
    {
        Directory.CreateDirectory(outDir);
        string prefix = string.IsNullOrWhiteSpace(_launchOptions.ForcedTheme)
            ? "default"
            : _launchOptions.ForcedTheme.ToLowerInvariant();

        // 1. Capture Welcome Home screen
        await Task.Delay(700);
        await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-01-welcome.png"));

        // 2. Open sample archive & capture Archive Browser + Security Inspector
        if (!string.IsNullOrWhiteSpace(sampleArchive) && File.Exists(sampleArchive))
        {
            await OpenArchiveCoreAsync(sampleArchive);
            if (_displayedRows.Count > 0)
            {
                ArchiveEntriesList.SelectedIndex = 0;
            }

            await Task.Delay(600);
            await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-02-archive-browser.png"));

            // 3. Capture Extract Dialog
            ContentDialog extractDlg = ZiptideDialogs.BuildExtractDialog(
                this,
                RootGrid.XamlRoot,
                RootGrid.RequestedTheme,
                sampleArchive,
                null,
                false,
                out _);
            _ = extractDlg.ShowAsync();
            await Task.Delay(500);
            await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-03-extract-dialog.png"));
            extractDlg.Hide();
            await Task.Delay(250);

            // 6. Capture Safe In-App Text Preview Dialog
            FileRowViewModel? readmeRow = _displayedRows.FirstOrDefault(r => !r.IsDirectory && r.DisplayName.EndsWith(".md", StringComparison.OrdinalIgnoreCase));
            if (readmeRow is not null)
            {
                (bool ok, string text, bool trunc, _) = await _engine.PreviewTextEntryAsync(sampleArchive, readmeRow.FullPath);
                if (ok)
                {
                    ContentDialog prevDlg = ZiptideDialogs.BuildSafeTextPreviewDialog(
                        RootGrid.XamlRoot,
                        RootGrid.RequestedTheme,
                        readmeRow.FullPath,
                        text,
                        trunc);
                    _ = prevDlg.ShowAsync();
                    await Task.Delay(500);
                    await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-06-safe-preview.png"));
                    prevDlg.Hide();
                    await Task.Delay(250);
                }
            }
        }

        // 4. Capture Create Archive Dialog
        ContentDialog createDlg = ZiptideDialogs.BuildCreateArchiveDialog(
            this,
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            null,
            out _);
        _ = createDlg.ShowAsync();
        await Task.Delay(500);
        await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-04-create-dialog.png"));
        createDlg.Hide();
        await Task.Delay(250);

            // 5. Capture Settings & Enterprise GPO Policies Dialog
        string normalizedTheme = (_launchOptions.ForcedTheme ?? "Dark").ToLowerInvariant() switch
        {
            "dark" => "Dark",
            "light" => "Light",
            _ => "System",
        };
        ShellMenuStatus captureShellStatus = await ShellMenuManager.GetStatusAsync();
        ContentDialog settingsDlg = ZiptideDialogs.BuildSettingsAndPoliciesDialog(
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            normalizedTheme,
            true,
            _capabilities,
            _updatePolicy,
            captureShellStatus,
            _engine.ConsoleExecutablePath,
            ZiptideEngineLocator.Locate()?.EngineDirectory,
            _ => { },
            _ => { },
            null);
        _ = settingsDlg.ShowAsync();
        await Task.Delay(500);
        await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-05-settings-policies.png"));
        settingsDlg.Hide();
        await Task.Delay(250);

        // 7. Capture Updates Dialog (offline deterministic sample state, zero network)
        UpdateCheckResult sampleUpdate = new()
        {
            Status = UpdateStatusKind.UpdateAvailable,
            CurrentVersion = WinHttpUpdateClient.CurrentAppVersion,
            LatestVersion = "1.1.0",
            UpdateAvailable = true,
            ReleaseUrl = UpdateFeedParser.DefaultReleasesPageUrl,
            MsiDownloadUrl = "https://github.com/BlueBlock/Ziptide/releases/download/v1.1.0/Ziptide-1.1.0-x64.msi",
            MsiAssetName = "Ziptide-1.1.0-x64.msi",
            Sha256SumsUrl = "https://github.com/BlueBlock/Ziptide/releases/download/v1.1.0/SHA256SUMS.txt",
            SelfUpdateSupported = true,
            WingetCommand = "winget upgrade BlueBlock.Ziptide",
            FeedUrl = UpdateFeedParser.DefaultUpdateFeedUrl,
            IsCustomFeed = false,
            Architecture = WinHttpUpdateClient.CurrentArchitecture,
            NotesSummary = "Adds zero-SDK Windows 11 Sparse MSIX context menu and SHA-256 verified MSI updates.",
            CheckedAtUnixS = DateTimeOffset.UtcNow.ToUnixTimeSeconds(),
            FromCache = true,
        };
        ContentDialog updateDlg = ZiptideDialogs.BuildUpdateDialog(
            RootGrid.XamlRoot,
            RootGrid.RequestedTheme,
            _updatePolicy,
            sampleUpdate,
            _ => { },
            _ => { },
            () => { });
        _ = updateDlg.ShowAsync();
        await Task.Delay(500);
        await WindowInterop.CaptureWindowPngAsync(this, RootGrid, Path.Combine(outDir, $"{prefix}-07-updates-dialog.png"));
        updateDlg.Hide();

        await Task.Delay(200);
        Close();
    }
}
