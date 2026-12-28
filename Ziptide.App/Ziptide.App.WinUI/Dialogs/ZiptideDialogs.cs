using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Ziptide.App.Core.Engine;
using Ziptide.App.Core.Models;
using Ziptide.App.Core.ShellMenu;
using Ziptide.App.Core.Updates;
using Ziptide.App.Interop;
using Ziptide.App.WinUI.Services;

namespace Ziptide.App.WinUI.Dialogs;

public static class ZiptideDialogs
{
    public static ContentDialog BuildExtractDialog(
        Window hostWindow,
        XamlRoot xamlRoot,
        ElementTheme theme,
        string archivePath,
        IReadOnlyList<string>? selectedEntries,
        bool isEncrypted,
        out Func<ExtractOptions> buildResult)
    {
        string defaultDir = Path.GetDirectoryName(archivePath)
            ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string archiveStem = Path.GetFileNameWithoutExtension(archivePath);

        TextBox destBox = new()
        {
            Text = defaultDir,
            PlaceholderText = "Destination folder",
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        AutomationProperties.SetAutomationId(destBox, "ExtractDestTextBox");

        Button browseBtn = new()
        {
            Content = "Browse…",
            Margin = new Thickness(8, 0, 0, 0),
        };
        browseBtn.Click += async (_, _) =>
        {
            string? picked = await WindowInterop.PickFolderAsync(hostWindow);
            if (!string.IsNullOrWhiteSpace(picked))
            {
                destBox.Text = picked;
            }
        };

        Grid destRow = new();
        destRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        destRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(destBox, 0);
        Grid.SetColumn(browseBtn, 1);
        destRow.Children.Add(destBox);
        destRow.Children.Add(browseBtn);

        CheckBox subfolderCheck = new()
        {
            Content = $"Extract into subfolder ({archiveStem}\\)",
            IsChecked = true,
        };
        AutomationProperties.SetAutomationId(subfolderCheck, "ExtractSubfolderCheck");

        ComboBox overwriteCombo = new()
        {
            Header = "If files already exist",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            SelectedIndex = 0,
        };
        overwriteCombo.Items.Add("Overwrite existing files");
        overwriteCombo.Items.Add("Skip existing files");
        overwriteCombo.Items.Add("Auto-rename extracted files");

        PasswordBox passwordBox = new()
        {
            Header = "Archive password",
            PlaceholderText = "Enter password to decrypt entries",
            Visibility = isEncrypted ? Visibility.Visible : Visibility.Collapsed,
        };

        string scopeNote = selectedEntries is { Count: > 0 }
            ? $"Extracting {selectedEntries.Count} selected item(s) through Ziptide's LPAC sandbox & structural risk gate."
            : "Extracting all archive contents through Ziptide's LPAC sandbox & structural risk gate (with Mark-of-the-Web propagation).";

        InfoBar securityBanner = new()
        {
            IsOpen = true,
            IsClosable = false,
            Severity = InfoBarSeverity.Informational,
            Title = "Protected Extraction",
            Message = scopeNote,
        };

        StackPanel panel = new() { Spacing = 14, MinWidth = 460 };
        panel.Children.Add(new TextBlock { Text = "Destination folder", FontWeight = FontWeights.SemiBold });
        panel.Children.Add(destRow);
        panel.Children.Add(subfolderCheck);
        panel.Children.Add(overwriteCombo);
        if (isEncrypted)
        {
            panel.Children.Add(passwordBox);
        }

        panel.Children.Add(securityBanner);

        buildResult = () =>
        {
            OverwriteMode mode = overwriteCombo.SelectedIndex switch
            {
                1 => OverwriteMode.SkipExisting,
                2 => OverwriteMode.AutoRename,
                _ => OverwriteMode.OverwriteAll,
            };

            return new ExtractOptions(
                archivePath,
                string.IsNullOrWhiteSpace(destBox.Text) ? defaultDir : destBox.Text.Trim(),
                selectedEntries,
                mode,
                subfolderCheck.IsChecked == true,
                string.IsNullOrEmpty(passwordBox.Password) ? null : passwordBox.Password);
        };

        ContentDialog dialog = new()
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = $"Extract {Path.GetFileName(archivePath)}",
            Content = panel,
            PrimaryButtonText = "Extract",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        AutomationProperties.SetAutomationId(dialog, "ExtractContentDialog");
        return dialog;
    }

    public static ContentDialog BuildCreateArchiveDialog(
        Window hostWindow,
        XamlRoot xamlRoot,
        ElementTheme theme,
        IReadOnlyList<string>? initialInputs,
        out Func<CreateArchiveOptions?> buildResult)
    {
        List<string> inputPaths = initialInputs is not null ? [.. initialInputs] : [];

        CompressionPreset selectedPreset = CommandLineBuilder.DefaultPresets[0];
        string baseDir = inputPaths.Count > 0
            ? Path.GetDirectoryName(inputPaths[0]) ?? Environment.GetFolderPath(Environment.SpecialFolder.Desktop)
            : Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
        string baseName = inputPaths.Count == 1
            ? Path.GetFileNameWithoutExtension(inputPaths[0])
            : "NewArchive";

        TextBox outputBox = new()
        {
            Text = Path.Combine(baseDir, baseName + selectedPreset.Extension),
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        AutomationProperties.SetAutomationId(outputBox, "CreateOutputTextBox");

        Button savePickBtn = new() { Content = "Browse…", Margin = new Thickness(8, 0, 0, 0) };
        savePickBtn.Click += async (_, _) =>
        {
            string? picked = await WindowInterop.PickSaveArchiveAsync(
                hostWindow,
                Path.GetFileNameWithoutExtension(outputBox.Text),
                selectedPreset.Extension);
            if (!string.IsNullOrWhiteSpace(picked))
            {
                outputBox.Text = picked;
            }
        };

        Grid outRow = new();
        outRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        outRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(outputBox, 0);
        Grid.SetColumn(savePickBtn, 1);
        outRow.Children.Add(outputBox);
        outRow.Children.Add(savePickBtn);

        TextBlock filesSummary = new()
        {
            Text = FormatInputsSummary(inputPaths),
            Opacity = 0.8,
            TextWrapping = TextWrapping.Wrap,
        };

        Button addFilesBtn = new() { Content = "Add Files…" };
        addFilesBtn.Click += async (_, _) =>
        {
            IReadOnlyList<string> picked = await WindowInterop.PickInputFilesAsync(hostWindow);
            foreach (string p in picked)
            {
                if (!inputPaths.Contains(p, StringComparer.OrdinalIgnoreCase))
                {
                    inputPaths.Add(p);
                }
            }

            filesSummary.Text = FormatInputsSummary(inputPaths);
        };

        Button addFolderBtn = new() { Content = "Add Folder…" };
        addFolderBtn.Click += async (_, _) =>
        {
            string? folder = await WindowInterop.PickFolderAsync(hostWindow);
            if (!string.IsNullOrWhiteSpace(folder) && !inputPaths.Contains(folder, StringComparer.OrdinalIgnoreCase))
            {
                inputPaths.Add(folder);
                filesSummary.Text = FormatInputsSummary(inputPaths);
            }
        };

        StackPanel inputActions = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
        inputActions.Children.Add(addFilesBtn);
        inputActions.Children.Add(addFolderBtn);

        Slider levelSlider = new()
        {
            Header = "Compression level (0 = Store, 9 = Ultra)",
            Minimum = 0,
            Maximum = 9,
            StepFrequency = 1,
            Value = selectedPreset.Level,
        };

        PasswordBox pwdBox = new()
        {
            Header = "Optional encryption password",
            PlaceholderText = "Leave blank for unencrypted archive",
        };

        CheckBox encryptHeadersCheck = new()
        {
            Content = "Encrypt file names (7z header encryption)",
            IsChecked = true,
            IsEnabled = false,
        };

        // Visual preset selector list
        ListView presetList = new()
        {
            SelectionMode = ListViewSelectionMode.Single,
            MaxHeight = 250,
        };
        AutomationProperties.SetAutomationId(presetList, "CreatePresetListView");

        foreach (CompressionPreset preset in CommandLineBuilder.DefaultPresets)
        {
            StackPanel card = new() { Padding = new Thickness(4, 3, 4, 3), Spacing = 1 };
            card.Children.Add(new TextBlock
            {
                Text = $"{preset.Title}  ({preset.Extension})",
                FontWeight = FontWeights.SemiBold,
                FontSize = 13,
            });
            card.Children.Add(new TextBlock
            {
                Text = preset.Subtitle,
                FontSize = 11.5,
                Opacity = 0.72,
            });
            presetList.Items.Add(card);
        }

        presetList.SelectedIndex = 0;
        presetList.SelectionChanged += (_, _) =>
        {
            int idx = presetList.SelectedIndex;
            if (idx >= 0 && idx < CommandLineBuilder.DefaultPresets.Count)
            {
                selectedPreset = CommandLineBuilder.DefaultPresets[idx];
                levelSlider.Value = selectedPreset.Level;
                encryptHeadersCheck.IsEnabled = string.Equals(selectedPreset.Format, "7z", StringComparison.OrdinalIgnoreCase);
                string cur = outputBox.Text.Trim();
                if (!string.IsNullOrEmpty(cur))
                {
                    outputBox.Text = Path.ChangeExtension(cur, selectedPreset.Extension);
                }
            }
        };

        Expander advancedExpander = new()
        {
            Header = "Advanced compression & encryption options",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
        };

        StackPanel advContent = new() { Spacing = 10 };
        advContent.Children.Add(levelSlider);
        advContent.Children.Add(pwdBox);
        advContent.Children.Add(encryptHeadersCheck);
        advancedExpander.Content = advContent;

        StackPanel root = new() { Spacing = 12, MinWidth = 480 };
        root.Children.Add(new TextBlock { Text = "Compression preset", FontWeight = FontWeights.SemiBold });
        root.Children.Add(presetList);
        root.Children.Add(new TextBlock { Text = "Output archive", FontWeight = FontWeights.SemiBold });
        root.Children.Add(outRow);
        root.Children.Add(new TextBlock { Text = "Files & folders to include", FontWeight = FontWeights.SemiBold });
        root.Children.Add(inputActions);
        root.Children.Add(filesSummary);
        root.Children.Add(advancedExpander);

        buildResult = () =>
        {
            if (inputPaths.Count == 0 || string.IsNullOrWhiteSpace(outputBox.Text))
            {
                return null;
            }

            return new CreateArchiveOptions(
                outputBox.Text.Trim(),
                inputPaths,
                selectedPreset.Format,
                (int)Math.Round(levelSlider.Value),
                selectedPreset.Method,
                string.IsNullOrEmpty(pwdBox.Password) ? null : pwdBox.Password,
                encryptHeadersCheck.IsChecked == true);
        };

        ContentDialog dialog = new()
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = "Create New Archive",
            Content = new ScrollViewer { Content = root, MaxHeight = 520 },
            PrimaryButtonText = "Create Archive",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
        AutomationProperties.SetAutomationId(dialog, "CreateArchiveContentDialog");
        return dialog;
    }

    public static ContentDialog BuildSettingsAndPoliciesDialog(
        XamlRoot xamlRoot,
        ElementTheme theme,
        string currentThemePreference,
        bool checkForUpdatesAutomatically,
        SandboxCapabilities capabilities,
        UpdatePolicySettings updatePolicy,
        ShellMenuStatus initialShellStatus,
        string? enginePath,
        string? engineDirectory,
        Action<string> onThemeSelected,
        Action<bool> onAutoUpdateToggled,
        Action? onCheckUpdatesRequested)
    {
        string normalizedPref = currentThemePreference.ToLowerInvariant() switch
        {
            "dark" => "Dark",
            "light" => "Light",
            _ => "System",
        };
        ComboBox themeCombo = new()
        {
            Header = "App appearance",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            ItemsSource = new[] { "System", "Dark", "Light" },
            SelectedItem = normalizedPref,
        };
        AutomationProperties.SetAutomationId(themeCombo, "SettingsThemeComboBox");
        themeCombo.SelectionChanged += (_, _) =>
        {
            if (themeCombo.SelectedItem is string s)
            {
                onThemeSelected(s);
            }
        };

        // --- Updates Section ---
        ToggleSwitch autoUpdateToggle = new()
        {
            Header = "Automatic update checks (once every 24 hours)",
            OnContent = "Enabled (passive 24h cache, zero telemetry)",
            OffContent = updatePolicy.DisableUpdateCheck
                ? "Disabled by Group Policy (DisableUpdateCheck=1)"
                : "Manual only (zero background checks)",
            IsOn = !updatePolicy.DisableUpdateCheck && checkForUpdatesAutomatically,
            IsEnabled = !updatePolicy.DisableUpdateCheck,
        };
        AutomationProperties.SetAutomationId(autoUpdateToggle, "SettingsAutoUpdateToggle");
        autoUpdateToggle.Toggled += (_, _) =>
        {
            if (!updatePolicy.DisableUpdateCheck)
            {
                onAutoUpdateToggled(autoUpdateToggle.IsOn);
            }
        };

        ContentDialog? dialogRef = null;
        Button openUpdatesBtn = new()
        {
            Content = "Check for Updates…",
            Visibility = updatePolicy.DisableUpdateCheck ? Visibility.Collapsed : Visibility.Visible,
        };
        AutomationProperties.SetAutomationId(openUpdatesBtn, "SettingsCheckUpdatesButton");
        openUpdatesBtn.Click += (_, _) =>
        {
            dialogRef?.Hide();
            onCheckUpdatesRequested?.Invoke();
        };

        StackPanel updateSection = new() { Spacing = 8 };
        updateSection.Children.Add(autoUpdateToggle);
        if (!updatePolicy.DisableUpdateCheck)
        {
            updateSection.Children.Add(openUpdatesBtn);
        }

        // --- Windows 11 Top-Level Context Menu Section (Zero-SDK Sparse MSIX) ---
        TextBlock shellStatusText = new() { TextWrapping = TextWrapping.Wrap, FontSize = 12.5 };
        InfoBar shellActionInfo = new()
        {
            IsOpen = false,
            IsClosable = true,
            Severity = InfoBarSeverity.Informational,
        };

        Button selfSignBtn = new()
        {
            Content = "Enable Top-Level Menu (Self-Signed)",
            Style = Application.Current.Resources["AccentButtonStyle"] as Style,
        };
        AutomationProperties.SetAutomationId(selfSignBtn, "SettingsEnableSparseSelfSignButton");

        Button devModeBtn = new()
        {
            Content = "Developer Mode",
        };
        Button removeSparseBtn = new()
        {
            Content = "Remove",
        };

        TextBox certThumbBox = new()
        {
            Header = "Enterprise Code Signing certificate thumbprint (SHA-256 or SHA-1)",
            PlaceholderText = "Paste thumbprint from CurrentUser\\My or LocalMachine\\My",
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        Button byocSignBtn = new() { Content = "Sign & Register with Enterprise Cert" };
        StackPanel byocPanel = new() { Spacing = 8 };
        byocPanel.Children.Add(certThumbBox);
        byocPanel.Children.Add(byocSignBtn);
        Expander byocExpander = new()
        {
            Header = "Enterprise PKI / AD CS certificate signing (BYOC)",
            HorizontalAlignment = HorizontalAlignment.Stretch,
            HorizontalContentAlignment = HorizontalAlignment.Stretch,
            Content = byocPanel,
        };

        void RefreshShellStatusUi(ShellMenuStatus st)
        {
            string topLevel = st.Win11TopLevel.Installed
                ? (st.Win11TopLevel.IsSparsePackage
                    ? $"Active (Sparse MSIX: {st.Win11TopLevel.PackageFullName})"
                    : $"Active (Full MSIX: {st.Win11TopLevel.PackageFullName})")
                : "Not registered (classic 'Show more options' only)";
            string classic = st.ClassicHklmRegistered
                ? "Registered (HKLM)"
                : st.ClassicHkcuRegistered
                    ? "Registered (HKCU)"
                    : "Not registered";
            shellStatusText.Text =
                $"Windows 11 Top-Level Menu: {topLevel}\n" +
                $"Classic Context Menu: {classic}  •  Native MSIX API: Ready (zero Windows SDK needed)";

            bool isFullMsix = st.Win11TopLevel.Installed && !st.Win11TopLevel.IsSparsePackage;
            bool canInstallSparse = !isFullMsix && st.ShellExtensionDllFound && !string.IsNullOrWhiteSpace(engineDirectory);
            selfSignBtn.IsEnabled = canInstallSparse;
            devModeBtn.Visibility = st.DeveloperModeEnabled ? Visibility.Visible : Visibility.Collapsed;
            devModeBtn.IsEnabled = canInstallSparse && st.DeveloperModeEnabled;
            byocSignBtn.IsEnabled = canInstallSparse;
            removeSparseBtn.IsEnabled = st.Win11TopLevel.Installed && st.Win11TopLevel.IsSparsePackage;
        }

        RefreshShellStatusUi(initialShellStatus);

        async Task RunShellActionAsync(Func<Task<ShellMenuActionResult>> action)
        {
            selfSignBtn.IsEnabled = false;
            devModeBtn.IsEnabled = false;
            byocSignBtn.IsEnabled = false;
            removeSparseBtn.IsEnabled = false;
            shellActionInfo.Severity = InfoBarSeverity.Informational;
            shellActionInfo.Title = "Updating Windows 11 context menu…";
            shellActionInfo.Message = "Packing and signing Sparse MSIX natively via Windows AppxPackaging + SignerSignEx2…";
            shellActionInfo.IsOpen = true;

            try
            {
                ShellMenuActionResult res = await action();
                shellActionInfo.Severity = InfoBarSeverity.Success;
                shellActionInfo.Title = "Context menu updated";
                shellActionInfo.Message = res.Message;
            }
            catch (Exception ex)
            {
                shellActionInfo.Severity = InfoBarSeverity.Error;
                shellActionInfo.Title = "Context menu update failed";
                shellActionInfo.Message = ex.Message;
            }
            finally
            {
                ShellMenuStatus updated = await ShellMenuManager.GetStatusAsync();
                RefreshShellStatusUi(updated);
            }
        }

        selfSignBtn.Click += async (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(engineDirectory))
            {
                return;
            }

            await RunShellActionAsync(() => ShellMenuManager.InstallSparseMenuAsync(new SparseInstallOptions(
                engineDirectory,
                ShellMenuManager.DefaultSparseStageDirectory,
                SparseSigningMode.SelfSign,
                null,
                DryRun: false)));
        };

        devModeBtn.Click += async (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(engineDirectory))
            {
                return;
            }

            await RunShellActionAsync(() => ShellMenuManager.InstallSparseMenuAsync(new SparseInstallOptions(
                engineDirectory,
                ShellMenuManager.DefaultSparseStageDirectory,
                SparseSigningMode.DevMode,
                null,
                DryRun: false)));
        };

        byocSignBtn.Click += async (_, _) =>
        {
            if (string.IsNullOrWhiteSpace(engineDirectory))
            {
                return;
            }

            string thumb = certThumbBox.Text.Trim();
            if (string.IsNullOrWhiteSpace(thumb))
            {
                shellActionInfo.Severity = InfoBarSeverity.Warning;
                shellActionInfo.Title = "Certificate thumbprint required";
                shellActionInfo.Message = "Enter a SHA-256 or SHA-1 Code Signing certificate thumbprint from CurrentUser\\My or LocalMachine\\My.";
                shellActionInfo.IsOpen = true;
                return;
            }

            await RunShellActionAsync(() => ShellMenuManager.InstallSparseMenuAsync(new SparseInstallOptions(
                engineDirectory,
                ShellMenuManager.DefaultSparseStageDirectory,
                SparseSigningMode.CertThumbprint,
                thumb,
                DryRun: false)));
        };

        removeSparseBtn.Click += async (_, _) =>
        {
            await RunShellActionAsync(() => ShellMenuManager.UninstallShellMenuAsync(
                removeSparse: true,
                removeClassic: false,
                MenuScope.User,
                dryRun: false));
        };

        StackPanel shellButtonsRow = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
        shellButtonsRow.Children.Add(selfSignBtn);
        shellButtonsRow.Children.Add(removeSparseBtn);

        StackPanel shellCardContent = new() { Spacing = 10 };
        shellCardContent.Children.Add(shellStatusText);
        shellCardContent.Children.Add(shellButtonsRow);
        shellCardContent.Children.Add(devModeBtn);
        shellCardContent.Children.Add(byocExpander);
        shellCardContent.Children.Add(shellActionInfo);

        Border shellCard = new()
        {
            Padding = new Thickness(14),
            CornerRadius = new CornerRadius(8),
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Color.FromArgb(40, 128, 128, 128)),
            Child = shellCardContent,
        };

        // --- Active Enterprise Policies Table ---
        Grid policyGrid = new() { RowSpacing = 8, ColumnSpacing = 16 };
        policyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(210) });
        policyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

        string updatePolicyValue = updatePolicy.DisableUpdateCheck
            ? "Disabled by GPO (DisableUpdateCheck=1)"
            : updatePolicy.DisableSelfUpdate
                ? "Notify only (DisableSelfUpdate=1)"
                : "Allowed (SHA-256 verified MSI)";
        string feedPolicyValue = string.IsNullOrWhiteSpace(updatePolicy.UpdateFeedUrl)
            ? "GitHub Releases (default)"
            : updatePolicy.UpdateFeedUrl;

        (string Key, string Value)[] rows =
        [
            ("Sandbox Mode (GPO)", capabilities.PolicyMode.ToString()),
            ("Active Isolation Tier", capabilities.TierDisplayName),
            ("Pure-Rust Parsers", $"{capabilities.RustParsersDisplayName} ({(capabilities.RustCodecsLoaded ? string.Join(", ", capabilities.RustFormats) : "not loaded")})"),
            ("Structural Risk Gate", capabilities.RiskPolicyDisplayName),
            ("Worker RAM Limit", capabilities.MaxWorkerMemoryMB == 0 ? "Unlimited (default)" : $"{capabilities.MaxWorkerMemoryMB} MB"),
            ("Max Extraction Cap", capabilities.MaxExtractionSizeMB == 0 ? "Unlimited (default)" : $"{capabilities.MaxExtractionSizeMB} MB"),
            ("Max Expansion Ratio", capabilities.MaxExpansionRatio == 0 ? "Unlimited (default)" : $"{capabilities.MaxExpansionRatio}×"),
            ("Block Symlinks", capabilities.BlockSymlinks ? "Enforced" : "Validate traversal (default)"),
            ("Block NTFS ADS", capabilities.BlockAltStreams ? "Enforced" : "Default"),
            ("Updates Policy (GPO)", updatePolicyValue),
            ("Update Feed (GPO)", feedPolicyValue),
            ("Engine Path", enginePath ?? "Not located"),
        ];

        for (int i = 0; i < rows.Length; i++)
        {
            policyGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            TextBlock k = new() { Text = rows[i].Key, Opacity = 0.72 };
            TextBlock v = new()
            {
                Text = rows[i].Value,
                FontWeight = FontWeights.SemiBold,
                TextWrapping = TextWrapping.Wrap,
            };
            Grid.SetRow(k, i);
            Grid.SetColumn(k, 0);
            Grid.SetRow(v, i);
            Grid.SetColumn(v, 1);
            policyGrid.Children.Add(k);
            policyGrid.Children.Add(v);
        }

        Border policyCard = new()
        {
            Padding = new Thickness(14),
            CornerRadius = new CornerRadius(8),
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Color.FromArgb(40, 128, 128, 128)),
            Child = policyGrid,
        };

        StackPanel panel = new() { Spacing = 14, Padding = new Thickness(0, 0, 14, 0) };
        panel.Children.Add(themeCombo);
        panel.Children.Add(updateSection);
        panel.Children.Add(new TextBlock
        {
            Text = "Windows 11 Context Menu (Sparse MSIX — Zero Windows SDK)",
            FontWeight = FontWeights.SemiBold,
        });
        panel.Children.Add(shellCard);
        panel.Children.Add(new TextBlock
        {
            Text = "Active Enterprise Policies (HKLM\\Software\\Policies\\BlueBlock\\Ziptide)",
            FontWeight = FontWeights.SemiBold,
        });
        panel.Children.Add(policyCard);
        panel.Children.Add(new TextBlock
        {
            Text = $"Ziptide v{WinHttpUpdateClient.CurrentAppVersion} ({WinHttpUpdateClient.CurrentArchitecture}) • Zero telemetry • Archive engine & LPAC sandbox strictly offline • MIT / NanaZip / 7-Zip",
            FontSize = 12,
            Opacity = 0.7,
            TextWrapping = TextWrapping.Wrap,
        });

        ContentDialog dialog = new()
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = "Settings, Shell Menu & Policies",
            Content = new ScrollViewer { Content = panel, MaxHeight = 560 },
            CloseButtonText = "Done",
            DefaultButton = ContentDialogButton.Close,
        };
        dialogRef = dialog;
        AutomationProperties.SetAutomationId(dialog, "SettingsPoliciesDialog");
        return dialog;
    }

    public static ContentDialog BuildUpdateDialog(
        XamlRoot xamlRoot,
        ElementTheme theme,
        UpdatePolicySettings policy,
        UpdateCheckResult? initialResult,
        Action<UpdateCheckResult> onResultUpdated,
        Action<string> copyToClipboard,
        Action onExitForInstaller,
        string? relaunchAppPath = null,
        string? currentArchivePath = null)
    {
        UpdateCheckResult? current = initialResult;
        bool busy = false;

        TextBlock currentVerText = new() { Text = $"v{WinHttpUpdateClient.CurrentAppVersion}", FontWeight = FontWeights.SemiBold };
        TextBlock latestVerText = new() { Text = "—", FontWeight = FontWeights.SemiBold };
        TextBlock sourceText = new() { Text = "GitHub Releases", FontWeight = FontWeights.SemiBold, TextWrapping = TextWrapping.Wrap };
        TextBlock notesText = new() { TextWrapping = TextWrapping.Wrap, FontSize = 12.5, Opacity = 0.85, Visibility = Visibility.Collapsed };
        InfoBar statusBar = new() { IsOpen = false, IsClosable = false };

        TextBox wingetBox = new()
        {
            IsReadOnly = true,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 12,
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        Button copyWingetBtn = new() { Content = "Copy" };
        copyWingetBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(wingetBox.Text))
            {
                copyToClipboard(wingetBox.Text);
                copyWingetBtn.Content = "Copied";
            }
        };

        Grid wingetRow = new() { ColumnSpacing = 8 };
        wingetRow.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        wingetRow.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
        Grid.SetColumn(wingetBox, 0);
        Grid.SetColumn(copyWingetBtn, 1);
        wingetRow.Children.Add(wingetBox);
        wingetRow.Children.Add(copyWingetBtn);

        StackPanel wingetPanel = new() { Spacing = 4, Visibility = Visibility.Collapsed };
        wingetPanel.Children.Add(new TextBlock { Text = "Alternative CLI upgrade command", FontSize = 12, Opacity = 0.72 });
        wingetPanel.Children.Add(wingetRow);

        Button installBtn = new()
        {
            Content = "Install Update",
            Style = Application.Current.Resources["AccentButtonStyle"] as Style,
            IsEnabled = false,
        };
        AutomationProperties.SetAutomationId(installBtn, "UpdateInstallButton");

        Button openNotesBtn = new() { Content = "Release Notes", IsEnabled = false };
        Button recheckBtn = new() { Content = "Check Again" };
        AutomationProperties.SetAutomationId(recheckBtn, "UpdateRecheckButton");

        void RenderState()
        {
            recheckBtn.IsEnabled = !busy && !policy.DisableUpdateCheck;
            recheckBtn.Content = busy ? "Checking…" : "Check Again";

            if (policy.DisableUpdateCheck)
            {
                latestVerText.Text = "Disabled";
                sourceText.Text = "Blocked by Group Policy";
                statusBar.Severity = InfoBarSeverity.Informational;
                statusBar.Title = "Updates managed by administrator";
                statusBar.Message = "Group Policy DisableUpdateCheck=1 is active. Update checks and downloads are disabled.";
                statusBar.IsOpen = true;
                installBtn.IsEnabled = false;
                openNotesBtn.IsEnabled = false;
                wingetPanel.Visibility = Visibility.Collapsed;
                notesText.Visibility = Visibility.Collapsed;
                return;
            }

            if (current is null)
            {
                latestVerText.Text = busy ? "Checking…" : "Not checked yet";
                sourceText.Text = policy.UpdateFeedUrl ?? "GitHub Releases";
                statusBar.IsOpen = false;
                installBtn.IsEnabled = false;
                openNotesBtn.IsEnabled = false;
                return;
            }

            currentVerText.Text = $"v{current.CurrentVersion} ({current.Architecture})";
            sourceText.Text = (current.IsCustomFeed ? current.FeedUrl : "GitHub Releases") +
                              (current.FromCache ? " (24h cache)" : string.Empty);

            if (!string.IsNullOrWhiteSpace(current.NotesSummary))
            {
                notesText.Text = current.NotesSummary;
                notesText.Visibility = Visibility.Visible;
            }
            else
            {
                notesText.Visibility = Visibility.Collapsed;
            }

            if (!string.IsNullOrWhiteSpace(current.WingetCommand))
            {
                wingetBox.Text = current.WingetCommand;
                copyWingetBtn.Content = "Copy";
                wingetPanel.Visibility = Visibility.Visible;
            }
            else
            {
                wingetPanel.Visibility = Visibility.Collapsed;
            }

            openNotesBtn.IsEnabled = !busy && !string.IsNullOrWhiteSpace(current.ReleaseUrl);

            switch (current.Status)
            {
                case UpdateStatusKind.UpdateAvailable:
                    latestVerText.Text = $"v{current.LatestVersion}";
                    statusBar.Severity = InfoBarSeverity.Informational;
                    statusBar.Title = $"Ziptide v{current.LatestVersion} is available";
                    statusBar.Message = current.SelfUpdateSupported
                        ? $"Ready to download {current.MsiAssetName}, verify SHA-256 natively, and run Windows Installer."
                        : current.SelfUpdateDisabledReason ?? "Download the latest release from the release page.";
                    statusBar.IsOpen = true;
                    installBtn.IsEnabled = !busy && current.SelfUpdateSupported;
                    break;

                case UpdateStatusKind.UpToDate:
                    latestVerText.Text = $"v{current.LatestVersion}";
                    statusBar.Severity = InfoBarSeverity.Success;
                    statusBar.Title = "You're up to date";
                    statusBar.Message = $"Ziptide v{current.CurrentVersion} is the latest release.";
                    statusBar.IsOpen = true;
                    installBtn.IsEnabled = false;
                    break;

                case UpdateStatusKind.DisabledByPolicy:
                    latestVerText.Text = "Disabled";
                    statusBar.Severity = InfoBarSeverity.Informational;
                    statusBar.Title = "Disabled by Group Policy";
                    statusBar.Message = current.Error ?? "Update checks are disabled by Group Policy.";
                    statusBar.IsOpen = true;
                    installBtn.IsEnabled = false;
                    break;

                default:
                    latestVerText.Text = "Unavailable";
                    statusBar.Severity = InfoBarSeverity.Warning;
                    statusBar.Title = "Update check failed";
                    statusBar.Message = current.Error ?? "Unable to reach update server.";
                    statusBar.IsOpen = true;
                    installBtn.IsEnabled = false;
                    break;
            }
        }

        async Task RunCheckAsync(bool force)
        {
            if (busy || policy.DisableUpdateCheck)
            {
                return;
            }

            busy = true;
            RenderState();
            try
            {
                current = await WinHttpUpdateClient.CheckForUpdatesAsync(policy, forceRefresh: force);
                onResultUpdated(current);
            }
            finally
            {
                busy = false;
                RenderState();
            }
        }

        recheckBtn.Click += async (_, _) => await RunCheckAsync(force: true);

        openNotesBtn.Click += (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(current?.ReleaseUrl))
            {
                try
                {
                    WinHttpUpdateClient.OpenReleaseUrl(current.ReleaseUrl, policy);
                }
                catch (Exception ex)
                {
                    statusBar.Severity = InfoBarSeverity.Error;
                    statusBar.Title = "Could not open URL";
                    statusBar.Message = ex.Message;
                    statusBar.IsOpen = true;
                }
            }
        };

        installBtn.Click += async (_, _) =>
        {
            if (busy)
            {
                return;
            }

            busy = true;
            installBtn.IsEnabled = false;
            recheckBtn.IsEnabled = false;
            openNotesBtn.IsEnabled = false;
            statusBar.Severity = InfoBarSeverity.Informational;
            statusBar.Title = "Downloading & verifying SHA-256…";
            statusBar.Message = "Downloading the MSI over WinHTTP and verifying its SHA-256 digest before launching msiexec…";
            statusBar.IsOpen = true;

            try
            {
                InstallUpdateResult res = await WinHttpUpdateClient.InstallUpdateAsync(
                    policy,
                    dryRun: false,
                    relaunchAppPath: relaunchAppPath,
                    relaunchArchivePath: currentArchivePath);
                statusBar.Severity = InfoBarSeverity.Success;
                statusBar.Title = res.Launched ? "Installer launched" : "Already up to date";
                statusBar.Message = res.Message;
                if (res.Launched)
                {
                    await Task.Delay(900);
                    onExitForInstaller();
                }
            }
            catch (Exception ex)
            {
                statusBar.Severity = InfoBarSeverity.Error;
                statusBar.Title = "Update installation failed";
                statusBar.Message = ex.Message;
            }
            finally
            {
                busy = false;
                RenderState();
            }
        };

        Grid summaryGrid = new() { RowSpacing = 6, ColumnSpacing = 16 };
        summaryGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(130) });
        summaryGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
        summaryGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        summaryGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
        summaryGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

        void AddStatRow(int row, string label, TextBlock value)
        {
            TextBlock k = new() { Text = label, Opacity = 0.72 };
            Grid.SetRow(k, row);
            Grid.SetColumn(k, 0);
            Grid.SetRow(value, row);
            Grid.SetColumn(value, 1);
            summaryGrid.Children.Add(k);
            summaryGrid.Children.Add(value);
        }

        AddStatRow(0, "Current version", currentVerText);
        AddStatRow(1, "Latest version", latestVerText);
        AddStatRow(2, "Update source", sourceText);

        Border summaryCard = new()
        {
            Padding = new Thickness(12),
            CornerRadius = new CornerRadius(8),
            BorderThickness = new Thickness(1),
            BorderBrush = new SolidColorBrush(Color.FromArgb(40, 128, 128, 128)),
            Child = summaryGrid,
        };

        StackPanel actionsRow = new() { Orientation = Orientation.Horizontal, Spacing = 8 };
        actionsRow.Children.Add(installBtn);
        actionsRow.Children.Add(openNotesBtn);
        actionsRow.Children.Add(recheckBtn);

        StackPanel panel = new() { Spacing = 12 };
        panel.Children.Add(new TextBlock
        {
            Text = "Passive checks run at most once every 24 hours with zero telemetry or machine IDs. Installs are strictly opt-in and SHA-256 verified against SHA256SUMS.txt before Windows Installer launches.",
            FontSize = 12,
            Opacity = 0.75,
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(summaryCard);
        panel.Children.Add(statusBar);
        panel.Children.Add(notesText);
        panel.Children.Add(wingetPanel);
        panel.Children.Add(actionsRow);

        RenderState();

        ContentDialog dlg = new()
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = "Ziptide Updates",
            Content = panel,
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Close,
        };
        AutomationProperties.SetAutomationId(dlg, "UpdateStatusDialog");

        if (current is null && !policy.DisableUpdateCheck)
        {
            dlg.Opened += async (_, _) => await RunCheckAsync(force: false);
        }

        return dlg;
    }

    public static ContentDialog BuildPasswordPromptDialog(
        XamlRoot xamlRoot,
        ElementTheme theme,
        string archiveName,
        out Func<string> getPassword)
    {
        PasswordBox box = new()
        {
            PlaceholderText = "Enter archive password",
            HorizontalAlignment = HorizontalAlignment.Stretch,
        };
        getPassword = () => box.Password;

        StackPanel panel = new() { Spacing = 10, MinWidth = 360 };
        panel.Children.Add(new TextBlock
        {
            Text = $"'{archiveName}' is encrypted. Enter its password to unlock inside Ziptide's LPAC sandbox.",
            TextWrapping = TextWrapping.Wrap,
        });
        panel.Children.Add(box);

        return new ContentDialog
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = "Password Required",
            Content = panel,
            PrimaryButtonText = "Unlock",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
        };
    }

    public static ContentDialog BuildHashDialog(
        XamlRoot xamlRoot,
        ElementTheme theme,
        FileHashResult hashResult,
        Action<string> copyToClipboard)
    {
        StackPanel panel = new() { Spacing = 12, MinWidth = 480 };

        void AddHashRow(string label, string? value)
        {
            string display = string.IsNullOrWhiteSpace(value) ? "—" : value;
            panel.Children.Add(new TextBlock { Text = label, FontWeight = FontWeights.SemiBold });

            Grid row = new() { ColumnSpacing = 8 };
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            row.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            TextBox tb = new()
            {
                Text = display,
                IsReadOnly = true,
                FontFamily = new FontFamily("Cascadia Mono, Consolas"),
                FontSize = 12,
            };
            Button copyBtn = new()
            {
                Content = "Copy",
                IsEnabled = !string.IsNullOrWhiteSpace(value),
            };
            copyBtn.Click += (_, _) =>
            {
                if (!string.IsNullOrWhiteSpace(value))
                {
                    copyToClipboard(value);
                    copyBtn.Content = "Copied";
                }
            };

            Grid.SetColumn(tb, 0);
            Grid.SetColumn(copyBtn, 1);
            row.Children.Add(tb);
            row.Children.Add(copyBtn);
            panel.Children.Add(row);
        }

        AddHashRow("SHA-256", hashResult.Sha256);
        AddHashRow("CRC-32", hashResult.Crc32);

        return new ContentDialog
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = $"Checksums — {hashResult.FileName}",
            Content = panel,
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Close,
        };
    }

    public static ContentDialog BuildSafeTextPreviewDialog(
        XamlRoot xamlRoot,
        ElementTheme theme,
        string entryPath,
        string content,
        bool truncated)
    {
        StackPanel panel = new() { Spacing = 10, MinWidth = 480 };
        if (truncated)
        {
            panel.Children.Add(new InfoBar
            {
                IsOpen = true,
                IsClosable = false,
                Severity = InfoBarSeverity.Informational,
                Message = "Showing the first 64 KB safely extracted inside Ziptide's LPAC sandbox (not saved to your files).",
            });
        }
        else
        {
            panel.Children.Add(new TextBlock
            {
                Text = "Read-only preview extracted inside Ziptide's LPAC sandbox — no external app was launched.",
                FontSize = 12,
                Opacity = 0.72,
                TextWrapping = TextWrapping.Wrap,
            });
        }

        TextBox viewer = new()
        {
            AcceptsReturn = true,
            IsReadOnly = true,
            TextWrapping = TextWrapping.NoWrap,
            FontFamily = new FontFamily("Cascadia Mono, Consolas"),
            FontSize = 12,
            Height = 320,
            Text = content,
        };
        ScrollViewer.SetHorizontalScrollBarVisibility(viewer, ScrollBarVisibility.Auto);
        ScrollViewer.SetVerticalScrollBarVisibility(viewer, ScrollBarVisibility.Auto);
        panel.Children.Add(viewer);

        ContentDialog dlg = new()
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = Path.GetFileName(entryPath),
            Content = panel,
            CloseButtonText = "Close",
            DefaultButton = ContentDialogButton.Close,
        };
        AutomationProperties.SetAutomationId(dlg, "SafeTextPreviewDialog");
        return dlg;
    }

    private static string FormatInputsSummary(List<string> inputs)
    {
        if (inputs.Count == 0)
        {
            return "No files selected yet — click Add Files or Add Folder.";
        }

        if (inputs.Count <= 3)
        {
            return string.Join(", ", inputs.Select(Path.GetFileName));
        }

        return $"{inputs.Count} items selected ({Path.GetFileName(inputs[0])}, {Path.GetFileName(inputs[1])}, …)";
    }
}
