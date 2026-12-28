using Microsoft.UI.Text;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Windows.UI;
using Ziptide.App.Core.Engine;
using Ziptide.App.Core.Models;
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
        SandboxCapabilities capabilities,
        string? enginePath,
        Action<string> onThemeSelected)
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

        Grid policyGrid = new() { RowSpacing = 8, ColumnSpacing = 16 };
        policyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(210) });
        policyGrid.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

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

        StackPanel panel = new() { Spacing = 14, MinWidth = 480 };
        panel.Children.Add(themeCombo);
        panel.Children.Add(new TextBlock
        {
            Text = "Active Enterprise Policies (HKLM\\Software\\Policies\\BlueBlock\\Ziptide)",
            FontWeight = FontWeights.SemiBold,
        });
        panel.Children.Add(policyCard);
        panel.Children.Add(new TextBlock
        {
            Text = "Ziptide 1.0 • Zero telemetry • Zero outbound network calls • MIT / NanaZip / 7-Zip",
            FontSize = 12,
            Opacity = 0.7,
        });

        ContentDialog dialog = new()
        {
            XamlRoot = xamlRoot,
            RequestedTheme = theme,
            Title = "Settings & Security Policies",
            Content = new ScrollViewer { Content = panel, MaxHeight = 500 },
            CloseButtonText = "Done",
            DefaultButton = ContentDialogButton.Close,
        };
        AutomationProperties.SetAutomationId(dialog, "SettingsPoliciesDialog");
        return dialog;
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
