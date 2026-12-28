using System.Text.Json;

namespace Ziptide.App.Interop;

public sealed record RecentArchiveItem(string Path, string FileName, DateTimeOffset LastOpenedUtc, ulong SizeBytes);

/// <summary>
/// Persists recent archives and UI preferences locally under %LOCALAPPDATA%\BlueBlock\Ziptide\ui-state.json
/// (100% local, zero telemetry).
/// </summary>
public sealed class UiPreferencesStore
{
    public sealed class UiState
    {
        public string ThemePreference { get; set; } = "System"; // System | Dark | Light
        public bool ShowInspector { get; set; } = true;
        public bool CheckForUpdatesAutomatically { get; set; } = true;
        public List<RecentArchiveItem> RecentArchives { get; set; } = [];
    }

    public static string AppDataDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "BlueBlock",
        "Ziptide");

    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };
    private readonly string _stateFilePath;

    public UiPreferencesStore()
    {
        _stateFilePath = Path.Combine(AppDataDirectory, "ui-state.json");
    }

    public UiState Load()
    {
        try
        {
            if (File.Exists(_stateFilePath))
            {
                string json = File.ReadAllText(_stateFilePath);
                UiState? loaded = JsonSerializer.Deserialize<UiState>(json, JsonOpts);
                if (loaded is not null)
                {
                    loaded.RecentArchives.RemoveAll(r => string.IsNullOrWhiteSpace(r.Path));
                    return loaded;
                }
            }
        }
        catch
        {
            // Recover gracefully from corrupted local state file
        }

        return new UiState();
    }

    public void Save(UiState state)
    {
        try
        {
            string? dir = Path.GetDirectoryName(_stateFilePath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllText(_stateFilePath, JsonSerializer.Serialize(state, JsonOpts));
        }
        catch
        {
            // Non-fatal local persistence failure
        }
    }

    public void RecordOpened(UiState state, string archivePath)
    {
        state.RecentArchives.RemoveAll(r => string.Equals(r.Path, archivePath, StringComparison.OrdinalIgnoreCase));
        ulong size = 0;
        try
        {
            size = (ulong)new FileInfo(archivePath).Length;
        }
        catch
        {
            // Ignore
        }

        state.RecentArchives.Insert(0, new RecentArchiveItem(
            archivePath,
            Path.GetFileName(archivePath),
            DateTimeOffset.UtcNow,
            size));

        if (state.RecentArchives.Count > 10)
        {
            state.RecentArchives.RemoveRange(10, state.RecentArchives.Count - 10);
        }

        Save(state);
    }
}
