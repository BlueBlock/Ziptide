using System.Globalization;

namespace Ziptide.App.Core.Formatting;

public static class ByteSizeFormatter
{
    private static readonly string[] Units = ["B", "KB", "MB", "GB", "TB"];

    public static string Format(ulong bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        double value = bytes;
        int unit = 0;
        while (value >= 1024 && unit < Units.Length - 1)
        {
            value /= 1024.0;
            unit++;
        }

        string fmt = value >= 100 ? "0" : value >= 10 ? "0.0" : "0.00";
        return $"{value.ToString(fmt, CultureInfo.InvariantCulture)} {Units[unit]}";
    }

    public static string FormatRatio(ulong uncompressed, ulong packed)
    {
        if (uncompressed == 0)
        {
            return "—";
        }

        if (packed == 0)
        {
            return "—";
        }

        double pct = (double)packed / uncompressed * 100.0;
        return $"{Math.Round(pct).ToString("0", CultureInfo.InvariantCulture)}%";
    }

    public static string FormatExpansionRatio(double ratio)
    {
        if (ratio <= 0 || double.IsNaN(ratio) || double.IsInfinity(ratio))
        {
            return "1.0×";
        }

        return ratio >= 10
            ? $"{ratio.ToString("0", CultureInfo.InvariantCulture)}×"
            : $"{ratio.ToString("0.0", CultureInfo.InvariantCulture)}×";
    }
}
