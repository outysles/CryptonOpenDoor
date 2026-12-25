using Microsoft.Win32;

namespace Crypton.OpenDoor.Core;

/// <summary>Bu bilgisayar.</summary>
public sealed class WindowsSource : ISystemSource
{
    public SystemSnapshot Read(IProgress<string>? progress, CancellationToken ct)
    {
        progress?.Report("Bekleyen kapılar okunuyor.");
        var endpoints = PortTableReader.Read();
        var tableRead = DateTime.UtcNow;
        ct.ThrowIfCancellationRequested();
        var processes = ProcessResolver.Resolve(endpoints.Select(e => e.Pid), tableRead, progress, ct);
        progress?.Report("Güvenlik duvarı kuralları okunuyor.");
        return new SystemSnapshot(endpoints, processes, FirewallReader.Read(ct)) { Forwards = ReadForwards() };
    }

    private static List<PortForward>? ReadForwards()
    {
        var forwards = new List<PortForward>();
        try
        {
            foreach (var kind in new[] { "v4tov4", "v4tov6", "v6tov4", "v6tov6" })
            {
                using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\PortProxy\{kind}\tcp");
                foreach (var name in key?.GetValueNames() ?? [])
                    if (ParseForward(name, key!.GetValue(name) as string) is { } forward) forwards.Add(forward);
            }
            return forwards;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return null; }
    }

    /// <summary>Ad "0.0.0.0/8080", değer "127.0.0.1/80" biçimindedir.</summary>
    internal static PortForward? ParseForward(string listen, string? target) =>
        int.TryParse(listen.Split('/')[^1], out var from) && int.TryParse(target?.Split('/')[^1], out var to) ? new(from, to) : null;
}
