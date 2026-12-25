using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace Crypton.OpenDoor.Core;

/// <summary>
/// PID'den programa: ad, yol, hizmet, uygulama paketi, imza. Süreci yalnızca sınırlı bilgi hakkıyla açar;
/// açılamayan ya da bu arada kapanan süreç hata değildir, alanları boş kalır.
/// </summary>
public static class ProcessResolver
{
    public const string SystemPublisher = "Microsoft Windows (sistemin parçası)";

    private const int QueryLimited = 0x1000, AccessDenied = 5, InsufficientBuffer = 122, NoPackage = 15700, TokenQuery = 8;
    private const int TokenUser = 1, TokenIsAppContainer = 29, TokenAppContainerSid = 31;
    private const int ServiceWin32 = 0x30, ServiceActive = 1, MoreData = 234;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct ProcessEntry
    {
        public int Size, Usage, Pid;
        public IntPtr HeapId;
        public int ModuleId, Threads, ParentPid, Priority, Flags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string ExeFile;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceEntry
    {
        public IntPtr Name, DisplayName;
        public int Type, State, Controls, ExitCode, SpecificExitCode, CheckPoint, WaitHint, Pid, Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfig
    {
        public int Type, StartType, ErrorControl;
        public IntPtr BinaryPath, LoadOrderGroup;
        public int TagId;
        public IntPtr Dependencies, StartName, DisplayName;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(int flags, int pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Process32FirstW")]
    private static extern bool Process32First(SafeFileHandle snapshot, ref ProcessEntry entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "Process32NextW")]
    private static extern bool Process32Next(SafeFileHandle snapshot, ref ProcessEntry entry);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeProcessHandle OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll")]
    private static extern bool GetProcessTimes(SafeProcessHandle process, out long created, out long exited, out long kernel, out long user);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryFullProcessImageNameW")]
    private static extern bool QueryFullProcessImageName(SafeProcessHandle process, int flags, [Out] char[] name, ref int size);
    [DllImport("kernel32.dll")]
    private static extern int GetPackageFamilyName(SafeProcessHandle process, ref int length, IntPtr name);
    [DllImport("advapi32.dll")]
    private static extern bool OpenProcessToken(SafeProcessHandle process, int access, out SafeAccessTokenHandle token);
    [DllImport("advapi32.dll")]
    private static extern bool GetTokenInformation(SafeAccessTokenHandle token, int infoClass, IntPtr info, int length, out int needed);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenSCManagerW")]
    private static extern IntPtr OpenSCManager(string? machine, string? database, int access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "EnumServicesStatusExW", SetLastError = true)]
    private static extern bool EnumServicesStatusEx(IntPtr manager, int level, int type, int state, IntPtr buffer, int size, out int needed, out int count, ref int resume, string? group);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "OpenServiceW")]
    private static extern IntPtr OpenService(IntPtr manager, string name, int access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, EntryPoint = "QueryServiceConfigW")]
    private static extern bool QueryServiceConfig(IntPtr service, IntPtr buffer, int size, out int needed);
    [DllImport("advapi32.dll")]
    private static extern bool CloseServiceHandle(IntPtr handle);

    /// <param name="tableRead">Kapı tablosunun okunduğu an; bundan sonra başlayan süreç, aynı numarayı almış başka bir programdır.</param>
    public static IReadOnlyDictionary<int, ProcessDetail> Resolve(IEnumerable<int> pids, DateTime tableRead, IProgress<string>? progress, CancellationToken ct)
    {
        var names = ReadNames();
        var services = ReadServices();
        var publishers = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        var result = new Dictionary<int, ProcessDetail>();
        foreach (var pid in pids.Distinct())
        {
            ct.ThrowIfCancellationRequested();
            var detail = Resolve(pid, tableRead, names, services);
            if (detail.Path != null)
            {
                progress?.Report($"Programlar tanınıyor: {Texts.Safe(detail.Name ?? "")}");
                if (!publishers.TryGetValue(detail.Path, out var publisher)) publishers[detail.Path] = publisher = WinTrust.Describe(detail.Path);
                detail = detail with { Publisher = publisher };
            }
            result[pid] = detail;
        }
        return result;
    }

    private static ProcessDetail Resolve(int pid, DateTime tableRead, Dictionary<int, string> names, Dictionary<int, List<string>>? services)
    {
        if (pid == ProcessDetail.SystemPid)
            return new(pid, "System") { Services = [], PackageSid = "", IsPackaged = false, UserSid = "S-1-5-18", Publisher = SystemPublisher };

        var gone = new ProcessDetail(pid, null);
        var hosted = services == null ? null : services.GetValueOrDefault(pid) ?? [];
        using var process = OpenProcess(QueryLimited, false, pid);
        if (process.IsInvalid)
        {
            if (Marshal.GetLastPInvokeError() != AccessDenied || !names.TryGetValue(pid, out var name)) return gone;
            var image = hosted is { Count: > 0 } ? ReadServiceImage(hosted[0], name) : null;
            return new(pid, name)
            {
                Services = hosted,
                Path = image,
                IsPackaged = image == null || image.Contains(@"\WindowsApps\", StringComparison.OrdinalIgnoreCase) ? null : false, // paketler bu klasöre kurulur
                PackageSid = hosted is { Count: > 0 } ? "" : null, // Windows hizmetleri uygulama paketi içinde çalışmaz
            };
        }

        if (GetProcessTimes(process, out var created, out _, out _, out _) && DateTime.FromFileTimeUtc(created) > tableRead) return gone;
        var path = ReadPath(process);
        var (package, user) = ReadToken(process);
        var length = 0;
        var packaged = GetPackageFamilyName(process, ref length, IntPtr.Zero);
        return new(pid, path == null ? names.GetValueOrDefault(pid) : path[(path.LastIndexOf('\\') + 1)..])
        {
            Path = path,
            Services = hosted,
            PackageSid = hosted is { Count: > 0 } ? "" : package,
            IsPackaged = packaged switch { NoPackage => false, InsufficientBuffer => true, _ => null },
            UserSid = user,
        };
    }

    private static string? ReadPath(SafeProcessHandle process)
    {
        var buffer = new char[32768];
        var size = buffer.Length;
        return QueryFullProcessImageName(process, 0, buffer, ref size) && size > 0 ? new string(buffer, 0, size) : null;
    }

    private static (string? Package, string? User) ReadToken(SafeProcessHandle process)
    {
        var opened = OpenProcessToken(process, TokenQuery, out var token);
        using (token)
            return !opened ? (null, null)
                : (ReadTokenInfo(token, TokenIsAppContainer, p => Marshal.ReadInt32(p) == 0 ? "" : ReadTokenInfo(token, TokenAppContainerSid, ReadSid)),
                    ReadTokenInfo(token, TokenUser, ReadSid));
    }

    private static string? ReadSid(IntPtr p) => Marshal.ReadIntPtr(p) is var sid && sid != IntPtr.Zero ? new SecurityIdentifier(sid).Value : null;

    private static string? ReadTokenInfo(SafeAccessTokenHandle token, int infoClass, Func<IntPtr, string?> read)
    {
        const int Size = 1024; // üç bilgi de bundan küçüktür
        var buffer = Marshal.AllocHGlobal(Size);
        try { return GetTokenInformation(token, infoClass, buffer, Size, out _) ? read(buffer) : null; }
        finally { Marshal.FreeHGlobal(buffer); }
    }

    private static Dictionary<int, string> ReadNames()
    {
        var names = new Dictionary<int, string>();
        using var snapshot = new SafeFileHandle(CreateToolhelp32Snapshot(2 /* TH32CS_SNAPPROCESS */, 0), true);
        if (snapshot.IsInvalid) return names;
        var entry = new ProcessEntry { Size = Marshal.SizeOf<ProcessEntry>() };
        for (var more = Process32First(snapshot, ref entry); more; more = Process32Next(snapshot, ref entry)) names[entry.Pid] = entry.ExeFile;
        return names;
    }

    /// <summary>Hizmet listesi okunamazsa null.</summary>
    private static Dictionary<int, List<string>>? ReadServices()
    {
        var manager = OpenSCManager(null, null, 4 /* SC_MANAGER_ENUMERATE_SERVICE */);
        if (manager == IntPtr.Zero) return null;
        const int Size = 256 * 1024; // işlevin kabul ettiği en büyük boy
        var buffer = Marshal.AllocHGlobal(Size);
        try
        {
            var services = new Dictionary<int, List<string>>();
            var resume = 0;
            while (true)
            {
                var done = EnumServicesStatusEx(manager, 0, ServiceWin32, ServiceActive, buffer, Size, out _, out var count, ref resume, null);
                if (!done && (Marshal.GetLastPInvokeError() != MoreData || count == 0)) return null;
                for (var i = 0; i < count; i++)
                {
                    var entry = Marshal.PtrToStructure<ServiceEntry>(buffer + i * Marshal.SizeOf<ServiceEntry>());
                    if (entry.Pid == 0 || Marshal.PtrToStringUni(entry.Name) is not { } name) continue;
                    if (!services.TryGetValue(entry.Pid, out var list)) services[entry.Pid] = list = [];
                    list.Add(name);
                }
                if (done) return services;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            CloseServiceHandle(manager);
        }
    }

    /// <summary>Normal kullanıcı hizmet süreçlerini açamaz; yolu hizmet kaydından okur.</summary>
    private static string? ReadServiceImage(string service, string exeName)
    {
        const int Size = 8192; // işlevin kabul ettiği en büyük boy
        var manager = OpenSCManager(null, null, 1 /* SC_MANAGER_CONNECT */);
        if (manager == IntPtr.Zero) return null;
        var handle = OpenService(manager, service, 1 /* SERVICE_QUERY_CONFIG */);
        var buffer = Marshal.AllocHGlobal(Size);
        try
        {
            if (handle == IntPtr.Zero || !QueryServiceConfig(handle, buffer, Size, out _)) return null;
            return ParseServiceImage(Marshal.PtrToStringUni(Marshal.PtrToStructure<ServiceConfig>(buffer).BinaryPath), exeName);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
            if (handle != IntPtr.Zero) CloseServiceHandle(handle);
            CloseServiceHandle(manager);
        }
    }

    /// <summary>Komut satırından dosya yolu; çalışan sürecin adıyla tutmuyorsa null.</summary>
    internal static string? ParseServiceImage(string? command, string exeName)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        var end = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        var path = command[0] == '"' ? command[1..].Split('"')[0] : end < 0 ? command.Split(' ')[0] : command[..(end + 4)];
        if (path.StartsWith(@"\??\", StringComparison.Ordinal)) path = path[4..];
        return path.EndsWith("\\" + exeName, StringComparison.OrdinalIgnoreCase) ? path : null;
    }
}
