using System.Net;

namespace Crypton.OpenDoor.Core;

public enum PortProtocol { Tcp, Udp }

/// <summary>Sıra, listedeki sıradır: önemli olan üstte.</summary>
public enum PortKind { Allowed, Uncertain, Blocked, LocalOnly }

/// <summary>Bağlantı bekleyen bir kapı. UDP'de dinleme durumu olmadığı için yalnızca açık olduğu bilinir.</summary>
public sealed record Endpoint(PortProtocol Protocol, IPAddress Address, int Port, int Pid);

/// <summary>Null alan "okunamadı" demektir; boş metin ya da boş liste "yok" demektir.</summary>
public sealed record ProcessDetail(int Pid, string? Name)
{
    public const int SystemPid = 4;

    public string? Path { get; init; }
    public IReadOnlyList<string>? Services { get; init; }
    /// <summary>Uygulama kapsayıcısının (AppContainer) SID'i.</summary>
    public string? PackageSid { get; init; }
    public bool? IsPackaged { get; init; }
    public string? UserSid { get; init; }
    public string? Publisher { get; init; }
}

[Flags]
public enum NetworkProfile { Domain = 1, Private = 2, Public = 4 }

public sealed record FirewallProfile(NetworkProfile Profile, bool Enabled, bool BlockAll, bool AllowByDefault);

/// <summary>Etkin bir gelen kural. Null veya "*" kısıt yok demektir.</summary>
public sealed record FirewallRule(string Name, bool Allow)
{
    public const int AnyProtocol = 256;

    public int Protocol { get; init; } = AnyProtocol;
    public int Profiles { get; init; } = int.MaxValue;
    public string? LocalPorts { get; init; }
    public string? RemotePorts { get; init; }
    public string? Application { get; init; }
    public string? Service { get; init; }
    public string? LocalAddresses { get; init; }
    public string? RemoteAddresses { get; init; }
    public string? InterfaceTypes { get; init; }
    public bool HasInterfaces { get; init; }
    public bool EdgeTraversal { get; init; }
    public string? PackageSid { get; init; }
    /// <summary>Kural bir uygulama paketine bağlı ama hangisi olduğunu COM söylemiyor.</summary>
    public bool HasHiddenPackage { get; init; }
    public string? UserOwner { get; init; }
    public bool HasAuthorizedList { get; init; }
    public bool RequiresIpsec { get; init; }
    /// <summary>Kuralın bazı alanları okunamadı; eşleşse bile kesin sayılmaz.</summary>
    public bool Incomplete { get; init; }
}

public sealed record FirewallSnapshot(IReadOnlyList<FirewallProfile> ActiveProfiles, IReadOnlyList<FirewallRule> Rules)
{
    public bool Readable { get; init; } = true;
    public bool HasPolicy { get; init; }
    public IReadOnlyList<string> OtherFirewalls { get; init; } = [];
}

/// <summary>netsh portproxy yönlendirmesi.</summary>
public sealed record PortForward(int ListenPort, int TargetPort);

public sealed record SystemSnapshot(IReadOnlyList<Endpoint> Endpoints, IReadOnlyDictionary<int, ProcessDetail> Processes, FirewallSnapshot Firewall)
{
    /// <summary>Null: yönlendirmeler okunamadı.</summary>
    public IReadOnlyList<PortForward>? Forwards { get; init; } = [];
}

/// <summary>Gerçek bilgisayar ya da örnek veri.</summary>
public interface ISystemSource
{
    SystemSnapshot Read(IProgress<string>? progress, CancellationToken ct);
}

/// <summary>Uyarı şeridindeki bir satır.</summary>
public sealed record Notice(string Title, string Text, bool IsCritical = false, bool CanRestart = false);

/// <summary>Listedeki bir kapı; ekran da rapor da bunu gösterir.</summary>
public sealed record PortRow(PortKind Kind, string KindText, string PortText, string Protocol, string Purpose,
    string ProgramName, string? ProgramPath, string? Publisher, string AddressShort, string AddressText,
    string RuleLabel, string? RuleName, string Reason, string Advice, string? Guide, bool IsEphemeral);
