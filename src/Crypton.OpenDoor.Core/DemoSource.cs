using System.Net;

namespace Crypton.OpenDoor.Core;

/// <summary>On uydurma kapı. Gerçek taramayla aynı değerlendirmeden geçer, bilgisayara bakmaz.</summary>
public sealed class DemoSource : ISystemSource
{
    private const string Windows = "Microsoft Windows" + WinTrust.ValidMark;

    public SystemSnapshot Read(IProgress<string>? progress, CancellationToken ct)
    {
        var system32 = Environment.ExpandEnvironmentVariables(@"%SystemRoot%\System32\");
        ProcessDetail App(int pid, string name, string folder, string? publisher, params string[] services) =>
            new(pid, name) { Path = folder + name, Publisher = publisher, Services = services, PackageSid = "", IsPackaged = false, UserSid = "" };
        ProcessDetail[] processes =
        [
            new(ProcessDetail.SystemPid, "System") { Publisher = ProcessResolver.SystemPublisher, Services = [], PackageSid = "", IsPackaged = false, UserSid = "" },
            App(1020, "svchost.exe", system32, Windows, "RpcEptMapper", "RpcSs"),
            App(1240, "svchost.exe", system32, Windows, "TermService"),
            App(3310, "sqlservr.exe", @"C:\Program Files\Microsoft SQL Server\MSSQL16.DENEME\MSSQL\Binn\", "Microsoft Corporation" + WinTrust.ValidMark, "MSSQL$DENEME"),
            App(4120, "java.exe", @"C:\Deneme\sunucu\bin\", "İmzasız"),
            App(4480, "com.docker.backend.exe", @"C:\Program Files\Docker\Docker\", "Docker Inc" + WinTrust.ValidMark),
            App(5210, "mysqld.exe", @"C:\Deneme\mysql\bin\", "İmzasız"),
            App(5332, "postgres.exe", @"C:\Program Files\PostgreSQL\17\bin\", "İmzasız", "postgresql"),
            App(6104, "notlar.exe", @"C:\Program Files\Ornek Notlar\", "Örnek Yazılım" + WinTrust.ValidMark),
        ];
        var any = IPAddress.Any;
        Endpoint[] endpoints =
        [
            new(PortProtocol.Tcp, any, 1433, 3310), new(PortProtocol.Tcp, IPAddress.IPv6Any, 1433, 3310),
            new(PortProtocol.Tcp, any, 3389, 1240), new(PortProtocol.Tcp, IPAddress.IPv6Any, 3389, 1240),
            new(PortProtocol.Tcp, IPAddress.Parse("192.168.1.24"), 8080, 4120),
            new(PortProtocol.Tcp, any, 135, 1020), new(PortProtocol.Tcp, IPAddress.IPv6Any, 135, 1020),
            new(PortProtocol.Tcp, any, 3000, 4480),
            new(PortProtocol.Tcp, any, 445, ProcessDetail.SystemPid), new(PortProtocol.Tcp, IPAddress.IPv6Any, 445, ProcessDetail.SystemPid),
            new(PortProtocol.Tcp, any, 3306, 5210),
            new(PortProtocol.Tcp, IPAddress.Loopback, 5432, 5332), new(PortProtocol.Tcp, IPAddress.IPv6Loopback, 5432, 5332),
            new(PortProtocol.Tcp, IPAddress.Loopback, 7070, 6104),
            new(PortProtocol.Udp, any, 54321, 6104),
        ];
        FirewallRule[] rules =
        [
            new("SQL Server deneme", true) { Protocol = 6, LocalPorts = "1433" },
            new("Uzak Masaüstü (TCP-Gelen)", true) { Protocol = 6, LocalPorts = "3389", Service = "TermService", RemoteAddresses = "LocalSubnet" },
            new("Java deneme sunucusu", true) { Protocol = 6, LocalPorts = "8000-8100" },
            new("RPC uç nokta eşleştiricisi", true) { Protocol = 6, LocalPorts = "RPC-EPMap" },
            new("MySQL dışarıya kapalı", false) { Protocol = 6, LocalPorts = "3306" },
        ];
        var firewall = new FirewallSnapshot([new(NetworkProfile.Private, Enabled: true, BlockAll: false, AllowByDefault: false)], rules);
        return new SystemSnapshot(endpoints, processes.ToDictionary(p => p.Pid), firewall);
    }
}
