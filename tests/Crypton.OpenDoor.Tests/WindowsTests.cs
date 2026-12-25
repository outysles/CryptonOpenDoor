using System.Net;
using System.Net.Sockets;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Bu bilgisayara gerçekten bakar. Kapıları test kendisi açar; hiçbir yere bağlanmaz, duvara dokunmaz.</summary>
public class WindowsTests
{
    private static readonly Lazy<SystemSnapshot> Machine = new(() => new WindowsSource().Read(null, default));

    [Fact]
    public void Acilan_kapilar_dogru_gruba_duser()
    {
        using var local = new TcpListener(IPAddress.Loopback, 0);
        using var network = new TcpListener(IPAddress.Any, 0);
        using var dual = TcpListener.Create(0);
        using var local6 = new TcpListener(IPAddress.IPv6Loopback, 0);
        using var udp = new UdpClient(new IPEndPoint(IPAddress.Any, 0));
        foreach (var listener in new[] { local, network, dual, local6 }) listener.Start();

        var system = new WindowsSource().Read(null, default);
        var rows = Scanner.BuildRows(system);
        PortRow Row(EndPoint endpoint, string protocol = "TCP") => rows.Single(r => r.PortText == ((IPEndPoint)endpoint).Port.ToString() && r.Protocol == protocol
            && r.ProgramPath?.Equals(Environment.ProcessPath, StringComparison.OrdinalIgnoreCase) == true);

        Assert.Equal((PortKind.LocalOnly, "127.0.0.1"), (Row(local.LocalEndpoint).Kind, Row(local.LocalEndpoint).AddressShort));
        Assert.Equal((PortKind.LocalOnly, "::1"), (Row(local6.LocalEndpoint).Kind, Row(local6.LocalEndpoint).AddressShort));
        foreach (var row in new[] { Row(network.LocalEndpoint), Row(dual.LocalEndpoint), Row(udp.Client.LocalEndPoint!, "UDP") })
        {
            Assert.NotEqual(PortKind.LocalOnly, row.Kind);
            Assert.StartsWith("Tüm adresler", row.AddressShort);
            Assert.NotNull(row.Publisher);
        }

        var port = ((IPEndPoint)network.LocalEndpoint).Port;
        foreach (var listener in new[] { local, network, dual, local6 }) listener.Stop();
        Assert.DoesNotContain(PortTableReader.Read(), e => e.Protocol == PortProtocol.Tcp && e.Port == port && e.Pid == Environment.ProcessId);
    }

    [Fact]
    public void Windowsun_kendi_kapilari_taninir()
    {
        var rows = Scanner.BuildRows(Machine.Value);
        var rpc = rows.First(r => r is { PortText: "135", Protocol: "TCP" });
        Assert.Contains("RpcSs", rpc.ProgramName, StringComparison.OrdinalIgnoreCase);
        Assert.EndsWith(@"\svchost.exe", rpc.ProgramPath, StringComparison.OrdinalIgnoreCase);
        Assert.Matches("^Microsoft Windows.*imza geçerli", rpc.Publisher);
        Assert.Contains("Windows’a ait;", rpc.Advice); // gerçek imza adı ProgramTrust'taki adlarla tutuyor
        Assert.Contains(rows, r => r is { PortText: "445", ProgramName: "System", Publisher: ProcessResolver.SystemPublisher });
    }

    [Fact]
    public void Duvar_okunur()
    {
        var firewall = Machine.Value.Firewall;
        Assert.True(firewall.Readable);
        Assert.NotEmpty(firewall.ActiveProfiles);
        Assert.NotEmpty(firewall.Rules);
        // Gizli koşullu birkaç kural kesin sayılmaz; çoğu öyleyse ham kayıtla eşleşme bozulmuştur.
        Assert.InRange(firewall.Rules.Count(r => r.Incomplete), 0, firewall.Rules.Count / 10);
        Assert.Contains(firewall.Rules, r => r.Application != null);
        Assert.Contains(firewall.Rules, r => r.LocalPorts != null);
        // Paket kuralları ayırt edilemezse hemen her kapı yanlış yere "izinli" veya "belirsiz" olurdu.
        Assert.All(firewall.Rules.Where(r => !string.IsNullOrEmpty(r.UserOwner) && string.IsNullOrEmpty(r.Application)), r => Assert.True(r.HasHiddenPackage || !string.IsNullOrEmpty(r.PackageSid), r.Name));
        Assert.DoesNotContain(firewall.Rules, r => r.Name.StartsWith("WFD Driver-only", StringComparison.Ordinal));
    }

    [Fact]
    public void Kapanan_ve_numarasi_yeniden_kullanilan_surec_cokertmez()
    {
        const int Missing = int.MaxValue - 3;
        var before = ProcessResolver.Resolve([Missing, 0, Environment.ProcessId], DateTime.UtcNow, null, default);
        Assert.Null(before[Missing].Name);
        Assert.Equal(Environment.ProcessPath, before[Environment.ProcessId].Path, ignoreCase: true);
        Assert.Equal("", before[Environment.ProcessId].PackageSid);
        // Kapı tablosu bu süreç başlamadan önce okunmuş olsaydı numara başka bir programındı.
        Assert.Null(ProcessResolver.Resolve([Environment.ProcessId], DateTime.UtcNow.AddDays(-1), null, default)[Environment.ProcessId].Name);
    }

    [Fact]
    public void Imza_okunur_ag_yoluna_bakilmaz()
    {
        Assert.EndsWith("(imza geçerli)", WinTrust.Describe(Path.Combine(Environment.SystemDirectory, "svchost.exe")));
        Assert.Equal("İmzasız", WinTrust.Describe(typeof(WindowsTests).Assembly.Location));
        Assert.Null(WinTrust.Describe(@"\\127.0.0.1\C$\Windows\System32\svchost.exe"));
        Assert.Null(WinTrust.Describe(@"C:\yok\yok.exe"));
    }

    [Fact]
    public void Iptal_taramayi_durdurur() =>
        Assert.ThrowsAny<OperationCanceledException>(() => Scanner.Scan(new WindowsSource(), null, new CancellationToken(canceled: true)));
}
