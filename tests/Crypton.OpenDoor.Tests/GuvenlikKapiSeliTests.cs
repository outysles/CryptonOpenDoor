using System.Net;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Binlerce kapı açan bir program taramayı ve listeyi kilitleyemesin.</summary>
public class GuvenlikKapiSeliTests
{
    private static SystemSnapshot Flood()
    {
        var endpoints = Enumerable.Range(1024, 60_000).Select(p => new Endpoint(PortProtocol.Tcp, IPAddress.Any, p, 100)).Append(new(PortProtocol.Tcp, IPAddress.Any, 65_100, 200));
        ProcessDetail Program(int pid, string name) => new(pid, name) { Path = @"C:\a\" + name, Services = [], PackageSid = "", IsPackaged = false };
        var rules = Enumerable.Range(1, 400).Select(i => new FirewallRule("k" + i, true) { Protocol = 6, LocalPorts = "1-" + i, RemoteAddresses = "10.0.0.0/8,LocalSubnet" }).ToList();
        return new(endpoints.ToList(), new Dictionary<int, ProcessDetail> { [100] = Program(100, "sel.exe"), [200] = Program(200, "diger.exe") },
            new FirewallSnapshot([new(NetworkProfile.Private, true, false, false)], rules));
    }

    [Fact(Timeout = 60_000)]
    public async Task Liste_sinirli_kalir_ve_toplami_soyler()
    {
        var rows = await Task.Run(() => Scanner.BuildRows(Flood()));
        Assert.Equal(200, rows.Count(r => r.ProgramName == "sel.exe"));
        Assert.All(rows.Where(r => r.ProgramName == "sel.exe"), r => Assert.Contains("60000 satır", r.Reason));
        Assert.DoesNotContain("çok sayıda", Assert.Single(rows, r => r.ProgramName == "diger.exe").Reason);
    }

    [Fact]
    public void Degerlendirme_durdurulabilir() =>
        Assert.ThrowsAny<OperationCanceledException>(() => Scanner.BuildRows(Flood(), new CancellationToken(canceled: true)));
}
