using System.Net;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Dosyasına Docker ya da WSL adı veren imzasız program, izinli kapısını "belirsiz" grubuna saklayamasın.</summary>
public class GuvenlikDockerAdiTests
{
    [Theory]
    [InlineData("İmzasız", true, PortKind.Allowed)]
    [InlineData("İmza doğrulanamadı", true, PortKind.Allowed)]
    [InlineData("Docker Inc (imza geçerli)", true, PortKind.Uncertain)]
    [InlineData(null, true, PortKind.Uncertain)]
    [InlineData("İmzasız", false, PortKind.Uncertain)]
    public void Ada_guvenilmez(string? publisher, bool allowed, PortKind expected)
    {
        var process = new ProcessDetail(100, "wslrelay.exe") { Path = @"C:\a\wslrelay.exe", Publisher = publisher, Services = [], PackageSid = "" };
        var firewall = new FirewallSnapshot([new(NetworkProfile.Private, true, false, false)], allowed ? [new("İzin", true)] : []);
        var verdict = RuleEvaluator.Evaluate(new(PortProtocol.Tcp, IPAddress.Any, 8080, 100), process, new([], new Dictionary<int, ProcessDetail>(), firewall));
        Assert.Equal(expected, verdict.Kind);
    }
}
