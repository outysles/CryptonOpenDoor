using System.Net;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Program kendini Windows gibi gösteremesin.</summary>
public class GuvenlikTaklitTests
{
    private const string Win = @"C:\Windows", Signed = "Microsoft Windows (imza geçerli)";

    private static PortRow Row(string? path, string? publisher, string[]? services = null, int port = 5985, string? name = null, PortKind kind = PortKind.Allowed) =>
        Scanner.Row(PortProtocol.Tcp, port, new ProcessDetail(100, name ?? path?[(path.LastIndexOf('\\') + 1)..]) { Path = path, Publisher = publisher, Services = services ?? [] },
            [IPAddress.Any], new Verdict(kind, "Neden."), Win);

    [Theory]
    [InlineData(@"C:\Windows\Temp\zararli.exe", "İmzasız")]                       // herkesin yazabildiği alt klasör
    [InlineData(@"C:\Windows\Temp\kopya.exe", Signed)]                            // Windows aracının adı değişmiş kopyası
    [InlineData(@"C:\Windows\System32\x.exe", "İmza doğrulanamadı")]
    [InlineData(@"C:\Windows\System32\x.exe", null)]
    [InlineData(@"C:\Windows\System32\x.exe", "Microsoft Windows Sahte (imza geçerli)")]
    [InlineData(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", Signed)]
    [InlineData(@"C:\Windows\System32\rundll32.exe", Signed)]
    [InlineData(@"C:\Windows\System32\svchost.exe", Signed)]                      // hizmeti olmayan svchost
    [InlineData(null, null)]                                                      // yolunu saklayan program, Windows'un numarasında
    public void Windowsa_ait_denmez(string? path, string? publisher)
    {
        foreach (var kind in new[] { PortKind.Allowed, PortKind.Uncertain, PortKind.Blocked })
        {
            var advice = Row(path, publisher, name: path == null ? "zararli.exe" : null, kind: kind).Advice;
            Assert.Contains("doğrulayamadık", advice);
            Assert.DoesNotContain("Windows’a ait;", advice);
        }
    }

    [Fact]
    public void Gercek_Windows_programi_taninir()
    {
        Assert.Contains("Windows’a ait;", Row(@"C:\Windows\System32\svchost.exe", Signed, ["WinRM"]).Advice);
        Assert.Contains("Windows’a ait;", Row(@"C:\Windows\System32\dasHost.exe", Signed).Advice);
        Assert.Contains("Windows’a ait;", Row(@"C:\Windows\System32\OpenSSH\sshd.exe", Signed, ["sshd"]).Advice);
        Assert.Contains("Windows’a ait;", Row(null, null, ["WinRM"], name: "svchost.exe").Advice);
        Assert.DoesNotContain("Dikkat", Row(@"c:\windows\system32\SVCHOST.EXE", Signed, ["WinRM"]).Reason);
        Assert.DoesNotContain("Dikkat", Row(null, null, name: "wininit.exe", port: 49665).Reason);
    }

    [Theory]
    [InlineData(@"C:\Users\a\svchost.exe")]
    [InlineData(@"C:\Windows\Temp\lsass.exe")]
    [InlineData(@"C:\a\Isass.exe")]              // büyük I
    [InlineData(@"C:\a\svch0st.exe")]
    [InlineData("C:\\a\\sv\u0441host.exe")]      // Kiril с
    [InlineData("C:\\a\\svchost\u3164.exe")]     // görünmeyen harf
    [InlineData(@"C:\a\svchost.exe (RpcSs, RpcEptMapper)")]
    [InlineData(@"C:\a\svchost.exe.exe")]
    [InlineData(@"C:\a\System")]
    public void Taklit_ad_uyarilir(string path)
    {
        foreach (var kind in Enum.GetValues<PortKind>())
        {
            var row = Row(path, "İmzasız", port: 8080, kind: kind);
            Assert.Contains("taklit ediyor olabilir", row.Reason);
            Assert.Contains("güvenmeyin", row.Advice);
        }
    }

    [Theory]
    [InlineData(@"C:\a\sunucu.exe")]
    [InlineData(@"C:\a\Services.Fatura.exe")]
    [InlineData(@"C:\a\SystemMonitor.exe")]
    [InlineData(@"C:\Program Files\Çağrı\java.exe")]
    public void Siradan_ad_uyarilmaz(string path) => Assert.DoesNotContain("Dikkat", Row(path, "İmzasız", port: 8080).Reason);

    [Fact]
    public void Windows_numarasini_kullanan_baska_program_soylenir() =>
        Assert.Contains("burada başka bir program açmış", Row(@"C:\a\sunucu.exe", "İmzasız", port: 3389).Reason);
}
