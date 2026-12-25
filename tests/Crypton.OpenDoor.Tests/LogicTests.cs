using System.Buffers.Binary;
using System.Net;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Bilgisayara bakmayan testler.</summary>
public class LogicTests
{
    private const string AppPath = @"C:\Uygulama\sunucu.exe";
    private const string PackageSid = "S-1-15-2-111", OwnerSid = "S-1-5-21-1-2-3-1001";
    private static readonly IPAddress Card = IPAddress.Parse("192.168.1.24");
    private static readonly ProcessDetail App = new(100, "sunucu.exe") { Path = AppPath, Services = [], PackageSid = "", IsPackaged = false, UserSid = OwnerSid };
    private static readonly ProcessDetail System = new(4, "System") { Services = [], PackageSid = "", UserSid = "S-1-5-18" };
    private static readonly FirewallProfile Private = new(NetworkProfile.Private, true, false, false), Public = new(NetworkProfile.Public, true, false, false);

    private static FirewallRule Rule(bool allow = true) => new(allow ? "İzin" : "Engel", allow);

    private static Verdict Evaluate(FirewallRule[] rules, int port = 8080, ProcessDetail? process = null, IPAddress? address = null, PortProtocol protocol = PortProtocol.Tcp,
        FirewallProfile[]? profiles = null, Func<FirewallSnapshot, FirewallSnapshot>? firewall = null, PortForward[]? forwards = null, bool forwardsReadable = true)
    {
        process ??= App;
        var snapshot = new FirewallSnapshot(profiles ?? [Private], rules);
        return RuleEvaluator.Evaluate(new Endpoint(protocol, address ?? IPAddress.Any, port, process.Pid), process,
            new SystemSnapshot([], new Dictionary<int, ProcessDetail>(), firewall?.Invoke(snapshot) ?? snapshot) { Forwards = forwardsReadable ? forwards ?? [] : null });
    }

    public static TheoryData<string, FirewallRule, PortKind> RuleTable => new()
    {
        { "kısıtsız", Rule(), PortKind.Allowed },
        { "protokol TCP", Rule() with { Protocol = 6 }, PortKind.Allowed },
        { "protokol UDP", Rule() with { Protocol = 17 }, PortKind.Blocked },
        { "ICMP", Rule() with { Protocol = 1 }, PortKind.Blocked },
        { "profil başka", Rule() with { Profiles = 1 | 4 }, PortKind.Blocked },
        { "profil aynı", Rule() with { Profiles = 2 }, PortKind.Allowed },
        { "program aynı, harf farkı", Rule() with { Application = @"c:\uygulama\SUNUCU.exe" }, PortKind.Allowed },
        { "program değişkenle", Rule() with { Application = @"%OPENDOOR_TEST%\sunucu.exe" }, PortKind.Allowed },
        { "program çözülemeyen değişken", Rule() with { Application = @"%YOK_BOYLE%\sunucu.exe" }, PortKind.Uncertain },
        { "program kısa adla", Rule() with { Application = @"C:\UYGUL~1\sunucu.exe" }, PortKind.Uncertain },
        { "program başka", Rule() with { Application = @"C:\Baska\sunucu.exe" }, PortKind.Blocked },
        { "program System", Rule() with { Application = "System" }, PortKind.Blocked },
        { "hizmet", Rule() with { Service = "TermService" }, PortKind.Blocked },
        { "herhangi bir hizmet", Rule() with { Service = "*" }, PortKind.Blocked },
        { "paket", Rule() with { PackageSid = PackageSid }, PortKind.Blocked },
        { "kullanıcı aynı", Rule() with { UserOwner = OwnerSid }, PortKind.Allowed },
        { "kullanıcı başka", Rule() with { UserOwner = "S-1-5-21-9" }, PortKind.Blocked },
        { "kullanıcı listesi", Rule() with { HasAuthorizedList = true }, PortKind.Uncertain },
        { "IPsec", Rule() with { RequiresIpsec = true }, PortKind.Uncertain },
        { "kablosuz kart", Rule() with { InterfaceTypes = "Wireless" }, PortKind.Uncertain },
        { "bütün kartlar", Rule() with { InterfaceTypes = "All" }, PortKind.Allowed },
        { "seçili kart", Rule() with { HasInterfaces = true }, PortKind.Uncertain },
        { "eksik okunan kural", Rule() with { Incomplete = true }, PortKind.Uncertain },
        { "yerel adres kısıtı", Rule() with { LocalAddresses = "192.168.1.24" }, PortKind.Uncertain },
        { "uzak adres yalnızca IPv6", Rule() with { RemoteAddresses = "fe80::/64" }, PortKind.Blocked },
        { "uzak adres IPv6 yerel ağ", Rule() with { RemoteAddresses = "LocalSubnet6" }, PortKind.Blocked },
        { "uzak adres yalnızca kendisi", Rule() with { RemoteAddresses = "127.0.0.1/255.255.255.255" }, PortKind.Blocked },
        { "bilinmeyen kapı adı", Rule() with { LocalPorts = "Ply2Disc" }, PortKind.Uncertain },
    };

    [Theory, MemberData(nameof(RuleTable))]
    public void Kural_eslestirme_tablosu(string name, FirewallRule rule, PortKind expected)
    {
        Environment.SetEnvironmentVariable("OPENDOOR_TEST", @"C:\Uygulama");
        var verdict = Evaluate([rule]);
        Assert.True(expected == verdict.Kind, $"{name}: {verdict}");
        Assert.Equal(expected == PortKind.Blocked ? null : "İzin", verdict.RuleName);
    }

    [Theory]
    [InlineData(null, 8080, 2)]
    [InlineData("*", 8080, 2)]
    [InlineData("80,443", 443, 2)]
    [InlineData("80, 443", 44, 0)]
    [InlineData("5000-5010", 5000, 2)]
    [InlineData("5000-5010", 5010, 2)]
    [InlineData("5000-5010", 5011, 0)]
    [InlineData("80,5000-5010", 5005, 2)]
    [InlineData("RPC", 49670, 1)]
    [InlineData("RPC", 445, 0)]
    [InlineData("RPC-EPMap", 135, 1)]
    [InlineData("RPC-EPMap", 136, 0)]
    [InlineData("IPHTTPS", 443, 1)]
    [InlineData("IPHTTPS", 445, 0)]
    [InlineData("RPC,49670", 49670, 2)]
    public void Kapi_araligi(string? ports, int port, int expected) => Assert.Equal((Match)expected, RuleEvaluator.MatchPort(ports, port));

    [Fact]
    public void Engel_izinden_once_gelir()
    {
        var both = Evaluate([Rule(), Rule(false)]);
        Assert.Equal((PortKind.Blocked, "Engel", false), (both.Kind, both.RuleName, both.RuleAllows));
        // Kısmi ya da belirsiz engel, izinle birlikteyse kesin konuşulmaz; izin yoksa zaten engellidir.
        foreach (var block in new[] { Rule(false) with { RemoteAddresses = "10.0.0.0/8" }, Rule(false) with { HasInterfaces = true }, Rule(false) with { RemotePorts = "1000-2000" } })
        {
            Assert.Equal(PortKind.Uncertain, Evaluate([Rule(), block]).Kind);
            Assert.Equal(PortKind.Blocked, Evaluate([block]).Kind);
        }
        Assert.Equal(PortKind.Uncertain, Evaluate([Rule() with { RequiresIpsec = true }, Rule(false)]).Kind);
    }

    [Fact]
    public void Sinirli_izin_kimden_oldugunu_soyler()
    {
        var local = Evaluate([Rule() with { RemoteAddresses = "LocalSubnet,10.0.0.5/255.255.255.255" }]);
        Assert.Equal(PortKind.Allowed, local.Kind);
        Assert.Contains("yalnızca şu adreslerden: yerel ağ, 10.0.0.5", local.Reason);
        Assert.DoesNotContain("yalnızca", Evaluate([Rule() with { RemoteAddresses = "LocalSubnet" }, Rule()]).Reason);
        Assert.DoesNotContain("yalnızca", Evaluate([Rule() with { RemoteAddresses = "0.0.0.0/0" }]).Reason);
        var ports = Rule() with { RemotePorts = "67" };
        Assert.Contains("yalnızca karşı taraf belirli kapı numaralarını", Evaluate([ports]).Reason);
        Assert.Contains("yalnızca şu adreslerden: yerel ağ, 10.0.0.5; ya da karşı taraf belirli kapı", Evaluate([ports, Rule() with { RemoteAddresses = "LocalSubnet,10.0.0.5" }]).Reason);
        Assert.Contains("internet adresleri", Evaluate([Rule() with { RemoteAddresses = "Internet" }]).Reason);
        Assert.Contains("kenar geçişi", Evaluate([Rule() with { EdgeTraversal = true }]).Reason);
    }

    [Fact]
    public void Yerel_adres_kisiti_kart_adresiyle_kesinlesir()
    {
        PortKind Kind(string local) => Evaluate([Rule() with { LocalAddresses = local }], address: Card).Kind;
        Assert.Equal(PortKind.Allowed, Kind("192.168.1.24"));
        Assert.Equal(PortKind.Allowed, Kind("192.168.0.0/255.255.0.0"));
        Assert.Equal(PortKind.Allowed, Kind("192.168.1.20-192.168.1.30"));
        Assert.Equal(PortKind.Blocked, Kind("192.168.1.25"));
        Assert.Equal(PortKind.Uncertain, Kind("LocalSubnet"));
        Assert.Equal(PortKind.Uncertain, Kind("192.168.1.0/255.0.255.0"));
    }

    [Fact]
    public void IPv6_kurali_IPv6_kapisina_uyar()
    {
        var rule = Rule() with { RemoteAddresses = "fe80::/64" };
        Assert.Contains("fe80::/64", Evaluate([rule], address: IPAddress.IPv6Any).Reason);
        Assert.Equal(PortKind.Blocked, Evaluate([Rule() with { RemoteAddresses = "10.0.0.0/8" }], address: IPAddress.IPv6Any).Kind);
        var card = IPAddress.Parse("2001:db8::5");
        Assert.Equal(PortKind.Allowed, Evaluate([Rule() with { LocalAddresses = "2001:db8::/32" }], address: card).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([Rule() with { LocalAddresses = "2001:db9::/32" }], address: card).Kind);
        Assert.Equal(PortKind.LocalOnly, Evaluate([Rule()], address: IPAddress.IPv6Loopback).Kind);
        Assert.Equal(PortKind.LocalOnly, Evaluate([Rule()], address: IPAddress.Parse("127.0.0.53")).Kind);
    }

    [Fact]
    public void Hizmet_ve_System_kurallari()
    {
        ProcessDetail Host(params string[]? services) => new(200, "svchost.exe") { Path = @"C:\Windows\System32\svchost.exe", Services = services, PackageSid = "" };
        var rule = Rule() with { Service = "TermService" };
        Assert.Equal(PortKind.Allowed, Evaluate([rule], process: Host("TermService")).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([rule], process: Host("Baska", "TermService")).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([rule], process: Host(null)).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([rule], process: Host("TermService_1a2b")).Kind);
        Assert.Equal(PortKind.Allowed, Evaluate([Rule() with { Service = "*" }], process: Host("X")).Kind);
        Assert.Equal(PortKind.Allowed, Evaluate([Rule() with { Application = "System" }], process: System).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([Rule() with { Application = AppPath }], process: System).Kind);
    }

    [Fact]
    public void Paket_kurali_yalnizca_o_pakete_uyar()
    {
        var rule = Rule() with { PackageSid = PackageSid };
        Assert.Equal(PortKind.Allowed, Evaluate([rule], process: App with { PackageSid = PackageSid }).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([rule], process: App with { PackageSid = "S-1-15-2-222" }).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([rule], process: App with { PackageSid = null }).Kind);
    }

    /// <summary>Windows 11'de "MicrosoftWindows.Client.CBS" gibi kurallar COM'da her programa izin veriyor gibi görünür.</summary>
    [Fact]
    public void COMda_paketi_gorunmeyen_kural_her_programa_izin_sayilmaz()
    {
        FirewallReader.StoredRule[] Stored(params string[] texts) => texts.Select(FirewallReader.ParseStoredRule).OfType<FirewallReader.StoredRule>().ToArray();
        const string Package = "v2.33|Action=Allow|Active=TRUE|Dir=In|Name=x|LUOwn=" + OwnerSid + "|PFN=Ornek_abc|", Plain = "v2.33|Action=Allow|Active=TRUE|Dir=In|LUOwn=" + OwnerSid + "|";
        var rule = Rule() with { UserOwner = OwnerSid };
        const string Other = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=17|";
        PortKind Kind(FirewallRule r, params string[] texts) => Evaluate([FirewallReader.CheckHidden(r, Stored(texts))!]).Kind;

        Assert.Equal(PortKind.Blocked, Kind(rule, Package));
        Assert.Equal(PortKind.Blocked, Kind(rule, Package.Replace("PFN=Ornek_abc", "AppPkgId=" + PackageSid)));
        Assert.Equal(PortKind.Uncertain, Kind(rule, Package, Plain));
        Assert.Equal(PortKind.Uncertain, Kind(rule));
        Assert.Equal(PortKind.Allowed, Kind(rule with { Application = AppPath }, Plain + "App=" + AppPath + "|"));
        // Ham kaydı bulunamayan kural kesin sayılmaz.
        Assert.Equal(PortKind.Uncertain, Kind(Rule(), Other));
        Assert.Equal(PortKind.Uncertain, Kind(rule with { Application = AppPath }, Other));
        Assert.Equal(PortKind.Allowed, Kind(Rule() with { Protocol = 6 }, Package, "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|"));
        var hidden = Rule() with { HasHiddenPackage = true };
        Assert.Equal(PortKind.Uncertain, Evaluate([hidden], process: App with { IsPackaged = true }).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([hidden], process: App with { IsPackaged = null }).Kind);
        Assert.Empty(Stored("", "v2|Dir=Out|Active=TRUE|", "v2|Dir=In|Active=FALSE|"));
    }

    /// <summary>Varsayılan "WFD Driver-only" kuralı COM'da System'in bütün kapılarına izin gibi görünür.</summary>
    [Fact]
    public void Wifi_Direct_kurali_ag_izni_sayilmaz()
    {
        const string Wifi = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=System|Name=x|TTK2_27=WFDKmDriver|", Plain = "v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|App=System|";
        FirewallRule? Check(FirewallRule rule, params string[] texts) => FirewallReader.CheckHidden(rule, texts.Select(FirewallReader.ParseStoredRule).OfType<FirewallReader.StoredRule>().ToList());
        var rule = Rule() with { Protocol = 6, Application = "System", LocalPorts = "*" };
        Assert.Null(Check(rule, Wifi));
        // UPnP gibi başka anahtarlar sıradan ağdan da gelir: atlanırsa kapı yanlışlıkla "engelli" görünür.
        foreach (var keyword in new[] { "TTK2_27=UPnP", "TTK=ProxSharing" })
        {
            Assert.True(Check(rule, Wifi.Replace("TTK2_27=WFDKmDriver", keyword))!.Incomplete);
            Assert.True(Check(rule, Wifi, Wifi.Replace("TTK2_27=WFDKmDriver", keyword))!.Incomplete);
        }
        Assert.True(Check(rule, Wifi, Plain)!.Incomplete);
        Assert.True(Check(rule with { Allow = false }, Wifi)!.Incomplete);
        Assert.Equal(rule, Check(rule, Plain));
        var smb = rule with { LocalPorts = "445" };
        Assert.Equal(smb, Check(smb, Wifi, Plain + "LPort=445|"));
        // Başka kapının gizli koşulu bu kuralı şüpheli yapmaz; ad içeren kapılar ayırt edilemez.
        Assert.Equal(smb, Check(smb, Plain + "LPort=2869|TTK2_27=UPnP|", Plain + "LPort=445|"));
        Assert.True(Check(smb, Plain + "LPort2_10=RPC|TTK2_27=UPnP|", Plain + "LPort=445|")!.Incomplete);
        var many = rule with { LocalPorts = "80, 5000-5010" };
        Assert.Equal(many, Check(many, Plain + "LPort2_10=5000-5010|LPort=80|"));
    }

    [Fact]
    public void Kapanmis_surec_ve_okunamayan_yol()
    {
        var gone = new ProcessDetail(300, null);
        Assert.Equal(PortKind.Allowed, Evaluate([Rule()], process: gone).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([Rule() with { Application = AppPath }], process: gone).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([], process: gone).Kind);
        var noPath = App with { Path = null };
        Assert.Equal(PortKind.Uncertain, Evaluate([Rule() with { Application = AppPath }], process: noPath).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([Rule() with { Application = @"C:\x\baska.exe" }], process: noPath).Kind);

        var row = Assert.Single(Rows([new(PortProtocol.Tcp, IPAddress.Any, 8080, 300)]));
        Assert.Equal(("Program bulunamadı (PID 300)", null, null), (row.ProgramName, row.ProgramPath, row.Publisher));
        Assert.Contains("kapanmış olabilir", row.Reason);
    }

    [Fact]
    public void Ilke_yabanci_duvar_ve_okunamayan_duvar_belirsizdir()
    {
        foreach (var rules in new FirewallRule[][] { [], [Rule()], [Rule(false)] })
        {
            Assert.Equal(PortKind.Uncertain, Evaluate(rules, firewall: f => f with { HasPolicy = true }).Kind);
            Assert.Equal(PortKind.Uncertain, Evaluate(rules, firewall: f => f with { OtherFirewalls = ["Örnek Duvar"] }).Kind);
            Assert.Equal(PortKind.Uncertain, Evaluate(rules, firewall: f => f with { Readable = false }).Kind);
            Assert.Equal(PortKind.Uncertain, Evaluate(rules, profiles: []).Kind);
        }
        Assert.Equal(PortKind.LocalOnly, Evaluate([], address: IPAddress.Loopback, firewall: f => f with { HasPolicy = true }).Kind);
    }

    [Fact]
    public void Profil_ayarlari()
    {
        Assert.Equal(PortKind.Blocked, Evaluate([]).Kind);
        Assert.Equal(PortKind.Allowed, Evaluate([], profiles: [Private with { AllowByDefault = true }]).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([Rule()], profiles: [Private with { BlockAll = true }]).Kind);
        var off = Evaluate([Rule(false)], profiles: [Private with { Enabled = false }]);
        Assert.Equal(PortKind.Allowed, off.Kind);
        Assert.Contains("korumuyor", off.Reason);
    }

    [Fact]
    public void Birden_cok_etkin_profil_ayri_degerlendirilir()
    {
        var rule = Rule() with { Profiles = 2 };
        Assert.Equal(PortKind.Allowed, Evaluate([rule], profiles: [Public, Private]).Kind);
        Assert.Contains("Diğer etkin ağ", Evaluate([rule], profiles: [Public, Private]).Reason);
        Assert.Equal(PortKind.Uncertain, Evaluate([rule], profiles: [Public, Private], address: Card).Kind);
        Assert.Equal(PortKind.Allowed, Evaluate([Rule()], profiles: [Public, Private], address: Card).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([], profiles: [Public, Private], address: Card).Kind);
    }

    [Fact]
    public void Docker_ve_yonlendirme_belirsizdir()
    {
        Assert.Equal(PortKind.Uncertain, Evaluate([Rule()], process: App with { Name = "com.docker.backend.exe" }).Kind);
        PortForward[] forwards = [new(8080, 9000)];
        Assert.Equal(PortKind.Uncertain, Evaluate([Rule()], forwards: forwards).Kind);
        Assert.Equal(PortKind.Uncertain, Evaluate([], 9000, address: IPAddress.Loopback, forwards: forwards).Kind);
        Assert.Equal(PortKind.LocalOnly, Evaluate([], 9000, address: IPAddress.Loopback, protocol: PortProtocol.Udp, forwards: forwards).Kind);
        // Yönlendirmeler okunamadıysa yerel TCP kapısı için de kesin konuşulmaz; UDP'de yönlendirme yoktur.
        foreach (var address in new[] { IPAddress.Loopback, IPAddress.Any }) Assert.Equal(PortKind.Uncertain, Evaluate([], address: address, forwardsReadable: false).Kind);
        Assert.Equal(PortKind.Blocked, Evaluate([], protocol: PortProtocol.Udp, forwardsReadable: false).Kind);
        Assert.Equal(new PortForward(8080, 80), WindowsSource.ParseForward("0.0.0.0/8080", "127.0.0.1/80"));
        Assert.Null(WindowsSource.ParseForward("bozuk", null));
    }

    private static IReadOnlyList<PortRow> Rows(Endpoint[] endpoints, params FirewallRule[] rules) => Scanner.BuildRows(
        new SystemSnapshot(endpoints, new Dictionary<int, ProcessDetail> { [100] = App, [4] = System }, new FirewallSnapshot([Private], rules)));

    [Fact]
    public void Ayni_sonuc_birlesir_farkli_sonuc_ayri_kalir()
    {
        Endpoint[] dual = [new(PortProtocol.Tcp, IPAddress.IPv6Any, 8080, 100), new(PortProtocol.Tcp, IPAddress.Any, 8080, 100)];
        var row = Assert.Single(Rows(dual, Rule()));
        Assert.Equal(("Tüm adresler", "0.0.0.0 (tüm ağ kartları), :: (tüm ağ kartları, IPv6)"), (row.AddressShort, row.AddressText));
        Assert.Equal([PortKind.Allowed, PortKind.Blocked], Rows(dual, Rule() with { RemoteAddresses = "10.0.0.0/8" }).Select(r => r.Kind));
        Assert.Equal(2, Rows([dual[1], dual[1] with { Pid = 4 }]).Count);
        // Aynı programın iki süreci aynı kapıyı paylaşıyorsa ekranda birbirinin aynı iki satır olmaz.
        Assert.Single(Scanner.BuildRows(new SystemSnapshot([dual[1], dual[1] with { Pid = 101 }],
            new Dictionary<int, ProcessDetail> { [100] = App, [101] = App with { Pid = 101 } }, new FirewallSnapshot([Private], []))));
        Assert.Equal("Tüm adresler (IPv6)", Rows([dual[0]])[0].AddressShort);
        Assert.Equal("192.168.1.24 +1", Rows([dual[0] with { Address = Card }, dual[0] with { Address = IPAddress.Parse("10.0.0.2") }])[0].AddressShort);
    }

    [Fact]
    public void Satirlar_sirali_gelir_gecici_UDP_sonda()
    {
        var rows = Rows([new(PortProtocol.Tcp, IPAddress.Loopback, 80, 100), new(PortProtocol.Udp, IPAddress.Any, 50000, 100), new(PortProtocol.Tcp, IPAddress.Any, 60000, 100), new(PortProtocol.Tcp, IPAddress.Any, 445, 4)]);
        Assert.Equal(["445", "60000", "50000", "80"], rows.Select(r => r.PortText));
        Assert.Equal([false, false, true, false], rows.Select(r => r.IsEphemeral));
        Assert.Contains("Windows’un kendisi", rows[0].Reason);
    }

    [Fact]
    public void Windows_kapilarinda_kapat_denmez()
    {
        foreach (var rules in new FirewallRule[][] { [], [Rule()], [Rule() with { RequiresIpsec = true }] })
            foreach (var port in new[] { 135, 445 })
            {
                var advice = Rows([new(PortProtocol.Tcp, IPAddress.Any, port, 4)], rules).Single().Advice;
                Assert.Contains("kendiniz", advice);
                Assert.DoesNotContain("kaldırmayı", advice);
            }
    }

    [Fact]
    public void Kapi_tablosu_cozulur()
    {
        static byte[] Table(params byte[][] rows)
        {
            var count = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(count, rows.Length);
            return [.. count, .. rows.SelectMany(r => r), .. new byte[100]];
        }
        byte[] loopback6 = [.. new byte[15], 1];
        Assert.Equal([new(PortProtocol.Tcp, IPAddress.Loopback, 1433, 258)],
            PortTableReader.Parse(Table([2, 0, 0, 0, 127, 0, 0, 1, 5, 0x99, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 1, 0, 0]), PortProtocol.Tcp, PortTableReader.IPv4));
        Assert.Equal([new(PortProtocol.Tcp, IPAddress.IPv6Loopback, 445, 4)],
            PortTableReader.Parse(Table([.. loopback6, 0, 0, 0, 0, 1, 0xBD, 0, 0, .. new byte[24], 2, 0, 0, 0, 4, 0, 0, 0]), PortProtocol.Tcp, PortTableReader.IPv6));
        Assert.Equal([new(PortProtocol.Udp, IPAddress.Any, 53, 7), new(PortProtocol.Udp, Card, 65535, 8)],
            PortTableReader.Parse(Table([0, 0, 0, 0, 0, 53, 0, 0, 7, 0, 0, 0], [192, 168, 1, 24, 255, 255, 0, 0, 8, 0, 0, 0]), PortProtocol.Udp, PortTableReader.IPv4));
        Assert.Equal([new(PortProtocol.Udp, IPAddress.IPv6Loopback, 53, 7)],
            PortTableReader.Parse(Table([.. loopback6, 0, 0, 0, 0, 0, 53, 0, 0, 7, 0, 0, 0]), PortProtocol.Udp, PortTableReader.IPv6));
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\A\\a.exe\" -x", "a.exe", @"C:\Program Files\A\a.exe")]
    [InlineData(@"C:\Program Files\A\a.exe -k grup", "A.EXE", @"C:\Program Files\A\a.exe")]
    [InlineData(@"\??\C:\A\a.exe", "a.exe", @"C:\A\a.exe")]
    [InlineData(@"C:\A\b.exe", "a.exe", null)]
    [InlineData("", "a.exe", null)]
    [InlineData("\"", "a.exe", null)]
    public void Hizmet_yolu_komut_satirindan_cikar(string command, string name, string? expected) => Assert.Equal(expected, ProcessResolver.ParseServiceImage(command, name));

    [Fact]
    public void Uyarilar_duruma_gore_cikar()
    {
        var off = new FirewallSnapshot([Public with { Enabled = false }], []);
        Assert.Equal(["Güvenlik duvarı kapalı", "Yönetici değil"], Texts.Notices(off, false).Select(n => n.Title));
        Assert.Equal("Ortak ağ profilinde Windows duvarı bu bilgisayarı korumuyor.", Texts.Notices(off, true).Single().Text);
        Assert.Equal(["Başka güvenlik duvarı var"], Texts.Notices(off with { OtherFirewalls = ["Örnek"] }, true).Select(n => n.Title));
        Assert.Equal(["İlke kuralı var"], Texts.Notices(new([Public], []) { HasPolicy = true }, true).Select(n => n.Title));
        Assert.Empty(Texts.Notices(new([Public], []), true));
    }

    [Fact]
    public void Rapor_kacislari_ve_notlari()
    {
        var bad = App with { Name = "=CMD|calc.exe", Path = "C:\\<script>alert(1)</script>\u202Egnp.exe", Services = [] };
        var rows = Scanner.BuildRows(new SystemSnapshot([new(PortProtocol.Tcp, IPAddress.Any, 8080, 100)], new Dictionary<int, ProcessDetail> { [100] = bad },
            new FirewallSnapshot([Private], [new("<b>kural</b>\"; @SUM(1)", true)])));
        var report = new Report(rows, [new("Uyarı", "<i>metin</i>")], new DateTime(2026, 1, 2, 3, 4, 0), IsDemo: true);
        var html = ReportWriter.ToHtml(report);
        Assert.DoesNotContain("<script>", html);
        Assert.DoesNotContain("<b>kural", html);
        Assert.DoesNotContain("<i>", html);
        Assert.False(html.Contains('\u202E'));
        Assert.Contains("Örnek veri", html);
        var csv = ReportWriter.ToCsv(report);
        Assert.Contains("\"'=CMD|calc.exe\"", csv);
        Assert.Contains("\"\";' @SUM(1)\"", csv);
        foreach (var limit in Texts.Limits)
        {
            Assert.Contains(limit, WebUtility.HtmlDecode(html));
            Assert.Contains(limit, csv);
        }
        Assert.Contains("güvenli demek değildir", csv);

        var path = Path.Combine(Path.GetTempPath(), $"opendoor-{Guid.NewGuid():N}.csv");
        try
        {
            ReportWriter.Write(report, path);
            Assert.Equal([0xEF, 0xBB, 0xBF], File.ReadAllBytes(path)[..3]);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public void Ornek_veri_on_kapi_ve_dort_tur_gosterir()
    {
        var scan = Scanner.Scan(new DemoSource());
        Assert.Equal(10, scan.Rows.Count);
        Assert.Equal((3, 2, 3, 2), (Count(PortKind.Allowed), Count(PortKind.Uncertain), Count(PortKind.Blocked), Count(PortKind.LocalOnly)));
        Assert.Equal("1433", scan.Rows[0].PortText);
        Assert.Single(scan.Rows, r => r.IsEphemeral);
        Assert.All(scan.Rows, r => Assert.DoesNotContain("internete açık", r.Reason + r.Advice));
        int Count(PortKind kind) => scan.Rows.Count(r => r.Kind == kind);
    }

    [Fact]
    public void Kapi_rehberi_dolu_ve_kisa()
    {
        Assert.InRange(PortGuide.All.Count(), 40, 70);
        Assert.All(PortGuide.All, p => Assert.True(p.Purpose.Length is > 3 and <= 40 && p.Guide.EndsWith('.'), p.Purpose));
        Assert.Equal("Ornek.Uygulama", FirewallReader.DisplayName("@{Ornek.Uygulama_1.0_x64__abc?ms-resource://x}"));
    }
}
