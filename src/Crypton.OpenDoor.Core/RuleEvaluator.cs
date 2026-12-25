using System.Net;

namespace Crypton.OpenDoor.Core;

/// <summary>Sıra önemlidir: koşulların en zayıfı kuralın sonucudur.</summary>
internal enum Match { No, Maybe, Yes }

public sealed record Verdict(PortKind Kind, string Reason, string? RuleName = null, bool RuleAllows = true);

/// <summary>
/// Kapıyı duvar kurallarıyla karşılaştırır; hiçbir şey okumaz ve değiştirmez.
/// Kesin olmayan her eşleşme sonucu "belirsiz" yapar.
/// </summary>
public static class RuleEvaluator
{
    private const int MaxNames = 2, MaxAddresses = 4;
    private static readonly string[] Containers = ["com.docker.backend.exe", "dockerd.exe", "docker-proxy.exe", "vpnkit.exe", "wslrelay.exe", "wslhost.exe", "wslservice.exe"];

    private sealed record Hit(FirewallRule Rule, Match Match, IReadOnlyList<string> Limit);

    public static Verdict Evaluate(Endpoint endpoint, ProcessDetail process, SystemSnapshot system)
    {
        var firewall = system.Firewall;
        if (IPAddress.IsLoopback(endpoint.Address))
            return endpoint.Protocol == PortProtocol.Tcp && system.Forwards?.Any(f => f.TargetPort == endpoint.Port) != false
                ? new(PortKind.Uncertain, "Program yalnızca bu bilgisayarın içinde bekliyor ama bir kapı yönlendirmesi (portproxy) bu kapıya bağlantı aktarıyor olabilir.")
                : new(PortKind.LocalOnly, "Program yalnızca bu bilgisayarın kendi içinden gelen bağlantıları bekliyor. Ağdan ona doğrudan ulaşılamaz.");

        if (!firewall.Readable) return new(PortKind.Uncertain, "Windows güvenlik duvarı ayarlarını okuyamadık; izin var mı bilmiyoruz.");
        if (firewall.ActiveProfiles.Count == 0) return new(PortKind.Uncertain, "Etkin ağ profilini bulamadık; hangi kuralların geçerli olduğunu bilmiyoruz.");

        var verdict = Combine(endpoint, firewall.ActiveProfiles.Select(p => (p.Profile, Verdict: InProfile(endpoint, process, p, firewall.Rules))).ToList());

        // Aşağıdakiler yerel kuralların söylediğini geçersiz kılabilir.
        string? doubt = null;
        if (firewall.OtherFirewalls.Count > 0) doubt = $"Bu bilgisayarda başka bir güvenlik duvarı var ({string.Join(", ", firewall.OtherFirewalls)}); onun kurallarını göremiyoruz.";
        else if (firewall.HasPolicy) doubt = "Kurumunuzun güvenlik duvarı ilkesi var; o kuralları tam göremediğimiz için kesin konuşamıyoruz.";
        else if (process.Name != null && Containers.Contains(process.Name, StringComparer.OrdinalIgnoreCase)
            && !(verdict.Kind == PortKind.Allowed && ProgramTrust.HasBadSignature(process))) // imzasız program bu adla izinli kapısını gizleyemesin
            doubt = "Program adına göre kapıyı Docker veya WSL yönlendiriyor; arkasındaki programı ve gerçek erişimi buradan göremiyoruz.";
        else if (endpoint.Protocol == PortProtocol.Tcp && system.Forwards?.Any(f => f.ListenPort == endpoint.Port) == true) doubt = "Bu kapı bir yönlendirme (portproxy) ile başka bir yere aktarılıyor; arkasında ne olduğunu göremiyoruz.";
        else if (endpoint.Protocol == PortProtocol.Tcp && system.Forwards == null) doubt = "Kapı yönlendirmelerini (portproxy) okuyamadık; bu kapının arkasında ne olduğunu bilmiyoruz.";
        if (doubt == null) return verdict;

        var hint = verdict.Kind switch
        {
            PortKind.Allowed => " Windows güvenlik duvarı izin veriyor görünüyor.",
            PortKind.Blocked => " Windows güvenlik duvarında izin görmedik.",
            _ => "",
        };
        return verdict with { Kind = PortKind.Uncertain, Reason = doubt + hint };
    }

    /// <summary>Birden çok etkin profilde ayrı ayrı bakılır; biri izin veriyorsa kapı o ağdan ulaşılabilir görünür.</summary>
    private static Verdict Combine(Endpoint endpoint, List<(NetworkProfile Profile, Verdict Verdict)> results)
    {
        var kind = results.Min(r => r.Verdict.Kind);
        var same = results.Select(r => r.Verdict).Where(v => v.Kind == kind).Distinct().ToList();
        var names = same.Select(v => v.RuleName).OfType<string>().Distinct().ToList();
        var best = same[0] with { Reason = string.Join(" ", same.Select(v => v.Reason).Distinct()), RuleName = names.Count == 0 ? null : string.Join(", ", names) };
        if (kind != PortKind.Allowed || results.All(r => r.Verdict.Kind == kind)) return best;
        if (AddressSpec.IsWildcard(endpoint.Address)) return best with { Reason = best.Reason + " Diğer etkin ağ profilinde sonuç farklı." };
        return best with { Kind = PortKind.Uncertain, Reason = "Etkin ağ profillerinin sonucu farklı ve bu adresin hangisinde olduğunu bilmiyoruz. " + best.Reason };
    }

    private static Verdict InProfile(Endpoint endpoint, ProcessDetail process, FirewallProfile profile, IReadOnlyList<FirewallRule> rules)
    {
        var name = Texts.Profile(profile.Profile);
        if (!profile.Enabled) return new(PortKind.Allowed, $"Windows güvenlik duvarı {name} profilinde kapalı; duvar bu kapıyı korumuyor.");
        if (profile.BlockAll) return new(PortKind.Blocked, $"{name} profilinde “gelen bütün bağlantıları engelle” seçeneği açık; izin kuralları sayılmıyor.");

        var hits = rules.Where(r => (r.Profiles & (int)profile.Profile) != 0).Select(r => Test(r, endpoint, process)).Where(h => h.Match != Match.No).ToList();
        var allow = hits.Where(h => h.Rule.Allow).ToList();
        var block = hits.Where(h => !h.Rule.Allow).ToList();
        var sureAllow = allow.Where(h => h.Match == Match.Yes).ToList();
        var sureBlock = block.Where(h => h.Match == Match.Yes && IsWhole(h)).ToList();

        // Engelleme izinden önce gelir; tek istisna IPsec ile kimliği doğrulanan bağlantıdır.
        if (sureBlock.Count > 0)
            return allow.Any(h => h.Rule.RequiresIpsec)
                ? Named(PortKind.Uncertain, "Bir kural engelliyor ama IPsec isteyen bir izin kuralı da var; hangisinin geçeceğini bilmiyoruz.", sureBlock)
                : Named(PortKind.Blocked, $"{name} profilinde bir kural bu kapıya gelen bağlantıları engelliyor.", sureBlock);

        if (block.Count > 0 && (allow.Count > 0 || profile.AllowByDefault))
            return Named(PortKind.Uncertain, "Bağlantıya izin var ama bir engelleme kuralı da buna kısmen uyuyor olabilir; sonuç kesin değil.", block);

        if (sureAllow.FirstOrDefault(IsWhole) is { } open)
            return Named(PortKind.Allowed, $"{name} profilinde bir kural bu kapıya gelen bağlantılara izin veriyor.{Edge(sureAllow)}", [open, .. sureAllow.Where(h => h != open)]);

        if (profile.AllowByDefault)
            return new(PortKind.Allowed, $"{name} profilinde kurala uymayan gelen bağlantılara varsayılan olarak izin veriliyor.");

        // Sınırlı izin kesin, daha geniş olabilecek izin belirsizse kapsamı söyleyemeyiz.
        if (sureAllow.Count > 0)
            return Named(PortKind.Allowed, $"{name} profilinde izin var, ama {Limits(sureAllow)}.{Edge(sureAllow)}"
                + (allow.Count > sureAllow.Count ? " Başka bir kural daha geniş izin veriyor olabilir." : ""), sureAllow);

        if (allow.Count > 0)
            return Named(PortKind.Uncertain, $"{name} profilinde uyuyor olabilecek bir izin kuralı var ama {Doubt(allow[0].Rule)}", allow);

        return new(PortKind.Blocked, $"{name} profilinde buna izin veren kural görmedik; duvar böyle bağlantıları varsayılan olarak engelliyor.");
    }

    private static bool IsWhole(Hit hit) => hit.Limit.Count == 0 && !HasLimit(hit.Rule.RemotePorts);

    private static Verdict Named(PortKind kind, string reason, List<Hit> hits)
    {
        var names = hits.Select(h => Texts.Safe(h.Rule.Name)).Distinct().ToList();
        return new(kind, reason, Texts.List(names, MaxNames, "kural"), hits[0].Rule.Allow);
    }

    private static string Edge(List<Hit> hits) => hits.Any(h => h.Rule.EdgeTraversal) ? " Kural, NAT arkasına tünelle gelen bağlantıyı (kenar geçişi) da kabul edebilir." : "";

    private static string Limits(List<Hit> hits)
    {
        const string ByPort = "karşı taraf belirli kapı numaralarını kullanıyorsa";
        var addresses = hits.SelectMany(h => h.Limit).Distinct().ToList();
        return addresses.Count == 0 ? "yalnızca " + ByPort
            : "yalnızca şu adreslerden: " + Texts.List(addresses, MaxAddresses, "adres") + (hits.Any(h => h.Limit.Count == 0) ? "; ya da " + ByPort : "");
    }

    private static string Doubt(FirewallRule rule) =>
        rule.RequiresIpsec ? "bağlantının IPsec ile doğrulanmasını istiyor." :
        rule.HasHiddenPackage || !string.IsNullOrEmpty(rule.PackageSid) ? "belirli bir uygulama paketine bağlı; programın o paket olup olmadığını bilemedik." :
        rule.HasAuthorizedList || !string.IsNullOrEmpty(rule.UserOwner) ? "belirli kullanıcılara veya bilgisayarlara bağlı." :
        rule.HasInterfaces || HasLimit(rule.InterfaceTypes, "All") ? "yalnızca belirli ağ kartlarında geçerli." :
        "programa, hizmete, adrese veya kapı numarasına kesin uyduğunu söyleyemiyoruz.";

    private static Hit Test(FirewallRule rule, Endpoint endpoint, ProcessDetail process)
    {
        // Ucuz elemeler önce: binlerce kapı açan bir program taramayı kilitleyemesin.
        if (MatchProtocol(rule, endpoint.Protocol) == Match.No || MatchPort(rule.LocalPorts, endpoint.Port) == Match.No || MatchApplication(rule.Application, process) == Match.No)
            return new Hit(rule, Match.No, []);
        var limit = new AddressSpec(rule.RemoteAddresses).RemoteLimit(endpoint.Address.AddressFamily);
        Match[] conditions =
        [
            limit == null ? Match.No : Match.Yes,
            MatchProtocol(rule, endpoint.Protocol),
            MatchPort(rule.LocalPorts, endpoint.Port),
            MatchApplication(rule.Application, process),
            MatchService(rule.Service, process),
            MatchPackage(rule.PackageSid, process.PackageSid),
            !rule.HasHiddenPackage ? Match.Yes : process.IsPackaged == false ? Match.No : Match.Maybe,
            MatchUser(rule.UserOwner, process.UserSid),
            new AddressSpec(rule.LocalAddresses).MatchLocal(endpoint.Address),
            rule.Incomplete || rule.HasInterfaces || rule.HasAuthorizedList || rule.RequiresIpsec || HasLimit(rule.InterfaceTypes, "All") ? Match.Maybe : Match.Yes,
        ];
        return new Hit(rule, conditions.Min(), limit ?? []);
    }

    private static bool HasLimit(string? value, string any = "*") => !string.IsNullOrWhiteSpace(value) && value != "*" && !value.Equals(any, StringComparison.OrdinalIgnoreCase);

    private static Match MatchProtocol(FirewallRule rule, PortProtocol protocol) =>
        rule.Protocol == FirewallRule.AnyProtocol || rule.Protocol == (protocol == PortProtocol.Tcp ? 6 : 17) ? Match.Yes : Match.No;

    internal static Match MatchPort(string? ports, int port)
    {
        if (!HasLimit(ports)) return Match.Yes;
        var best = Match.No;
        foreach (var part in ports!.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var match = part.Split('-') is [var from, var to] && int.TryParse(from, out var low) && int.TryParse(to, out var high) ? (low <= port && port <= high ? Match.Yes : Match.No)
                : int.TryParse(part, out var single) ? (single == port ? Match.Yes : Match.No)
                : MatchNamedPort(part, port);
            if (match > best) best = match;
        }
        return best;
    }

    /// <summary>Sayı olmayan değerler hiçbir zaman kesin eşleşmez; yalnızca kesin olmayacağı bilinenler elenir.</summary>
    private static Match MatchNamedPort(string name, int port) => name.ToUpperInvariant() switch
    {
        "RPC-EPMAP" => port == 135 ? Match.Maybe : Match.No,
        "IPHTTPS" or "IPHTTPSIN" => port == 443 ? Match.Maybe : Match.No,
        "RPC" => port > 1024 ? Match.Maybe : Match.No,
        _ => Match.Maybe,
    };

    private static Match MatchApplication(string? application, ProcessDetail process)
    {
        if (!HasLimit(application)) return Match.Yes;
        if (application!.Equals("System", StringComparison.OrdinalIgnoreCase)) return process.Pid == ProcessDetail.SystemPid ? Match.Yes : Match.No;
        if (process.Pid == ProcessDetail.SystemPid) return Match.No;
        var expanded = Environment.ExpandEnvironmentVariables(application.Trim('"')).Replace('/', '\\');
        if (process.Path != null && expanded.Equals(process.Path, StringComparison.OrdinalIgnoreCase)) return Match.Yes;
        // Kısa ad (PROGRA~1) ya da çözülemeyen değişken aynı dosyayı gösteriyor olabilir.
        if (expanded.Contains('~') || expanded.Contains('%')) return Match.Maybe;
        if (process.Path != null && expanded.Contains('\\')) return Match.No;
        return process.Name == null || expanded[(expanded.LastIndexOf('\\') + 1)..].Equals(process.Name, StringComparison.OrdinalIgnoreCase) ? Match.Maybe : Match.No;
    }

    private static Match MatchService(string? service, ProcessDetail process)
    {
        if (string.IsNullOrWhiteSpace(service)) return Match.Yes;
        if (process.Services == null) return Match.Maybe;
        if (service == "*") return process.Services.Count > 0 ? Match.Yes : Match.No;
        if (process.Services.Contains(service, StringComparer.OrdinalIgnoreCase))
            return process.Services.Count == 1 ? Match.Yes : Match.Maybe; // kapıyı hangi hizmetin açtığı bilinmiyor
        // Kullanıcıya özel hizmet örneği: "Ad_1a2b3".
        return process.Services.Any(s => s.StartsWith(service + "_", StringComparison.OrdinalIgnoreCase)) ? Match.Maybe : Match.No;
    }

    private static Match MatchPackage(string? rule, string? process)
    {
        if (string.IsNullOrEmpty(rule)) return Match.Yes;
        if (process == null) return Match.Maybe;
        if (process.Length == 0) return Match.No;
        if (rule is "*" or "S-1-15-2-1") return Match.Yes; // bütün uygulama paketleri
        return rule.Equals(process, StringComparison.OrdinalIgnoreCase) ? Match.Yes : Match.No;
    }

    private static Match MatchUser(string? rule, string? process) =>
        string.IsNullOrEmpty(rule) ? Match.Yes : process == null ? Match.Maybe : rule.Equals(process, StringComparison.OrdinalIgnoreCase) ? Match.Yes : Match.No;
}
