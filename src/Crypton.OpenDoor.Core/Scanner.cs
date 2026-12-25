using System.Net;
using System.Net.Sockets;

namespace Crypton.OpenDoor.Core;

public sealed record ScanResult(IReadOnlyList<PortRow> Rows, FirewallSnapshot Firewall);

/// <summary>Okunan bilgiyi ekrandaki satırlara çevirir.</summary>
public static class Scanner
{
    /// <summary>Windows'un geçici kapılara ayırdığı varsayılan aralığın başı.</summary>
    private const int FirstEphemeral = 49152;
    private const int MaxServices = 3, MaxPortsPerProgram = 200;

    public static ScanResult Scan(ISystemSource source, IProgress<string>? progress = null, CancellationToken ct = default)
    {
        var system = source.Read(progress, ct);
        ct.ThrowIfCancellationRequested();
        return new ScanResult(BuildRows(system, ct), system.Firewall);
    }

    /// <summary>Satırlar baştan sıralı verilir: tür, geçici UDP en sonda, kapı numarası.</summary>
    internal static IReadOnlyList<PortRow> BuildRows(SystemSnapshot system, CancellationToken ct = default)
    {
        var all = Group(system, ct);
        // Tek program binlerce kapı açıp öbür satırları boğamasın; kaç kapı açtığı satırlarında yazar.
        var totals = all.CountBy(g => g.Key.Pid).ToDictionary();
        var shown = new Dictionary<int, int>();
        return all.Where(g => (shown[g.Key.Pid] = shown.GetValueOrDefault(g.Key.Pid) + 1) <= MaxPortsPerProgram)
            .Select(g =>
            {
                var row = Row(g.Key.Protocol, g.Key.Port, g.First().Process, g.Select(x => x.Endpoint.Address).Distinct().OrderBy(a => a.AddressFamily).ToList(), g.Key.Verdict);
                var total = totals[g.Key.Pid];
                return total <= MaxPortsPerProgram ? row : row with { Reason = row.Reason + $" Bu program çok sayıda kapı açmış ({total} satır); yalnızca ilk {MaxPortsPerProgram} satırı gösteriyoruz." };
            })
            .Distinct() // aynı programın iki süreci aynı kapıyı paylaşıyor olabilir
            .ToList();
    }

    private static List<IGrouping<(PortProtocol Protocol, int Port, int Pid, Verdict Verdict), (Endpoint Endpoint, ProcessDetail Process, Verdict Verdict)>> Group(SystemSnapshot system, CancellationToken ct) => system.Endpoints
        .Select(e => (Endpoint: e, Process: system.Processes.GetValueOrDefault(e.Pid) ?? new ProcessDetail(e.Pid, null)))
        .Select(x =>
        {
            ct.ThrowIfCancellationRequested();
            return (x.Endpoint, x.Process, Verdict: RuleEvaluator.Evaluate(x.Endpoint, x.Process, system));
        })
        // Aynı programın aynı kapısı (IPv4 + IPv6, birden çok ağ kartı) sonucu aynıysa tek satırdır.
        .GroupBy(x => (x.Endpoint.Protocol, x.Endpoint.Port, x.Endpoint.Pid, x.Verdict))
        .OrderBy(g => g.Key.Verdict.Kind).ThenBy(g => IsEphemeral(g.Key.Protocol, g.Key.Port)).ThenBy(g => g.Key.Port).ThenBy(g => g.Key.Protocol).ThenBy(g => g.Key.Pid)
        .ToList();

    private static bool IsEphemeral(PortProtocol protocol, int port) => protocol == PortProtocol.Udp && port >= FirstEphemeral && PortGuide.Find(protocol, port) == null;

    internal static PortRow Row(PortProtocol protocol, int port, ProcessDetail process, List<IPAddress> addresses, Verdict verdict, string? windowsFolder = null)
    {
        windowsFolder ??= Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var info = PortGuide.Find(protocol, port);
        var ephemeral = IsEphemeral(protocol, port);
        // Yolu okunamayan program kapıyı Windows numarasıyla açtı diye Windows sayılmaz; kayıtlı hizmet olması gerekir.
        var windows = ProgramTrust.IsWindowsPart(process, windowsFolder) || (info?.Windows == true && process.Path == null && process.Services is { Count: > 0 });
        var imitates = ProgramTrust.ImitatesWindows(process, windowsFolder);
        var unproven = !windows && (process.Path == null ? info?.Windows == true || ProgramTrust.HasCoreName(process) : ProgramTrust.IsUnder(process.Path, windowsFolder));
        var purpose = info?.Purpose ?? (ephemeral ? "Geçici UDP kapısı"
            : windows && port >= FirstEphemeral ? "Windows’un iç iletişim kapısı"
            : process.Pid == ProcessDetail.SystemPid ? "Windows üzerinden açılan kapı" : "Bilinmeyen kapı");
        var reason = verdict.Reason;
        if (process.Pid == ProcessDetail.SystemPid) reason += " Kapıyı Windows’un kendisi (System) açık tutuyor; onu kullanan başka bir program varsa burada görünmez.";
        else if (process.Name == null) reason += " Program tarama sırasında kapanmış olabilir.";
        if (imitates) reason += " Dikkat: programın adı bir Windows programına benziyor ama yeri ya da yazılışı farklı; Windows’u taklit ediyor olabilir.";
        else if (info?.Windows == true && process.Path != null && !windows && !unproven) reason += " Bu numarayı genelde Windows kullanır; burada başka bir program açmış.";
        if (ephemeral) reason += " Program bu UDP kapısını kısa süreliğine açmış olabilir.";
        return new PortRow(verdict.Kind, Texts.Kind(verdict.Kind), port.ToString(), protocol == PortProtocol.Tcp ? "TCP" : "UDP", purpose,
            ProgramName(process), process.Path == null ? null : Texts.SafePath(process.Path), process.Publisher == null ? null : Texts.Safe(process.Publisher),
            ShortAddress(addresses), string.Join(", ", addresses.Select(LongAddress)),
            verdict.RuleAllows ? (verdict.Kind == PortKind.Uncertain ? "İlgili izin kuralı" : "İzin veren kural") : "Engelleyen kural", verdict.RuleName,
            reason, imitates ? "Bu programı BT ekibinize gösterin; ne olduğu anlaşılmadan güvenmeyin."
                : unproven && verdict.Kind != PortKind.LocalOnly ? "Kapının Windows’a ait olduğunu doğrulayamadık. Kendiniz bir şey silmeden BT ekibinize gösterin."
                : Advice(verdict.Kind, windows, ephemeral), info?.Guide, ephemeral);
    }

    private static string ProgramName(ProcessDetail process)
    {
        if (process.Name == null) return $"Program bulunamadı (PID {process.Pid})";
        var name = Texts.Safe(process.Name);
        return process.Services is { Count: > 0 } services && process.Name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)
            ? $"{name} ({Texts.List(services.Select(Texts.Safe).ToList(), MaxServices, "hizmet")})" : name;
    }

    private static string ShortAddress(List<IPAddress> addresses)
    {
        if (addresses.Contains(IPAddress.Any)) return "Tüm adresler";
        if (addresses.Contains(IPAddress.IPv6Any)) return "Tüm adresler (IPv6)";
        return addresses.Count == 1 ? addresses[0].ToString() : $"{addresses[0]} +{addresses.Count - 1}";
    }

    private static string LongAddress(IPAddress address) =>
        AddressSpec.IsWildcard(address) ? $"{address} ({(address.AddressFamily == AddressFamily.InterNetwork ? "tüm ağ kartları" : "tüm ağ kartları, IPv6")})"
        : IPAddress.IsLoopback(address) ? $"{address} (bu bilgisayar)" : address.ToString();

    private static string Advice(PortKind kind, bool windows, bool ephemeral) => kind switch
    {
        PortKind.LocalOnly => "Bir şey yapmanız gerekmiyor.",
        PortKind.Blocked => windows ? "Şimdilik bir şey yapmanız gerekmiyor. Kapı Windows’a ait; ayarını kendiniz değiştirmeyin."
            : "Acil bir şey yok. Bu programı kullanmıyorsanız kaldırmayı düşünün; duvar kuralı değişirse kapıya ulaşılabilir.",
        _ when windows => "Bu kapı Windows’a ait; kendiniz kapatmayın. Ağdan kullanılması gerekiyor mu diye BT ekibinize danışın.",
        _ when ephemeral => "Çoğu zaman önemsizdir. Programı tanımıyorsanız BT ekibinize sorun.",
        PortKind.Uncertain => "Programı tanıyor musunuz bakın. Ağdan ulaşılıp ulaşılamadığını BT ekibinizle netleştirin.",
        _ => "Bu programa ağdaki başka cihazların bağlanması gerekiyor mu? Gerekmiyorsa ağ erişimini kapatmak için BT ekibinize danışın.",
    };
}
