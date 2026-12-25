using System.Collections;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace Crypton.OpenDoor.Core;

/// <summary>Windows güvenlik duvarını HNetCfg üzerinden okur. Hiçbir özelliğe yazmaz, kural eklemez veya silmez.</summary>
public static class FirewallReader
{
    private const int Inbound = 1, ActionAllow = 1, PolicyOverride = 1 /* NET_FW_MODIFY_STATE_GP_OVERRIDE */;
    private const string PolicyKey = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";

    public static FirewallSnapshot Read(CancellationToken ct)
    {
        object? policy = null;
        try
        {
            policy = Create("HNetCfg.FwPolicy2");
            var active = Get<int>(policy, "CurrentProfileTypes");
            var profiles = Enum.GetValues<NetworkProfile>().Where(p => (active & (int)p) != 0).Select(p => new FirewallProfile(p,
                Get<bool>(policy, "FirewallEnabled", (int)p),
                Get<bool>(policy, "BlockAllInboundTraffic", (int)p),
                Get<int>(policy, "DefaultInboundAction", (int)p) == ActionAllow)).ToList();
            return new FirewallSnapshot(profiles, ReadRules(policy, ct))
            {
                HasPolicy = Get<int>(policy, "LocalPolicyModifyState") == PolicyOverride
                    || HasValues(@"SOFTWARE\Policies\Microsoft\WindowsFirewall") || HasValues(PolicyKey + @"\Mdm"),
                OtherFirewalls = ReadOtherFirewalls(),
            };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // Duvar hizmeti kapalı ya da erişim yok: kapılar yine listelenir, sonuç "belirsiz" olur.
            return new FirewallSnapshot([], []) { Readable = false };
        }
        finally { Release(policy); }
    }

    private static List<FirewallRule> ReadRules(object policy, CancellationToken ct)
    {
        var rules = new List<FirewallRule>();
        var stored = ReadStoredRules();
        var collection = Get<object>(policy, "Rules");
        try
        {
            foreach (var item in (IEnumerable)collection)
            {
                try
                {
                    ct.ThrowIfCancellationRequested();
                    if (Get<int>(item, "Direction") == Inbound && Get<bool>(item, "Enabled"))
                        if (CheckHidden(ReadRule(item), stored) is { } rule) rules.Add(rule);
                }
                finally { Release(item); }
            }
        }
        finally { Release(collection); }
        return rules;
    }

    private static FirewallRule ReadRule(object rule)
    {
        var incomplete = false;
        T? Try<T>(string name)
        {
            try { return Get<T>(rule, name); }
            catch (Exception ex) when (ex is COMException or TargetInvocationException or MissingMemberException or InvalidCastException) { incomplete = true; return default; }
        }
        return new FirewallRule(DisplayName(Try<string>("Name")), Get<int>(rule, "Action") == ActionAllow)
        {
            Protocol = Get<int>(rule, "Protocol"),
            Profiles = Get<int>(rule, "Profiles"),
            LocalPorts = Try<string>("LocalPorts"),
            RemotePorts = Try<string>("RemotePorts"),
            Application = Try<string>("ApplicationName"),
            Service = Try<string>("serviceName"),
            LocalAddresses = Try<string>("LocalAddresses"),
            RemoteAddresses = Try<string>("RemoteAddresses"),
            InterfaceTypes = Try<string>("InterfaceTypes"),
            HasInterfaces = Try<object>("Interfaces") is Array { Length: > 0 },
            EdgeTraversal = Try<bool>("EdgeTraversal"),
            PackageSid = Try<string>("LocalAppPackageId"),
            UserOwner = Try<string>("LocalUserOwner"),
            HasAuthorizedList = !string.IsNullOrEmpty(Try<string>("LocalUserAuthorizedList")) | !string.IsNullOrEmpty(Try<string>("RemoteUserAuthorizedList"))
                | !string.IsNullOrEmpty(Try<string>("RemoteMachineAuthorizedList")),
            RequiresIpsec = Try<int>("SecureFlags") != 0,
            Incomplete = incomplete, // en son: yukarıdaki okumaların sonucudur
        };
    }

    /// <summary>Kuralın Windows'taki ham kaydından, COM'un göstermediği iki koşulu bulmaya yetecek kadarı.</summary>
    /// <param name="Keyword">Trafik türü (TTK): "WFD..." Wi-Fi Direct'tir; "UPnP" gibi ötekiler sıradan ağdan da gelir.</param>
    internal sealed record StoredRule(int Protocol, string Application, string Service, string Owner, string Ports, bool HasPackage, string Keyword);

    /// <summary>
    /// COM iki koşulu göstermez ve kural herkese izin veriyor gibi görünür: uygulama paketi (PFN) ve trafik türü (TTK).
    /// Ham kayıttaki benzer kuralların hepsi böyleyse bu da öyledir; ayırt edilemiyorsa ya da kaydı yoksa kural kesin sayılmaz.
    /// Wi-Fi Direct izni sıradan ağdan ulaşım vermediği için atlanır (null).
    /// </summary>
    internal static FirewallRule? CheckHidden(FirewallRule rule, IReadOnlyList<StoredRule> stored)
    {
        var (application, service, owner) = (Expand(rule.Application), rule.Service ?? "", rule.UserOwner ?? "");
        var ports = rule.LocalPorts is null or "*" ? "" : Ports(rule.LocalPorts.Split(','));
        var same = stored.Where(s => s.Protocol == rule.Protocol && SamePorts(s.Ports, ports) && Same(s.Application, application) && Same(s.Service, service) && Same(s.Owner, owner)).ToList();

        if (rule.Allow && same.Count > 0 && same.All(s => s.Keyword.StartsWith("WFD", StringComparison.OrdinalIgnoreCase))) return null;
        if (same.Count == 0 || same.Any(s => s.Keyword.Length > 0)) return rule with { Incomplete = true };
        // Program yolu belliyse paket de bellidir.
        if (application.Length > 0 || !string.IsNullOrEmpty(rule.PackageSid)) return rule;
        if (same.All(s => s.HasPackage)) return rule with { HasHiddenPackage = true };
        return owner.Length > 0 || same.Any(s => s.HasPackage) ? rule with { Incomplete = true } : rule;
    }

    private static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);

    private static string Ports(IEnumerable<string> ports) => string.Join(',', ports.Select(p => p.Trim()).Order(StringComparer.Ordinal));

    /// <summary>"RPC" gibi adlar COM'da ve ham kayıtta farklı yazılabilir; ad varsa kapılar farklı denemez.</summary>
    private static bool SamePorts(string a, string b) => a == b || (a.Length > 0 && b.Length > 0 && (a + b).Any(char.IsLetter));

    private static string Expand(string? path) => Environment.ExpandEnvironmentVariables(path ?? "");

    /// <summary>Kaydın bir kısmı okunamazsa boş döner; eksik kayıtla kural elenmez.</summary>
    private static List<StoredRule> ReadStoredRules()
    {
        var rules = new List<StoredRule>();
        try
        {
            foreach (var path in new[] { @"\FirewallRules", @"\RestrictedServices\AppIso\FirewallRules" })
            {
                using var key = Registry.LocalMachine.OpenSubKey(PolicyKey + path);
                foreach (var name in key?.GetValueNames() ?? [])
                    if (ParseStoredRule(key!.GetValue(name) as string) is { } rule) rules.Add(rule);
            }
            return rules;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return []; }
    }

    /// <summary>"v2.33|Action=Allow|Active=TRUE|Dir=In|Protocol=6|...|" biçimi; yalnızca etkin gelen kurallar.</summary>
    internal static StoredRule? ParseStoredRule(string? text)
    {
        var fields = (text ?? "").Split('|').Select(f => f.Split('=', 2)).Where(f => f.Length == 2).ToLookup(f => f[0], f => f[1], StringComparer.OrdinalIgnoreCase);
        if (!fields["Dir"].Contains("In") || !fields["Active"].Contains("TRUE")) return null;
        string Field(string name) => fields[name].FirstOrDefault() ?? "";
        IEnumerable<string> Fields(string prefix) => fields.Where(f => f.Key.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)).SelectMany(f => f);
        return new(int.TryParse(Field("Protocol"), out var protocol) ? protocol : FirewallRule.AnyProtocol, Expand(Field("App")), Field("Svc"), Field("LUOwn"),
            Ports(Fields("LPort")), HasPackage: Fields("PFN").Concat(Fields("AppPkgId")).Any(), Fields("TTK").FirstOrDefault() ?? "");
    }

    /// <summary>Çözülmemiş paket adı "@{Ad_1.0_x64__kod?ms-resource://...}" biçimindedir; yalnızca ad gösterilir.</summary>
    internal static string DisplayName(string? name) =>
        string.IsNullOrWhiteSpace(name) ? "Adsız kural" : name.StartsWith("ms-resource:", StringComparison.OrdinalIgnoreCase) ? "Adı okunamayan uygulama kuralı" : name.StartsWith("@{", StringComparison.Ordinal) ? name[2..].Split('_', '?', '}')[0] : name;

    /// <summary>Kendini Windows'a güvenlik duvarı olarak tanıtan ürünler; tanıtmayanı göremeyiz. Liste okunamazsa duvar okunamamış sayılır.</summary>
    private static List<string> ReadOtherFirewalls()
    {
        object? products = null;
        try
        {
            products = Create("HNetCfg.FwProducts");
            var names = new List<string>();
            var count = Get<int>(products, "Count");
            for (var i = 0; i < count; i++)
            {
                var product = Invoke(products, "Item", BindingFlags.InvokeMethod | BindingFlags.GetProperty, i)!;
                try { names.Add(Texts.Safe(Get<string>(product, "DisplayName") ?? "Adsız ürün")); }
                finally { Release(product); }
            }
            return names;
        }
        finally { Release(products); }
    }

    /// <summary>Boş ilke anahtarı ilke sayılmaz; okunamayan sayılır.</summary>
    private static bool HasValues(string path)
    {
        static bool Any(RegistryKey key) => key.ValueCount > 0 || key.GetSubKeyNames().Any(name =>
        {
            using var child = key.OpenSubKey(name);
            return child != null && Any(child);
        });
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(path);
            return key != null && Any(key);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return true; }
    }

    private static object Create(string progId) =>
        Activator.CreateInstance(Type.GetTypeFromProgID(progId, throwOnError: true)!) ?? throw new InvalidOperationException(progId);

    private static T Get<T>(object target, string name, params object[] args) => (T)Invoke(target, name, BindingFlags.GetProperty, args)!;

    private static object? Invoke(object target, string name, BindingFlags kind, params object[] args) =>
        target.GetType().InvokeMember(name, kind, null, target, args, CultureInfo.InvariantCulture);

    private static void Release(object? com)
    {
        if (com != null && Marshal.IsComObject(com)) _ = Marshal.FinalReleaseComObject(com);
    }
}
