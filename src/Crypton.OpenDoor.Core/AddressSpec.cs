using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace Crypton.OpenDoor.Core;

/// <summary>
/// Kuraldaki adres kısıtı: "*", "10.0.0.5/255.255.255.255", "10.0.0.0/8", "10.0.0.1-10.0.0.9", "fe80::/64"
/// ya da "LocalSubnet" gibi adlar. Anlaşılamayan parça ad sayılır, yani kesin eşleşmez.
/// </summary>
internal sealed class AddressSpec
{
    private sealed record Part(string Text, AddressFamily? Family, UInt128 Low, UInt128 High)
    {
        public bool Covers(AddressFamily family) => Family == null
            ? !Text.Equals(family == AddressFamily.InterNetwork ? "LocalSubnet6" : "LocalSubnet4", StringComparison.OrdinalIgnoreCase) : Family == family;
        public bool IsEverything => Family != null && Low == 0 && High == Max(Family.Value);
        public bool IsLoopback => Family != null && IPAddress.IsLoopback(ToAddress(Low, Family.Value)) && IPAddress.IsLoopback(ToAddress(High, Family.Value));
    }

    private readonly List<Part> _parts;

    public AddressSpec(string? text) =>
        _parts = (text ?? "*").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(Parse).ToList();

    private bool IsAny => _parts.Count == 0 || _parts.Any(p => p.Text == "*");

    /// <summary>Kapının beklediği yerel adres kurala giriyor mu?</summary>
    public Match MatchLocal(IPAddress address)
    {
        if (IsAny) return Match.Yes;
        var parts = _parts.Where(p => p.Covers(address.AddressFamily)).ToList();
        if (parts.Any(p => p.IsEverything)) return Match.Yes;
        if (parts.Count == 0) return Match.No;
        // Bütün adreslerde bekleyen kapı, kuraldaki adres bu bilgisayardaysa kısmen eşleşir; kesin değil.
        if (IsWildcard(address)) return Match.Maybe;
        var value = ToNumber(address);
        if (parts.Any(p => p.Family != null && p.Low <= value && value <= p.High)) return Match.Yes;
        return parts.Any(p => p.Family == null) ? Match.Maybe : Match.No;
    }

    /// <summary>Hangi uzak adreslere uygulanır? Null: hiçbirine, boş: hepsine.</summary>
    public IReadOnlyList<string>? RemoteLimit(AddressFamily family)
    {
        if (IsAny) return [];
        var parts = _parts.Where(p => p.Covers(family) && !p.IsLoopback).ToList();
        if (parts.Any(p => p.IsEverything)) return [];
        return parts.Count == 0 ? null : parts.Select(p => Describe(p.Text)).ToList();
    }

    public static bool IsWildcard(IPAddress address) => address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);

    private static string Describe(string text) => text.ToUpperInvariant() switch
    {
        "LOCALSUBNET" or "LOCALSUBNET4" or "LOCALSUBNET6" => "yerel ağ",
        "DEFAULTGATEWAY" => "ağ geçidi",
        "DNS" => "DNS sunucuları",
        "DHCP" => "DHCP sunucuları",
        "WINS" => "WINS sunucuları",
        "INTRANET" => "kurum ağı",
        "INTERNET" => "internet adresleri",
        _ => Texts.Safe(text.Replace("/255.255.255.255", "", StringComparison.Ordinal)),
    };

    private static Part Parse(string text)
    {
        var name = new Part(text, null, 0, 0);
        if (text.Split('-') is [var from, var to])
            return TryAddress(from, out var a) && TryAddress(to, out var b) && a.AddressFamily == b.AddressFamily && ToNumber(a) <= ToNumber(b)
                ? new Part(text, a.AddressFamily, ToNumber(a), ToNumber(b)) : name;
        var slash = text.Split('/');
        if (slash.Length > 2 || !TryAddress(slash[0], out var address)) return name;
        var family = address.AddressFamily;
        int bits = family == AddressFamily.InterNetwork ? 32 : 128, prefix = bits;
        if (slash.Length == 2 && !TryPrefix(slash[1], bits, out prefix)) return name;
        var hostMask = prefix == 128 ? 0 : Max(family) >> prefix;
        var low = ToNumber(address) & ~hostMask;
        return new Part(text, family, low, low | hostMask);
    }

    private static bool TryPrefix(string text, int bits, out int prefix)
    {
        if (int.TryParse(text, out prefix)) return prefix >= 0 && prefix <= bits;
        if (bits != 32 || !TryAddress(text, out var mask) || mask.AddressFamily != AddressFamily.InterNetwork) return false;
        var value = (uint)ToNumber(mask);
        prefix = BitOperations.LeadingZeroCount(~value);
        return prefix == 32 || value << prefix == 0; // aralıklı maske kabul edilmez
    }

    /// <summary>"5" gibi yazılar .NET'te adres sayılır; burada sayılmaz.</summary>
    private static bool TryAddress(string text, out IPAddress address)
    {
        address = IPAddress.None;
        if (!text.Contains('.') && !text.Contains(':')) return false;
        if (!IPAddress.TryParse(text.Trim(), out var parsed)) return false;
        address = parsed;
        return true;
    }

    private static UInt128 Max(AddressFamily family) => family == AddressFamily.InterNetwork ? uint.MaxValue : UInt128.MaxValue;

    private static UInt128 ToNumber(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes.Length == 4 ? BinaryPrimitives.ReadUInt32BigEndian(bytes) : BinaryPrimitives.ReadUInt128BigEndian(bytes);
    }

    private static IPAddress ToAddress(UInt128 value, AddressFamily family)
    {
        var bytes = new byte[16];
        BinaryPrimitives.WriteUInt128BigEndian(bytes, value);
        return new IPAddress(family == AddressFamily.InterNetwork ? bytes[12..] : bytes);
    }
}
