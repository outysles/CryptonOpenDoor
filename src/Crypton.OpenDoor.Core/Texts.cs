using System.Globalization;
using System.Text;

namespace Crypton.OpenDoor.Core;

public static class Texts
{
    /// <summary>
    /// Başkasının koyduğu ad ekranı yanıltmasın: yazı yönünü çeviren ve görünmeyen karakterler � olur, art arda boşluklar teke iner,
    /// çok uzun metin kesilir (dosya adı 255 karakteri geçmez, kesilmez).
    /// </summary>
    public static string Safe(string text) => Safe(text, 300, isPath: false);

    /// <summary>Yol kesilmez; sıradan olmayan boşluk da � olur ki "Program Files" sanılmasın.</summary>
    public static string SafePath(string path) => Safe(path, int.MaxValue, isPath: true);

    private static string Safe(string text, int max, bool isPath)
    {
        var safe = new StringBuilder();
        var space = false;
        foreach (var rune in text.EnumerateRunes())
        {
            if (safe.Length >= max) return safe.Append('…').ToString();
            var category = Rune.GetUnicodeCategory(rune);
            if (category == UnicodeCategory.SpaceSeparator && !isPath)
            {
                if (!space) safe.Append(' ');
                space = true;
                continue;
            }
            space = false;
            safe.Append(category is UnicodeCategory.Control or UnicodeCategory.Format or UnicodeCategory.LineSeparator or UnicodeCategory.ParagraphSeparator
                or UnicodeCategory.PrivateUse or UnicodeCategory.OtherNotAssigned || IsBlank(rune.Value) || (category == UnicodeCategory.SpaceSeparator && rune.Value != ' ') ? "\uFFFD" : rune.ToString());
        }
        return safe.ToString();
    }

    /// <summary>Unicode'da harf ya da işaret sayılan ama ekranda görünmeyen karakterler.</summary>
    private static bool IsBlank(int c) => c is 0x034F or 0x115F or 0x1160 or 0x17B4 or 0x17B5 or (>= 0x180B and <= 0x180F) or 0x2800 or 0x3164 or (>= 0xFE00 and <= 0xFE0F) or 0xFFA0 or (>= 0xE0100 and <= 0xE01EF);

    /// <summary>"a, b ve 3 kural daha".</summary>
    public static string List(IReadOnlyList<string> items, int max, string unit)
    {
        var text = string.Join(", ", items.Take(max));
        return items.Count > max ? $"{text} ve {items.Count - max} {unit} daha" : text;
    }

    public static string Profile(NetworkProfile profile) => profile switch
    {
        NetworkProfile.Domain => "Etki alanı",
        NetworkProfile.Private => "Özel ağ",
        _ => "Ortak ağ",
    };

    public static string Kind(PortKind kind) => kind switch
    {
        PortKind.Allowed => "Duvar izin veriyor görünüyor",
        PortKind.Uncertain => "Belirsiz",
        PortKind.Blocked => "Engelli görünüyor",
        _ => "Sadece bu bilgisayar",
    };

    public static IReadOnlyList<Notice> Notices(FirewallSnapshot firewall, bool elevated)
    {
        var notices = new List<Notice>();
        var off = firewall.ActiveProfiles.Where(p => !p.Enabled).Select(p => Profile(p.Profile)).ToList();
        if (!firewall.Readable)
            notices.Add(new("Güvenlik duvarı okunamadı", "Ağdan gelen bağlantılara izin var mı bilmiyoruz; bu kapılar belirsiz.", IsCritical: true));
        else if (off.Count > 0 && firewall.OtherFirewalls.Count == 0)
            notices.Add(new("Güvenlik duvarı kapalı", $"{string.Join(" ve ", off)} profilinde Windows duvarı bu bilgisayarı korumuyor{(firewall.HasPolicy ? " görünüyor" : "")}.", IsCritical: true));
        if (firewall.OtherFirewalls.Count > 0)
            notices.Add(new("Başka güvenlik duvarı var", $"{string.Join(", ", firewall.OtherFirewalls)} kurallarını göremiyoruz; ağa bakan kapılar bu yüzden belirsiz."));
        if (firewall.HasPolicy)
            notices.Add(new("İlke kuralı var", "Kurumunuzun kurallarını tam göremeyebiliriz; ağa bakan kapılar bu yüzden belirsiz."));
        if (!elevated)
            notices.Add(new("Yönetici değil", "Bazı programların yolu görünmeyebilir.", CanRestart: true));
        return notices;
    }

    /// <summary>Raporun altındaki doğruluk notları.</summary>
    public static readonly IReadOnlyList<string> Limits =
    [
        "“Engelli görünüyor” güvenli demek değildir: kural değişirse kapı ulaşılabilir olur.",
        "Dışarıdan denemedik. Modem ve ağ cihazlarındaki engeli bilmeyiz; hiçbir kapı için “internete açık” demiyoruz.",
        "Kurum ilkesi veya başka bir güvenlik duvarı varsa ağa bakan kapılar “Belirsiz” yazılır.",
        "UDP’de dinleme durumu yoktur; UDP satırı yalnızca kapının açık tutulduğunu gösterir.",
        "Kapının ne işe yaradığı numarasına göre yazılır; aynı numarayı başka bir program da kullanabilir.",
        "İmza bu bilgisayarda doğrulanır; internete çıkmamak için sertifikanın iptal durumuna bakılmaz.",
        "İmza, yoldaki dosyanın şu anki halini gösterir; programın güvenli olduğunu kanıtlamaz.",
        "Rapor yalnızca tarama anını gösterir.",
    ];
}
