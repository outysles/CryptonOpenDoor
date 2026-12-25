using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Başkasının koyduğu adlar ekranı ve raporu yanıltmasın.</summary>
public class GuvenlikMetinTests
{
    [Theory]
    [InlineData("\u202E")]     // yazı yönü
    [InlineData("\u200B")]     // sıfır genişlik
    [InlineData("\u2066")]
    [InlineData("\u3164")]     // Hangul dolgu
    [InlineData("\u2800")]     // boş Braille
    [InlineData("\uFFA0")]
    [InlineData("\uFE0F")]
    [InlineData("\u034F")]
    [InlineData("\uE000")]     // özel alan
    [InlineData("\U000E0101")]
    [InlineData("\n")]
    public void Gorunmeyen_karakter_gorunur_olur(string hidden)
    {
        Assert.Equal("a\uFFFDb", Texts.Safe("a" + hidden + "b"));
        Assert.Equal("a\uFFFDb", Texts.SafePath("a" + hidden + "b"));
    }

    [Fact]
    public void Bosluklarla_uzanti_gizlenemez()
    {
        Assert.Equal("fatura.pdf .exe", Texts.Safe("fatura.pdf" + new string(' ', 200) + ".exe"));
        Assert.Equal("Bureau : test", Texts.Safe("Bureau\u00A0: test"));
        Assert.Equal("C:\\Program\uFFFDFiles\\a  b.exe", Texts.SafePath("C:\\Program\u00A0Files\\a  b.exe"));
        Assert.Equal("Çağrı İşığı 😀.exe", Texts.Safe("Çağrı İşığı 😀.exe"));
    }

    [Fact]
    public void Cok_uzun_ad_kesilir_dosya_adi_ve_yol_kesilmez()
    {
        Assert.Equal(301, Texts.Safe(new string('a', 100_000)).Length);
        Assert.Equal(255, Texts.Safe(new string('a', 255)).Length);
        Assert.Equal(30_000, Texts.SafePath(new string('a', 30_000)).Length);
    }
}
