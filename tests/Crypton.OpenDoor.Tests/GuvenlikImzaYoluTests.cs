using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>İmza denetimi, yoldaki bir bağlantı yüzünden ağdaki dosyaya gitmesin.</summary>
public class GuvenlikImzaYoluTests
{
    [Fact]
    public void Baglantili_yola_bakilmaz()
    {
        var root = Directory.CreateTempSubdirectory("odtest-").FullName;
        try
        {
            var real = Directory.CreateDirectory(Path.Combine(root, "gercek", "alt")).FullName;
            File.WriteAllText(Path.Combine(real, "a.exe"), "");
            Assert.False(WinTrust.LeavesComputer(Path.Combine(real, "a.exe")));
            Assert.False(WinTrust.LeavesComputer(Path.Combine(root, "yok", "a.exe")));

            var link = Path.Combine(root, "baglanti");
            try { Directory.CreateSymbolicLink(link, Path.Combine(root, "gercek")); }
            catch (Exception ex) when (OperatingSystem.IsWindows() && ex is IOException or UnauthorizedAccessException) { return; } // bağlantı açma izni yok
            Assert.True(WinTrust.LeavesComputer(Path.Combine(link, "alt", "a.exe")));
            var file = Path.Combine(root, "b.exe");
            File.CreateSymbolicLink(file, Path.Combine(real, "a.exe"));
            Assert.True(WinTrust.LeavesComputer(file));
        }
        finally { Directory.Delete(root, true); }
    }
}
