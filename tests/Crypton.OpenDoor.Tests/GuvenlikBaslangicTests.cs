namespace Crypton.OpenDoor.Tests;

/// <summary>Yönetici olarak açılan uygulamaya ortam değişkeniyle kod eklenemesin.</summary>
public class GuvenlikBaslangicTests
{
    [Fact]
    public void Baslangic_kancasi_kapali() =>
        Assert.Contains("\"System.StartupHookProvider.IsSupported\": false", File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "CryptonOpenDoor.runtimeconfig.json")));
}
