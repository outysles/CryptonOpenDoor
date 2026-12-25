using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Geçici kullanıcı açtığı için yalnız GitHub'ın tek kullanımlık makinesinde çalışır; başka her yerde atlanır.</summary>
public sealed class ThrowawayMachineFactAttribute : FactAttribute
{
    public ThrowawayMachineFactAttribute()
    {
        if (Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true"
            || Environment.GetEnvironmentVariable("RUNNER_ENVIRONMENT") != "github-hosted"
            || !Environment.IsPrivilegedProcess)
            Skip = "Yalnız GitHub'ın geçici makinesinde çalışır.";
    }
}

public class NormalUserTests
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct UserInfo1
    {
        public string Name, Password;
        public int PasswordAge, Privilege;
        public string? HomeDir, Comment;
        public int Flags;
        public string? ScriptPath;
    }

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetUserAdd(string? server, int level, ref UserInfo1 info, IntPtr error);

    [DllImport("netapi32.dll", CharSet = CharSet.Unicode), DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int NetUserDel(string? server, string name);

    /// <summary>Uygulama çoğu zaman yönetici olmadan açılır: kapılar, hizmet yolları ve duvar yine okunabilmeli.</summary>
    [ThrowawayMachineFact]
    public void Normal_kullanici_da_kapilari_ve_duvari_gorur()
    {
        var app = Directory.CreateDirectory(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "odtest-" + Guid.NewGuid().ToString("N")));
        var user = new UserInfo1
        {
            Name = "odtest" + Guid.NewGuid().ToString("N")[..8],
            Password = Convert.ToBase64String(RandomNumberGenerator.GetBytes(24)) + "aA1!", // sonu yalnız karakter çeşidi kuralı için
            Privilege = 1, // USER_PRIV_USER
            Flags = 1,     // UF_SCRIPT
        };
        var created = false;
        try
        {
            foreach (var file in Directory.GetFiles(AppContext.BaseDirectory)) File.Copy(file, Path.Combine(app.FullName, Path.GetFileName(file)));
            Assert.Equal(0, NetUserAdd(null, 1, ref user, IntPtr.Zero));
            created = true;

            var dotnet = Path.GetFullPath(Path.Combine(RuntimeEnvironment.GetRuntimeDirectory(), "..", "..", "..", "dotnet.exe"));
            var start = new ProcessStartInfo(dotnet, [Path.Combine(app.FullName, "Crypton.OpenDoor.Tests.dll"), "bak"])
            {
                UserName = user.Name,
                Domain = ".",
                PasswordInClearText = user.Password,
                WorkingDirectory = app.FullName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEndAsync();
            var error = process.StandardError.ReadToEndAsync();
            if (!process.WaitForExit(120_000)) { process.Kill(); process.WaitForExit(); }

            Assert.True(process.ExitCode == 0, $"kod {process.ExitCode}: {output.Result}{error.Result}");
            Assert.Equal("yonetici=False duvar=True kural=True paket=True 135=True 445=System", output.Result.Trim());
        }
        finally
        {
            var deleted = created ? NetUserDel(null, user.Name) : 0;
            app.Delete(true);
            Assert.Equal(0, deleted);
        }
    }
}

/// <summary>Yukarıdaki testin öbür kullanıcıyla başlattığı süreç; yalnız okur.</summary>
internal static class NormalUserProbe
{
    private static void Main(string[] args)
    {
        if (args is not ["bak"]) return;
        var system = new WindowsSource().Read(null, default);
        var rows = Scanner.BuildRows(system);
        var rpc = rows.First(r => r is { PortText: "135", Protocol: "TCP" });
        var known = rpc.ProgramName.Contains("RpcSs", StringComparison.OrdinalIgnoreCase) && rpc.ProgramPath != null && rpc.Publisher?.StartsWith("Microsoft Windows", StringComparison.Ordinal) == true;
        Console.WriteLine($"yonetici={Environment.IsPrivilegedProcess} duvar={system.Firewall.Readable} kural={system.Firewall.Rules.Count > 0} paket={system.Firewall.Rules.Count(r => r.Incomplete) <= system.Firewall.Rules.Count / 10} 135={known} 445={rows.First(r => r is { PortText: "445", Protocol: "TCP" }).ProgramName}");
    }
}
