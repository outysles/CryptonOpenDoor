using System.Reflection;
using System.Runtime.InteropServices;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Değişmez sınır: yalnızca okuyan Windows işlevleri. Yeni bir çağrı eklenirse bu test bilerek kırılır.</summary>
public class GuvenlikSinirTests
{
    private static readonly string[] ReadOnly =
    [
        "GetExtendedTcpTable", "GetExtendedUdpTable", "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "OpenProcess", "GetProcessTimes",
        "QueryFullProcessImageNameW", "GetPackageFamilyName", "OpenProcessToken", "GetTokenInformation", "OpenSCManagerW", "EnumServicesStatusExW", "OpenServiceW",
        "QueryServiceConfigW", "CloseServiceHandle", "WinVerifyTrust", "CryptCATAdminAcquireContext2", "CryptCATAdminCalcHashFromFileHandle2",
        "CryptCATAdminEnumCatalogFromHash", "CryptCATCatalogInfoFromContext", "CryptCATAdminReleaseCatalogContext", "CryptCATAdminReleaseContext",
    ];

    [Fact]
    public void Yalnizca_okuyan_yerel_cagrilar_var()
    {
        var core = typeof(Scanner).Assembly;
        var calls = core.GetTypes().SelectMany(t => t.GetMethods(BindingFlags.Static | BindingFlags.NonPublic | BindingFlags.Public | BindingFlags.DeclaredOnly))
            .Select(m => m.GetCustomAttribute<DllImportAttribute>()).OfType<DllImportAttribute>().Select(d => d.EntryPoint!).Order().ToList();
        Assert.Equal(ReadOnly.Order(), calls);
        Assert.Equal(DllImportSearchPath.System32, core.GetCustomAttribute<DefaultDllImportSearchPathsAttribute>()!.Paths);
    }

    [Fact]
    public void Ag_istemcisi_kitapligi_yok() =>
        Assert.DoesNotContain(typeof(Scanner).Assembly.GetReferencedAssemblies(), a => a.Name is "System.Net.Http" or "System.Net.Sockets" or "System.Net.Requests" or "System.Net.WebClient" or "System.Net.Ping" or "System.Net.NameResolution");
}
