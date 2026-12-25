using System.Globalization;
using System.Text;

namespace Crypton.OpenDoor.Core;

/// <summary>Program kendini Windows gibi gösterebilir: adına, klasörüne ya da kapı numarasına tek başına güvenilmez.</summary>
internal static class ProgramTrust
{
    private static readonly string[] SystemSigners = ["Microsoft Windows", "Microsoft Windows Publisher"];
    /// <summary>Başkasının komutunu ya da dosyasını çalıştıran Windows araçları; açtıkları kapı Windows'a ait sayılmaz.</summary>
    private static readonly string[] Launchers = ["cmd.exe", "conhost.exe", "cscript.exe", "wscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe"];
    private static readonly string[] CoreNames = [ "system", "svchost", "lsass", "services", "wininit", "winlogon", "csrss", "smss", "spoolsv", "explorer", "taskhostw", "dllhost"];
    private static readonly HashSet<string> CoreSkeletons = CoreNames.Select(Skeleton).ToHashSet();

    public static bool HasBadSignature(ProcessDetail process) => process.Publisher != null && !process.Publisher.EndsWith(WinTrust.ValidMark, StringComparison.Ordinal);

    public static bool IsUnder(string? path, string windowsFolder) =>
        path != null && windowsFolder.Length > 0 && path.StartsWith(windowsFolder + "\\", StringComparison.OrdinalIgnoreCase) && !path.Contains(@"\..\", StringComparison.Ordinal);

    /// <summary>Windows klasörü yetmez: Temp gibi alt klasörlerine herkes yazabilir. Windows imzası ve sistem klasörü ya da kayıtlı hizmet aranır.</summary>
    public static bool IsWindowsPart(ProcessDetail process, string windowsFolder)
    {
        if (process.Pid == ProcessDetail.SystemPid) return true;
        if (!IsUnder(process.Path, windowsFolder) || !SystemSigners.Any(s => process.Publisher == s + WinTrust.ValidMark)) return false;
        if (process.Services is { Count: > 0 }) return true;
        var name = process.Path![(process.Path!.LastIndexOf('\\') + 1)..];
        return IsInSystemFolder(process.Path, windowsFolder) && !Launchers.Contains(name, StringComparer.OrdinalIgnoreCase)
            && !(process.Services != null && name.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase)); // svchost hizmetsiz çalışmaz
    }

    public static bool HasCoreName(ProcessDetail process) => process.Name != null && CoreSkeletons.Contains(Skeleton(process.Name));

    /// <summary>Adı bir Windows programına benziyor ama yeri ya da harfleri tutmuyor. Yolu okunamayan gerçek adlar için kesin konuşulmaz.</summary>
    public static bool ImitatesWindows(ProcessDetail process, string windowsFolder)
    {
        if (process.Pid == ProcessDetail.SystemPid || windowsFolder.Length == 0 || !HasCoreName(process)) return false;
        var exact = CoreNames.Any(n => n.Equals(process.Name, StringComparison.OrdinalIgnoreCase) || (n + ".exe").Equals(process.Name, StringComparison.OrdinalIgnoreCase));
        return !exact || (process.Path != null && !IsInSystemFolder(process.Path, windowsFolder));
    }

    private static bool IsInSystemFolder(string path, string windowsFolder)
    {
        var folder = path[..Math.Max(path.LastIndexOf('\\'), 0)];
        return new[] { "", @"\System32", @"\SysWOW64" }.Any(f => folder.Equals(windowsFolder + f, StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>Göze aynı görünen adlar aynı metne iner: benzer harfler, rakamlar, boşluklar, sondaki ".exe" ve parantez.</summary>
    internal static string Skeleton(string name)
    {
        var text = new StringBuilder();
        foreach (var c in Texts.Safe(name).Normalize(NormalizationForm.FormKD).ToLowerInvariant())
        {
            if (c == '(') break;
            if (char.IsWhiteSpace(c) || c == '\uFFFD' || CharUnicodeInfo.GetUnicodeCategory(c) == UnicodeCategory.NonSpacingMark) continue;
            text.Append(c switch
            {
                'а' or 'α' => 'a', 'е' or 'ε' => 'e', 'о' or 'ο' or '0' => 'o', 'р' or 'ρ' => 'p', 'с' or 'ϲ' => 'c', 'х' or 'χ' => 'x',
                'ѕ' or '5' => 's', 'һ' => 'h', 'т' or 'τ' => 't', 'ν' or 'ѵ' => 'v', 'ԝ' => 'w', 'у' => 'y', 'м' => 'm', 'к' or 'κ' => 'k',
                'i' or 'ı' or 'і' or 'ι' or 'ӏ' or '1' or '|' => 'l',
                _ => c,
            });
        }
        var result = text.ToString();
        while (result.EndsWith(".exe", StringComparison.Ordinal)) result = result[..^4];
        return result;
    }
}
