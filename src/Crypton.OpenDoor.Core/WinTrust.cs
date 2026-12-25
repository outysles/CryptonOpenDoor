using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Crypton.OpenDoor.Core;

/// <summary>
/// Yayıncı ve imza: önce dosyanın içindeki imza, yoksa Windows katalog imzası.
/// Ağa çıkılmaz: iptal denetimi yapılmaz, ağdaki dosyalara bakılmaz.
/// </summary>
internal static class WinTrust
{
    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private const uint UiNone = 2, RevokeNone = 0, ChoiceFile = 1, ChoiceCatalog = 2, StateVerify = 1, StateClose = 2, CacheOnly = 0x1000;
    internal const string ValidMark = " (imza geçerli)";
    private const uint NoSignature = 0x800B0100, SubjectFormUnknown = 0x800B0003, ProviderUnknown = 0x800B0001, FileError = 0x80092003;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TrustFile
    {
        public int Size;
        public string Path;
        public IntPtr File, KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct TrustCatalog
    {
        public int Size, Version;
        public string CatalogPath, MemberTag, MemberPath;
        public IntPtr MemberFile, Hash;
        public int HashSize;
        public IntPtr Context, Admin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TrustData
    {
        public int Size;
        public IntPtr PolicyData, SipData;
        public uint Ui, Revocation, Choice;
        public IntPtr Info;
        public uint StateAction;
        public IntPtr State, Url;
        public uint Flags, UiContext;
        public IntPtr SignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CatalogInfo
    {
        public int Size;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Path;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr window, ref Guid action, IntPtr data);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr subsystem, string? algorithm, IntPtr policy, int flags);
    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr admin, SafeHandle file, ref int size, byte[]? hash, int flags);
    [DllImport("wintrust.dll")]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr admin, byte[] hash, int size, int flags, IntPtr previous);
    [DllImport("wintrust.dll")]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr context, ref CatalogInfo info, int flags);
    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr admin, IntPtr context, int flags);
    [DllImport("wintrust.dll")]
    private static extern bool CryptCATAdminReleaseContext(IntPtr admin, int flags);

    /// <summary>"Yayıncı (imza geçerli)", "İmzasız", "İmza doğrulanamadı"; dosyaya bakılamıyorsa null.</summary>
    public static string? Describe(string path)
    {
        try
        {
            if (!IsLocal(path) || LeavesComputer(path)) return null;
            // İmza denetlenirken ad başka bir dosyadan okunmasın: dosya bu arada değiştirilemez, taşınamaz.
            using var hold = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var result = Verify(ChoiceFile, new TrustFile { Size = Marshal.SizeOf<TrustFile>(), Path = path });
            if (result == 0) return Valid(path);
            if (result is NoSignature or SubjectFormUnknown or ProviderUnknown)
                return FindCatalog(path, "SHA256") ?? FindCatalog(path, null) ?? "İmzasız";
            return result == FileError || result >> 16 == 0x8007 ? null : "İmza doğrulanamadı";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
    }

    private static bool IsLocal(string path) => path.Length > 2 && path[1] == ':' && new DriveInfo(path[..1]).DriveType is not (DriveType.Network or DriveType.NoRootDirectory or DriveType.Unknown);

    /// <summary>Yoldaki bağlantı ağ klasörünü gösterebilir, buluttaki dosya açılınca iner. Kökten başlanır ki bağlantının ötesine geçilmesin.</summary>
    internal static bool LeavesComputer(string path)
    {
        const FileAttributes Remote = FileAttributes.Offline | (FileAttributes)0x440000; // RECALL_ON_OPEN, RECALL_ON_DATA_ACCESS
        var parts = new Stack<FileSystemInfo>([new FileInfo(path)]);
        for (var folder = Path.GetDirectoryName(path); folder != null && Path.GetDirectoryName(folder) != null; folder = Path.GetDirectoryName(folder)) parts.Push(new DirectoryInfo(folder));
        return parts.Any(p =>
        {
            try
            {
                return p.Exists && ((p.Attributes & Remote) != 0
                    || ((p.Attributes & FileAttributes.ReparsePoint) != 0 && p.LinkTarget is { } target
                        && !target.StartsWith(@"\\?\Volume{", StringComparison.OrdinalIgnoreCase) && !target.StartsWith("Volume{", StringComparison.OrdinalIgnoreCase)));
            }
            catch (UnauthorizedAccessException) { return false; } // özelliği okunamayan klasörün içindeki dosya yine de açılabilir
        });
    }

    private static string Valid(string signedFile) => (SignerOf(signedFile) ?? "Adı okunamadı") + ValidMark;

    private static string? SignerOf(string signedFile)
    {
        try
        {
#pragma warning disable SYSLIB0057 // İmzalı dosyadan sertifika okumanın yeni bir karşılığı yok.
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(signedFile));
#pragma warning restore SYSLIB0057
            return certificate.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (CryptographicException) { return null; }
    }

    private static uint Verify<T>(uint choice, T info) where T : struct
    {
        IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<T>()), pData = Marshal.AllocHGlobal(Marshal.SizeOf<TrustData>());
        try
        {
            Marshal.StructureToPtr(info, pInfo, false);
            var data = new TrustData { Size = Marshal.SizeOf<TrustData>(), Ui = UiNone, Revocation = RevokeNone, Choice = choice, Info = pInfo, StateAction = StateVerify, Flags = CacheOnly };
            Marshal.StructureToPtr(data, pData, false);
            var action = GenericVerifyV2;
            var result = WinVerifyTrust(IntPtr.Zero, ref action, pData);
            data = Marshal.PtrToStructure<TrustData>(pData);
            data.StateAction = StateClose;
            Marshal.StructureToPtr(data, pData, false);
            _ = WinVerifyTrust(IntPtr.Zero, ref action, pData);
            return result;
        }
        finally
        {
            Marshal.DestroyStructure<T>(pInfo);
            Marshal.FreeHGlobal(pInfo);
            Marshal.FreeHGlobal(pData);
        }
    }

    /// <summary>Windows dosyalarının çoğunda imza dosyanın içinde değil, katalogdadır.</summary>
    private static string? FindCatalog(string path, string? algorithm)
    {
        using var file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) return null;
        var context = IntPtr.Zero;
        try
        {
            var size = 0;
            _ = CryptCATAdminCalcHashFromFileHandle2(admin, file.SafeFileHandle, ref size, null, 0);
            if (size is <= 0 or > 256) return null;
            var hash = new byte[size];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.SafeFileHandle, ref size, hash, 0)) return null;
            context = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
            var info = new CatalogInfo { Size = Marshal.SizeOf<CatalogInfo>() };
            if (context == IntPtr.Zero || !CryptCATCatalogInfoFromContext(context, ref info, 0)) return null;
            var result = Verify(ChoiceCatalog, new TrustCatalog
            {
                Size = Marshal.SizeOf<TrustCatalog>(), CatalogPath = info.Path, MemberTag = Convert.ToHexString(hash), MemberPath = path, Admin = admin,
            });
            return result == 0 ? Valid(info.Path) : "İmza doğrulanamadı";
        }
        finally
        {
            if (context != IntPtr.Zero) _ = CryptCATAdminReleaseCatalogContext(admin, context, 0);
            _ = CryptCATAdminReleaseContext(admin, 0);
        }
    }
}
