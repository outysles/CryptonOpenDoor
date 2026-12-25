using System.Buffers.Binary;
using System.ComponentModel;
using System.Net;
using System.Runtime.InteropServices;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace Crypton.OpenDoor.Core;

/// <summary>Bekleyen TCP kapıları ile açık UDP kapılarını Windows'un kendi tablosundan okur; hiçbir kapıya bağlanmaz.</summary>
public static class PortTableReader
{
    private const int InsufficientBuffer = 122, NotSupported = 50, InvalidParameter = 87;
    private const int TcpListeners = 3 /* TCP_TABLE_OWNER_PID_LISTENER */, UdpOwnerPid = 1 /* UDP_TABLE_OWNER_PID */;
    internal const int IPv4 = 2, IPv6 = 23;

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedTcpTable(byte[]? table, ref int size, bool order, int family, int tableClass, int reserved);

    [DllImport("iphlpapi.dll")]
    private static extern int GetExtendedUdpTable(byte[]? table, ref int size, bool order, int family, int tableClass, int reserved);

    public static IReadOnlyList<Endpoint> Read() =>
        Read(PortProtocol.Tcp, IPv4).Concat(Read(PortProtocol.Tcp, IPv6)).Concat(Read(PortProtocol.Udp, IPv4)).Concat(Read(PortProtocol.Udp, IPv6)).Distinct().ToList();

    private static List<Endpoint> Read(PortProtocol protocol, int family)
    {
        var size = 0;
        byte[]? table = null;
        // Tablo iki çağrı arasında büyüyebilir.
        for (var attempt = 0; attempt < 10; attempt++)
        {
            var error = protocol == PortProtocol.Tcp
                ? GetExtendedTcpTable(table, ref size, false, family, TcpListeners, 0)
                : GetExtendedUdpTable(table, ref size, false, family, UdpOwnerPid, 0);
            if (error == 0) return table == null ? [] : Parse(table, protocol, family);
            if (family == IPv6 && error is NotSupported or InvalidParameter) return []; // IPv6 kurulu değil
            if (error != InsufficientBuffer) throw new Win32Exception(error);
            size += 1024;
            table = new byte[size];
        }
        throw new Win32Exception(InsufficientBuffer);
    }

    /// <summary>Tablo: satır sayısı, ardından MIB_TCPROW_OWNER_PID / MIB_TCP6ROW_OWNER_PID / MIB_UDPROW_OWNER_PID / MIB_UDP6ROW_OWNER_PID.</summary>
    internal static List<Endpoint> Parse(ReadOnlySpan<byte> table, PortProtocol protocol, int family)
    {
        var (rowSize, addressAt, portAt, pidAt) = (protocol, family) switch
        {
            (PortProtocol.Tcp, IPv4) => (24, 4, 8, 20),
            (PortProtocol.Tcp, _) => (56, 0, 20, 52),
            (_, IPv4) => (12, 0, 4, 8),
            _ => (28, 0, 20, 24),
        };
        var rows = new List<Endpoint>();
        var count = BinaryPrimitives.ReadInt32LittleEndian(table);
        for (var i = 0; i < count; i++)
        {
            var row = table.Slice(4 + i * rowSize, rowSize);
            var address = family == IPv4 ? new IPAddress(row.Slice(addressAt, 4)) : new IPAddress(row.Slice(addressAt, 16), BinaryPrimitives.ReadUInt32LittleEndian(row[16..]));
            rows.Add(new Endpoint(protocol, address, BinaryPrimitives.ReadUInt16BigEndian(row[portAt..]), BinaryPrimitives.ReadInt32LittleEndian(row[pidAt..])));
        }
        return rows;
    }
}
