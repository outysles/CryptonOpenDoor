namespace Crypton.OpenDoor.Core;

/// <summary>Windows: Windows'un kendi kapısı; kapatması önerilmez, BT'ye yönlendirilir.</summary>
public sealed record PortInfo(string Purpose, string Guide, bool Windows = false);

/// <summary>Sık görülen kapıların kısa açıklaması. Numara yalnızca alışılmış kullanımı söyler.</summary>
public static class PortGuide
{
    private static readonly Dictionary<int, PortInfo> Tcp = new()
    {
        [21] = new("FTP dosya aktarımı", "Dosya gönderip almak için kullanılan eski bir yoldur. Parola ve dosyalar çoğu zaman şifresiz gider."),
        [22] = new("SSH uzaktan yönetim", "Bilgisayarı komut satırından uzaktan yönetmeyi sağlar."),
        [23] = new("Telnet uzaktan yönetim", "Eski bir uzaktan yönetim yoludur. Her şey şifresiz gider; bugün kullanılması önerilmez."),
        [25] = new("E-posta gönderimi (SMTP)", "E-posta sunucularının birbirine ileti göndermesini sağlar."),
        [53] = new("DNS sunucusu", "Site adlarını adreslere çevirir."),
        [80] = new("Web sunucusu", "Tarayıcıyla açılan sayfaları sunar. Bağlantı şifresizdir."),
        [110] = new("E-posta alma (POP3)", "E-posta programlarının iletileri indirmesini sağlar."),
        [135] = new("Windows RPC", "Windows bileşenlerinin birbirini bulmasını sağlar. Çoğu Windows bilgisayarda açıktır.", true),
        [139] = new("Eski dosya paylaşımı (NetBIOS)", "Windows dosya ve yazıcı paylaşımının eski biçimidir.", true),
        [143] = new("E-posta alma (IMAP)", "E-posta programlarının sunucudaki iletileri okumasını sağlar."),
        [389] = new("Dizin hizmeti (LDAP)", "Kurumlarda kullanıcı ve bilgisayar kayıtlarını sorgulamayı sağlar."),
        [443] = new("Güvenli web sunucusu", "Tarayıcıyla açılan sayfaları şifreli bağlantıyla sunar."),
        [445] = new("Dosya ve yazıcı paylaşımı", "Windows’ta klasör ve yazıcı paylaşmayı sağlar.", true),
        [902] = new("VMware bağlantısı", "Sanal makineleri uzaktan yönetmek için kullanılır."),
        [1433] = new("SQL Server veritabanı", "Programların SQL Server veritabanına bağlanmasını sağlar."),
        [1521] = new("Oracle veritabanı", "Programların Oracle veritabanına bağlanmasını sağlar."),
        [1883] = new("Akıllı cihaz iletileri (MQTT)", "Akıllı cihazların kısa iletiler göndermesini sağlar. Bağlantı çoğu zaman şifresizdir."),
        [2049] = new("Dosya paylaşımı (NFS)", "Daha çok Linux bilgisayarlarla klasör paylaşmayı sağlar."),
        [2179] = new("Hyper-V sanal makine ekranı", "Sanal makinelerin ekranına bağlanmayı sağlar.", true),
        [2375] = new("Docker yönetimi (şifresiz)", "Docker’ı uzaktan yönetmeyi sağlar. Bu kapıya ulaşan kişi bilgisayarı ele geçirebilir."),
        [2869] = new("Cihaz bulma (UPnP)", "Windows’un ağdaki televizyon ve benzeri cihazlarla haberleşmesini sağlar.", true),
        [3000] = new("Web uygulaması (geliştirme)", "Yazılımcıların deneme için açtığı web sayfalarında sık kullanılır."),
        [3306] = new("MySQL veritabanı", "Programların MySQL veya MariaDB veritabanına bağlanmasını sağlar."),
        [3389] = new("Uzak Masaüstü", "Bu bilgisayarın ekranına başka bir bilgisayardan bağlanmayı sağlar.", true),
        [5000] = new("Web uygulaması (geliştirme)", "Yazılımcıların deneme için açtığı web sayfalarında sık kullanılır."),
        [5040] = new("Windows cihaz bağlantıları", "Windows’un yakındaki cihazlarla ilgili hizmeti kullanır.", true),
        [5357] = new("Ağdaki cihazları bulma", "Windows’un ağdaki yazıcı ve bilgisayarları bulmasını sağlar.", true),
        [5432] = new("PostgreSQL veritabanı", "Programların PostgreSQL veritabanına bağlanmasını sağlar."),
        [5672] = new("İleti kuyruğu (RabbitMQ)", "Programların birbirine ileti bırakmasını sağlar."),
        [5900] = new("VNC uzak ekran", "Bilgisayarın ekranını uzaktan görmeyi ve kullanmayı sağlar."),
        [5985] = new("Windows Uzaktan Yönetim", "Yöneticilerin Windows’u uzaktan komutla yönetmesini sağlar (WinRM).", true),
        [5986] = new("Windows Uzaktan Yönetim (şifreli)", "Yöneticilerin Windows’u uzaktan komutla yönetmesini sağlar (WinRM).", true),
        [6379] = new("Redis veritabanı", "Programların geçici verilerini tutan hızlı veritabanıdır. Varsayılan kurulumunda parola olmayabilir."),
        [7680] = new("Windows güncelleme paylaşımı", "Windows güncellemelerini ağdaki bilgisayarlarla paylaşmayı sağlar.", true),
        [8000] = new("Web uygulaması (deneme)", "Yazılımcıların deneme için açtığı web sayfalarında sık kullanılır."),
        [8080] = new("Web sunucusu (deneme)", "Web uygulamalarının ve yönetim sayfalarının sık kullandığı ikinci kapıdır."),
        [8443] = new("Güvenli web yönetimi", "Cihaz ve programların şifreli yönetim sayfalarında sık kullanılır."),
        [9100] = new("Ağ yazıcısı", "Yazıcıya ağ üzerinden doğrudan iş göndermeyi sağlar."),
        [9200] = new("Elasticsearch arama", "Büyük veri içinde arama yapan bir veritabanıdır. Eski sürümlerinde parola olmayabilir."),
        [11434] = new("Yerel yapay zekâ (Ollama)", "Bu bilgisayarda çalışan yapay zekâ modeline bağlanmayı sağlar."),
        [27017] = new("MongoDB veritabanı", "Programların MongoDB veritabanına bağlanmasını sağlar."),
    };

    private static readonly Dictionary<int, PortInfo> Udp = new()
    {
        [53] = Tcp[53],
        [67] = new("Adres dağıtımı (DHCP)", "Ağdaki cihazlara IP adresi verir.", true),
        [68] = new("Adres alma (DHCP)", "Bu bilgisayarın ağdan IP adresi almasını sağlar.", true),
        [123] = new("Saat eşitleme", "Bilgisayarın saatini doğru tutar.", true),
        [137] = new("Bilgisayar adı bulma (NetBIOS)", "Windows’un eski ağlarda bilgisayar adlarını bulmasını sağlar.", true),
        [138] = new("Bilgisayar duyuruları (NetBIOS)", "Windows’un eski ağlarda kendini duyurmasını sağlar.", true),
        [161] = new("Cihaz izleme (SNMP)", "Ağ yöneticilerinin cihazların durumunu izlemesini sağlar."),
        [443] = new("Hızlı web bağlantısı (QUIC)", "Web sayfalarını UDP üzerinden şifreli sunar."),
        [500] = new("VPN anahtar değişimi (IPsec)", "Şifreli VPN bağlantısının kurulmasında kullanılır.", true),
        [1900] = new("Cihaz bulma (SSDP)", "Ağdaki televizyon, modem ve benzeri cihazları bulmayı sağlar.", true),
        [3389] = Tcp[3389],
        [3702] = new("Ağdaki cihazları bulma", "Windows’un ağdaki yazıcı ve bilgisayarları bulmasını sağlar.", true),
        [4500] = new("VPN bağlantısı (IPsec)", "Şifreli VPN bağlantısının modem arkasından çalışmasını sağlar.", true),
        [5050] = new("Windows cihaz bağlantıları", "Windows’un yakındaki cihazlarla ilgili hizmeti kullanır.", true),
        [5353] = new("Cihaz adı bulma (mDNS)", "Yazıcı ve televizyon gibi cihazları adıyla bulmayı sağlar. Tarayıcılar da kullanır."),
        [5355] = new("Bilgisayar adı bulma (LLMNR)", "Windows’un yakındaki bilgisayarları adıyla bulmasını sağlar.", true),
        [51820] = new("WireGuard VPN", "WireGuard ile kurulan VPN bağlantısını karşılar."),
    };

    public static IEnumerable<PortInfo> All => Tcp.Values.Concat(Udp.Values);

    public static PortInfo? Find(PortProtocol protocol, int port) => (protocol == PortProtocol.Tcp ? Tcp : Udp).GetValueOrDefault(port);
}
