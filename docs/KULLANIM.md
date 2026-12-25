# Crypton OpenDoor kullanımı

## Başlangıç

1. `CryptonOpenDoor.exe` dosyasını açın. Kurulum gerekmez. İndirilenler klasöründe değil, içinde başka dosya olmayan bir klasörde açın; yanındaki sahte bir dosya uygulamayla birlikte yüklenebilir.
2. **Tara**'ya basın (kısayol: F5). Uzun sürerse **Durdur** ile vazgeçebilirsiniz.
3. "Yönetici değil" uyarısı çıkarsa ve bazı programların yolu görünmüyorsa **Yönetici olarak aç**'a basıp yeniden tarayın. Yönetici olmadan da kapıların çoğu görünür.

## Sonuçlar

| Sonuç | Anlamı |
|---|---|
| Duvar izin veriyor görünüyor | Bir kural izin veriyor, varsayılan ayar izin veriyor ya da Windows duvarı kapalı. Önce bunlara bakın. |
| Belirsiz | Eldeki bilgi kesin konuşmaya yetmedi. Nedeni sağda yazar. |
| Engelli görünüyor | İzin veren kural görülmedi ya da bir kural engelliyor. Güvenli demek değildir. |
| Sadece bu bilgisayar | Program yalnızca bilgisayarın kendi içinden bağlantı bekliyor. |

Bir kapıya tıklayınca sağda programın yeri, yayıncısı, ilgili duvar kuralı, sonucun nedeni ve ne yapabileceğiniz yazar. İzin yalnızca bazı adresler için verilmişse "yalnızca şu adreslerden" diye belirtilir.

**Geçici UDP kapıları** ayrı bir kutuyla açılır. Programlar bunları kısa süreliğine kullanır, çoğu zaman önemsizdir.

## Ne zaman "Belirsiz" denir?

- Bilgisayarda kurum ilkesi veya başka marka bir güvenlik duvarı varsa. Kendini Windows'a tanıtmayan güvenlik duvarlarını göremeyiz.
- Kural belirli bir uygulama paketine, kullanıcıya, ağ kartına veya IPsec doğrulamasına bağlıysa ve uyduğu kesin değilse.
- Windows kuralın bir koşulunu (örneğin yalnızca UPnP trafiği) bize tam göstermiyorsa.
- Kural kapı numarası yerine "RPC" gibi bir ad kullanıyorsa.
- Kapıyı Docker, WSL veya bir kapı yönlendirmesi (portproxy) açıyorsa.
- Bir kural izin verirken başka bir kural bazı adresleri engelliyorsa.

## Raporu kaydet

Sonucu web sayfası (HTML) veya tablo (CSV) olarak kaydeder. Soldaki seçimlerden bağımsız olarak bütün kapılar yazılır. Raporda program yolları ve bu bilgisayarın adresleri bulunur; paylaşırken buna dikkat edin.

## Bilmeniz gerekenler

- Uygulama dışarıdan deneme yapmaz. Modemin veya ağ cihazlarının engelini bilmez; hiçbir kapı için "internete açık" demez.
- UDP'de dinleme durumu yoktur; UDP satırı yalnızca kapının açık tutulduğunu gösterir.
- Kapının ne işe yaradığı numarasına göre yazılır. Aynı numarayı başka bir program da kullanabilir.
- Yalnızca Wi-Fi Direct (kablosuz ekran, yakındaki cihaz) trafiğine izin veren Windows kuralları ağ izni sayılmaz.
- Adı `svchost.exe` gibi bir Windows programına benzeyen ama yeri veya yazılışı farklı programlar için uyarı yazılır. Her taklit yakalanmaz; programın yoluna da bakın.
- İmza, yoldaki dosyanın şu anki halini gösterir; programın güvenli olduğunu kanıtlamaz.
- Çok sayıda kapı açan bir programın yalnızca ilk 200 satırı gösterilir; toplamı satırlarında yazar.
- İmza bu bilgisayarda doğrulanır; internete çıkmamak için sertifikanın iptal durumuna bakılmaz.
- "System" yazan kapıları Windows'un kendisi açık tutar. Arkasında başka bir program varsa adı görünmez.
- Sonuç yalnızca tarama anını gösterir. Uygulama hiçbir kaydı saklamaz.
- Örnek veri kipi (`CryptonOpenDoor.exe --demo`) gerçek bilgisayara bakmaz.
