<p align="center">
  <img src="docs/readme-hero.png" alt="Crypton OpenDoor" width="100%">
</p>

# Crypton OpenDoor

> Bilgisayarında ağdan bağlantı bekleyen programlar ve güvenlik duvarının onlara izin verip vermediği

Crypton OpenDoor, bu bilgisayarda bağlantı bekleyen kapıları (port) ve onları açan programları listeler. Her kapıyı Windows güvenlik duvarı kurallarıyla karşılaştırır, sonucu nedeniyle birlikte düz Türkçe yazar. Deneme için kurulup açık unutulan bir veritabanını ya da sunucuyu görünür kılar.

## Öne çıkanlar

- **Dört grup:** "Duvar izin veriyor görünüyor", "Belirsiz", "Engelli görünüyor" ve "Sadece bu bilgisayar"; önce bakılması gerekenler en üsttedir
- **Kapıyı açan program:** adı, yolu, yayıncısı ve imza durumu; `svchost.exe` için arkasındaki Windows hizmetleri
- **İlgili duvar kuralı:** izin veren ya da engelleyen kuralın adı; izin yalnızca bazı adresler içinse bu da yazar
- **Kısa açıklama:** 50'den fazla bilinen kapının ne işe yaradığı ve her sonuç için ne yapılabileceği
- **Taklit uyarısı:** adı bir Windows programına benzeyen ama yeri veya yazılışı farklı programlar için uyarı; her taklit yakalanmaz
- **Dürüst sonuç:** kurum ilkesi, başka marka duvar, Docker/WSL veya kapı yönlendirmesi (portproxy) gibi durumlarda kesin konuşmaz, "Belirsiz" yazar
- **Raporlar:** HTML ve CSV (Excel formül enjeksiyonuna karşı korumalı)

## Komut satırı

```text
CryptonOpenDoor.exe            normal açılış
CryptonOpenDoor.exe --demo     örnek veriyle açılır, gerçek bilgisayara bakmaz
```

## Güvenlik ve sınırlar

- Salt okunur: duvar kuralı değiştirmez, program kapatmaz
- Paket göndermez, port taramaz, başka bilgisayara bağlanmaz; telemetri yok
- Dışarıdan deneme yapmadığı için modemin ve ağ cihazlarının engelini bilmez; hiçbir kapı için "internete açık" demez
- "Engelli görünüyor" güvenli demek değildir; sonuç yalnızca tarama anını gösterir
- Yönetici olmadan bazı programların yolu görünmez
- Rapor, program yollarını ve bu bilgisayarın adreslerini içerir; paylaşırken dikkat edin
- Yalnızca uydurma veriyle denendi: kurum ilkesi olan bilgisayar, başka marka güvenlik duvarı ve portproxy
- Windows 10/11 masaüstünde elle denenmedi; rapor kaydetme penceresi ve "Yönetici olarak aç" düğmesi de elle denenmedi

## Hızlı başlangıç

Hazır EXE: [Releases](https://github.com/outysles/CryptonOpenDoor/releases/latest) sayfasından indirin. Kurulum gerekmez. Dosyayı içinde başka dosya olmayan bir klasörde açın. İmzalı olmadığı için Windows uyarı gösterebilir; `SHA256SUMS.txt` ile doğrulayabilirsiniz.

Kaynaktan derlemek için:

```powershell
powershell -ExecutionPolicy Bypass -File .\build.ps1
# → dist\CryptonOpenDoor.exe
```

Derleme için .NET 10 SDK gerekir. Ayrıntılı kullanım: [docs/KULLANIM.md](docs/KULLANIM.md)

## Yetkili kullanım

Yalnızca size ait veya yazılı yetkiniz olan sistemlerde kullanın. Araç savunma, denetim ve farkındalık amaçlıdır; kötüye kullanım sorumluluğu kullanıcıya aittir.

---

<sub>.NET 10 · WPF · Türkçe arayüz · Crypton araç ailesinin bir parçasıdır.</sub>
