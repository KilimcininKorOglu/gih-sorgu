# GİH Sorgu

[![Release](https://img.shields.io/github/v/release/KilimcininKorOglu/gih-sorgu)](https://github.com/KilimcininKorOglu/gih-sorgu/releases)
[![Go](https://img.shields.io/badge/Go-1.26.12+-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

GİH Sorgu, bir domain'in Türkiye'deki **Güvenli İnternet Hizmeti (GİH)** aile ve çocuk profillerinde engelli olup olmadığını sorgulayan bir komut satırı aracıdır. Sorguyu [guvenlinet.org.tr](https://www.guvenlinet.org.tr/sorgula) üzerinden yapar ve sitenin CAPTCHA'sını Google Gemini API ile çözer.

- **İki kullanım biçimi:** interaktif arayüz (TUI) ve script'lere uygun komut satırı (CLI)
- **Toplu sorgulama:** domain listesini dosyadan okur, yarım kalan sorguya kaldığı yerden devam eder
- **JSON çıktısı:** sonuçlar ve hatalar için sabit alanlar, hata kodları ve çıkış kodları
- **Tek dosya:** Windows, Linux ve macOS için kurulum gerektirmeyen binary

## İçindekiler

- [Hızlı Başlangıç](#hızlı-başlangıç)
- [Kurulum](#kurulum)
- [Yapılandırma](#yapılandırma)
- [Kullanım](#kullanım)
- [Toplu Sorgulama](#toplu-sorgulama)
- [Çıktı](#çıktı)
- [Çıkış Kodları](#çıkış-kodları)
- [Sorun Giderme](#sorun-giderme)
- [Güvenlik ve Gizlilik](#güvenlik-ve-gizlilik)
- [Geliştirme](#geliştirme)
- [Lisans](#lisans)

## Hızlı Başlangıç

1. [Google AI Studio](https://aistudio.google.com/app/apikey) adresinden bir Gemini API anahtarı alın.
2. Platformunuza uygun binary'yi [indirin](#kurulum).
3. Binary ile aynı dizinde `.env` adlı bir dosya oluşturun ve anahtarınızı yazın:

   ```env
   GEMINI_API_KEY=your_api_key_here
   ```

4. Bir domain sorgulayın:

   ```bash
   ./gih-sorgu example.com
   ```

## Kurulum

### Hazır Binary

[Releases](https://github.com/KilimcininKorOglu/gih-sorgu/releases) sayfasından platformunuza uygun dosyayı indirin:

| Platform | Mimari        | Dosya                         |
|----------|---------------|-------------------------------|
| Windows  | x64           | `gih-sorgu-windows-amd64.exe` |
| Windows  | ARM64         | `gih-sorgu-windows-arm64.exe` |
| Linux    | x64           | `gih-sorgu-linux-amd64`       |
| Linux    | ARM64         | `gih-sorgu-linux-arm64`       |
| macOS    | Intel         | `gih-sorgu-darwin-amd64`      |
| macOS    | Apple Silicon | `gih-sorgu-darwin-arm64`      |

Linux ve macOS'ta dosyanın adını kısaltın ve çalıştırma izni verin. Komuttaki dosya adını indirdiğiniz dosyaya göre değiştirin:

```bash
mv gih-sorgu-linux-amd64 gih-sorgu
chmod +x gih-sorgu
./gih-sorgu --version
```

macOS, tarayıcıyla indirilen dosyayı engellerse karantina işaretini kaldırın:

```bash
xattr -d com.apple.quarantine gih-sorgu
```

#### Checksum Doğrulama

Her sürümde binary'lerin SHA-256 değerlerini içeren `checksums.txt` dosyası yer alır. Bu dosyayı binary ile aynı dizine indirin ve binary'nin adını değiştirmeden önce doğrulayın:

```bash
# Linux
sha256sum --ignore-missing -c checksums.txt

# macOS
shasum -a 256 --ignore-missing -c checksums.txt
```

Windows'ta PowerShell ile dosyanın değerini hesaplayın ve `checksums.txt` içindeki değerle karşılaştırın:

```powershell
Get-FileHash gih-sorgu-windows-amd64.exe -Algorithm SHA256
```

### Kaynak Koddan Derleme

Git, `make` ve Go 1.26.12 veya daha yeni bir sürüm gerekir.

```bash
git clone https://github.com/KilimcininKorOglu/gih-sorgu.git
cd gih-sorgu
make build
```

Windows'ta komutları Git ile gelen Git Bash içinde çalıştırın. `make` yüklü değilse `winget install ezwinports.make` komutuyla kurun ve Git Bash'i yeniden açın.

## Yapılandırma

Ayarlar ortam değişkenlerinden veya `.env` dosyasından okunur. Örnek için [`.env.example`](.env.example) dosyasına bakın.

| Değişken            | Zorunlu | Varsayılan              | Açıklama                                                       |
|---------------------|---------|-------------------------|----------------------------------------------------------------|
| `GEMINI_API_KEY`    | Evet    | -                       | Google Gemini API anahtarı                                     |
| `GEMINI_MODEL`      | Hayır   | `gemini-3.5-flash-lite` | CAPTCHA'yı çözen Gemini modeli                                 |
| `GEMINI_MAX_TOKENS` | Hayır   | `256`                   | Gemini yanıtının en fazla token sayısı (1-8192)                |
| `RATE_LIMIT_DELAY`  | Hayır   | `500`                   | Sorgular arası bekleme, milisaniye (0-10000, `0`: bekleme yok) |
| `USER_AGENT`        | Hayır   | Firefox 145             | HTTP isteklerinde gönderilen User-Agent                        |
| `HTTPS_PROXY`       | Hayır   | -                       | HTTPS istekleri için proxy adresi                              |
| `HTTP_PROXY`        | Hayır   | -                       | HTTP istekleri için proxy adresi                               |
| `NO_PROXY`          | Hayır   | -                       | Proxy kullanılmayacak adresler, virgülle ayrılır               |

### Okuma Sırası

Aynı değişken birden fazla yerde tanımlıysa ilk bulunan değer kullanılır:

1. Sistem ortam değişkenleri
2. Binary ile aynı dizindeki `.env` dosyası
3. Çalışma dizinindeki `.env` dosyası

### `.env` Kuralları

- Dosyada yalnız yukarıdaki tabloda yer alan değişkenler tanımlanabilir. `SSL_CERT_FILE` gibi başka bir değişken gerekiyorsa sistem ortamından verin.
- Satır başındaki `export ` öneki kabul edilir.
- Hatalı satırlar ve izin verilmeyen değişkenler atlanır, stderr'e uyarı yazılır.

### Proxy

Proxy adresi `http://` veya `socks5://` ile başlamalıdır:

```env
HTTPS_PROXY=http://proxy.example.com:8080
```

Paroladaki özel karakterleri percent-encoding ile yazın (örneğin `#` için `%23`). `https://` ile başlayan proxy adresleri desteklenmez, çünkü GİH sitesi için kapatılan sertifika doğrulaması proxy bağlantısında da kapanırdı.

## Kullanım

### İnteraktif Arayüz (TUI)

Programı argümansız çalıştırın. Windows'ta `.exe` dosyasına çift tıklamak yeterlidir.

```bash
./gih-sorgu
```

| Tuş       | Giriş ekranı                             | Sorgu sırasında                    | Sonuç ve hata ekranı |
|-----------|------------------------------------------|------------------------------------|----------------------|
| `Enter`   | Domain'i sorgular                        | -                                  | Girişe döner         |
| `Tab`     | Geçmişten seçer, en yeni kayıttan başlar | -                                  | -                    |
| `↑` / `↓` | Geçmiş listesini kaydırır                | -                                  | -                    |
| `Esc`     | Programdan çıkar                         | Sorguyu iptal eder ve girişe döner | Girişe döner         |
| `Ctrl+C`  | Programdan çıkar                         | Programdan çıkar                   | Programdan çıkar     |

TUI'de yapılan sorgular çalışma dizinindeki `history.json` dosyasına kaydedilir. Dosya en çok 100 domain tutar ve her domain için yalnız son sorguyu saklar. Yedeği `history.json.bak` dosyasındadır. CLI sorguları geçmişe yazılmaz.

### Komut Satırı (CLI)

```bash
# Tek domain
./gih-sorgu example.com

# Birden fazla domain
./gih-sorgu example.com example.org example.net

# Dosyadaki domain listesi
./gih-sorgu --liste sites.txt

# JSON çıktısı
./gih-sorgu --json example.com
```

| Seçenek           | Açıklama                                                                               |
|-------------------|----------------------------------------------------------------------------------------|
| `--liste <dosya>` | Domainleri dosyadan okur                                                               |
| `--resume`        | Yarım kalan [toplu sorguya](#yarım-kalan-sorguya-devam-etme) kaldığı yerden devam eder |
| `--json`          | Sonuçları ve hataları JSON olarak yazar                                                |
| `--verbose`       | HTTP isteklerinin ayrıntılarını stderr'e yazar                                         |
| `--version`, `-v` | Sürüm bilgisini gösterir                                                               |
| `--help`, `-h`    | Yardım metnini gösterir                                                                |

Bilinmeyen bir seçenek verilirse program sorgu yapmadan `2` koduyla kapanır.

### Domain Biçimi

Aşağıdaki kurallar komut satırında, liste dosyasında ve TUI'de aynıdır:

- Tarayıcıdan kopyalanan adresler kabul edilir. `https://example.com/sayfa` için `example.com` sorgulanır.
- `türkçe.com` gibi ASCII dışı harf içeren domainler otomatik olarak punycode biçimine (`xn--...`) çevrilir.

## Toplu Sorgulama

Birden fazla domain verildiğinde program domainleri sırayla sorgular ve sonunda bir özet yazar. `--json` modunda özet yazılmaz. Aynı domain, büyük/küçük harf farkı gözetilmeden tek kez sorgulanır.

### Liste Dosyası

Her satıra bir domain yazın. Boş satırlar ve `#` ile başlayan satırlar atlanır.

```text
# sites.txt
example.com
example.org

# Yorum satırı
example.net
```

Dosyayı UTF-8 olarak kaydedin. Başka bir kodlamayla yazılmış ASCII dışı domainler ve geçersiz domainler uyarıyla atlanır.

### Yarım Kalan Sorguya Devam Etme

Toplu sorguda tamamlanan her domain bir ilerleme dosyasına kaydedilir:

| Domainlerin kaynağı | İlerleme dosyası                              |
|---------------------|-----------------------------------------------|
| `--liste sites.txt` | `sites.txt.progress.json`                     |
| Argümanlar          | Çalışma dizinindeki `gih-sorgu-progress.json` |

Kaldığınız yerden devam etmek için aynı komutu `--resume` ile çalıştırın:

```bash
./gih-sorgu --liste sites.txt --resume
```

- Tamamlanan domainler atlanır. Hata alan veya yanıtı okunamayan domainler yeniden sorgulanır.
- İlerleme dosyası bozuksa program uyarır ve baştan başlar.
- İlerleme dosyası otomatik silinmez. `--resume` olmadan başlatılan yeni bir toplu sorgu, ilk sonucu aldığında dosyanın üzerine yazar.
- Tek domain sorgusu ilerleme dosyası oluşturmaz.

### Sorgunun Durması

- **`Ctrl+C` veya `SIGTERM`:** süren sorgu hemen kesilir ve program `130` koduyla kapanır. Kesilen domain hata sayılmaz.
- **Art arda hatalar:** Gemini API veya guvenlinet.org.tr art arda 5 domainde başarısız olursa toplu sorgu durur.

Her iki durumda da kalan domainleri `--resume` ile sorgulayabilirsiniz.

## Çıktı

Bu bölümdeki değerler örnektir.

### Metin

```text
════════════════════════════════════════════════════════════
📌 Domain: example.com
⏱️  Sorgu Süresi: 1.95s
════════════════════════════════════════════════════════════
🚫 Durum: ENGELLİ
────────────────────────────────────────────────────────────
👪 Aile Profili: ❌ Engelli
👶 Çocuk Profili: ❌ Engelli
📅 Engel Tarihi: 2024-10-20 22:34:15
────────────────────────────────────────────────────────────
📝 Mesaj: Bu alan adı aile ve çocuk profilinde görüntülenememektedir.
════════════════════════════════════════════════════════════
```

| Durum          | Anlam                               |
|----------------|-------------------------------------|
| `ENGELLİ`      | Domain en az bir profilde engelli   |
| `ERİŞİLEBİLİR` | Domain iki profilde de erişilebilir |
| `BİLİNMİYOR`   | Sitenin yanıtı okunamadı            |

GİH'in henüz incelemediği domainler çocuk profilinde kapalıdır. Bu domainlerde çocuk profilinin yanında `(henüz incelenmemiş)` yazar.

### JSON

`--json` ile her domain için stdout'a ayrı bir JSON nesnesi yazılır. Birden fazla domainde çıktı bir dizi değil, art arda gelen nesnelerdir. Log satırları stderr'e gider.

```json
{
  "timestamp": "2024-12-06T12:00:00Z",
  "status": true,
  "queryDuration": 1950,
  "queryDurationFormatted": "1.95s",
  "domain": "example.com",
  "aileProfili": "engelli",
  "cocukProfili": "engelli",
  "engelliMi": true,
  "incelenmemis": false,
  "parsed": true,
  "mesaj": "Bu alan adı aile ve çocuk profilinde görüntülenememektedir.",
  "engelTarihi": "2024-10-20 22:34:15"
}
```

| Alan                          | Açıklama                                                                                                       |
|-------------------------------|----------------------------------------------------------------------------------------------------------------|
| `timestamp`                   | Çıktının oluşturulduğu zaman (UTC, RFC 3339)                                                                   |
| `status`                      | Sorgu sonuç verdiyse `true`, hata nesnesinde `false`                                                           |
| `queryDuration`               | Sorgu süresi, milisaniye                                                                                       |
| `queryDurationFormatted`      | Sorgu süresi, okunabilir biçimde                                                                               |
| `domain`                      | Sorgulanan domain                                                                                              |
| `aileProfili`, `cocukProfili` | `engelli` veya `erisim`. Yanıt okunamadıysa boş                                                                |
| `engelliMi`                   | Domain en az bir profilde engelliyse `true`                                                                    |
| `incelenmemis`                | GİH domain'i henüz incelemediyse `true`. Domain çocuk profilinde kapalı olduğu için `engelliMi` de `true` olur |
| `parsed`                      | Sitenin yanıtı okunamadıysa `false`. Bu durumda profil alanlarını kullanmayın                                  |
| `mesaj`                       | Sitenin mesajı. Mesaj yoksa bu alan yazılmaz                                                                   |
| `engelTarihi`                 | Engellenme tarihi. Tarih yoksa bu alan yazılmaz                                                                |

#### Hata Nesnesi

```json
{
  "timestamp": "2024-12-06T12:00:00Z",
  "status": false,
  "queryDuration": 3200,
  "queryDurationFormatted": "3.20s",
  "domain": "example.com",
  "error": "Gemini API isteği başarısız: ...",
  "errorCode": "API_ERROR"
}
```

`domain` yalnız belirli bir domain'e ait hatalarda, süre alanları yalnız sorgusu yapılan domainlerin hatalarında bulunur.

| `errorCode`           | Anlam                                                |
|-----------------------|------------------------------------------------------|
| `INVALID_ARGUMENTS`   | Geçersiz argüman veya domain                         |
| `CONFIG_ERROR`        | API anahtarı eksik veya proxy adresi geçersiz        |
| `NETWORK_ERROR`       | Ağ hatası veya guvenlinet.org.tr sorguyu yanıtlamadı |
| `API_ERROR`           | Gemini API hatası                                    |
| `API_AUTH_ERROR`      | Gemini API anahtarı reddedildi                       |
| `CAPTCHA_SOLVE_ERROR` | Site, çözülen CAPTCHA kodunu kabul etmedi            |
| `INTERRUPTED`         | Sorgu `Ctrl+C` veya `SIGTERM` ile kesildi            |
| `BATCH_STOPPED`       | Toplu sorgu art arda hatalar yüzünden durdu          |
| `GENERAL_ERROR`       | Diğer hatalar                                        |

## Çıkış Kodları

| Kod   | Anlam                                                              |
|-------|--------------------------------------------------------------------|
| `0`   | Başarılı                                                           |
| `1`   | Genel hata, reddedilen CAPTCHA kodu veya okunamayan yanıt          |
| `2`   | Geçersiz argüman veya atlanan geçersiz domain                      |
| `3`   | Yapılandırma hatası: API anahtarı eksik veya proxy adresi geçersiz |
| `4`   | Ağ hatası                                                          |
| `5`   | Gemini API hatası                                                  |
| `130` | Sorgu `Ctrl+C` veya `SIGTERM` ile kesildi                          |

Toplu sorguda birden fazla domain hata alırsa son hatanın kodu döner. Okunamayan yanıt ve atlanan geçersiz domain, yalnız başka hata yoksa çıkış kodunu belirler.

## Sorun Giderme

Önce sorguyu `--verbose` ile çalıştırın. Her HTTP isteği ve başarısız deneme için stderr'e zaman ve seviye içeren bir satır yazılır. İstek satırlarında adres, HTTP durumu, yanıt boyutu ve süre de bulunur. API anahtarı, cookie ve token yazılmaz.

```bash
./gih-sorgu --verbose example.com
```

| Belirti                             | Çözüm                                                                                                                                     |
|-------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------|
| `GEMINI_API_KEY gerekli`            | Anahtarı `.env` dosyasına veya sistem ortamına ekleyin. Dosyanın [okunan dizinlerden](#okuma-sırası) birinde olduğunu kontrol edin.       |
| `API_AUTH_ERROR`                    | Anahtarın doğru ve etkin olduğunu [Google AI Studio](https://aistudio.google.com/app/apikey) üzerinden kontrol edin.                      |
| `API_ERROR`                         | `GEMINI_MODEL` değerini ve Gemini API kotanızı kontrol edin.                                                                              |
| `CAPTCHA_SOLVE_ERROR`               | Program her domain'i en çok 3 kez dener. Sorguyu yeniden çalıştırın veya `GEMINI_MODEL` ile başka bir model seçin.                        |
| `NETWORK_ERROR`                     | `www.guvenlinet.org.tr` ve `generativelanguage.googleapis.com` adreslerine HTTPS erişimini ve proxy ayarını kontrol edin.                 |
| `BİLİNMİYOR` veya `"parsed": false` | Sitenin yapısı değişmiş olabilir. Son sürümü kullanın, sorun sürerse [issue açın](https://github.com/KilimcininKorOglu/gih-sorgu/issues). |

## Güvenlik ve Gizlilik

- **Gönderilen veriler:** sorgulanan domain yalnız `guvenlinet.org.tr` sitesine gönderilir. Google Gemini API'ye CAPTCHA görseli ve sabit bir komut metni gider, domain gönderilmez.
- **Sertifika doğrulaması:** `guvenlinet.org.tr` eksik bir sertifika zinciri sunduğu için TLS sertifika doğrulaması yalnız bu site için kapalıdır. Bu yüzden ağ trafiğine müdahale edebilen biri sorgu sonucunu değiştirebilir. Gemini API bağlantısında doğrulama açıktır (TLS 1.2 veya üstü).
- **API anahtarı:** anahtarınızı `.env` dosyasında veya sistem ortamında tutun, repoya commit etmeyin.
- **Yerel dosyalar:** `history.json` ve ilerleme dosyaları sorguladığınız domainleri içerir.

## Geliştirme

| Komut               | Açıklama                                                      |
|---------------------|---------------------------------------------------------------|
| `make build`        | Mevcut platform için derler                                   |
| `make build-all`    | Altı platform için `dist/` dizinine derler                    |
| `make licenses`     | Kütüphanelerin lisans metinlerini `dist/` dizininde toplar    |
| `make run`          | Derler ve TUI'yi başlatır                                     |
| `make lint`         | `go fmt`, `go vet` ve `make cyclo` çalıştırır                 |
| `make cyclo`        | Cyclomatic complexity değeri 10'u aşan fonksiyonda hata verir |
| `make test`         | Testleri çalıştırır                                           |
| `make test-race`    | Testleri race detector ile çalıştırır                         |
| `make test-cover`   | Testleri çalıştırır ve test kapsamını ölçer                   |
| `make test-verbose` | Testleri ayrıntılı çıktıyla çalıştırır                        |
| `make clean`        | Derleme çıktılarını siler                                     |
| `make help`         | Bütün hedefleri listeler                                      |

Katkı göndermeden önce `make lint` ve `make test` komutlarının hatasız bittiğini kontrol edin. Sürümler arasındaki değişiklikler [CHANGELOG.md](CHANGELOG.md) dosyasındadır.

## Lisans

Bu proje [MIT lisansı](LICENSE) ile dağıtılır. Binary'lerin içindeki Go kütüphanelerinin lisans metinleri, 1.2.0'dan sonraki sürümlerde release dosyaları arasındaki `THIRD_PARTY_LICENSES.txt` dosyasındadır.
