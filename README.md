# GİH Sorgu

[![Release](https://img.shields.io/github/v/release/KilimcininKorOglu/gih-sorgu)](https://github.com/KilimcininKorOglu/gih-sorgu/releases)
[![Go](https://img.shields.io/badge/Go-1.26.12+-00ADD8?logo=go)](https://go.dev/)
[![License](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Türkiye'deki **Güvenli İnternet Hizmeti (GİH)** üzerinden domain engellenme durumunu sorgulayan Go CLI aracı.

Google Gemini API kullanarak CAPTCHA'yı otomatik çözer. Tek dosya, cross-platform binary.

## Kurulum

### Hazır Binary (Önerilen)

[Releases](https://github.com/KilimcininKorOglu/gih-sorgu/releases) sayfasından platformunuza uygun binary'yi indirin:

| Platform | Mimari        | Dosya                         |
|----------|---------------|-------------------------------|
| Windows  | x64           | `gih-sorgu-windows-amd64.exe` |
| Windows  | ARM64         | `gih-sorgu-windows-arm64.exe` |
| Linux    | x64           | `gih-sorgu-linux-amd64`       |
| Linux    | ARM64         | `gih-sorgu-linux-arm64`       |
| macOS    | Intel         | `gih-sorgu-darwin-amd64`      |
| macOS    | Apple Silicon | `gih-sorgu-darwin-arm64`      |

Her sürümde binary'lerin SHA-256 değerlerini içeren `checksums.txt` dosyası da yer alır.

Linux ve macOS'ta indirilen dosyaya çalıştırma izni verin:

```bash
mv gih-sorgu-linux-amd64 gih-sorgu
chmod +x gih-sorgu
./gih-sorgu --version
```

macOS dosyayı tarayıcıyla indirdiğinizde engellerse `xattr -d com.apple.quarantine gih-sorgu` komutunu çalıştırın.

### Kaynak Koddan Derleme

Go 1.26.12 veya daha yeni bir sürüm gerekir.

```bash
# Repoyu klonla
git clone https://github.com/KilimcininKorOglu/gih-sorgu.git
cd gih-sorgu

# Mevcut platform için derle
make build            # Linux/macOS
build.bat build       # Windows

# Tüm platformlar için cross-compile (dist/ dizinine)
make build-all        # Linux/macOS
build.bat build-all   # Windows
```

#### Geliştirme Komutları

| Komut               | Açıklama                                      |
|---------------------|-----------------------------------------------|
| `make lint`         | `go fmt`, `go vet` ve `make cyclo` çalıştırır |
| `make cyclo`        | Karmaşıklığı 10'u aşan fonksiyonda hata verir |
| `make test`         | Tüm testleri çalıştırır                       |
| `make test-race`    | Testleri race detector ile koşar              |
| `make test-cover`   | Test kapsamını ölçer                          |
| `make test-verbose` | Testleri ayrıntılı çıktıyla koşar             |
| `make bench`        | Benchmark'ları çalıştırır                     |
| `make run`          | Derleyip TUI'yi başlatır                      |
| `make clean`        | Build çıktılarını temizler                    |

Windows'ta aynı hedefler `build.bat <hedef>` ile çalışır. `build.bat` argümansız çalıştırılırsa `build-all` hedefini çalıştırır.

### Gereksinimler

- **Gemini API Key**: [Google AI Studio](https://aistudio.google.com/app/apikey) adresinden ücretsiz alınabilir.

## Yapılandırma

`.env` dosyasını executable ile aynı dizine oluşturun. Program önce bu dosyayı, ardından çalışma dizinindeki `.env` dosyasını okur. Değişkenler sistem ortamından da verilebilir.

```env
GEMINI_API_KEY=your_api_key_here
```

| Değişken            | Zorunlu | Varsayılan              | Açıklama                                  |
|---------------------|---------|-------------------------|-------------------------------------------|
| `GEMINI_API_KEY`    | Evet    | -                       | Google Gemini API anahtarı                |
| `GEMINI_MODEL`      | -       | `gemini-3.5-flash-lite` | Kullanılacak Gemini modeli                |
| `GEMINI_MAX_TOKENS` | -       | `256`                   | Maksimum çıktı token sayısı (1-8192)      |
| `USER_AGENT`        | -       | Firefox UA              | HTTP isteklerinde User-Agent              |
| `RATE_LIMIT_DELAY`  | -       | `500`                   | Sorgular arası bekleme (ms, en çok 10000) |

Proxy için standart `HTTPS_PROXY`, `HTTP_PROXY` ve `NO_PROXY` değişkenleri kullanılır. Proxy adresi `http://` veya `socks5://` ile başlamalıdır. `https://` ile başlayan proxy adresi desteklenmez, çünkü GİH sitesi için kapatılan sertifika doğrulaması proxy bağlantısında da kapanırdı.

`RATE_LIMIT_DELAY` için `0` verilirse sorgular arasında beklenmez. Sayı olmayan bir değer verilirse varsayılan 500 ms kullanılır. `.env` satırlarındaki `export ` öneki desteklenir. `.env` dosyası yalnız bu bölümdeki değişkenleri tanımlayabilir. Başka değişkenler ve hatalı satırlar atlanır, stderr'e uyarı yazılır. `SSL_CERT_FILE` gibi başka bir değişken gerekiyorsa sistem ortamından verin.

## Kullanım

### İnteraktif TUI Modu

Argümansız çalıştırınca interaktif TUI açılır (Windows'ta exe'ye çift tıklayın):

```bash
./gih-sorgu
```

**TUI Kontrolleri:**

| Tuş      | Giriş ekranı                     | Sorgu sırasında                  | Sonuç / hata ekranı |
|----------|----------------------------------|----------------------------------|---------------------|
| `Enter`  | Domain'i sorgular                | -                                | Girişe döner        |
| `Tab`    | Geçmişten seçer (yeniden eskiye) | -                                | -                   |
| `↑/↓`    | Geçmiş listesini kaydırır        | -                                | -                   |
| `Esc`    | Programdan çıkar                 | Sorguyu iptal eder, girişe döner | Girişe döner        |
| `Ctrl+C` | Programdan çıkar                 | Programdan çıkar                 | Programdan çıkar    |

### CLI Modu

```bash
# Tek domain sorgula
./gih-sorgu example.com

# Birden fazla domain
./gih-sorgu example.com example.org example.net

# Dosyadan liste oku
./gih-sorgu --liste sites.txt

# Kesintiye uğrayan liste sorgusuna kaldığı yerden devam et
./gih-sorgu --liste sites.txt --resume

# JSON formatında çıktı
./gih-sorgu --json example.com

# Sorun incelemek için ayrıntılı çıktı
./gih-sorgu --verbose example.com

# Yardım ve versiyon
./gih-sorgu --help
./gih-sorgu --version
```

Domain yerine tarayıcıdan kopyalanan bir adres de verilebilir. `https://example.com/sayfa` için `example.com` sorgulanır. `türkçe.com` gibi ASCII dışı harf içeren domainler otomatik olarak punycode biçimine (`xn--...`) çevrilir. Aynı kurallar liste dosyasında ve TUI'de de geçerlidir.

Bilinmeyen bir seçenek verilirse program sorgu yapmadan 2 koduyla kapanır.

`--verbose` her HTTP isteği ve her başarısız deneme için stderr'e zaman ve seviye (`INFO`, `WARN`, `ERROR`) içeren bir satır yazar. Satırda istek adresi, HTTP durumu, yanıt boyutu ve süre bulunur. API anahtarı, cookie ve token yazılmaz.

### Toplu Sorgu ve Devam Etme

Birden fazla domain sorgulandığında:

- Her domain'den önce `[N/toplam]` satırı yazılır.
- Aynı domain büyük/küçük harf farkı gözetilmeden tek kez sorgulanır.
- Sorgular arasında `RATE_LIMIT_DELAY` kadar beklenir.
- Sonda engelli, erişilebilir, bilinmiyor ve hatalı sorgu sayılarını gösteren bir özet yazılır (`--json` modunda yazılmaz).

Her başarılı sorgudan sonra ilerleme bir checkpoint dosyasına yazılır:

- `--liste sites.txt` için `sites.txt.progress.json`
- Argümanla verilen domainler için `gih-sorgu-progress.json`

`Ctrl+C` veya `SIGTERM` sürmekte olan sorguyu hemen keser ve program 130 koduyla kapanır. Kesilen domain hata sayılmaz ve checkpoint dosyasına yazılmaz.

`--resume` eklendiğinde daha önce tamamlanan domainler atlanır ve kalanlardan devam edilir. Yanıtı okunamayan (`BİLİNMİYOR`) domainler tamamlanmış sayılmaz, bu yüzden yeniden sorgulanır. Checkpoint dosyası bozuksa program uyarır ve baştan başlar.

Tek domain sorgusu checkpoint dosyası yazmaz. Checkpoint dosyası otomatik silinmez. `--resume` olmadan başlatılan yeni bir toplu sorgu, ilk sonucu aldığında dosyanın üzerine yazar. Bundan önce kesilirse eski kayıt kalır.

Gemini API veya guvenlinet.org.tr art arda 5 domainde başarısız olursa toplu sorgu durdurulur. Kalan domainler daha sonra `--resume` ile sorgulanabilir. Özet, sorgulanmayan domainleri ayrı sayar. `--json` çıktısının sonuna `BATCH_STOPPED` kodlu bir hata nesnesi yazılır.

## Örnek Çıktı

Aşağıdaki çıktılar örnek değerler içerir.

### Normal Çıktı

```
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

Yanıt ayrıştırılamazsa durum `⚠️ Durum: BİLİNMİYOR` olarak gösterilir.

### JSON Çıktı (`--json`)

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

- `queryDuration` milisaniye cinsindendir.
- `aileProfili` ve `cocukProfili` alanları `engelli` ya da `erisim` değerini alır.
- `incelenmemis: true` domain'in GİH tarafından henüz incelenmediğini gösterir. Bu domainler çocuk profilinde kapalıdır, bu yüzden `engelliMi` alanı yine `true` olur. Metin çıktısında ve TUI'de `Engelli (henüz incelenmemiş)` yazar.
- `parsed: false` yanıtın ayrıştırılamadığını gösterir.

### JSON Hata Çıktısı (`--json`)

Hata durumunda makine tarafından okunabilir bir hata nesnesi döner:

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

`queryDuration` ve `queryDurationFormatted` yalnız bir domain'in sorgusuna ait hatalarda bulunur. `domain`, bunlara ek olarak geçersiz olduğu için sorgulanmayan domainlerin hatalarında da bulunur.

| errorCode             | Anlam                                                    |
|-----------------------|----------------------------------------------------------|
| `INVALID_ARGUMENTS`   | Geçersiz argüman veya domain                             |
| `CONFIG_ERROR`        | Config hatası (API key eksik veya proxy adresi geçersiz) |
| `NETWORK_ERROR`       | Ağ hatası                                                |
| `API_ERROR`           | Gemini API hatası                                        |
| `API_AUTH_ERROR`      | Gemini API kimlik doğrulama                              |
| `CAPTCHA_SOLVE_ERROR` | CAPTCHA çözülemedi                                       |
| `GENERAL_ERROR`       | Sınıflandırılamayan hata                                 |
| `INTERRUPTED`         | Sorgu `Ctrl+C` ile kesildi                               |
| `BATCH_STOPPED`       | Toplu sorgu art arda hatalar yüzünden erken durdu        |

## Dosya Listesi Formatı

```text
# sites.txt - Her satırda bir domain
example.com
example.org
# Yorum satırları # ile başlar, boş satırlar atlanır
example.net
```

Dosya UTF-8 olarak kaydedilmelidir. Başka bir kodlamayla yazılmış ASCII dışı domainler uyarıyla atlanır.

## Exit Kodları

| Kod | Anlam                                                                    |
|-----|--------------------------------------------------------------------------|
| 0   | Başarılı                                                                 |
| 1   | Genel hata, reddedilen CAPTCHA kodu veya okunamayan yanıt (`BİLİNMİYOR`) |
| 2   | Geçersiz argüman veya atlanan geçersiz domain (başka hata yoksa)         |
| 3   | Config hatası (API key eksik veya proxy adresi geçersiz)                 |
| 4   | Ağ hatası                                                                |
| 5   | API hatası                                                               |
| 130 | Sorgu `Ctrl+C` veya `SIGTERM` ile kesildi                                |

## Güvenlik Notu

- `guvenlinet.org.tr` eksik bir sertifika zinciri sunduğu için yalnız bu site için SSL sertifika doğrulaması kapalıdır. Gemini API istekleri sertifika doğrulamasıyla (TLS 1.2+) yapılır.
- API anahtarınızı `.env` dosyasında saklayın, commit etmeyin.

## Geçmiş

Sorgu geçmişi çalışma dizinindeki `history.json` dosyasında saklanır (en çok 100 kayıt, her domain için bir kayıt). Dosyanın önceki hâli `history.json.bak` olarak yedeklenir. TUI modunda `Tab` tuşuyla geçmişten seçim yapabilirsiniz.

## Lisans

MIT

## Kaynak

Sorgu yapılan site: [guvenlinet.org.tr/sorgula](https://www.guvenlinet.org.tr/sorgula)
