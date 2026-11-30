# ShadowSpace

[English](README.md) | **Türkçe**

> Alan adları için pasif OSINT ve saldırı yüzeyi istihbaratı — yalnızca *neyin* açıkta olduğunu değil, *bunun ne anlama geldiğini* de gösterir.

ShadowSpace bir alan adı hakkında herkese açık bilgileri toplar (WHOIS/RDAP, DNS, sertifikalar,
alt alan adları, e-posta güvenliği, teknolojiler), her bulguyu sade bir dille açıklar, riskleri
önceliklendirir ve alan adının dijital ayak izini interaktif bir grafik olarak gösterir.

**Durum:** ✅ Yol haritasındaki tüm aşamalar (1–6) tamamlandı — alan adı, DNS ve e-posta; alt alan
adı keşfi; TLS, web, açık portlar ve ele geçirme adayları; dijital ayak izi grafiği; değişiklik
takibi ve raporlar; isteğe bağlı Tier 2 aktif keşif. Bkz. [docs/ROADMAP.md](docs/ROADMAP.md).

## Ekran görüntüleri

**Panel** — durumu, ilerlemesi ve bulgu sayılarıyla geçmiş taramaların listesi.

![Tarama listesini gösteren ShadowSpace paneli](docs/screenshots/dashboard.png)

**Tarama özeti** — kategori notları (A–F), önem dağılımı ve en önemli bulgular.

![Kategori notları ve bulgularla tarama özeti sayfası](docs/screenshots/overview.png)

**Ayak izi grafiği** — alan adları, alt alan adları, IP'ler, sertifikalar ve aralarındaki ilişkiler interaktif bir grafikte.

![Alan adı varlıklarının interaktif ayak izi grafiği](docs/screenshots/graph.png)

**Alt alan adları** — bulunan alt alan adları; arama, filtreler, sıralama ve CSV dışa aktarma.

![Filtreli alt alan adları tablosu](docs/screenshots/subdomains.png)

**Rapor** — taramanın bulgularını ve düzeltme önerilerini içeren paylaşılabilir özet.

![Tarama rapor sayfası](docs/screenshots/report.png)

**Yeni tarama** — alan adını girip toplama seviyesini (tier) seçerek tarama başlatma.

![Alan adı girişi ve tier seçimiyle yeni tarama formu](docs/screenshots/new-scan.png)

## Hızlı başlangıç (önerilen)
Gereksinimler: Docker ve Docker Compose v2.24 veya üzeri.

```bash
git clone https://github.com/KayraDev0/shadowspace.git && cd shadowspace
cp .env.example .env
# .env içindeki POSTGRES_PASSWORD değerini değiştirin (yalnızca harf ve rakam), ör.: openssl rand -hex 24
docker compose up -d --build
```

**http://127.0.0.1:8080** adresini açın, taramaya yetkili olduğunuz bir alan adı girin (örneğin
`example.com`) ve başlatın. İlk build birkaç dakika sürer.

> ⚠️ **`.env.example` dosyasında zayıf bir örnek parola (`change_me`) bulunur. İlk başlatmadan önce
> `POSTGRES_PASSWORD` değerini değiştirin.** Parola, veritabanı volume'u oluşturulurken sabitlenir:
> sonradan değiştirmek için `docker compose down -v` çalıştırın (tüm taramalar silinir) ve yeniden
> başlatın.

Çalışan servisler: PostgreSQL, Redis, tek seferlik bir `migrate` servisi (veritabanı migration'larını
uygular), API, **bir** worker ve arayüzün üretim build'ini sunan nginx. nginx `/api` isteklerini
API'ye iletir ve canlı ilerlemeyi (Server-Sent Events) tamponlamadan aktarır.

- Yalnızca arayüz portu açılır ve yalnızca `127.0.0.1` üzerinde (`SHADOWSPACE_PORT`, varsayılan
  8080). PostgreSQL, Redis ve API port açmaz; böylece yereldeki servislerle çakışmaz ve ağdan
  erişilemez.
- Compose'da `DATABASE_URL`, `REDIS_URL` ve `REDIS_ALLOWED_HOSTS` `docker-compose.yml` içinde
  ayarlanır; `.env` dosyasının geri kalanı (zaman aşımları, sınırlar, API anahtarları,
  `ALLOWED_HOSTS`) olduğu gibi kullanılır. Arayüzü başka bir host adıyla açıyorsanız o adı
  `ALLOWED_HOSTS`'a ekleyin.
- `worker` servisini ölçeklemeyin: tam olarak bir tane olmalı.

| Komut | Ne yapar |
|---|---|
| `docker compose logs -f backend worker` | API ve worker loglarını izler |
| `docker compose down` | Durdurur (taramalar `pgdata` volume'unda kalır) |
| `docker compose down -v` | Durdurur ve tüm verileri **siler** |
| `docker compose up -d --build` | `git pull` sonrası günceller (migration'lar otomatik çalışır) |

### Windows (PowerShell)
Gereksinimler: **WSL 2 backend** ile [Docker Desktop](https://www.docker.com/products/docker-desktop/)
ve [Git for Windows](https://git-scm.com/download/win).

```powershell
# core.autocrlf=false satır sonlarını LF tutar (depodaki .gitattributes da bunu zorunlu kılar)
git clone --config core.autocrlf=false https://github.com/KayraDev0/shadowspace.git
cd shadowspace
Copy-Item .env.example .env

# Bir parola üretin (yalnızca harf ve rakam) ve kopyalayın:
-join ((48..57) + (97..122) | Get-Random -Count 32 | ForEach-Object {[char]$_})

# POSTGRES_PASSWORD satırındaki change_me yerine bu parolayı yazıp kaydedin:
notepad .env

docker compose up -d --build
```

**http://127.0.0.1:8080** adresini açın.

Sık karşılaşılan sorunlar:

- **`error during connect` / `cannot find the file specified` / `pipe/docker_engine`**: Docker
  Desktop açık değil. Başlatın ve "Engine running" yazana kadar bekleyin.
- **"WSL 2 installation is incomplete" / WSL hatası**: yönetici olarak açılmış PowerShell'de
  `wsl --install` (veya `wsl --update`) çalıştırın, bilgisayarı yeniden başlatın ve Docker
  Desktop'ı tekrar açın.
- **"Virtualization support not detected" / "Hardware assisted virtualization"**: BIOS/UEFI
  ayarlarından sanallaştırmayı (Intel VT-x / AMD-V, bazen SVM) etkinleştirip yeniden başlatın.
- **8080 portu dolu** (`bind: address already in use` / `ports are not available`): `.env`
  içindeki `SHADOWSPACE_PORT=8080` değerini boş bir portla (ör. `8081`) değiştirin, `docker compose up -d` komutunu
  tekrar çalıştırın ve http://127.0.0.1:8081 adresini açın. Portu kimin kullandığını görmek için:
  `netstat -ano | findstr :8080`.

## Özellikler
Şu anda mevcut:
- Kayıt bilgileri (RDAP, gerekirse WHOIS), `.com.tr` gibi RDAP'i olmayan ülke uzantıları dahil
- DNS kayıtları, CAA ve DNSSEC varlığı
- E-posta güvenliği: SPF (sorgu sayısıyla), DMARC, DKIM (yaygın selector'lar), MTA-STS, TLS-RPT
- Pasif alt alan adı keşfi (crt.sh, Cert Spotter, Wayback, AlienVault OTX, HackerTarget ve kuruluysa
  Subfinder); DNS doğrulaması, CNAME zincirleri ve wildcard tespiti
- Kalıcı iş kuyruğu ve Server-Sent Events ile canlı ilerleme
- Açıklanabilir risk motoru (YAML kuralları, Türkçe ve İngilizce) ve kategori bazında A–F notları
- Her alt alan adı için bir güven seviyesi. Web arşivindeki gürültü (gömülü alan adları, kesik adlar,
  yazım hataları, bozuk kodlama) gerekçesiyle elenir veya işaretlenir; doğrulanmamış adlar varsayılan
  olarak gizlenir ve hiçbir zaman bulgu üretmez
- Alt alan adları sayfası: arama, durum, güven ve kaynak filtreleri, sıralama ve CSV dışa aktarma;
  genel bakışta özet ve kaynak bazında sayılar
- Koyu temalı web arayüzü (Türkçe ve İngilizce): canlı ilerleme, filtrelenebilir bulgular ve komut
  paleti
- Host başına tek TLS el sıkışmasıyla alınan sertifikalar; ana sayfa güvenlik başlıkları, çerez
  bayrakları ve `security.txt`; bu yanıtlardan teknoloji tespiti
- IP adresi başına Shodan InternetDB ve ASN / CDN / bulut sorguları
- Alt alan adı ele geçirme **adayları** (boşta kalan CNAME'ler ve sağlayıcıların "burada bir şey yok"
  sayfaları); hiçbir şey sahiplenilmez veya doğrulanmaz

- SSL, Web güvenliği (host × başlık matrisi), Teknolojiler ve Açık portlar sayfaları; ele geçirme
  uyarıları; CVE listeleri daraltılmış olarak ve sürüm bilgisinden yapılmış doğrulanmamış tahminler
  olarak işaretlenmiş şekilde gösterilir
- Tarama kapsamı özeti (host seçimi, ad kalıpları, kesik adlar, kısmi sonuçlar) ve alt alan adı
  tablosu için sütun seçici
- İlişki grafiği: alan adları, alt alan adları, adresler, ağlar, sertifikalar, e-posta ve ad
  sunucuları, teknolojiler ve CNAME hedefleri tek haritada, en ciddi bulgularına göre renklendirilmiş.
  Büyük taramalar sunucuda gruplanır (numaralı adlar, ortak adresler, ağlar) ve gruplar istenince
  açılır; yan panel her bulguyu kendi kartına bağlar. Aranabilir liste olarak da görüntülenebilir;
  lejantlı PNG dışa aktarma
- Değişiklik takibi: aynı alan adının başka bir taramasından bu yana neyin değiştiği (yeni, kaybolan
  ve değişen varlıklar; yeni, çözülen ve seviyesi değişen bulgular; not değişiklikleri). Yanlış
  "kayboldu" veya "yeni" kayıtları yerine kapsam ve yöntem uyarıları gösterilir; alan adı başına not
  geçmişi ve grafikte değişiklik halkaları
- Yazdırılabilir rapor (açık tema, A4): yönetici özeti, değişiklikler, grafik, bulgular, ek ve
  yöntem bölümleri, Türkçe veya İngilizce; tarayıcının yazdırma penceresinden PDF olarak kaydedilir

## Toplama seviyeleri (tier)
| Seviye | Açıklama | Varsayılan |
|---|---|---|
| 0 — Pasif | Yalnızca üçüncü taraf veriler, hedefle hiçbir temas yok | ✅ Açık |
| 1 — Hafif temas | DNS çözümleme; host başına bir TLS el sıkışması (kesilirse bir kez tekrarlanır) ve en fazla 6 HTTP isteği | ✅ Açık |
| 2 — Aktif | DNS brute-force, permütasyon, ad sunucusu başına bir AXFR denemesi | ❌ Kapalı; tarama başına seçilir ve onaylanır (`TIER2_REQUIRE_VERIFICATION=true` ise yalnızca doğrulanmış alan adlarında) |

ShadowSpace port taraması, dizin brute-force'u, crawling veya istismar (exploit) **yapmaz**;
Tier 2'de de yapmaz.

### Tier 2 (aktif keşif)
**Sahiplik doğrulaması varsayılan olarak isteğe bağlıdır.** `TIER2_REQUIRE_VERIFICATION=false`
(varsayılan) iken Tier 2 her alan adında başlatılabilir: taramada yine Tier 2 seçilmeli ve onay
kutusu işaretlenmelidir; kapsam taranan ad ve altıdır, tüm sınırlar geçerlidir, aynı kayıtlı alan
adında aynı anda tek Tier 2 taraması çalışır, denetim kaydı ve rapor *"doğrulanmadı"* yazar.
**Hedefle ilgili tüm yasal sorumluluk size aittir** (bkz.
[Yasal uyarı / Yetkili kullanım](#️-yasal-uyarı--yetkili-kullanım)).

`TIER2_REQUIRE_VERIFICATION=true` iken Tier 2 yalnızca aşağıdakilerin **hepsi** sağlandığında
çalışır; API ve worker ayrı ayrı denetler:
1. Alan adı (veya bir üst adı) *Ayarlar → Doğrulanmış alan adları* sayfasında doğrulanmıştır:
   `_shadowspace-challenge.<alan adı>` TXT `"shadowspace-verify=<token>"` kaydını yayınlayıp
   *Doğrula*'ya basın. Kayıt doğrudan zone'un yetkili ad sunucularından okunur (yalnızca genel
   adresler; kesilen UDP yanıtı TCP ile tekrarlanır). Token'ın yalnızca SHA-256 özeti saklanır.
   Bekleyen token 7 gün, doğrulama 30 gün geçerlidir.
2. Tarama Tier 2 ile başlatılmış ve *"Bu alan adının sahibi olduğumu veya yazılı test iznim
   olduğunu onaylıyorum"* kutusu işaretlenmiştir. `sub.example.com` doğrulaması Tier 2'ye yalnızca
   `sub.example.com` ve altındaki adlarda izin verir.
3. Tier 2 adımları başlamadan hemen önce TXT kaydı **yeniden** okunur. Kayıt kaldırılmışsa
   doğrulama iptal edilir ve tarama yalnızca Tier 1 ile sürer (tarama sayfası bunu belirtir).
4. Aynı kayıtlı alan adı için bekleyen veya çalışan başka bir Tier 2 taraması yoktur.

#### Tier 2 adım adım kullanım
> **Yasal uyarı:** Tier 2'yi yalnızca sahibi olduğunuz veya test etmek için **yazılı** izniniz
> bulunan alan adlarında kullanın. TXT kaydı zone üzerindeki denetimi gösterir, hukuki yetki
> değildir. Bkz. [Yasal uyarı / Yetkili kullanım](#️-yasal-uyarı--yetkili-kullanım).

**Doğrulamasız (varsayılan):** *Yeni tarama* ekranında alan adını girip *Tier 2*'yi seçin (*"Sahiplik
doğrulanmadı — tüm sorumluluk sizde"* notuyla görünür), onay penceresindeki uyarıyı okuyun, kutuyu
işaretleyip başlatın. Aşağıdaki 5–7. adımlar geçerlidir; 1–4 ve 8. adımlar yalnızca
`TIER2_REQUIRE_VERIFICATION=true` iken (ya da yine de doğrulama kaydı tutmak isterseniz) gerekir.

1. *Ayarlar → Doğrulanmış alan adları → Yönet* sayfasını açın, alan adını girip *Alan adı ekle*'ye
   basın.
2. Sayfa TXT kaydını **yalnızca bir kez** gösterir: ad `_shadowspace-challenge.<alan adı>`, değer
   `shadowspace-verify=<token>`; ikisinin de kopyala düğmesi vardır. Değeri hemen kaydedin;
   yalnızca özeti saklandığı için kaybederseniz yeni token üretmeniz gerekir.
3. DNS sağlayıcınızın panelinde (ör. Cloudflare: *DNS › Records › Add record*; GoDaddy: *DNS › Yeni
   kayıt ekle*) bu ad ve değerle bir **TXT** kaydı ekleyin. Alan adını kendisi ekleyen panellerde
   ada yalnızca `_shadowspace-challenge` yazın. Yayılma birkaç dakika sürebilir.
4. *Doğrula*'ya basın. Başarısız olursa satırda nedeni anlaşılır biçimde yazar (kayıt henüz
   görünmüyor, herkese açık ad sunucusu yok, …); bekleyip tekrar deneyin.
5. *Yeni tarama* ekranında alan adını girip *Tier 2*'yi seçin. `TIER2_REQUIRE_VERIFICATION=true`
   iken doğrulanmamış, süresi dolmuş veya iptal edilmiş alan adında seçenek kilitlidir ve doğrulama
   sayfasına bağlantı verir.
6. Onay penceresi yöntemleri (brute-force, permütasyon, AXFR), olası sorgu sayısını, hız sınırını
   ve süre tahminini gösterir. Sahiplik/izin kutusu işaretlenmeden tarama başlamaz.
7. Tarama sürerken sayfada *Aktif tarama (Tier 2)* bandı ve *Durdur* düğmesi (onay ister) görünür;
   durdurulan tarama kısmi sonuçları korur. Tier 2 ile bulunan adlar alt alan adı tablosunda ve
   grafikte *brute-force*, *permütasyon* veya *AXFR* rozeti taşır.
8. Tier 2 kullandığınız sürece TXT kaydını silmeyin. Silinirse sonraki Tier 2 taraması *"Tier 2
   çalışmadı — tarama Tier 1 ile devam edildi"* uyarısını gösterir. Doğrulama sayfasındaki *İptal
   et* Tier 2'yi o alan adı için hemen kapatır.

Tier 2'nin yaptıkları; tarama başına `TIER2_DNS_QPS` (saniyede 20 sorgu), `TIER2_MAX_QUERIES`
(10.000) ve `TIER2_TIME_BUDGET_S` (600 sn) sınırları içinde:
- **DNS brute-force:** `<etiket>.<alan adı>` adları için normal çözümleyici üzerinden A sorgusu.
  Önce üç rastgele ad sorulur; zone'un wildcard yanıtıyla aynı olan yanıtlar sonuç sayılmaz.
- **Permütasyon:** yüksek güvenli adlardan (brute-force, AXFR, sertifika kayıtları veya iki
  bağımsız kaynak) `dev-api`, `api-dev`, `dev.api` gibi adaylar; en fazla `TIER2_MAX_PERMUTATIONS`
  (3.000).
- **AXFR:** her yetkili ad sunucusuna bir kez zone transferi denemesi; yalnızca zone'un tepesi
  doğrulanan alan adının içindeyse. Zone'u veren bir ad sunucusu bulgudur (DNS-003, high).

Bu yollarla bulunan adlar diğerleriyle aynı adımlardan geçer (DNS doğrulama, host seçimi, TLS/HTTP,
alt alan adı kuralları). Tarama kendi sayfasından durdurulabilir; o ana kadar toplananlar korunur.
Her Tier 2 taraması yalnızca eklenebilir bir denetim kaydı bırakır (doğrulama, onay zamanı,
yeniden kontrol, yöntemler, sorgu sayıları, süre, durdurulup durdurulmadığı); kayıt tarama
sayfasında ve raporda görünür.

Brute-force sorguları zone'un ad sunucularına değil sistem çözümleyicisine gider: yanıtlar
kullanıcıların ve sonraki adımların gördüğüyle aynıdır, zone dışına çıkan CNAME'ler izlenir ve
DNSSEC'li zone'larda çözümleyici var olmayan birçok adı hedefe sormadan önbellekten yanıtlayabilir.
Birkaç dakika önce oluşturulan bir ad, zone'un negatif TTL'i boyunca hâlâ "yok" görünebilir.

**Kendi wordlist'iniz:** `TIER2_WORDLIST`'e satır başına bir etiket içeren bir dosya yolu verin
(UTF-8; geçerli etiket olmayan satırlar atlanır). Docker Compose'da dosyayı backend'e ve worker'a
bağlayın, örneğin bir `docker-compose.override.yml` ile:

```yaml
services:
  backend:
    volumes: ["./my-wordlist.txt:/wordlists/custom.txt:ro"]
    environment: { TIER2_WORDLIST: /wordlists/custom.txt }
  worker:
    volumes: ["./my-wordlist.txt:/wordlists/custom.txt:ro"]
    environment: { TIER2_WORDLIST: /wordlists/custom.txt }
```

Gömülü listeler imaja dahildir (`backend/app/wordlists/`, kaynak ve lisanslar için oradaki README).
`make tier2-demo` tüm Tier 2 akışını `127.0.0.1` üzerindeki iki sahte ad sunucusuna karşı, ağa
çıkmadan çalıştırır; bu sunucular yalnızca o betikte verilebilir, API veya `.env` ile verilemez.

**Temas edilen bir host ne görür:** `http://host/`, `https://host/` ve
`https://host/.well-known/security.txt`, her biri için en fazla üç yönlendirme adımı; kayıtlı alan
adının dışına hiç çıkılmaz ve host başına altı istek asla aşılmaz. Yalnızca canlı kaydı olan adlara
ve yalnızca herkese açık adreslere bağlanılır; adres başına aynı anda bir bağlantı açılır
(Cloudflare, Akamai, Fastly, AWS, Azure veya Google Cloud ağlarındaki adresler için üç). User-Agent
`ShadowSpace/<sürüm> (+PROJECT_URL)` olarak gönderilir. Bu incelemede sertifikalar doğrulanmaz
(bozuk olanlar bulgu olarak raporlanır); çerez veya kimlik bilgisi gönderilmez, sayfa içerikleri ve
çerez değerleri saklanmaz.

Tamamlanmadan sıfırlanan veya kesilen bir TLS el sıkışması 1–2 sn sonra bir kez daha denenir;
tamamlanmış bir el sıkışması asla tekrarlanmaz, zaman aşımları ve TLS uyarıları (alert) yeniden
denenmez. Bağlantı sıfırlanmış veya kesilmişse bu tek tekrar daha küçük bir ClientHello gönderir
(yalnızca P-256, ilk denemenin iki pakete bölünmesine yol açan kuantum sonrası anahtar paylaşımı
olmadan); HTTP incelemesi de bir HTTPS bağlantısı kurulmadan sıfırlandığında host başına bir kez
aynısını yapar, böylece hiçbir istek iki kez gönderilmez. Bu tür sonuçlar kanıtlarında bunu ve
üzerinde anlaşılan parametreleri belirtir. Bir adrese yapılan bağlantıların onda birinden fazlası
sıfırlanır, kesilir veya zaman aşımına uğrarsa (on denemeden itibaren değerlendirilir) o adres için
yeniden aynı anda tek bağlantıya dönülür.

**Çok fazla host olduğunda hangileri seçilir:** önce taranan ad ve `www` (her taramada DNS'te
sorgulanır), ardından birden çok bağımsız kaynağın bildirdiği adlar (iki sertifika kaydı kaynağı tek
kaynak sayılır), kendi DNS kaydı olan adlar ve tek kaynaklı wildcard adlar. Sınırın beşte birine
kadarı, artı boşta kalan yerler, yalnızca web arşivinin bildiği wildcard adlara ayrılır (aşağıya
bakın). Mümkünse her adrese en az bir host düşer; numaralı aileler (`node-1`, `node-2`, …) diğerleri
fırsat bulana kadar en fazla üç yer alır ve yalnızca sertifika kayıtlarında görülen wildcard adlar
`HTTP_HOST_LIMIT` değerinin en fazla yarısını kullanır. `SUBDOMAIN_MAX` aynı sıralamayı kullanır ve
`www`'yi veya çok kaynaklı adları asla elemez. Bağlantıyı reddeden ya da iki bağlantıyı (her biri
5 sn) yanıtsız bırakan bir port, o adresteki diğer adlar için yeniden denenmez; bir kez bağlantı
kurulmuş bir porttan asla vazgeçilmez.

**Yalnızca web arşivinin bildiği adlar:** wildcard sertifika arkasındaki bu tür adlar sertifika
kayıtlarına hiç düşmez. Arşivdeki farklı URL sayılarına göre sıralanırlar. Her wildcard için en az
arşivlenen ad *temsilci* olur; diğer tüm yanıtlar onunla karşılaştırılır (sertifika parmak izi,
durum kodları, normalleştirilmiş içerikler). Aynı yanıtlar varsayılan yanıt olarak işaretlenir ve
bulgulara bir şey eklemez; farklı olanlar ayrı sanal host'lardır; eksik olanlar değerlendirilmeden
bırakılır. Art arda beş varsayılan yanıttan sonra o wildcard'ın kalan arşiv adlarına bağlanılmaz
(adres başına üç bağlantı olduğunda en fazla iki tanesi zaten sürmekte olabilir).

Sertifika zincirleri `certifi` paketindeki Mozilla kök listesine kadar izlenir (paketin sürümü
bulguyla birlikte saklanır), böylece sonuçlar makineye bağlı olmaz; eksik ara sertifikalar
indirilmez.

## Geliştirici kurulumu (Docker'sız)
Kod üzerinde çalışmak içindir: anında yeniden yükleme, testler ve linter'lar. ShadowSpace'i yalnızca
çalıştırmak istiyorsanız yukarıdaki [hızlı başlangıcı](#hızlı-başlangıç-önerilen) kullanın.

### Gereksinimler
- [uv](https://docs.astral.sh/uv/getting-started/installation/) (Python 3.12'yi kendisi kurar)
- Node.js 22 ve npm
- PostgreSQL 14 veya üzeri
- `127.0.0.1:6379` üzerinde Redis 6 veya üzeri
- `make` ve `setsid` (util-linux): Linux veya WSL

Ubuntu / WSL'de servisleri şöyle başlatın:
`sudo service postgresql start && sudo service redis-server start`.

### 1. Veritabanı ve kullanıcı
Tek bir kullanıcı iki veritabanının sahibidir: biri uygulama, biri testler için (testler bu
veritabanına migration uygular ve yaptıkları her değişikliği geri alır).

```bash
sudo -u postgres psql -c "CREATE USER shadowspace WITH PASSWORD 'change-me';"
sudo -u postgres createdb -O shadowspace shadowspace
sudo -u postgres createdb -O shadowspace shadowspace_test
```

### 2. Yapılandırma
```bash
cp .env.example .env
```

`.env` içinde `DATABASE_URL` değerini 1. adımdaki kullanıcı ve parolayla ayarlayın:
`DATABASE_URL=postgresql+asyncpg://shadowspace:change-me@localhost:5432/shadowspace`.
Testler aynı adresi `shadowspace_test` veritabanıyla kullanır; başka bir ad için `.env`'e
`TEST_DATABASE_URL=...` ekleyin. Diğer her şey varsayılanlarla çalışır. Kabukta ayarlanan
değişkenler `.env`'den önceliklidir.

### 3. Kurulum, migration, çalıştırma
```bash
(cd backend && uv sync)
(cd frontend && npm install)
make migrate      # tabloları oluşturur (make dev de bunu yapar)
make dev          # :8000'de API, worker, http://localhost:5173'te arayüz
```

### 4. İlk tarama
http://localhost:5173 adresini açın, taramaya yetkili olduğunuz bir alan adı girin (örneğin
`example.com`) ve başlatın. İlerleme canlı güncellenir; tipik bir tarama birkaç saniye ile bir
dakika arasında sürer. Aynısı API üzerinden de yapılabilir:

```bash
curl -X POST localhost:8000/api/investigations \
  -H 'content-type: application/json' -d '{"domain":"example.com"}'
```

Tek bir üçüncü taraf kaynaktan gelen hata (örneğin 502 durum koduyla `crt.sh`) taramayı durdurmaz;
o kaynak tarama sayfasında hatasıyla birlikte listelenir.

| Komut | Ne yapar |
|---|---|
| `make test` | Backend ve frontend testleri (çevrimdışı; `shadowspace_test` veritabanını ve içeriği silinen 15 numaralı Redis veritabanını kullanır) |
| `make perf` | Süre ölçen performans testi (5.000 alt alan adı < 5 sn); süre makineye bağlı olduğu için `make test`'e dahil değildir |
| `make worker` | Yalnızca iş worker'ını çalıştırır (`make dev` zaten başlatır) |
| `make lint` | ruff, mypy, ESLint ve TypeScript kontrolleri |
| `make fmt` | Kodu biçimlendirir |
| `make types` | Frontend API tiplerini OpenAPI şemasından yeniden üretir |
| `make report-check` | İsteğe bağlı: bir raporu headless Chromium ile PDF'e yazdırır ve düzeni kontrol eder (aşağıya bakın) |
| `make migrate` | Veritabanı migration'larını uygular |
| `make up` | Tüm sistemi Docker Compose ile çalıştırır (hızlı başlangıçla aynı) |

Taramalar Redis'te kuyruğa alınır ve **tek** bir worker süreci tarafından çalıştırılır. Worker kod
değişikliklerinde yeniden yüklenmez; backend collector'larını veya servislerini düzenledikten sonra
`make dev`'i yeniden başlatın.

Ctrl+C (veya terminali kapatmak) `make dev`'in başlattığı her şeyi, alt süreçler dahil durdurur;
SIGTERM'i 5 saniye boyunca yok sayan süreç sonlandırılır (kill). Başka bir worker çalışırken
`make dev` başlamaz ve o worker'ı kendisi asla durdurmaz. `setsid` gerektirir (util-linux: Linux
veya WSL).

### Rapor yazdırma kontrolü (isteğe bağlı)
`make report-check` bir taramanın raporunu headless Chromium ile PDF'e yazdırır; sayfaların A4
olduğunu, ana bölümlerin bulunduğunu ve araç çubuğunun yazdırılmadığını kontrol eder ve ilk
sayfaların PNG önizlemelerini kaydeder. `make test`'in parçası değildir. Çalışan bir `make dev` ve
bir Chrome veya Chromium programı gerektirir (`PATH`'te, Playwright önbelleğinde bulunur veya
`CHROME=` ile belirtilir); `pdfinfo`, `pdftotext` ve `pdftoppm` (poppler-utils) kontrolleri ve
önizlemeleri etkinleştirir.

```bash
make report-check                                  # son biten tarama, Türkçe
make report-check ID=<tarama kimliği> REPORT_LANG=en
```

Çıktı `report-check/` klasörüne yazılır (git tarafından yok sayılır; değiştirmek için `OUT=`).

### Ayarlar
Ayarlar ortam değişkenlerinden veya `.env`'den okunur; bkz. `backend/app/core/config.py`.

| Değişken | Varsayılan | Amaç |
|---|---|---|
| `DATABASE_URL` | `postgresql+asyncpg://shadowspace@localhost:5432/shadowspace` | Ana veritabanı |
| `TEST_DATABASE_URL` | `shadowspace_test` veritabanıyla `DATABASE_URL` | Test veritabanı; testler migration uygular |
| `REDIS_URL` | `redis://127.0.0.1:6379/0` | İş kuyruğu ve kaynak önbelleği |
| `REDIS_ALLOWED_HOSTS` | `127.0.0.1,localhost` | Loopback adresleri dışında kabul edilen Redis host'ları |
| `TEST_REDIS_URL` | `redis://127.0.0.1:6379/15` | 15 numaralı veritabanını kullanmalı ve `REDIS_URL`'den farklı olmalı; testler içeriğini siler |
| `CERTSPOTTER_API_KEY` | boş | İsteğe bağlı, daha yüksek istek limiti için |
| `OTX_API_KEY` | boş | İsteğe bağlı; yoksa AlienVault OTX anahtarsız sorgulanır |
| `SUBDOMAIN_CACHE_TTL_S` | `86400` | Kaynak sonuçlarının önbellekte kalma süresi (0 kapatır) |
| `SUBDOMAIN_MAX` | `10000` | Tarama başına tutulan ve doğrulanan en fazla alt alan adı |
| `HTTP_HOST_LIMIT` | `100` | Tarama başına temas edilen en fazla host (TLS ve HTTP) |
| `TIER2_REQUIRE_VERIFICATION` | `false` | `true`: Tier 2 yalnızca sahipliği doğrulanmış alan adlarında. `false`: doğrulama aranmaz; hedefle ilgili sorumluluk tamamen sizde |
| `HTTP_MAX_RESPONSE_BYTES` | `5000000` | Yanıt boyutu sınırı; incelenen sayfalar burada kesilir |
| `PROJECT_URL` | `https://github.com/KayraDev0/shadowspace` | User-Agent'ta gönderilir |
| `ALLOWED_HOSTS` | `localhost,127.0.0.1` | Kabul edilen `Host` başlıkları (DNS rebinding koruması) |
| `POSTGRES_PASSWORD` | yok (zorunlu) | Yalnızca Docker Compose: veritabanı parolası |
| `SHADOWSPACE_PORT` | `8080` | Yalnızca Docker Compose: `127.0.0.1` üzerindeki arayüz portu |

### Frontend paket boyutu
`npm run build` bazı parçaların (chunk) 500 kB'tan büyük olduğu uyarısını verir. Uyarı ham
(küçültülmüş ama sıkıştırılmamış) boyutla ilgilidir ve 250 KB gzip'lik ilk yükleme bütçesini
etkilemez: giriş parçası ~183 KB gzip'tir; CSS (~12 KB) ve panel sayfasıyla birlikte ilk yükleme
yaklaşık 210 KB'tır. Diğer büyük parça Cytoscape'tir (yalnızca grafik sayfası, ~175 KB gzip);
Recharts (~108 KB gzip) bir grafik gösterildiğinde sayfadan sonra yüklenir. İkisi de yalnızca
kullanıldıkları yerde `import()` ile yüklenir.

## Üçüncü taraf veri kaynakları
- **Shodan InternetDB** (IP adresi başına açık portlar, etiketler, CVE'ler; anahtar gerekmez): Shodan
  hizmetin *"ticari olmayan kullanım için ücretsiz"* olduğunu ve API ile para kazanmanın kurumsal
  lisans gerektirdiğini belirtir (<https://internetdb.shodan.io/>, 2026-11-27'de kontrol edildi).
  Sayfa verilerin haftalık güncellendiğini söyler ve bir istek limiti belirtmez; sayfadan bağlantı
  verilmiş ayrı bir kullanım koşulları belgesi bulamadık. ShadowSpace'i ticari olarak
  kullanıyorsanız önce lisansı alın. Port ve CVE verileri ShadowSpace tarafından doğrulanmaz.
- **Team Cymru IP-to-ASN** (DNS): <https://www.team-cymru.com/ip-asn-mapping>.

## Gömülü wordlist'ler
| Dosya | Kaynak | Lisans |
|---|---|---|
| `backend/app/wordlists/subdomains-top2000.txt` | [SecLists](https://github.com/danielmiessler/SecLists) `subdomains-top1million-5000.txt`, kırpılmış | MIT |
| `backend/app/wordlists/permutation-words.txt` | [altdns](https://github.com/infosec-au/altdns) `words.txt` | Apache-2.0 |

Lisans metinleri: `backend/app/wordlists/LICENSE-*`; ayrıca `THIRD_PARTY_NOTICES.md`. GPL lisanslı
listeler depoya gömülmez.

## Üçüncü taraf kütüphaneler
Tam bir liste değildir (bkz. `frontend/package.json` ve `backend/pyproject.toml`); bunlar ilişki
grafiği için eklenenlerdir ve yalnızca grafik sayfası tarafından yüklenir:

| Paket | Sürüm | Lisans |
|---|---|---|
| [cytoscape](https://github.com/cytoscape/cytoscape.js) | 3.35.0 | MIT |
| [cytoscape-fcose](https://github.com/iVis-at-Bilkent/cytoscape.js-fcose) | 2.2.0 | MIT |
| [cose-base](https://github.com/iVis-at-Bilkent/cose-base) (fcose bağımlılığı) | 2.2.0 | MIT |
| [layout-base](https://github.com/iVis-at-Bilkent/layout-base) (cose-base bağımlılığı) | 2.0.1 | MIT |

## Güvenlik notları
- API'de **kimlik doğrulama yoktur**. Yalnızca kendi makinenizde çalıştırın ve bir ağa açmayın.
  `ALLOWED_HOSTS` kabul edilen `Host` başlığını sınırlar (DNS rebinding koruması).
- Özel, loopback, link-local ve ayrılmış adreslere giden bağlantılar, bağlantı kurulurken engellenir.
- Subfinder ayrı bir program olarak çalışır (pasif mod, istek ve süre sınırlı), bu yüzden istekleri
  ShadowSpace'in HTTP istemcisinden geçmez.
- Wildcard ile aynı adrese giden gerçek bir kayıt da `wildcard` olarak raporlanır.
- DNSSEC yalnızca varlık açısından kontrol edilir; imzalar doğrulanmaz.
- Yaygın selector'larda bulunamayan bir DKIM anahtarı başka bir adla yine de var olabilir.

## ⚖️ Yasal uyarı / Yetkili kullanım
ShadowSpace güvenlik araştırması, eğitim ve sahibi olduğunuz ya da açıkça yetkilendirildiğiniz alan
adlarının değerlendirilmesi için tasarlanmıştır. Geçerli yasalara ve kullanılan veri kaynaklarının
kullanım koşullarına uymaktan yalnızca kullanıcılar sorumludur.

**Tier 2 (aktif keşif)** hedefin ad sunucularına çok sayıda DNS sorgusu ve zone transferi isteği
gönderir. Yalnızca sahibi olduğunuz veya test etmek için **yazılı** izniniz bulunan alan adlarında
ve o iznin kapsamı içinde kullanın. Varsayılan olarak (`TIER2_REQUIRE_VERIFICATION=false`)
ShadowSpace Tier 2'den önce sahipliği **denetlemez**: onay kutusunu işaretlemek bu izne sahip
olduğunuzu beyan etmektir ve sorumluluk yalnızca sizindir. Doğrulama zorunlu olsa bile DNS TXT
kaydı zone üzerindeki denetimi yalnızca belirli bir anda gösterir, hukuki bir yetki değildir. İzinsiz aktif keşif ülkenizde suç olabilir ve hizmet sağlayıcınızın
koşullarını ihlal edebilir. Denetim kaydını ve yazılı izninizi birlikte saklayın. Port taraması,
dizin taraması, crawling ve istismar ShadowSpace'in parçası değildir.

Bu yazılım hiçbir garanti olmaksızın "olduğu gibi" sunulmaktadır.

## Lisans
MIT
