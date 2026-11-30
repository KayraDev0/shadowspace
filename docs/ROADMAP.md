# ShadowSpace Roadmap

## Aşama 1 — Temel + Domain / DNS / Email  ✅ Tamamlandı
- Proje iskeleti, veri modeli, tier sistemi, girdi doğrulama
- RDAP/WHOIS (Tier 0), DNS (A, AAAA, MX, NS, TXT, CAA, SOA, DNSSEC) (Tier 1)
- SPF, DMARC, DKIM (yaygın selector'lar), MTA-STS, TLS-RPT
- Risk engine + ilk kurallar + kategori notları
- Modern arayüz: Dashboard, New Investigation, Investigation detay (Overview/Domain/DNS/Email/Findings)
- Açık kalanlar: arayüz (görsel kontrol, Lighthouse) henüz doğrulanmadı (Docker Compose 2026-11-27 doğrulandı)
- Bilinen sınırlar: `iana.org` gibi kayıt kaynağının kendisi olan hedeflerde Tier 0 kayıt sorgusu engellenir;
  bazı ccTLD WHOIS sunucuları (ör. özel sorgu biçimi isteyenler) ayrıştırılamayabilir

## Aşama 2 — Subdomain Discovery  ✅ Tamamlandı
- Tier 0: crt.sh, Certspotter, Subfinder (pasif), Wayback, AlienVault OTX, HackerTarget
- Tier 1: DNS çözümleme, wildcard DNS tespiti
- Redis + ARQ iş kuyruğu, canlı ilerleme (SSE)
- 6 `subdomain` kuralı ve not kategorisi; 5.000 subdomain ~2 sn (sahte DNS ile)
- Ad güveni ve arşiv gürültüsü: ayıklama/şüpheli işaretleme (gerekçeli); düşük güvenli adlar
  kural tetiklemez ve arayüzde varsayılan olarak gizli
- Soluk metin WCAG AA; `make dev` geride süreç bırakmaz ve ikinci worker varken başlamaz
- Doğrulama: iki açık test sitesinde kuyruk üzerinden tarama; bir sitede çözülen adlar bağımsız
  bir araç zinciriyle birebir aynı
- Arayüz: Subdomains sayfası, Overview özeti, SSE ile canlı ilerleme, TR/EN collector mesajları
- Açık kalanlar: grafik beyaz kutu düzeltmesi tarayıcıda doğrulanmadı; wildcard görünümü canlı
  veriyle denenmedi; OTX gerçek veriyle sınanmadı (anahtarsız istekler `rate_limited`); Lighthouse ölçülmedi
- Bilinen sınırlar: tek worker varsayımı; worker kod değişikliğinde yeniden yüklenmez;
  wildcard ile aynı adrese giden gerçek kayıt `wildcard` görünür

## Aşama 3 — SSL + Technology + Exposure  ✅ Tamamlandı
- Kullanıcı ekran kontrolü yapıldı (2026-11-27); sonraki düzeltmeler: kullanılmayan TLS'te
  doğrulanan host sayısı, SSL sayaçları, CNAME yoksa takeover notu yok, "Açık portlar" adı
- Arayüz: SSL, Web güvenliği, Teknolojiler, Açık portlar sayfaları; takeover uyarısı; Genel
  bakış özetleri ve tarama kapsamı; alt alan adı tablosunda yeni sütunlar ve sütun seçimi
- Ekran kontrolü (2026-11-27, headless Chromium, 1280 ve 390 px): vulnweb.com yeni tarama;
  badssl.com için veritabanında kayıt olmadığından önceki oturumun kayıtlı çıktısı (çevrimdışı);
  takeover ve CVE görünümleri yalnızca `example.com` örnek verisiyle
- InternetDB (2026-11-27, kurumsal olmayan ağ): vulnweb.com'da port, CPE, ana makine adı ve CVE
  verisi arayüzde doğrulandı. "Sorgulanamadı" ile "kayıt yok" ayrı durumlar; sıfırlanan bağlantı
  1 ve 2 sn sonra yeniden denenir. Gerekli verisi olmayan kategoriye not verilmez
- badssl doğrudan hedefler (`HTTP_HOST_LIMIT=1`): `self-signed` → TLS-003, `sha1-intermediate` →
  TLS-001/006/008; `untrusted-root` iki taramada da "yanıt yok" (aşağıdaki sıfırlama)
- Sıfırlanan bağlantı küçük ClientHello ile bir kez tekrarlanır (TLS ve HTTPS); sonraki
  `untrusted-root` taraması TLS-008 verdi
- InternetDB CPE'lerine görünen ad eşlemesi ve "Geliştirme aracı" kategorisi
- Farklı sınırlarla yapılmış taramada "Yeniden tara" onay ister
- Web notu: hiçbir host'tan HTTP veya HTTPS sayfası alınamadıysa yok; bazı host'larda yoksa
  "eksik veriyle". HTTP yanıtının başlık ve çerezleri de değerlendirilir (HSTS yalnızca HTTPS)
- HTTP yanıt verirken 443'e bağlanılamıyorsa "HTTPS hiç sunulmuyor" (WEB-009 reddedildi, WEB-010
  yanıtsız); WEB-001 yalnızca HTTPS sunan host'lar için. TLS: "TLS kullanılmıyor" ile
  "Değerlendirilemedi" ayrı
- Ayarlı sınırlar "eksik veri" değil "kısmi kapsam (… sınırı: N/M)": host sınırı (SSL, Web),
  alt alan adı sınırı (Alt alan adları; kaynak adımı da ad kestiyse M "en az"), IP adresi
  sınırı (Açık portlar)
- HTTPS sıfırlama, zaman aşımı veya sunucu hatasıyla görülemezse Web notu "eksik veriyle"
- vulnweb.com (2026-11-27): web D (WEB-010, 3 host; 4 host'tan sayfa yok → eksik veriyle), TLS
  kullanılmıyor
- Açık kalanlar: Lighthouse ölçülmedi
- Backend notları ve arayüz veri sözleşmesi: [PHASE3-UI-NOTES.md](PHASE3-UI-NOTES.md)
- Ölçüm (2026-11-27, WSL): `DNS_CONCURRENCY` 20'de kaldı. Ayrık 1500'er adlık örneklerde 50 ile
  79–86 sn ve %0,8 başarısız sorgu; 20 ile 50–51 sn ve en fazla %0,16
- Ölçüm (2026-11-27, badssl.com, 100 host tek IP, Google Cloud): IP başına eşzamanlılık 1 → 3 ile
  wildcard incelemesi 88 → 42 sn; HTTP adımı 285 sn (süre sınırında kesildi, 66/100) → 104 sn
  (100/100). Tek ölçüm; badssl bağlantıların yaklaşık üçte birini sıfırladı, sayılar gürültülü
- Sertifika zinciri, geçerlilik, issuer, SAN
- Tier 1 HTTP: teknoloji parmak izi, güvenlik başlıkları, security.txt, HSTS
- Shodan InternetDB, ASN/hosting/CDN tespiti
- Subdomain takeover adayları (dangling CNAME)
- Aşama 3'e başlamadan: [PHASE3-NOTES.md](PHASE3-NOTES.md)
- SSRF koruması public API'ye taşındı (`AsyncBaseTransport` + `sni_hostname`) ✅

## Aşama 4 — Digital Footprint Graph  ✅ Tamamlandı
- Her kural `affects` bildirir; bulgular `evidence.affected_asset_ids` ile varlıklarına bağlanır
  (eski taramalarda adla eşleme, arayüzde "eski tarama" notu)
- `GET /investigations/{id}/graph`: ince düğüm/kenar, kayıt ve sertifika kenarları kökten dışarı,
  sunucu tarafı gruplama (`#` kalıpları; 500 düğüm üstünde aynı adres ve ASN), grup açma (300 üye),
  takeover zinciri vurgusu, düğüm sınırı → "kısmi kapsam"
- Arayüz: Cytoscape + fcose (yalnızca grafik sayfasında), tipe göre şekil, severity rengi, kök
  ortada, yan panel (bulgular severity sırasıyla, kartlara bağlantı), arama/tip/seviye filtreleri,
  klavyeyle gezinme, liste görünümü, lejant, lejantlı koyu PNG; Genel bakış'ta "Grafiği aç"
- Ölçüm (2026-11-27): 10.000 adlık sahte tarama 18 KB / 270 ms (29 düğüm); vulnweb.com 30 düğüm;
  ilk yükleme ≈ 184 KB gzip, grafik tuvali ayrı parça (175 KB gzip)
- Canlı kontrol (headless Chromium, 1440 ve 390 px): vulnweb.com son tarama, üç tek hedefli badssl
- Açık kalanlar: Lighthouse ölçülmedi; tek IP'de 78 ad (badssl tek hedef) kalabalık görünüyor
  (otomatik IP gruplaması yalnızca 500 düğüm üstünde); takeover zinciri canlı veride yok, yalnızca
  testlerle doğrulandı
- Okunabilirlik (kullanıcı kontrolü sonrası, 2026-11-27): varsayılan etiketler yalnızca kök, bulgulu
  düğüm, IP ve grup; halo; kenar etiketleri seçimde/üzerine gelince; MX/NS sağlayıcı grubu; TXT
  varsayılan gizli; "Aynı IP'deki host'ları grupla" anahtarı; kök cyan dış halka. vulnweb.com
  varsayılan görünümde çakışan/taşan etiket 0. Kullanıcı görsel kontrolü yapıldı
- Notlar: [PHASE4-NOTES.md](PHASE4-NOTES.md), API sözleşmesi [PHASE4-UI-NOTES.md](PHASE4-UI-NOTES.md)

## Aşama 5 — Değişiklik Takibi + Raporlama  ✅ Tamamlandı (2026-11-27)
- Başlamadan: [PHASE5-NOTES.md](PHASE5-NOTES.md); görev: [PHASE5.md](PHASE5.md)
- Snapshot diff ("son taramadan beri ne değişti"): varsayılan olarak iki tarama da güncel
  kurallarla yeniden değerlendirilir; karşılaştırılamayanlar ayrı işaretlenir
- Collector durumları `facts_version` taşır (yöntem değişikliğini ayırt etmek için)
- Rapor: tarayıcıda yazdırılabilir sayfa (PDF olarak kaydet); sunucu tarafı PDF (WeasyPrint) yok
- Backend notları ve API sözleşmesi: [PHASE5-UI-NOTES.md](PHASE5-UI-NOTES.md)
- Arayüz: Değişiklikler sekmesi, Alan adı sekmesinde tarama geçmişi + not grafiği, grafikte
  "Değişiklikleri göster", `/investigations/:id/report` (açık tema, A4) ve Raporlar listesi;
  isteğe bağlı `make report-check` (headless Chromium ile PDF)

## Aşama 6 — Sahiplik Doğrulama + Tier 2 (opsiyonel)  ✅ Tamamlandı (2026-11-30)
- Başlamadan: [PHASE6-NOTES.md](PHASE6-NOTES.md)
- DNS TXT doğrulaması
- DNS brute-force / permütasyon (varsayılan kapalı, rate limitli)
- AXFR denemesi (ad sunucusu başına bir kez) ve DNS-003 kuralı
- Her Tier 2 taramasında TXT kaydı yeniden okunur; yalnızca eklenebilir denetim kaydı; taramayı durdurma
- Backend notları ve API sözleşmesi: [PHASE6-UI-NOTES.md](PHASE6-UI-NOTES.md)
- Arayüz: Ayarlar › Doğrulanmış alan adları, yeni taramada tier seçici + Tier 2 onay penceresi,
  "Aktif tarama (Tier 2)" bandı ve Durdur, kaynak rozetleri (brute-force / permütasyon / AXFR),
  fark ekranında "kapsam farkı (tier değişti)", rapor metodolojisinde Tier 2 bilgileri
- Duvar saati performans testi `perf` işaretiyle varsayılan testlerden ayrıldı (`make perf`)
