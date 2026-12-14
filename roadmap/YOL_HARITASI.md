# 🗺️ KilitDoc Geliştirme Yol Haritası (Aşama C)

> **Kurum:** T.C. Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü  
> **Proje:** KilitDoc — Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi  
> **Aşama:** Aşama C — Faz Bazlı Yol Haritası, Teknoloji Kilitleme, AI Kuralları ve Kalite Planlaması  
> **GitHub Deposu:** [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc)

---

## 1. Proje Onay Çizelgesi — Aşama C (a–e) Uyumluluk Özeti

Bu ana yol haritası, **Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü** proje onay çizelgesinin **C maddesi (a–e alt kriterleri)** ile tam uyumlu olacak şekilde yapılandırılmıştır:

| Alt Madde | Akademik Onay Kriteri | KilitDoc Karşılığı ve Referans Belgeler | Durum |
| :---: | :--- | :--- | :---: |
| **C(a)** | **Faz faz TODO tarzında yol haritası** oluşturulması | 6 geliştirme fazı; işaretlenebilir `- [ ]` görev listeleri, bağımlılıklar ve kabul ölçütleri ([Ana TODO Tablosu](#4-ana-todo-ilerleme-tablosu-faz-16), [faz-1.md](./faz-1.md) .. [faz-6.md](./faz-6.md)) | ✅ Hazır |
| **C(b)** | **Net teknoloji yığını ve sürüm kilitleme** yapılması | Yerel makinede ve npm kaydında doğrulanmış kesin sürümler, seçim gerekçeleri ve güvenlik yapılandırması ([TEKNOLOJI_YIGINI.md](./TEKNOLOJI_YIGINI.md)) | ✅ Hazır |
| **C(c)** | **Token dostu ayrı faz dosyaları mimarisi** tasarlanması | Bağlam şişmesini önleyen modüler `faz-1.md` .. `faz-6.md` yapısı ve her faz için ayrı sohbet başlatma protokolü ([Bölüm 2](#2-neden-token-dostu-ve-ayri-sohbet-chat-odakli-mimari)) | ✅ Hazır |
| **C(d)** | **4 temel ilkenin ayrıntılı öncelenmesi** (Güvenlik, Performans/Hız, UX, Front-End Tasarım Kalitesi) | Faz bazlı kalite kapıları (Quality Gates) ve ilke önceliklendirme matrisi ([Bölüm 6](#6-4-temel-ilkenin-yol-haritasindaki-ayrintili-onceliklendirme-matrisi)) | ✅ Hazır |
| **C(e)** | **AI kural dosyaları ve sürekli GitHub geliştirme akışı** tanımlanması | `.cursor/rules/*`, `.agents/rules/*`, `AGENTS.md` kural haritası ve faz sonu branch/commit/push disiplini ([Bölüm 7](#7-ai-kural-dosyalari-haritasi), [Bölüm 8](#8-github-surekli-gelistirme-akisi)) | ✅ Hazır |

**İlgili Üst Belgeler:** [README.md](../README.md) • [PROJE_MAKALESI.md](../PROJE_MAKALESI.md) • [KAPAK_SAYFASI.md](../KAPAK_SAYFASI.md) • [SECURITY.md](../SECURITY.md) • [TEKNOLOJI_YIGINI.md](./TEKNOLOJI_YIGINI.md)

---

<a id="2-neden-token-dostu-ve-ayri-sohbet-chat-odakli-mimari"></a>

## 2. Neden Token Dostu ve Ayrı Sohbet (Chat) Odaklı Mimari?

Büyük yazılım projelerinde tüm fazların tek bir devasa dokümanda tutulması veya tek bir uzun yapay zekâ sohbetinde geliştirilmesi, **bağlam penceresi şişmesine (context bloat)**, erken tasarım kurallarının unutulmasına (context drift), tutarsız kod üretimine ve yüksek token tüketimine yol açar.

KilitDoc projesinde **Aşama C(c)** ve **Aşama D(a)** gereksinimlerini birlikte karşılamak için **İki Katmanlı Bağlam İzolasyonu** uygulanır:

1. **Ana İndeks Katmanı (`YOL_HARITASI.md` + `TEKNOLOJI_YIGINI.md`):** Yalnızca büyük resmi, faz bağımlılıklarını, kilitli sürümleri ve ilerleme durumunu özetler.
2. **İzole Faz Katmanı (`faz-1.md` .. `faz-6.md`):** Her faz kendi kompakt Markdown dosyasında; yalnızca o fazın ön koşullarını, `- [ ]` TODO iş paketlerini, dokunulacak dosyaları, 4 temel ilke kontrol noktalarını ve doğrulama komutlarını içerir.
3. **Kalıcı Kural Katmanı (`.cursor/rules/*`, `.agents/rules/*`, `AGENTS.md`):** Güvenlik, performans, UX ve tasarım standartları her yeni sohbette otomatik olarak devrede kalır; her seferinde tekrar anlatılmasına gerek kalmaz.

### 2.1. Aşama D(a) ile Tam Uyumlu — Her Faz İçin Ayrı Sohbet Başlatma Şablonu

Her yeni geliştirme fazına başlarken **temiz bir sohbet (new chat)** açılır ve yalnızca ilgili faz dosyası bağlama yüklenir:

```text
KilitDoc projesi Aşama D geliştirme sürecindeyiz.
Lütfen yalnızca aşağıdaki belgeleri referans alarak Faz [N] görevlerini eksiksiz uygula:
1. Aktif Faz Planı: roadmap/faz-[N].md
2. Kilitli Teknoloji Yığını: roadmap/TEKNOLOJI_YIGINI.md
3. Proje Kuralları: AGENTS.md ve .cursor/rules/ (veya .agents/rules/)

Çalışma Kuralları:
- Diğer fazların kapsamına taşma; yalnızca Faz [N] TODO maddelerini uygula.
- Kilitli sürümler dışında sürüm değiştirme veya harici sunucu/ağ çağrısı ekleme.
- Güvenlik, Performans/Hız, UX ve Front-End Tasarım Kalitesi kapılarını doğrula.
- Tamamlanan her maddeyi roadmap/faz-[N].md ve roadmap/YOL_HARITASI.md içinde `[x]` olarak işaretle.
- Faz bitiminde tip kontrolü, lint ve test çıktılarıyla birlikte GitHub dal/commit/push özetini hazırla.
```

---

## 3. Faz Bağımlılık Diyagramı

Aşağıdaki akış diyagramı, 6 geliştirme fazı arasındaki teknik bağımlılık sırasını ve paralel doğrulama noktalarını göstermektedir:

```mermaid
flowchart LR
    F1["Faz 1: Altyapı, Electron Kabuğu ve Vite/React/Tailwind"] --> F2["Faz 2: Kriptografi Çekirdeği ve .kdoc Formatı"]
    F2 --> F3["Faz 3: View-Once, Bellek Temizleme, IPC ve Dosya Yöneticisi"]
    F3 --> F4["Faz 4: Yerel Kullanıcı Arayüzü ve Tasarım Sistemi"]
    F2 --> F5["Faz 5: Çevrimdışı .kdoc.html Sıfır-Kurulum Çözücü"]
    F4 --> F5
    F4 --> F6["Faz 6: Kapsamlı Testler, Performans ve Yerel Paketleme"]
    F5 --> F6
```

* **Kritik Yol (Critical Path):** `Faz 1 → Faz 2 → Faz 3 → Faz 4 → Faz 6` çekirdek yerel masaüstü uygulamasının omurgasını oluşturur.
* **Çapraz Uyumluluk Kolu (`Faz 2 + Faz 4 → Faz 5`):** Opsiyonel `.kdoc.html` sıfır-kurulum çözücüsü, `Faz 2`'de tanımlanan ikili `.kdoc` spesifikasyonuyla %100 uyumlu ve `Faz 4` tasarım sistemiyle görsel olarak tutarlı biçimde geliştirilir.

---

<a id="4-ana-todo-ilerleme-tablosu-faz-16"></a>

## 4. Ana TODO İlerleme Tablosu (Faz 1–6)

Her faz tamamlandığında ve tüm kabul ölçütleri (tip kontrolü, lint, birim/entegrasyon testleri) doğrulandığında ilgili fazın işareti `[x]` olarak güncellenir:

| Faz | Durum | Faz Başlığı ve Bağlantı | Hedef Çıktılar | Tahmini Kapsam | Öncelikli İlkeler |
| :---: | :---: | :--- | :--- | :---: | :--- |
| **Faz 1** | `[x]` | [faz-1.md — Proje Altyapısı, Electron Güvenlik Kabuğu ve Vite/React/Tailwind Kurulumu](./faz-1.md) | `package.json`, `tsconfig.json`, `vite.config.ts`, `eslint.config.*`, sertleştirilmiş Electron `main`/`preload` kabuğu, ağ engelleme ve temel React/Tailwind iskeleti | Orta (~1 sohbet) | Güvenlik, Performans |
| **Faz 2** | `[x]` | [faz-2.md — Kriptografi Çekirdeği (`src/core`): CSPRNG (≥16/20 Karakter), Argon2id, AES-256-GCM ve `.kdoc` Kapsayıcı Formatı](./faz-2.md) | `src/core/` saf kriptografi modülleri (modulo-sapmasız CSPRNG, `node:crypto` Argon2id, AES-256-GCM + AAD, `.kdoc` ikili kodlayıcı/çözücü, KAT birim testleri) | Yüksek (~1 sohbet) | Güvenlik, Performans |
| **Faz 3** | `[x]` | [faz-3.md — Tek Seferlik Anahtar (View-Once), Bellek Temizleme, Güvenli IPC Köprüsü ve Dosya Yöneticisi](./faz-3.md) | View-Once anahtar yaşam döngüsü yöneticisi, `Buffer.fill(0)` zeroization, pano otomatik temizleme, atomik `.kdoc` dosya G/Ç ve tip-güvenli `contextBridge` IPC köprüsü | Orta-Yüksek (~1 sohbet) | Güvenlik, Performans, UX |
| **Faz 4** | `[x]` | [faz-4.md — Modern Yerel Kullanıcı Arayüzü (`src/ui`): A Kişisi Şifreleme & B Kişisi Çözme Akışı ve Tasarım Sistemi](./faz-4.md) | Tasarım tokenları, 3 adımlı A Kişisi şifreleme ekranı, View-Once anahtar kasası, 3 adımlı B Kişisi çözme ekranı, sürükle-bırak, erişilebilir Türkçe arayüz | Yüksek (~1 sohbet) | UX, Front-End Tasarım, Güvenlik |
| **Faz 5** | `[x]` | [faz-5.md — Opsiyonel Çevrimdışı `.kdoc.html` Sıfır-Kurulum Çözücü Paketi (Web Crypto API + `@noble/hashes` Argon2id)](./faz-5.md) | Tek dosya `.kdoc.html` üreticisi, tarayıcı içi Web Crypto AES-256-GCM + `@noble/hashes` Argon2id çözücü, katı CSP yalıtımı, `.kdoc` çapraz uyumluluk testi | Orta (~1 sohbet) | Güvenlik, UX, Front-End Tasarım |
| **Faz 6** | `[ ]` | [faz-6.md — Kapsamlı Birim/Entegrasyon/Uç Durum Testleri, Performans Kıyaslamaları ve Yerel Paketleme Doğrulaması](./faz-6.md) | Sentetik `.pdf`/`.docx`/`.txt` uçtan uca testleri, bit-tahrifatı/yanlış anahtar red testleri, Argon2id/AES performans kıyaslamaları, yerel üretim derlemesi ve Aşama E/F hazırlığı | Orta-Yüksek (~1 sohbet) | Güvenlik, Performans, UX, Tasarım |

### Faz Takip Kontrol Listesi (Özet TODO)

- [x] **Faz 1:** Proje Altyapısı, Electron Güvenlik Kabuğu ve Vite/React/Tailwind Kurulumu ([faz-1.md](./faz-1.md))
- [x] **Faz 2:** Kriptografi Çekirdeği (`src/core`): CSPRNG (≥16/20 Karakter), Argon2id, AES-256-GCM ve `.kdoc` Kapsayıcı Formatı ([faz-2.md](./faz-2.md))
- [x] **Faz 3:** Tek Seferlik Anahtar (View-Once), Bellek Temizleme, Güvenli IPC Köprüsü ve Dosya Yöneticisi ([faz-3.md](./faz-3.md))
- [x] **Faz 4:** Modern Yerel Kullanıcı Arayüzü (`src/ui`): A Kişisi Şifreleme & B Kişisi Çözme Akışı ve Tasarım Sistemi ([faz-4.md](./faz-4.md))
- [x] **Faz 5:** Opsiyonel Çevrimdışı `.kdoc.html` Sıfır-Kurulum Çözücü Paketi (Web Crypto API + `@noble/hashes` Argon2id) ([faz-5.md](./faz-5.md))
- [ ] **Faz 6:** Kapsamlı Birim/Entegrasyon/Uç Durum Testleri, Performans Kıyaslamaları ve Yerel Paketleme Doğrulaması ([faz-6.md](./faz-6.md))

---

## 5. Kilitli Teknoloji Yığını Hızlı Özeti

Tüm çalışma zamanı ve paket sürümleri yerel makinede veya npm kayıt defterinde doğrulanarak kilitlenmiştir. Ayrıntılı karar gerekçeleri, güvenlik sertleştirme ayarları ve örnek `package.json` şablonu için **[TEKNOLOJI_YIGINI.md](./TEKNOLOJI_YIGINI.md)** belgesine bakınız.

| Katman | Teknoloji / Paket | Kilitli Sürüm | Temel Rolü |
| :--- | :--- | :---: | :--- |
| **Çalışma Zamanı & Yerel Kripto** | Node.js (`node:crypto`) | `v24.17.0` | Yerleşik OpenSSL `crypto.argon2`, `aes-256-gcm`, `randomBytes`, `randomInt`, `timingSafeEqual` |
| **Paket Yöneticisi** | npm | `11.13.0` | Deterministik bağımlılık kilitlemesi (`npm.cmd` ile Windows PowerShell uyumu) |
| **Yerel Masaüstü Kabuğu** | Electron | `45.7.0` | Sunucusuz, çevrimdışı masaüstü kabuğu (`contextIsolation`, `sandbox`, ağ engelli) |
| **Arayüz Çerçevesi** | React + React DOM | `19.3.1` | Bileşen tabanlı modern yerel arayüz ve kontrollü View-Once ekran durumu |
| **Programlama Dili** | TypeScript | `7.0.2` | `strict: true` ve `noUncheckedIndexedAccess: true` ile yüksek tip güvenliği |
| **Derleyici / Paketleyici** | Vite | `8.4.3` | Hızlı geliştirme sunucusu, optimize üretim paketi ve `.kdoc.html` gömme hattı |
| **Stil & Tasarım Sistemi** | Tailwind CSS + `@tailwindcss/vite` | `4.3.5` | Modern CSS tokenları, sıfır çalışma zamanı stil maliyeti |
| **İkonografi** | `lucide-react` | `1.91.0` | Tutarlı, erişilebilir ve ağaç sarsma destekli SVG ikonları |
| **Çevrimdışı Tarayıcı KDF** | `@noble/hashes` | `2.5.0` | Opsiyonel `.kdoc.html` paketinde tarayıcı içi RFC 9106 uyumlu Argon2id |
| **Test Çerçevesi** | Vitest | `5.1.2` | Birim, entegrasyon, kriptografik test vektörleri (KAT) ve performans ölçümleri |
| **Statik Kod Analizi** | ESLint | `10.17.0` | Güvenlik kuralları, yasaklı API denetimi ve kod kalitesi standartları |

---

<a id="6-4-temel-ilkenin-yol-haritasindaki-ayrintili-onceliklendirme-matrisi"></a>

## 6. 4 Temel İlkenin Yol Haritasındaki Ayrıntılı Önceliklendirme Matrisi

**Aşama C(d)** uyarınca KilitDoc geliştirme sürecinde karar alma sırası ve kalite kapıları aşağıdaki dört temel ilke üzerine inşa edilmiştir:

1. **(i) Güvenlik (Birincil Öncelik — Tavizsiz Kırmızı Çizgi)**
2. **(ii) Performans ve Hız**
3. **(iii) Kullanıcı Deneyimi (UX)**
4. **(iv) Front-End Tasarım Kalitesi**

> [!IMPORTANT]
> **Öncelik Çatışma Kuralı:** Güvenlik ilkesi hiçbir koşulda hız, kolaylık veya görsel estetik uğruna gevşetilemez. Örneğin tek seferlik anahtarın diske önbelleklenmesi, Argon2id maliyetinin güvensiz seviyelere indirilmesi veya Electron ağ/sandbox izolasyonunun esnetilmesi kesinlikle yasaktır.

### 6.1. İlke Bazlı Hedefler ve Ölçülebilir Kalite Kapıları (Quality Gates)

#### (i) Güvenlik
* **Tam Sunucusuzluk (Zero-Server):** Electron `45.7.0` kabuğunda `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, katı CSP ve tüm harici ağ isteklerini reddeden `webRequest` filtresi uygulanır; `.kdoc.html` dosyası `connect-src 'none'` ile yalıtılır.
* **Kriptografik Doğruluk:** `Math.random()` yasaktır; yalnızca OS destekli CSPRNG (`crypto.randomInt` / `crypto.randomBytes`) ile modulo sapmasız **en az 16 (varsayılan 20, aralık 16–32) karakter** anahtar üretilir (`≥100 bit`, varsayılan `~121,3 bit` entropi).
* **KDF ve AEAD Bütünlüğü:** Her dosyada benzersiz 128-bit Salt ile **Argon2id** (`m=65536 KiB`, `t=3`, `p=1`, `dkLen=32`) ve benzersiz 96-bit Nonce ile **AES-256-GCM** uygulanır; `.kdoc` başlığı AAD olarak bağlanır ve 128-bit Auth Tag doğrulanmadan tek bayt düz metin üretilmez.
* **View-Once & Zeroization:** Üretilen anahtar diske, loga veya yerel depolamaya asla yazılmaz; yalnızca 1 kez gösterilir ve onay sonrası hassas `Buffer`/`Uint8Array` tamponları sıfırlanır (`fill(0)`).

#### (ii) Performans ve Hız
* **Donanım Hızlandırmalı Yerel Kripto:** Node.js `v24.17.0` yerleşik OpenSSL motoru sayesinde C++ derleme (`node-gyp`) riski olmadan AES-NI/SIMD hızlandırmalı şifreleme/çözme elde edilir.
* **Akıcı Arayüz (Non-Blocking UI):** Argon2id (`~200–500 ms` hedef süre) ve büyük dosya şifreleme işlemleri Electron renderer sürecini kesinlikle dondurmaz; asenkron `crypto.argon2` ve ana süreç (main process) üzerinden yürütülür.
* **Hafif Paket ve Hızlı Açılış:** Vite `8.4.3` + Tailwind CSS `4.3.5` ağaç sarsma (tree-shaking) optimizasyonu ile soğuk açılış ve pencere ilk boyama süresi (first paint) düşük tutulur; dosya okuma/yazma işlemlerinde gereksiz bellek kopyalamalarından kaçınılır.
* **Kompakt `.kdoc.html` Çıktısı:** Çevrimdışı HTML çözücü kabuğu sıfır harici CDN ve minimum gömülü betik boyutu ile tasarlanır.

#### (iii) Kullanıcı Deneyimi (UX)
* **Maksimum 3 Adımlı Net Akış:** A Kişisi için *"Belge Seç → Şifrele → Anahtarı 1 Kez Gör ve Onayla"*, B Kişisi için *"`.kdoc` Seç → Anahtarı Gir → Doğrula ve Kaydet"* akışı teknik jargon olmadan, yalın Türkçe ile sunulur.
* **Hatasız Tek Seferlik Anahtar Akışı:** Tek tıkla kopyalama, kopyalandı onayı, otomatik pano temizleme geri sayımı (30 sn) ve "Anahtarı güvenli şekilde kaydettim" açık onay adımıyla kazara anahtar kaybı önlenir.
* **Anlaşılır ve Güvenli Hata Geri Bildirimi:** Yanlış anahtar veya bozulmuş dosya durumunda kriptografik bilgi sızdırmadan (oracle oluşturmadan) açık, sakin ve yönlendirici Türkçe uyarı verilir.
* **Erişilebilirlik (WCAG AA) ve Sıfır-Kurulum Seçeneği:** Klavye ile tam gezinme, odak halkaları (`focus-visible`), ekran okuyucu ARIA etiketleri ve KilitDoc kurulu olmayan alıcılar için tek tıkla `.kdoc.html` dışa aktarma seçeneği sunulur.

#### (iv) Front-End Tasarım Kalitesi
* **Güven Veren Kasa (Vault) Tasarım Dili:** Net görsel hiyerarşi, yüksek kontrastlı renk tokenları, dingin boşluk (whitespace) dengesi ve profesyonel masaüstü uygulama estetiği (jenerik web şablonlarından uzak).
* **Okunabilir Anahtar Tipografisi:** Tek seferlik anahtar bloğu `0/O` ve `1/l/I` ayrımını belirgin kılan eş-aralıklı (monospace) tipografi, 4'lü/5'li görsel gruplama ve kopyalama geri bildirimiyle sunulur.
* **Tutarlı Bileşen ve İkon Sistemi:** Tailwind CSS `4.3.5` tasarım tokenları + `lucide-react` `1.91.0` ikonlarıyla tutarlı buton, kart, sürükle-bırak alanı, durum rozetleri ve ilerleme göstergeleri.
* **Duyarlı Pencere ve Etkileşim Cilası:** Farklı masaüstü pencere boyutlarına kırılmadan uyum sağlayan yerleşim, akıcı durum geçişleri ve koyu/açık tema kontrast doğrulaması.

### 6.2. Faz × 4 Temel İlke Önceliklendirme Matrisi

| Faz | (i) Güvenlik | (ii) Performans ve Hız | (iii) Kullanıcı Deneyimi (UX) | (iv) Front-End Tasarım Kalitesi |
| :--- | :--- | :--- | :--- | :--- |
| **Faz 1** | Electron `sandbox`, `contextIsolation`, ağ bloklama, CSP, ESLint güvenlik kuralları | Vite 8 + Tailwind 4 hızlı derleme ve düşük açılış gecikmesi | Temiz Türkçe başlık, yerel pencere boyut/durum tutarlılığı | Temel tasarım tokenları, tipografi ve renk paleti altyapısı |
| **Faz 2** | CSPRNG (`randomInt`), Argon2id, AES-256-GCM + AAD, `.kdoc` başlık doğrulama | Asenkron `crypto.argon2`, OpenSSL AES-NI, gereksiz buffer kopyası yasağı | Okunabilir güvenli alfabe (`0/O`, `1/l/I` hariç), açık hata kodları | Kriptografik durum ve alfabe meta verilerinin arayüze temiz sunumu |
| **Faz 3** | View-Once kilit makinesi, `Buffer.fill(0)` zeroization, dar IPC sözleşmesi, atomik yazım | Ana süreçte G/Ç ve KDF yürütme; UI iş parçacığını %0 bloklama | Pano otomatik temizleme sayacı, desteklenen dosya doğrulaması (`.pdf`, `.docx`, `.txt`) | Durum geçişleri için temiz IPC olay ve ilerleme modeli |
| **Faz 4** | Renderer'da kalıcı anahtar depolama yasağı, açık onay sonrası ekran temizliği | Hafif React 19 bileşen ağacı, gereksiz yeniden çizim (re-render) önleme | 3 adımlı A/B akışı, sürükle-bırak, WCAG AA klavye erişilebilirliği | Kasa estetiği, monospace anahtar kartı, mikro-etkileşimler, `lucide-react` ikonları |
| **Faz 5** | Katı `.kdoc.html` CSP (`connect-src 'none'`), XSS-güvenli DOM, sabit doğrulama | Kompakt tek dosya HTML paketi, donanım destekli Web Crypto AES-256-GCM | Sıfır-kurulum tarayıcıda tek tıkla belge çözme ve indirme | Ana uygulamayla uyumlu sade ve güven veren çevrimdışı çözücü arayüzü |
| **Faz 6** | Tahrifat (1-bit flip), yanlış anahtar, kesik dosya ve ağ sızıntısı denetimleri | 1 MB / 10 MB / 25 MB dosya şifreleme ve Argon2id süre/RAM kıyaslamaları | Uçtan uca A→B senaryo doğrulaması ve hata metni anlaşılırlık testi | Farklı pencere çözünürlüklerinde görsel tutarlılık ve kontrast kontrolü |

---

<a id="7-ai-kural-dosyalari-haritasi"></a>

## 7. AI Kural Dosyaları Haritası

Proje deposunda hem Cursor hem de çoklu ajan ortamları için kalıcı yapay zekâ yönlendirme kuralları tanımlanmıştır. Her faz sohbetinde bu kurallar geçerlidir:

| Kapsam | Cursor Kural Dosyası | Çoklu Ajan Kural Dosyası | Sorumluluk Alanı |
| :--- | :--- | :--- | :--- |
| **Genel Giriş & Ajan Rehberi** | — | [AGENTS.md](../AGENTS.md) | Depo haritası, faz iş akışı, komut standartları ve yasaklar |
| **00 — Genel Mimari & Token Dostu Çalışma** | [00-genel-mimari-ve-token-dostu-calisma.mdc](../.cursor/rules/00-genel-mimari-ve-token-dostu-calisma.mdc) | [00-genel-mimari.md](../.agents/rules/00-genel-mimari.md) | Klasör sınırları, tek faz izolasyonu, kilitli sürümler, GitHub disiplini |
| **01 — Güvenlik ve Kriptografi** | [01-guvenlik.mdc](../.cursor/rules/01-guvenlik.mdc) | [01-guvenlik.md](../.agents/rules/01-guvenlik.md) | Zero-Server, CSPRNG, Argon2id, AES-256-GCM, View-Once, Zeroization, Electron IPC/CSP |
| **02 — Performans ve Hız** | [02-performans-ve-hiz.mdc](../.cursor/rules/02-performans-ve-hiz.mdc) | [02-performans-ve-hiz.md](../.agents/rules/02-performans-ve-hiz.md) | Non-blocking KDF/IO, bellek verimliliği, küçük üretim çıktısı, kıyaslama hedefleri |
| **03 — Kullanıcı Deneyimi (UX)** | [03-kullanici-deneyimi-ux.mdc](../.cursor/rules/03-kullanici-deneyimi-ux.mdc) | [03-kullanici-deneyimi-ux.md](../.agents/rules/03-kullanici-deneyimi-ux.md) | 3 adımlı A/B akışı, yalın Türkçe, View-Once koruması, WCAG AA erişilebilirlik |
| **04 — Front-End Tasarım Kalitesi** | [04-frontend-tasarim-kalitesi.mdc](../.cursor/rules/04-frontend-tasarim-kalitesi.mdc) | [04-frontend-tasarim-kalitesi.md](../.agents/rules/04-frontend-tasarim-kalitesi.md) | Tasarım tokenları, tipografi, görsel hiyerarşi, ikonografi, pencere duyarlılığı |

---

<a id="8-github-surekli-gelistirme-akisi"></a>

## 8. GitHub Sürekli Geliştirme Akışı

KilitDoc geliştirme süreci [docs/GITHUB_YAPISI.md](../docs/GITHUB_YAPISI.md) rehberine tam uyumlu olarak [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc) deposu üzerinde yürütülür.

### 8.1. Her Faz Sonunda Zorunlu Dal, Commit ve Push Kuralı

1. **Faz Dalı Oluşturma:** Her faz için `main` dalından temiz bir geliştirme dalı açılır: `feat/faz-1`, `feat/faz-2`, ..., `feat/faz-6`.
2. **Yerel Kalite Doğrulaması:** Commit öncesinde TypeScript tip kontrolü, ESLint denetimi ve Vitest testleri sıfır hata ile geçirilir.
3. **İlerleme Güncellemesi:** İlgili `roadmap/faz-N.md` içindeki tamamlanan maddeler ve `roadmap/YOL_HARITASI.md` ana tablosu `[x]` olarak güncellenir.
4. **Conventional Commits Standardı:**
   * `feat(faz-1): Electron güvenlik kabuğu ve Vite/React/Tailwind kurulumu tamamlandı`
   * `feat(faz-2): CSPRNG, Argon2id, AES-256-GCM ve .kdoc kapsayıcı çekirdeği eklendi`
   * `feat(faz-3): View-Once anahtar yöneticisi, bellek sıfırlama ve güvenli IPC eklendi`
   * `feat(faz-4): A ve B kişisi yerel arayüz akışı ile tasarım sistemi tamamlandı`
   * `feat(faz-5): çevrimdışı .kdoc.html sıfır-kurulum çözücü paketi eklendi`
   * `test(faz-6): uçtan uca güvenlik testleri ve performans kıyaslamaları doğrulandı`
5. **Uzak Depoya Gönderim ve Birleştirme:** Çalışma dalı `origin` üzerine `push` edilir, Pull Request ile kontrol edilerek `main` dalına birleştirilir.

### 8.2. Kilometre Taşı Sürüm Etiketleri (SemVer)

| Sürüm Etiketi | Karşılık Geldiği Faz / Aşama | Kapsam |
| :--- | :--- | :--- |
| `v0.1.0-asama-ab` | Aşama A & B | Proje dosyası, kapak sayfası, dokümantasyon yapısı ve akademik makale |
| `v0.2.0-roadmap` | Aşama C (Bu Aşama) | Faz 1–6 yol haritası, kilitli teknoloji yığını ve AI kural dosyaları |
| `v0.5.0-alpha` | Faz 1–3 Sonu | Electron kabuğu, `src/core` kriptografi çekirdeği, View-Once ve güvenli IPC |
| `v0.8.0-beta` | Faz 4–5 Sonu | Tam yerel arayüz (`src/ui`) ve opsiyonel çevrimdışı `.kdoc.html` çözücü |
| `v0.9.0-rc1` | Faz 6 / Aşama E Sonu | Tüm birim/entegrasyon/güvenlik testleri ve performans kıyaslamaları |
| `v1.0.0` | Aşama F Nihai Teslim | Paketlenmiş kararlı sürüm, kullanım kılavuzu ve akademik final teslimi |

---

## İlgili Belgeler

- [TEKNOLOJI_YIGINI.md](./TEKNOLOJI_YIGINI.md) — Doğrulanmış teknoloji sürümleri ve mimari karar gerekçeleri
- [faz-1.md](./faz-1.md) · [faz-2.md](./faz-2.md) · [faz-3.md](./faz-3.md) · [faz-4.md](./faz-4.md) · [faz-5.md](./faz-5.md) · [faz-6.md](./faz-6.md)
- [README.md](../README.md) · [PROJE_MAKALESI.md](../PROJE_MAKALESI.md) · [SECURITY.md](../SECURITY.md) · [docs/GITHUB_YAPISI.md](../docs/GITHUB_YAPISI.md) · [docs/KULLANIM_SENARYOLARI.md](../docs/KULLANIM_SENARYOLARI.md)
