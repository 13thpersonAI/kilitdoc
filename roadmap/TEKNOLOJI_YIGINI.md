# 🧱 KilitDoc Teknoloji Yığını ve Sürüm Kilitleme Belgesi (Aşama C-b)

> **Kurum:** T.C. Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü  
> **Proje:** KilitDoc — Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi  
> **Amaç:** Proje boyunca kullanılacak tüm çalışma zamanı, çerçeve, kriptografi ve kalite araçlarının **doğrulanmış kesin sürümlerini** kilitlemek ve mimari seçim gerekçelerini kayıt altına almak.  
> **Üst Yol Haritası:** [YOL_HARITASI.md](./YOL_HARITASI.md) • **Proje Makalesi:** [PROJE_MAKALESI.md](../PROJE_MAKALESI.md)

---

## 1. Tam Sürüm Kilitleme Tablosu

Aşağıdaki tüm sürümler yerel geliştirme makinesinde veya resmi npm kayıt defterinde doğrulanmıştır. Geliştirme fazlarında (`faz-1.md` .. `faz-6.md`) bu sürümler **kesin sürüm sabitlemesi (exact pinning — `^` ve `~` olmadan)** ile kullanılacak, yetkisiz sürüm yükseltmesi veya doğrulanmamış kütüphane eklemesi yapılmayacaktır.

| Katman | Teknoloji / Paket | Kilitli Sürüm | Doğrulama Kaynağı | Seçim Gerekçesi |
| :--- | :--- | :---: | :--- | :--- |
| **Çalışma Zamanı (Runtime)** | **Node.js** | `v24.17.0` | Yerel makine (`node -v`) | Yerleşik OpenSSL tabanlı `node:crypto` modülü (`crypto.argon2`, `crypto.argon2Sync`, `aes-256-gcm`, `randomBytes`, `randomInt`, `timingSafeEqual`) ile sıfır harici C++ derleme gereksinimi |
| **Paket Yöneticisi** | **npm** | `11.13.0` | Yerel makine (`npm -v`) | Deterministik `package-lock.json` kilitlemesi, `npm ci` ile tekrarlanabilir kurulum ve yerleşik güvenlik denetimi |
| **Yerel Masaüstü Kabuğu** | **Electron** | `45.7.0` | Doğrulanmış npm sürümü | Tamamen yerel, sunucusuz, çevrimdışı masaüstü uygulama kabuğu; `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` ve tam ağ engelleme desteği |
| **Arayüz Çerçevesi** | **React** | `19.3.1` | Doğrulanmış npm sürümü | Öngörülebilir bileşen yaşam döngüsü ile tek seferlik (View-Once) anahtar ekranının güvenli bellek/durum kontrolü ve sade 3 adımlı A/B akışı |
| **DOM İşleyici** | **React DOM** | `19.3.1` | Doğrulanmış npm sürümü | React `19.3.1` ile birebir uyumlu, yüksek verimli DOM güncelleme ve modern olay modeli |
| **Programlama Dili** | **TypeScript** | `7.0.2` | Doğrulanmış npm sürümü | `strict: true` ve `noUncheckedIndexedAccess: true` ile ikili `.kdoc` başlık ayrıştırma, kriptografik tamponlar ve IPC sözleşmelerinde tam derleme zamanı güvenliği |
| **Derleyici / Paketleyici** | **Vite** | `8.4.3` | Doğrulanmış npm sürümü | Milisaniye düzeyinde hızlı geliştirme döngüsü, agresif ağaç sarsma (tree-shaking) ve tek-dosya `.kdoc.html` çevrimdışı paket üretimine uygun derleme hattı |
| **Stil & Tasarım Sistemi** | **Tailwind CSS** | `4.3.5` | Doğrulanmış npm sürümü | CSS-öncelikli modern tasarım tokenları, sıfır çalışma zamanı (zero-runtime) CSS yükü ve tutarlı Front-End tasarım kalitesi |
| **Vite CSS Eklentisi** | **`@tailwindcss/vite`** | `4.3.5` | Doğrulanmış npm sürümü | Tailwind CSS `4.3.5` için resmi Vite `8.4.3` derleme entegrasyonu; ek PostCSS karmaşıklığı olmadan hızlı stil üretimi |
| **İkonografi** | **`lucide-react`** | `1.91.0` | Doğrulanmış npm sürümü | Hafif, yalnızca kullanılan ikonları dahil eden (tree-shakeable), yüksek netlikte ve erişilebilir SVG ikon kütüphanesi |
| **Çevrimdışı Tarayıcı KDF** | **`@noble/hashes`** | `2.5.0` | Doğrulanmış npm sürümü | Bağımsız denetlenmiş, sıfır bağımlılıklı RFC 9106 uyumlu Argon2id uygulaması; opsiyonel `.kdoc.html` çözücüde Web Crypto API AES-256-GCM ile %100 çevrimdışı çalışır |
| **Test Çerçevesi** | **Vitest** | `5.1.2` | Doğrulanmış npm sürümü | Vite ile doğal uyumlu, yüksek hızlı birim, entegrasyon, kriptografik bilinen-cevap test vektörleri (KAT) ve performans kıyaslama koşucusu |
| **Statik Kod Analizi** | **ESLint** | `10.17.0` | Doğrulanmış npm sürümü | Kod kalitesi, tip tutarlılığı ve güvensiz kalıpların (`Math.random`, `eval`, tehlikeli HTML enjeksiyonu vb.) derleme öncesi yakalanması |

---

## 2. Her Teknolojinin 4 Temel İlkeye Katkısı Matrisi

Aşama C(d) kapsamındaki dört temel ilkenin her bir kilitli teknoloji tarafından nasıl desteklendiği aşağıda özetlenmiştir:

| Teknoloji (Kilitli Sürüm) | (i) Güvenlik | (ii) Performans ve Hız | (iii) Kullanıcı Deneyimi (UX) | (iv) Front-End Tasarım Kalitesi |
| :--- | :--- | :--- | :--- | :--- |
| **Node.js `v24.17.0` (`node:crypto`)** | OpenSSL destekli CSPRNG, Argon2id, AES-256-GCM ve `timingSafeEqual`; `node-gyp` tedarik zinciri riski sıfır | Yerel C/Assembly (AES-NI/SIMD) hızlandırmalı kripto; asenkron `crypto.argon2` ile arayüz kilitlenmez | Hızlı ve öngörülebilir şifreleme/çözme tepki süresi (~200–500 ms KDF) | Kriptografik durumun kararlı ve gecikmesiz ilerleme göstergelerine bağlanması |
| **Electron `45.7.0`** | `sandbox`, `contextIsolation`, `nodeIntegration: false`, katı CSP ve tam ağ engelleme ile sıfır sunucu garantisi | Yerel dosya sistemine doğrudan erişim; gereksiz ağ/bulut gecikmesi sıfır | Yerel dosya seçici, sürükle-bırak ve tek pencere masaüstü konforu | Özel başlık/yerleşim ve tutarlı çapraz-platform pencere görünümü |
| **React & React DOM `19.3.1`** | Otomatik JSX kaçışı ile XSS önleme; View-Once bileşeni kapandığında anahtar state'inin temizlenmesi | Hafif bileşen ağacı ve düşük yeniden çizim maliyeti | Net 3 adımlı A/B kişisi akışı, anlık form ve doğrulama geri bildirimi | Modüler tasarım bileşenleri ve akıcı mikro-etkileşimler |
| **TypeScript `7.0.2`** | `strict: true` ve `noUncheckedIndexedAccess: true` ile arabellek/sınır taşması ve tip hatalarını önleme | Sıfır çalışma zamanı yükü (yalnızca derleme zamanında çalışır) | Öngörülebilir IPC hata tipleri sayesinde anlaşılır Türkçe kullanıcı mesajları | Tasarım tokenları ve bileşen props sözleşmelerinde tam görsel tutarlılık |
| **Vite `8.4.3`** | Yalnızca yerel paketleme, harici CDN enjeksiyonu yok | Hızlı HMR geliştirme, küçük ve hızlı açılan üretim paketleri | Hızlı uygulama başlangıcı ve kompakt `.kdoc.html` tek-dosya çıktısı | Temiz CSS/varlık derlemesi ve kesintisiz önizleme |
| **Tailwind CSS + `@tailwindcss/vite` `4.3.5`** | Satır içi güvensiz stil/betik karmaşasını ortadan kaldıran öngörülebilir CSS üretimi | Yalnızca kullanılan sınıfların derlenmesi ile minimum CSS boyutu | WCAG AA kontrastı, odak halkaları (`focus-visible`) ve duyarlı yerleşim | Tutarlı renk, boşluk, kasa estetiği ve monospace anahtar tipografisi |
| **`lucide-react` `1.91.0`** | Harici ikon fontu/CDN isteği gerektirmez (%100 çevrimdışı gömülü SVG) | Ağaç sarsma sayesinde yalnızca kullanılan ikonlar pakete girer | Kilit, anahtar, kalkan, kopyala ve doğrulama simgeleriyle sezgisel yönlendirme | Keskin, tutarlı çizgi kalınlıklı (stroke) modern ikonografi |
| **`@noble/hashes` `2.5.0`** | Denetlenmiş, sıfır bağımlılıklı RFC 9106 Argon2id; `.kdoc` ile birebir kriptografik uyum | WASM yükleme/fetch karmaşası olmadan saf JS ile güvenilir çevrimdışı çalışma | Alıcı (B kişisi) KilitDoc kurmadan tarayıcıda tek tıkla belge çözebilir | Sade ve ana uygulamayla uyumlu `.kdoc.html` arayüzü |
| **Vitest `5.1.2`** | KAT vektörleri, 1-bit tahrifat ve yanlış anahtar red testleriyle güvenlik garantisi | Hızlı test yürütme ve 1 MB / 10 MB / 25 MB performans kıyaslamaları | Tüm A→B senaryolarının ve hata akışlarının regresyon koruması | Bileşen erişilebilirlik ve durum geçişlerinin otomatik doğrulanması |
| **ESLint `10.17.0`** | `Math.random`, `eval`, güvensiz DOM kullanımı gibi açıkların engellenmesi | Kullanılmayan kod ve gereksiz bağımlılıkların temizlenmesi | Tutarlı kod yapısı sayesinde hatasız kullanıcı akışları | Bileşen ve erişilebilirlik kurallarının disiplinli uygulanması |

---

## 3. Kriptografi Motoru Karar Gerekçesi

KilitDoc iki tamamlayıcı çalışma modunu (yerel masaüstü uygulaması `.kdoc` ve opsiyonel tarayıcı içi `.kdoc.html` çözücü) tek ve ortak bir ikili kriptografik spesifikasyon altında birleştirir:

```mermaid
flowchart LR
    KDOC["Ortak .kdoc Kriptografi Standardı: Argon2id + AES-256-GCM + AAD"]
    CORE["Birincil Yerel Motor (src/core): Node.js v24.17.0 node:crypto"] --> KDOC
    HTML["Opsiyonel .kdoc.html Çözücü: Web Crypto API + @noble/hashes 2.5.0"] --> KDOC
```

### 3.1. Neden Birincil Motor Olarak Node.js `v24.17.0` Yerleşik `node:crypto`?

1. **`node-gyp` ve C++ Derleme Riskinin Sıfırlanması:** Harici `argon2` gibi yerel C++ eklentileri (native addons), özellikle Windows ortamlarında Python, Visual Studio C++ Build Tools ve Electron ABI yeniden derleme (`electron-rebuild`) kırılmalarına yol açar. Node.js `v24.17.0` ile yerleşik gelen OpenSSL tabanlı `crypto.argon2` / `crypto.argon2Sync` API'si bu kırılma riskini ve üçüncü parti yerel ikili tedarik zinciri riskini tamamen ortadan kaldırır.
2. **Standart ve Donanım Hızlandırmalı Kriptografi:** Aynı yerleşik `node:crypto` modülü;
   * `crypto.randomInt` / `crypto.randomBytes` ile modulo-sapmasız CSPRNG anahtar, 128-bit Salt ve 96-bit Nonce üretimini,
   * `crypto.argon2` (asenkron) ile RFC 9106 uyumlu bellek-zor Argon2id anahtar türetmeyi (`m=65536 KiB`, `t=3`, `p=1`, `dkLen=32`),
   * `crypto.createCipheriv('aes-256-gcm', key, nonce)` / `crypto.createDecipheriv(...)` ile AAD destekli donanım hızlandırmalı AES-256-GCM şifrelemeyi,
   * `crypto.timingSafeEqual` ile sabit zamanlı karşılaştırmaları tek bir denetlenmiş OpenSSL çekirdeğinde sunar.
3. **Asenkron Yürütme ve Bellek Hijyeni:** `crypto.argon2` çağrısı libuv iş parçacığı havuzunda (worker pool) çalıştığından Electron arayüzünü kilitlemez; türetilen `Buffer` nesneleri işlem bitiminde `finally` bloğunda `buffer.fill(0)` ile hemen sıfırlanır.

### 3.2. Neden Opsiyonel `.kdoc.html` İçin Web Crypto API + `@noble/hashes` `2.5.0`?

1. **Sıfır Kurulum ve %100 Çevrimdışı Taşınabilirlik:** Alıcı (B kişisi), KilitDoc uygulaması kurulu olmasa dahi `.kdoc.html` dosyasını internet kapalıyken herhangi bir modern tarayıcıda açabilir.
2. **Donanım Destekli Tarayıcı AES-256-GCM:** Şifre çözme ve 128-bit GCM kimlik doğrulama etiketi doğrulaması doğrudan tarayıcının yerleşik **Web Crypto API (`crypto.subtle.decrypt`)** motoruyla yapılır.
3. **WASM Fetch Sorunu Olmadan RFC 9106 Argon2id:** Modern tarayıcılarda `file://` protokolü üzerinden ayrı `.wasm` dosyası yüklemek CORS/CSP engellerine takılır ve büyük base64 WASM gömmesi dosya boyutunu şişirir. Sıfır bağımlılıklı ve güvenlik denetiminden geçmiş **`@noble/hashes` `2.5.0`** paketi, `.kdoc.html` içine doğrudan tek parça gömülerek Node.js `node:crypto` Argon2id çıktısıyla **bit-düzeyinde birebir aynı 256-bit anahtarı** türetir.

---

## 4. Sunucusuzluk (Zero-Server) ve Çevrimdışı Çalışma Garantisi

KilitDoc'un sunucusuzluk ve sıfır-bilgi (zero-knowledge) taahhüdü yalnızca doküman beyanı değil, **Electron `45.7.0`** ve **`.kdoc.html`** düzeyinde teknik olarak zorlanan mimari bir bariyerdir:

### 4.1. Electron `45.7.0` Güvenlik Sertleştirme (Hardening) Profili

| Güvenlik Kontrolü | Zorunlu Yapılandırma | Sağladığı Koruma |
| :--- | :--- | :--- |
| **Bağlam İzolasyonu** | `contextIsolation: true` | Renderer JavaScript ortamı ile `preload` köprüsünü tamamen ayırır |
| **Node.js Erişim Yasağı** | `nodeIntegration: false` | Arayüzün dosya sistemi veya işletim sistemi kabuğuna doğrudan erişimini kapatır |
| **İşletim Sistemi Sandbox** | `sandbox: true` | Renderer sürecini en kısıtlı işletim sistemi yetkileriyle sınırlar |
| **Web Güvenliği & Webview** | `webSecurity: true`, `webviewTag: false`, `allowRunningInsecureContent: false` | Çapraz kaynak zafiyetlerini ve gömülü güvensiz içerikleri engeller |
| **Mutlak Ağ Yalıtımı** | `session.defaultSession.webRequest.onBeforeRequest` ile tüm harici istekler `cancel: true` | Üretim derlemesinde tek bir HTTP/HTTPS/WS/FTP isteğinin dahi dışarı çıkmasını imkânsız kılar |
| **Navigasyon Kilidi** | `setWindowOpenHandler(() => ({ action: 'deny' }))` ve `will-navigate` engeli | Harici bağlantı açılmasını veya pencere yönlendirilmesini durdurur |
| **Katı CSP Başlığı** | `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';` | Harici betik, telemetri veya veri sızdırma kanallarını kapatır |
| **Dar IPC Sözleşmesi** | Yalnızca izinli `kilitdoc:*` kanalları (`contextBridge.exposeInMainWorld`) | Ham `fs`, `child_process` veya `crypto` API'si renderer'a asla açılmaz |

### 4.2. Opsiyonel `.kdoc.html` Çevrimdışı Yalıtım Politikası

Oluşturulan her `.kdoc.html` dosyası en üst satırında aşağıdaki katı `<meta>` Content-Security-Policy kuralını barındırır:

```html
<meta
  http-equiv="Content-Security-Policy"
  content="default-src 'none'; connect-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; object-src 'none'; base-uri 'none'; form-action 'none';"
/>
```

Bu politika sayesinde tarayıcı, dosyanın herhangi bir harici sunucuya bağlanmasına (`fetch`, `XMLHttpRequest`, `WebSocket`, harici görsel/yazı tipi) kesinlikle izin vermez.

---

## 5. Örnek `package.json` Bağımlılık Kilitleme Özeti

> [!NOTE]
> **Bilgilendirme Amaçlı Şablon:** Aşağıdaki `package.json` örneği Aşama C(b) kapsamındaki kesin sürüm kilitleme planını belgelemek amacıyla sunulmuştur. Fiili `package.json` dosyasının oluşturulması, `npm.cmd install` kurulumu ve `package-lock.json` üretimi **[faz-1.md](./faz-1.md)** aşamasında gerçekleştirilecektir. TypeScript tip tanım paketleri gibi ek yardımcı geliştirme paketlerine ihtiyaç duyulması halinde, yalnızca Faz 1 sırasında npm kayıt defterinden doğrulanarak kesin sürümle kilitlenecektir.

```json
{
  "name": "kilitdoc",
  "version": "0.2.0",
  "private": true,
  "description": "Tamamen yerel (sunucusuz), tek seferlik anahtarli guvenli belge sifreleme sistemi",
  "license": "MIT",
  "engines": {
    "node": "24.17.0",
    "npm": "11.13.0"
  },
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "typecheck": "tsc --noEmit",
    "lint": "eslint .",
    "test": "vitest run",
    "test:watch": "vitest"
  },
  "dependencies": {
    "@noble/hashes": "2.5.0",
    "lucide-react": "1.91.0",
    "react": "19.3.1",
    "react-dom": "19.3.1"
  },
  "devDependencies": {
    "@tailwindcss/vite": "4.3.5",
    "electron": "45.7.0",
    "eslint": "10.17.0",
    "tailwindcss": "4.3.5",
    "typescript": "7.0.2",
    "vite": "8.4.3",
    "vitest": "5.1.2"
  }
}
```

---

## 6. Windows PowerShell (`npm.cmd`) ve Ortam Çalışma Notu

KilitDoc'un birincil geliştirme ve test ortamı **Windows PowerShell 5.1** olarak doğrulanmıştır. Faz 1–6 uygulamalarında komut tekrarlanabilirliği için aşağıdaki kurallar geçerlidir:

1. **`npm.cmd` Kullanımı:** Windows PowerShell yürütme politikası (`ExecutionPolicy`) kısıtlamaları nedeniyle `npm.ps1` betiği engellenebileceğinden, tüm npm komutları doğrudan **`npm.cmd`** biçiminde çalıştırılır:
   ```powershell
   node -v
   npm.cmd -v
   npm.cmd install
   npm.cmd run typecheck
   npm.cmd run lint
   npm.cmd test
   ```
2. **Komut Zincirleme Kuralı:** Windows PowerShell 5.1'de `&&` operatörü desteklenmez; ardışık doğrulamalar `;` ayırıcısı ve `$LASTEXITCODE` kontrolü ile yürütülür:
   ```powershell
   npm.cmd run typecheck; if ($LASTEXITCODE -eq 0) { npm.cmd run lint }; if ($LASTEXITCODE -eq 0) { npm.cmd test }
   ```
3. **Çalışma Zamanı Doğrulaması:** Her faz sohbetine başlarken yerel ortamın kilitli çalışma zamanıyla eşleştiği (`Node.js v24.17.0`, `npm 11.13.0`) doğrulanır.

---

## İlgili Belgeler

- [YOL_HARITASI.md](./YOL_HARITASI.md) — 6 fazlık ana yol haritası, 4 temel ilke matrisi ve AI kural haritası
- [faz-1.md](./faz-1.md) · [faz-2.md](./faz-2.md) · [faz-3.md](./faz-3.md) · [faz-4.md](./faz-4.md) · [faz-5.md](./faz-5.md) · [faz-6.md](./faz-6.md)
- [PROJE_MAKALESI.md](../PROJE_MAKALESI.md) · [SECURITY.md](../SECURITY.md) · [README.md](../README.md) · [AGENTS.md](../AGENTS.md)
