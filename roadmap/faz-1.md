# Faz 1 — Proje Altyapısı, Electron Güvenlik Kabuğu ve Vite/React/Tailwind Kurulumu

## 1. Faz Kimliği & Hedef

| Alan | Değer |
| :--- | :--- |
| **Faz Sırası** | `1 / 6` (Temel Altyapı ve Güvenlik Kabuğu) |
| **Ön Koşul** | Aşama B (`PROJE_MAKALESI.md`, `SECURITY.md`) tamamlanmış; ortamda Node.js `v24.17.0` ve npm `11.13.0` kurulu. |
| **Tahmini Kapsam** | `package.json`, `tsconfig.json`, `vite.config.ts`, `eslint.config.js`, `src/main/*`, `src/ui/*` (~10–12 dosya) |
| **Ana Hedef** | Sürümleri kilitlenmiş, dış ağa tamamen kapalı Electron `45.7.0` güvenlik kabuğunu ve React `19.3.1` + Tailwind CSS `4.3.5` başlangıç arayüzünü Windows PowerShell (`npm.cmd`) üzerinde derlenip çalışır hale getirmek. |

> **Ayrı Sohbet Başlatma Komutu:**  
> `KilitDoc Faz 1'i uygula. Yalnızca roadmap/faz-1.md ve bu dosyadaki Bağlam Okuma Listesi'ndeki dosyaları oku; Faz 2+ kapsamına girme.`

---

## 2. Token Dostu Bağlam Okuma Listesi

Bu fazda bağlam şişmesini önlemek için yapay zekâ **yalnızca** şu 4 dosyayı okumalıdır:
1. `roadmap/faz-1.md` *(bu görev listesi)*
2. `SECURITY.md` *(çevrimdışı çalışma ve güvenlik ilkeleri)*
3. `docs/KLASOR_HIYERARSISI.md` *(dizin ve dosya adlandırma standardı)*
4. `.gitignore` *(build/dist/node_modules dışlama kontrolü)*

---

## 3. Bu Fazdaki Kilitli Teknolojiler ve Sürümler

| Teknoloji / Paket | Kilitli Sürüm | Kullanım Amacı |
| :--- | :---: | :--- |
| **Node.js / npm** | `v24.17.0` / `11.13.0` | Çalışma zamanı ve bağımlılık yönetimi (`engines` ile kilitle) |
| **Electron** | `45.7.0` | Yerel masaüstü ana süreç (`src/main`) ve güvenli kabuk |
| **React / React DOM** | `19.3.1` | Renderer kullanıcı arayüzü (`src/ui`) |
| **TypeScript** | `7.0.2` | Katı tip denetimi (`strict: true`, `noUncheckedIndexedAccess: true`) |
| **Vite** | `8.4.3` | Hızlı renderer derleyici ve geliştirme sunucusu |
| **Tailwind CSS & Vite Eklentisi** | `4.3.5` | CSS-first `@theme` tasarım tokenları ve stil motoru |
| **lucide-react** | `1.91.0` | Yerel SVG ikon kütüphanesi (harici CDN yok) |
| **Vitest / ESLint** | `5.1.2` / `10.17.0` | Test çalıştırıcı ve statik kod denetimi |

---

## 4. Adım Adım TODO Görev Listesi

### 4.1. Proje Yapılandırması ve Sürüm Kilitleme
- [x] `package.json` oluştur: tam sabit sürümler (caret `^` / tilde `~` olmadan) ve `engines: { "node": "24.17.0", "npm": "11.13.0" }` ekle.
- [x] PowerShell uyumlu `scripts` tanımla: `dev`, `build`, `build:main`, `build:ui`, `typecheck`, `lint`, `test` (POSIX `&&` veya `rm -rf` kullanma; Node/cross-platform script kullan).
- [x] `tsconfig.json` (temel + renderer) ve `tsconfig.main.json` (Electron ana/preload süreci, `moduleResolution: "NodeNext"`) oluştur; `strict: true`, `noUncheckedIndexedAccess: true`, `exactOptionalPropertyTypes: true` aç.
- [x] `vite.config.ts` yapılandır: `@vitejs/plugin-react` (uyumlu sürüm) ve `@tailwindcss/vite` (`4.3.5`), `base: "./"`, çıkış dizini `dist/ui`, yalnızca `127.0.0.1` loopback dev sunucusu.
- [x] `eslint.config.js` (ESLint `10.17.0` flat config) oluştur: TypeScript ve React kuralları, `no-eval`, `no-implied-eval` güvenlik kurallarını zorunlu kıl.
- [x] `vitest.config.ts` yapılandır (`tests/**/*.test.ts`, Node ortamı) ve 1 adet duman testi (`tests/smoke.test.ts`) ekle.

### 4.2. Electron `45.7.0` Güvenlik Kabuğu (`src/main`)
- [x] `src/main/index.ts` oluştur: tek örnek kilidi (`app.requestSingleInstanceLock()`), `BrowserWindow` kurulumu (`minWidth: 960`, `minHeight: 680`, `show: false` + `ready-to-show` ile titreşimsiz açılış).
- [x] `webPreferences` sertleştirmesini uygula: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, `allowRunningInsecureContent: false`, `webviewTag: false`.
- [x] Ağ yalıtımı (Offline Guard) ekle: `session.defaultSession.webRequest.onBeforeRequest` ile üretimde tüm harici HTTP/HTTPS/WS isteklerini reddet (`{ cancel: true }`), geliştirmede yalnızca `http://127.0.0.1:<vite-port>` izin ver.
- [x] Navigasyon ve pencere kilidi ekle: `webContents.setWindowOpenHandler(() => ({ action: 'deny' }))`, `will-navigate` engeli ve `setPermissionRequestHandler` ile tüm tarayıcı izinlerini (kamera, mikrofon, konum vb.) reddet.
- [x] Katı CSP yanıt başlığı (`onHeadersReceived`) enjekte et: üretimde `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none';`.
- [x] `src/main/preload.ts` ve `src/shared/ipc-types.ts` oluştur: `contextBridge.exposeInMainWorld('kilitdoc', ...)` ile yalnızca sürüm/ortam bilgisini döndüren minimal başlangıç köprüsünü ve `Window` tip beyanını (`src/ui/env.d.ts`) ekle.

### 4.3. React `19.3.1` + Tailwind CSS `4.3.5` Başlangıç Kabuğu (`src/ui`)
- [x] `src/ui/index.html` oluştur: `<html lang="tr">`, harici font/CDN bağlantısı olmadan yerel meta CSP etiketi ve `#root` bağlama noktası.
- [x] `src/ui/styles/theme.css` oluştur: `@import "tailwindcss";` ve `@theme` içinde KilitDoc tasarım tokenları (yüzeyler, derin lacivert/slate kasa paleti, vurgu zümrüt/amber/kırmızı durum renkleri, yerel sistem + monospace font yığını).
- [x] `src/ui/main.tsx` ve `src/ui/App.tsx` oluştur: React `19.3.1` `StrictMode`, üst durumda "Çevrimdışı / Sunucusuz" rozeti (`lucide-react` `ShieldCheck` ikonu), Şifrele / Şifre Çöz sekme kabuğu iskeleti ve hata sınırı (`ErrorBoundary`).

### 4.4. Faz 1 Çıktı Dosya Haritası Kontrolü
- [x] Aşağıdaki dosya yapısının eksiksiz oluştuğunu ve `dist/` çıktısının `.gitignore` içinde dışlandığını doğrula:

| Dosya / Dizin | Sorumluluk |
| :--- | :--- |
| `package.json`, `tsconfig*.json`, `vite.config.ts`, `eslint.config.js`, `vitest.config.ts` | Kilitli sürüm, katı tip, derleme, lint ve test yapılandırması |
| `src/main/index.ts`, `src/main/preload.ts` | Sertleştirilmiş Electron ana süreç, ağ yalıtımı, CSP ve `contextBridge` |
| `src/shared/ipc-types.ts`, `src/ui/env.d.ts` | Paylaşılan IPC sözleşmesi ve `window.kilitdoc` global tip tanımı |
| `src/ui/{index.html,main.tsx,App.tsx}`, `src/ui/styles/theme.css` | React `19.3.1` + Tailwind CSS `4.3.5` çevrimdışı başlangıç arayüzü |
| `tests/smoke.test.ts` | Vitest `5.1.2` çalışma ortamı duman testi |

---

## 5. 4 Temel İlke Kontrol Noktaları

- **(i) Güvenlik:** `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, sıfır harici ağ isteği (DevTools Network sekmesinde 0 dış bağlantı), katı CSP aktif, `preload.ts` ham `ipcRenderer` nesnesini asla dışa aktarmıyor.
- **(ii) Performans ve Hız:** `ready-to-show` ile beyaz ekran flash'ı yok; Vite `8.4.3` HMR <300 ms; üretim `dist/ui` paketi gereksiz bağımlılık içermiyor ve soğuk açılış <1.5 sn hedefleniyor.
- **(iii) Kullanıcı Deneyimi (UX):** Türkçe arayüz dili, net çevrimdışı durum göstergesi, pencere yeniden boyutlandırmada (`960×680`+) taşma/kırılma yok, klavye odak halkaları (`focus-visible`) hazır.
- **(iv) Front-End Tasarım Kalitesi:** Tailwind `4.3.5` `@theme` semantik renk ve tipografi tokenları tanımlı; yüksek kontrastlı (WCAG AA ≥4.5:1) modern güvenlik kasası estetiği, tutarlı 8px boşluk ritmi ve harici CDN bağımsız ikonografi (`lucide-react` `1.91.0`).

---

## 6. Kabul Ölçütleri (DoD), Doğrulama ve Commit Şablonu

### Kabul Ölçütleri (Definition of Done)
- [x] Tüm bağımlılıklar kilitli sürümlerle `npm.cmd install` sonrası hatasız kuruldu ve `package.json` içinde `^`/`~` aralığı yok.
- [x] Electron penceresi açılıyor, React `19.3.1` + Tailwind CSS `4.3.5` kabuğu render oluyor ve `window.kilitdoc` köprüsü yalnızca izinli API'yi sunuyor.
- [x] DevTools Network panelinde ve ana süreç ağ kancasında dış internete **0 istek** doğrulandı; `window.open` ve harici navigasyon engelli.
- [x] `typecheck`, `lint`, `build` ve `test` komutlarının tamamı Windows PowerShell'de sıfır hata/uyarı ile geçiyor.

### Yerel Doğrulama Komutları (Windows PowerShell)
```powershell
node -v                  # v24.17.0
npm.cmd -v               # 11.13.0
npm.cmd install
npm.cmd run typecheck
npm.cmd run lint
npm.cmd run test
npm.cmd run build
```

### GitHub Commit Şablonu
```text
feat(faz-1): Electron 45.7.0 guvenlik kabugu ve React/Tailwind altyapisi

- Kilitli surumlerle package.json, TypeScript 7.0.2, Vite 8.4.3 ve ESLint 10.17.0 kuruldu
- contextIsolation/sandbox/CSP ve dis ag engelli Electron ana sureci eklendi
- React 19.3.1 + Tailwind CSS 4.3.5 tema tokenlari ve baslangic kabugu olusturuldu
```
