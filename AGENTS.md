# AGENTS.md — KilitDoc AI Kodlama Asistanı Merkezi Giriş Rehberi

Bu dosya, **KilitDoc** deposunda çalışan tüm AI kodlama asistanları (Cursor, Antigravity, Claude Code, Codex vb.) için **tek merkezi giriş noktasıdır**. Herhangi bir kod yazmadan veya dosya düzenlemeden önce bu rehberi ve ilgili kural dosyalarını esas al.

---

## 1. Proje Özeti

**KilitDoc**, sıradan belgeleri (`.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv`) tamamen **yerel**, **sunucusuz** ve **sıfır-bilgi (*zero-knowledge*)** mimariyle şifreleyen masaüstü uygulamasıdır.

- **A Kişisi (Gönderici):** Belgeyi seçer → KilitDoc yerel olarak şifreli `.kdoc` kapsayıcısını (veya opsiyonel çevrimdışı `.kdoc.html` tek dosya paketini) üretir → CSPRNG ile üretilen **en az 16, varsayılan 20 karakterlik** anahtar göndericiye **yalnızca 1 kez (*View-Once*)** gösterilir ve asla diske kaydedilmez.
- **B Kişisi (Alıcı):** `.kdoc` paketini ve A kişisinden farklı kanaldan aldığı tek seferlik anahtarı girer → kimlik doğrulamalı şifre çözme (Argon2id + AES-256-GCM) ile orijinal belge çevrimdışı olarak geri elde edilir.

---

## 2. Kilitli Teknoloji Sürümleri

Tüm geliştirme, yapılandırma ve test süreçlerinde yalnızca aşağıdaki doğrulanmış sürümler kullanılır. Sürüm değişikliği veya onay dışı bağımlılık eklenmesi yasaktır:

| Katman | Teknoloji / Paket | Kilitli Sürüm | Temel Sorumluluk / Zorunlu Ayar |
| :--- | :--- | :--- | :--- |
| Çalışma Zamanı | **Node.js** / **npm** | `v24.17.0` / `11.13.0` | `node:crypto` yerleşik `argon2`, `aes-256-gcm`, `randomBytes`, `randomInt` |
| Masaüstü Çerçevesi | **Electron** | `45.7.0` | `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` |
| UI Kütüphanesi | **React** + **React DOM** | `19.3.1` | Fonksiyonel bileşenler, izole state |
| Programlama Dili | **TypeScript** | `7.0.2` | `strict: true`, `noUncheckedIndexedAccess: true` |
| Paketleyici | **Vite** | `8.4.3` | ESM, hızlı HMR, tree-shaking |
| Stil Sistemi | **Tailwind CSS** + **`@tailwindcss/vite`** | `4.3.5` / `4.3.5` | Merkezi `@theme` tasarım token'ları, koyu/açık tema |
| İkonlar | **`lucide-react`** | `1.91.0` | Yalnızca yerel named import (sıfır dış CDN) |
| Taşınabilir Kripto | **`@noble/hashes`** + Web Crypto API | `2.5.0` | Çevrimdışı `.kdoc.html` tek dosya çözücü modu |
| Test | **Vitest** | `5.1.2` | Birim, kriptografik bütünlük, güvenlik ve hız testleri |
| Kod Denetimi | **ESLint** | `10.17.0` | Sıfır uyarı (`--max-warnings=0`) |

---

## 3. 4 Temel Mühendislik İlkesi (Öncelik Sırasıyla)

KilitDoc tasarım ve geliştirme kararları şu 4 temel ilke üzerine kuruludur (çakışma durumunda üstteki ilke kazanır):

| Öncelik | İlke | Bağlayıcı Özet Kurallar | İlgili Kural Dosyaları |
| :---: | :--- | :--- | :--- |
| **1** | **(i) Güvenlik** | %100 yerel/sunucusuz (sıfır `fetch`/`axios`/WebSocket/CDN/telemetri); `Math.random()` yasak, yalnızca CSPRNG (min 16 / varsayılan 20 karakter, ≥ 100 bit entropi); *View-Once* & `Buffer.fill(0)` bellek sıfırlama; Argon2id (`m=65536 KiB, t=3, p=1, dkLen=32`, 128-bit Salt) + AES-256-GCM (96-bit Nonce, 128-bit Tag, başlık AAD); yarım dosya yazmama; Electron `45.7.0` sertleştirme + path traversal engeli + sıkı CSP. | [`.cursor/rules/01-guvenlik.mdc`](./.cursor/rules/01-guvenlik.mdc)<br>[`.agents/rules/01-guvenlik.md`](./.agents/rules/01-guvenlik.md) |
| **2** | **(ii) Performans ve Hız** | Donanım hızlandırmalı OpenSSL AES-256-GCM + asenkron `crypto.argon2`; ana/render thread asla bloke edilmez (60 FPS); açılış `< 1.5s`, Argon2id `200–500 ms`, 25 MB AES-GCM `< 300 ms`; gereksiz tampon kopyası ve IPC dosya serileştirmesi yok; minimal bağımlılık, Vite `8.4.3` tree-shaking ve React `19.3.1` re-render izolasyonu. | [`.cursor/rules/02-performans-ve-hiz.mdc`](./.cursor/rules/02-performans-ve-hiz.mdc)<br>[`.agents/rules/02-performans-ve-hiz.md`](./.agents/rules/02-performans-ve-hiz.md) |
| **3** | **(iii) Kullanıcı Deneyimi (UX)** | En fazla 3 adımda tamamlama (A: Seç → Şifrele → Tek Seferlik Anahtarı Al; B: Paket Seç → Anahtarı Gir → Orijinal Belgeyi Aç); kazara kapatma kilitli *View-Once* onay kutusu, tek tıkla kopyala, 30 sn pano temizleme geri sayımı; sürükle-bırak + 7 format için anlık geri bildirim; bilgi sızdırmayan kibar Türkçe hata mesajları; tam klavye erişilebilirliği (`Tab`/`Enter`/`Esc`, focus trap). | [`.cursor/rules/03-kullanici-deneyimi-ux.mdc`](./.cursor/rules/03-kullanici-deneyimi-ux.mdc)<br>[`.agents/rules/03-kullanici-deneyimi-ux.md`](./.agents/rules/03-kullanici-deneyimi-ux.md) |
| **4** | **(iv) Front-End Tasarım Kalitesi** | Studio-kalite modern masaüstü estetiği; merkezi Tailwind CSS `4.3.5` tasarım token'ları, koyu/açık tema, WCAG AA+ (≥ 4.5:1) kontrast; sıfır dış CDN yerel sistem tipografisi, yüksek ayırt edicilikte monospace + 4'lü anahtar blok gruplama; 6 tam arayüz durumu (`idle`, `drag-over`, `loading`, `success`, `error`, `view-once-modal`); amaçlı mikro-etkileşimler ve `prefers-reduced-motion` saygısı. | [`.cursor/rules/04-frontend-tasarim-kalitesi.mdc`](./.cursor/rules/04-frontend-tasarim-kalitesi.mdc)<br>[`.agents/rules/04-frontend-tasarim-kalitesi.md`](./.agents/rules/04-frontend-tasarim-kalitesi.md) |

---

## 4. AI Kural Dosyaları Haritası

### A) Cursor Rules (`.cursor/rules/` — `alwaysApply: true`)
1. [`.cursor/rules/00-genel-mimari-ve-token-dostu-calisma.mdc`](./.cursor/rules/00-genel-mimari-ve-token-dostu-calisma.mdc) — Mimari sınırlar, kilitli sürümler ve token dostu çalışma kuralları
2. [`.cursor/rules/01-guvenlik.mdc`](./.cursor/rules/01-guvenlik.mdc) — İlke (i): Kriptografi, CSPRNG, View-Once, sıfır ağ, Electron sertleştirme
3. [`.cursor/rules/02-performans-ve-hiz.mdc`](./.cursor/rules/02-performans-ve-hiz.mdc) — İlke (ii): Hız bütçeleri, bloklamayan kripto, bellek ve bundle disiplini
4. [`.cursor/rules/03-kullanici-deneyimi-ux.mdc`](./.cursor/rules/03-kullanici-deneyimi-ux.mdc) — İlke (iii): ≤ 3 adımlı akış, View-Once UX, Türkçe hata ve erişilebilirlik
5. [`.cursor/rules/04-frontend-tasarim-kalitesi.mdc`](./.cursor/rules/04-frontend-tasarim-kalitesi.mdc) — İlke (iv): Tasarım token'ları, tema, yerel tipografi, 6 durum tasarımı

### B) Antigravity / Genel Agent Rules (`.agents/rules/`)
1. [`.agents/rules/00-genel-mimari.md`](./.agents/rules/00-genel-mimari.md)
2. [`.agents/rules/01-guvenlik.md`](./.agents/rules/01-guvenlik.md)
3. [`.agents/rules/02-performans-ve-hiz.md`](./.agents/rules/02-performans-ve-hiz.md)
4. [`.agents/rules/03-kullanici-deneyimi-ux.md`](./.agents/rules/03-kullanici-deneyimi-ux.md)
5. [`.agents/rules/04-frontend-tasarim-kalitesi.md`](./.agents/rules/04-frontend-tasarim-kalitesi.md)

---

## 5. Mimari Katman Haritası

```text
kilitdoc/
├── AGENTS.md                 # Merkezi AI asistan giriş rehberi (bu dosya)
├── .cursor/rules/            # Cursor bağlayıcı .mdc kural dosyaları
├── .agents/rules/            # Antigravity / genel ajan .md kural dosyaları
├── roadmap/                  # faz-1.md .. faz-6.md (her faz ayrı sohbette çalıştırılır)
├── src/
│   ├── core/                 # Saf kriptografi motoru, .kdoc kapsayıcı, View-Once, htmlPackager (UI/Electron bağımlılığı YOK)
│   ├── main/                 # Electron 45.7.0 main, preload, dar ve doğrulanan kilitdoc:* IPC
│   ├── shared/               # Paylaşılan TypeScript IPC sözleşmeleri (ipc-types.ts)
│   └── ui/                   # React 19.3.1 + Tailwind 4.3.5 arayüz, theme.css ve offline-decryptor/
├── tests/                    # Vitest 5.1.2 birim, kripto, güvenlik ve hız testleri
└── samples/                  # Kişisel veri içermeyen sentetik test belgeleri
```

---

## 6. Token Dostu Faz Çalıştırma Protokolü (`roadmap/faz-1.md` .. `roadmap/faz-6.md`)

Geliştirme süreci **6 bağımsız faz** halinde planlanmıştır. Bağlam penceresi şişmesini önlemek, kod tutarlılığını en üst düzeyde tutmak ve her adımı doğrulanabilir kılmak için aşağıdaki protokol **zorunludur**:

1. **Her Faz Ayrı Bir Sohbette Çalıştırılır:**
   - `roadmap/faz-1.md` → Sohbet 1 (Proje İskeleti, Electron 45.7.0 + Vite 8.4.3 + Tailwind 4.3.5 + Güvenlik Sertleştirmesi)
   - `roadmap/faz-2.md` → Sohbet 2 (Kriptografi Çekirdeği: CSPRNG, Argon2id, AES-256-GCM, `.kdoc` Kapsayıcı & AAD)
   - `roadmap/faz-3.md` → Sohbet 3 (Electron IPC Köprüsü, Path Traversal Koruması, Dosya Doğrulama & Atomik I/O)
   - `roadmap/faz-4.md` → Sohbet 4 (Front-End Tasarım Sistemi, 3 Adımlı Şifrele/Çöz Ekranları & *View-Once* Kasa)
   - `roadmap/faz-5.md` → Sohbet 5 (Çevrimdışı `.kdoc.html` Taşınabilir Paket Üretici & `@noble/hashes` `2.5.0` Çözücü)
   - `roadmap/faz-6.md` → Sohbet 6 (Kapsamlı Test, Güvenlik Denetimi, Performans Bütçesi Doğrulaması & Paketleme)
2. **Minimum Bağlam Yükleme:** Yeni bir faz sohbetine başlarken yalnızca:
   - `AGENTS.md` (bu dosya),
   - İlgili faz dosyası (`roadmap/faz-N.md`),
   - O fazda doğrudan düzenlenecek dosyalar okunur.
3. **Kapsam Disiplini:** İlgili fazda istenmeyen modüllere veya önceki fazların doğrulanmış dosyalarına gereksiz dokunuş yapılmaz.
4. **Faz Kapanış Kapısı (Definition of Done):** Faz tamamlandı sayılmadan önce aşağıdakiler yeşil olmalıdır (Windows PowerShell):
   ```powershell
   npm.cmd run typecheck
   npm.cmd run lint
   npm.cmd run test
   ```
5. **Kısa Kanıt Raporu:** Faz sonunda değiştirilen dosyalar, doğrulama komut sonuçları ve faz kabul ölçütlerinin karşılanma durumu özetlenir; ardından kullanıcı yeni bir sohbette sonraki faza geçer.
