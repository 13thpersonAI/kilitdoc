# 00 — Genel Mimari ve Faz Protokolü (KilitDoc)

> **Kapsam:** Tüm kodlama, test ve inceleme oturumları.  
> **Eşdeğer Cursor Kuralı:** `.cursor/rules/00-genel-mimari-ve-token-dostu-calisma.mdc`

## 1. Öncelik Hiyerarşisi (4 Temel İlke)

Karar çatışmalarında sıralama kesin olarak şöyledir:
1. **(i) Güvenlik** (`01-guvenlik.md`) — Sıfır taviz, P0 bloklayıcı.
2. **(ii) Performans ve Hız** (`02-performans-ve-hiz.md`) — Donanım hızlandırmalı, 60 FPS, düşük bellek.
3. **(iii) Kullanıcı Deneyimi — UX** (`03-kullanici-deneyimi-ux.md`) — En fazla 3 adım, güvenli *View-Once*, Türkçe netlik.
4. **(iv) Front-End Tasarım Kalitesi** (`04-frontend-tasarim-kalitesi.md`) — Studio-kalite masaüstü estetiği, tam durum tasarımı.

---

## 2. Kilitli Teknoloji Yığını

| Bileşen | Sürüm | Kritik Not |
| :--- | :--- | :--- |
| Node.js / npm | `v24.17.0` / `11.13.0` | `node:crypto` yerleşik `argon2`, `aes-256-gcm`, `randomBytes`, `randomInt` |
| Electron | `45.7.0` | `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true` |
| React + React DOM | `19.3.1` | Fonksiyonel bileşenler, minimal state |
| TypeScript | `7.0.2` | `strict: true`, `noUncheckedIndexedAccess: true` |
| Vite | `8.4.3` | ESM, tree-shaking |
| Tailwind CSS / `@tailwindcss/vite` | `4.3.5` / `4.3.5` | CSS-first `@theme` token'ları |
| `lucide-react` | `1.91.0` | Yalnızca named import |
| `@noble/hashes` + Web Crypto API | `2.5.0` | Yalnızca çevrimdışı `.kdoc.html` modu için |
| Vitest | `5.1.2` | Birim + güvenlik + performans testleri |
| ESLint | `10.17.0` | `--max-warnings=0` |

---

## 3. Mimari Katman Sınırları

```text
src/core/      -> Saf TS + node:crypto + node:fs/promises (.kdoc, View-Once, htmlPackager; UI/Electron bağımlılığı SIFIR)
src/main/      -> Electron 45.7.0 index.ts, preload.ts, dar & doğrulanan kilitdoc:* IPC kanalları
src/shared/    -> Paylaşılan TypeScript IPC sözleşmeleri (ipc-types.ts)
src/ui/        -> React 19.3.1 + Tailwind 4.3.5 arayüzü, theme.css ve offline-decryptor/ (yalnızca window.kilitdoc kullanır)
tests/         -> Vitest 5.1.2 test paketleri
```

### YAP / YAPMA
- **YAP:** Kriptografi mantığını yalnızca `src/core/` (ve `.kdoc.html` tarayıcı çözücüsü için `src/ui/offline-decryptor/`) içinde tut; tüm katmanlar arası veri sözleşmelerini `src/shared/ipc-types.ts` içinde açık TypeScript tipleriyle tanımla.
- **YAP:** Her fazı (`roadmap/faz-1.md` .. `roadmap/faz-6.md`) kendi ayrı sohbet oturumunda yürüt; yalnızca ilgili fazın gerektirdiği dosyaları oku ve değiştir.
- **YAPMA:** Onaylı kilitli yığın dışına ekstra kripto, HTTP, telemetri veya ağır UI kütüphanesi ekleme.
- **YAPMA:** `src/ui/` içinden Node.js/Electron API'lerine doğrudan erişme.
- **YAPMA:** `any`, `@ts-ignore` veya `eslint-disable` ile tip/lint kontrollerini atlama.

---

## 4. Faz Tamamlama Doğrulama Komutları

Her fazın kapanışında ilgili doğrulamaları çalıştır ve çıktıları raporla (Windows PowerShell):
- `npm.cmd run typecheck`
- `npm.cmd run lint`
- `npm.cmd run test`
