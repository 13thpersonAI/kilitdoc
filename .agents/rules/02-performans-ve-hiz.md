# 02 — Performans ve Hız Kuralları (İlke ii)

> **Eşdeğer Cursor Kuralı:** `.cursor/rules/02-performans-ve-hiz.mdc`

## 1. Zorunlu Performans Bütçeleri

| Metrik | Hedef |
| :--- | :--- |
| Uygulama soğuk açılış (`ready-to-show`) | **< 1.5 s** |
| Argon2id (`m=65536 KiB, t=3, p=1`) | **200 – 500 ms** |
| 25 MB dosya AES-256-GCM şifreleme | **< 300 ms** |
| 25 MB dosya AES-256-GCM çözme + doğrulama | **< 300 ms** |
| UI akıcılığı | **60 FPS** (ana/render thread bloke olmaz) |
| Renderer ilk JS bundle (gzip) | **< 120 KB** |

## 2. Bloklamayan Kriptografi ve I/O
- **YAP:** Electron ana sürecinde donanım hızlandırmalı OpenSSL AES-256-GCM (`node:crypto`) ve **asenkron** `crypto.argon2` (libuv worker pool) kullan.
- **YAP:** `.kdoc.html` tarayıcı modunda `@noble/hashes` `2.5.0` `argon2idAsync` kullan; tarayıcı UI'sını dondurma.
- **YAP:** Tüm dosya okuma/yazmalarını `node:fs/promises` ile asenkron yap.
- **YAPMA:** Üretim kodunda `argon2Sync`, `readFileSync` veya `writeFileSync` kullanarak olay döngüsünü kilitleme.

## 3. Bellek Verimliliği ve IPC Disiplini
- **YAP:** Dosya içeriğini IPC üzerinden Base64/JSON olarak taşımak yerine yalnızca doğrulanmış dosya yolunu gönder; okuma/şifreleme/yazma işlemlerini doğrudan Electron ana sürecinde yürüt.
- **YAP:** Büyük dosyalarda gereksiz tampon kopyalamasından (*buffer duplication*) kaçın; `Uint8Array.subarray()` ve tek seferlik tahsisli `Buffer.concat(chunks, totalLength)` tercih et.
- **YAP:** İşlem sonunda (`finally`) tamponları sıfırla (`.fill(0)`) ve referansları serbest bırak.
- **YAP:** Boyut üst sınırını (masaüstü `.kdoc`: 100 MB, `.kdoc.html`: 25 MB) dosyayı belleğe okumadan önce `fs.stat()` ile denetle.
- **YAPMA:** Büyük ikili dosya içeriklerini React state içinde tutma.

## 4. Bundle, Vite `8.4.3` ve React `19.3.1` Optimizasyonu
- **YAP:** `lucide-react` `1.91.0` için yalnızca named import kullan (`import { Lock } from 'lucide-react'`).
- **YAP:** Pano geri sayım sayacı gibi sık değişen state'leri küçük alt bileşenlerde izole et; ana ekranı her saniye yeniden çizme.
- **YAP:** Yalnızca GPU kompozit CSS özelliklerini (`transform`, `opacity`) canlandır.
- **YAPMA:** Ağır UI kiti, gereksiz yardımcı paket (`lodash`, `moment`) veya büyük medya dosyaları ekleme.
