# 01 — Güvenlik Kuralları (İlke i — P0 Zorunlu)

> **Eşdeğer Cursor Kuralı:** `.cursor/rules/01-guvenlik.mdc`  
> **Kural:** Aşağıdaki herhangi bir maddenin ihlali yayın engelleyici kritik güvenlik açığıdır.

## 1. %100 Yerel ve Sunucusuz Yasası
- **YAP:** Uygulamanın internet kapalıyken tüm özellikleriyle çalışmasını garanti et; Electron `webRequest` seviyesinde tüm dış ağ bağlantılarını varsayılan olarak engelle.
- **YAPMA:** Hiçbir dosyada `fetch`, `axios`, `XMLHttpRequest`, `WebSocket`, `sendBeacon`, telemetri, analitik, dış CDN veya Google Fonts kullanma.

## 2. CSPRNG Anahtar Üretimi
- **YAP:** Yalnızca CSPRNG kullan (`node:crypto` `randomInt` / `randomBytes` veya tarayıcıda `crypto.getRandomValues` — modulo sapmasız *rejection sampling* ile).
- **YAP:** Minimum **16 karakter**, varsayılan **20 karakter** uzunluk ve varsayılan modda **≥ 100 bit entropi** sağla.
- **YAPMA:** `Math.random()`, zaman damgası veya zayıf PRNG ASLA kullanma.

## 3. View-Once ve Bellek Hijyeni
- **YAP:** Üretilen anahtarı kullanıcıya yalnızca **1 kez** (*View-Once*) göster; onaylanıp kapatıldığında bellekten ve UI state'inden kalıcı olarak temizle.
- **YAP:** Hassas `Buffer` / `Uint8Array` tamponlarını `finally` bloğunda `.fill(0)` ile sıfırla.
- **YAP:** Panoya kopyalanan anahtarı 30 saniye sonra (yalnızca pano içeriği hâlâ aynı anahtarsa) otomatik temizle.
- **YAPMA:** Anahtarı veya düz dosya içeriğini diske, `localStorage`/`sessionStorage`/`IndexedDB`'ye, loglara, hata mesajlarına veya pencere başlıklarına ASLA yazma; anahtar kurtarma/arka kapı ekleme.

## 4. Kriptografi ve Bütünlük (Argon2id + AES-256-GCM)
- **Argon2id (`Node.js v24.17.0` `node:crypto.argon2` / `@noble/hashes` `2.5.0`):** `m = 65536 KiB` (64 MiB), `t = 3`, `p = 1`, `dkLen = 32`, her dosyada benzersiz **128-bit (16 byte) Salt**.
- **AES-256-GCM:** Her işlemde benzersiz **96-bit (12 byte) Nonce**, tam **128-bit (16 byte) Auth Tag**.
- **AAD Bağlama:** `.kdoc` ikili kapsayıcı başlığının tamamını (magic, sürüm, KDF parametreleri, salt, nonce) AES-256-GCM AAD parametresine bağla.
- **Üst Veri Gizliliği:** Orijinal dosya adını ve uzantısını yalnızca şifreli yük (*ciphertext*) içinde sakla.
- **Kesin Ret & Atomik Yazma:** Yanlış anahtar veya 1-bitlik tahrifatta GCM doğrulaması başarısız olduğunda işlemi reddet; diske yarım/bozuk dosya ASLA yazma.

## 5. Electron `45.7.0` Sertleştirme ve Dosya Güvenliği
- **YAP:** `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, `allowRunningInsecureContent: false`.
- **YAP:** `preload.ts` içinde dar ve tipli `contextBridge` yüzeyi sun; her IPC çağrısını main süreçte yeniden doğrula (`senderFrame`, tip, boyut, uzantı beyaz listesi).
- **YAP:** Path traversal koruması uygula (`path.basename`, `..`/`/`/`\`/kontrol karakteri/Windows ayrılmış ad temizliği + `path.resolve` hedef dizin denetimi).
- **YAP:** Sıkı CSP uygula (`connect-src 'none'`, `object-src 'none'`, `base-uri 'none'`, `form-action 'none'`); dış navigasyonu ve `window.open` çağrılarını engelle.
- **YAPMA:** İzinli 7 belge uzantısı (`.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv`) dışındaki çalıştırılabilir/bilinmeyen dosyaları şifrelemeye kabul etme.
