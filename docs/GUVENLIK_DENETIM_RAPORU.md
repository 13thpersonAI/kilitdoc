# 🛡️ KilitDoc Güvenlik Denetim Raporu (Security Audit)

> **Tarih:** 21.12.2026  
> **Kapsam:** Electron `45.7.0` Ana Süreç & Güvenlik Politikası, IPC Sınırı, Dosya Sistemi (NTFS/UNC/Symlink), Kriptografi Çekirdeği (`src/core/`), `.kdoc` v1/v2 İkili Ayrıştırıcı, Çevrimdışı `.kdoc.html` Paketleyici & Tarayıcı Çözücü ve Bağımlılık Zinciri (`npm audit`).  
> **Bağımlılık Güvenliği (`npm.cmd audit`):** **0 açık** (`critical: 0`, `high: 0`, `moderate: 0`, `low: 0`, `total: 0`).

---

## 1. Tespit Edilen ve Giderilen 9 Güvenlik Bulgusu

| ID | Şiddet | Bileşen / Dosya | Risk / Saldırı Senaryosu | Uygulanan Düzeltme | Doğrulama |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **SEC-01** | **Yüksek** | `src/main/security.ts`, `src/main/index.ts` | `file://` izinlerinin tüm diski kapsaması (`file:///C:/...` veya `file://host/share`), sürükle-bırak navigasyonu ve üretimde DevTools açık kalması | `normalizeFileUrlToPath` ile hostname içeren `file://` engeli, `dist/ui` dizin sınırı, birebir `dist/ui/index.html` navigasyon/IPC sender kontrolü, `will-redirect`, `navigateOnDragDrop: false`, `devTools: devOrigin !== null` ve `will-quit` senkron pano temizliği | `tests/security-audit.test.ts` §1 |
| **SEC-02** | **Yüksek** | `src/core/fileHandler.ts`, `src/main/ipc.ts` | Windows UNC ağ yolları (`\\server\share`) üzerinden SMB/NTLM hash sızıntısı ve NTFS Alternate Data Streams (`doc.exe:fake.pdf`) ile uzantı atlatma | `assertLocalSafeFilePath`: UNC, `\\?\`/`\\.\` cihaz yolları, sürücü dışı `:` (ADS) ve ASCII kontrol karakterleri kesin reddedildi | `tests/security-audit.test.ts` §2 |
| **SEC-03** | **Yüksek** | `src/core/fileHandler.ts`, `src/main/ipc.ts`, `src/ui/offline-decryptor/decryptor.ts` | Kötü niyetli `.kdoc` üst verisinde Unicode BiDi override (`\u202E` sağdan-sola gizleme) veya çalıştırılabilir/aktif uzantılar (`.exe`, `.ps1`, `.lnk`, `.html`, `.svg`) ile kullanıcıyı yanıltma | BiDi/C1/zero-width temizliği, `sanitizeDecryptedFileName` & `sanitizeDownloadFileName` ile tehlikeli uzantıların `.blocked.txt` olarak nötralizasyonu ve tarayıcı indirmelerinde MIME beyaz listesi | `tests/security-audit.test.ts` §3 |
| **SEC-04** | **Orta** | `src/main/rateLimiter.ts`, `src/main/ipc.ts` | Paralel IPC çağrılarıyla anti-brute-force bekleme süresinin atlatılması ve farklı hata kodları arasında zamanlama farkı | `path.resolve` kanonik yol normalizasyonu, `nextAllowedAtMs` cooldown + `waitBeforeAttempt` ve tüm `DECRYPT_ORACLE_SAFE_CODES` için eşit failure delay | `tests/security-audit.test.ts` §4 |
| **SEC-05** | **Orta** | `src/main/ipc.ts`, `src/main/preload.ts`, `src/shared/ipc-types.ts` | Olası bir renderer zafiyetinde keyfi yerel dosya yollarının `encrypt-file`, `decrypt-file`, `inspect-kdoc` kanallarına gönderilebilmesi | `ApprovedPathRegistry`: yalnızca OS dosya diyalogu veya gerçek `webUtils.getPathForFile` sürükle-bırak onaylı yollara izin verilir (`enforceApprovedPaths: true`) | `tests/security-audit.test.ts` §5 |
| **SEC-06** | **Orta** | `src/core/fileHandler.ts`, `src/main/ipc.ts` | Sembolik bağlantı (symlink) veya dizin üzerinden hedef saptırma ve üzerine yazma riski | Okuma (`readRegularFileWithinLimit`), ön inceleme (`inspectSelectableFile`), Keyfile seçimi (`SELECT_KEYFILE`) ve atomik yazmada (`writeFileAtomic`) `fs.lstat` ile `isSymbolicLink()` reddi | `tests/security-audit.test.ts` §2 |
| **SEC-07** | **Orta** | `src/core/container.ts`, `src/core/htmlPackager.ts`, `src/ui/offline-decryptor/template.ts` | v2 rezerve bayrak bitlerinin kabulü, JSON metadata prototype pollution, çift `#kilitdoc-payload` (parser confusion) ve eksik URI/script kaçışları | v2 rezerve flag reddi, `Object.hasOwn` kullanımı, çift payload reddi, `javascript:`/`vbscript:`/`meta refresh`/`import()`/`Worker` engeli ve `-->`/`\u2028`/`\u2029` kaçışları | `tests/security-audit.test.ts` §6 |
| **SEC-08** | **Düşük** | `src/core/viewOnce.ts` | Onaylanmadan biriken çok sayıda View-Once oturumu ile RAM birikimi | `VIEW_ONCE_MAX_ACTIVE_SESSIONS = 16` sınırı ve en eski oturumun otomatik `zeroize` edilerek yok edilmesi | `tests/security-audit.test.ts` §6 |
| **SEC-09** | **Düşük** | `src/core/chacha20poly1305.ts`, `src/ui/offline-decryptor/decryptor.ts` | ChaCha20 32-bit sayaç taşması ihtimali ve tarayıcı çözücüde aşırı uzun parola girişi (DoS) | `chacha20Xor` sayaç taşma kontrolü (`FILE_TOO_LARGE`) ve `decryptKdocInBrowser` için 256 karakter üst sınırı + RFC 8439 sınır uzunluk testleri | `tests/security-audit.test.ts` §6 |

---

## 2. Doğrulama Özeti

- **Otomatik Testler:** Tüm **11 test dosyası, 130 / 130 test** (önceki 119 test + yeni `tests/security-audit.test.ts` içinde 11 savunma regresyon testi) sıfır hatayla geçti (`2.91s`).
- **Statik Analiz & Derleme:** `npm.cmd run build` (taze `offlineDecryptorBundle.ts` dahil), `npm.cmd run typecheck` ve `npm.cmd run lint` (`--max-warnings=0`) sıfır hata/uyarı ile geçti.
- **Gerçek Electron `45.7.0` (BoringSSL) Canlı Öz-Testi:** `6/6` kontrol başarılı (`passed: true`, `352.4 ms`, `exit 0`).

---

## 3. Bilinen ve Kabul Edilen Tehdit Modeli Sınırları

Kriptografi ve uygulama yalıtımı tam olsa da aşağıdaki dış etmenler tasarım gereği herhangi bir yerel yazılımın tek başına engelleyemeyeceği sınırlardır:
1. **Aktif İşletim Sistemi Zararlıları (Keylogger / Rootkit):** Güvenilmeyen, virüslü bir cihazda klavye girişleri veya açık belgenin kendisi işletim sistemi seviyesinde izlenebilir.
2. **İnsan Kaynaklı Paylaşım Hijyeni:** Şifreli paket ile tek seferlik anahtarın aynı kanaldan gönderilmemesi (out-of-band veya QR kod aktarımı önerilir) ve şifrelenen belgenin orijinal şifresiz kopyasının ortak ortamlarda bırakılmaması kullanıcının sorumluluğundadır.
3. **Kalıcı Bellek (RAM) Sınırları:** JavaScript/V8 ortamında immutable dizgeler (`string`) GC çalışana kadar bellekte kısa süre kalabilir; bu nedenle KilitDoc tüm ikili tamponları (`Buffer` / `Uint8Array`) `zeroize` (`fill(0)`) ile sıfırlar ve View-Once oturumlarını sınırlayıp otomatik temizler.
