# 🛡️ KilitDoc Güvenlik Denetim Raporu (Security Audit)

> **Tarih:** 21.12.2026  
> **Sürüm / Kapsam:** KilitDoc v2.0 — Electron `45.7.0` Ana Süreç & Oturum Yalıtımı, IPC Sınırı (Main-Frame + Approved Paths + Concurrency Semaphore), Dosya Sistemi (NTFS/UNC/Symlink/TOCTOU/Bounded Read/PDF Polyglot), Kriptografi Çekirdeği (`src/core/`), `.kdoc` v1/v2 İkili Ayrıştırıcı, Çevrimdışı `.kdoc.html` Paketleyici & Tarayıcı Çözücü ve Bağımlılık Zinciri (`npm audit`).  
> **Bağımlılık Güvenliği (`npm.cmd audit`):** **0 açık** (`critical: 0`, `high: 0`, `moderate: 0`, `low: 0`, `total: 0`).

---

## 1. Anahtar Dosyada Saklanıyor mu? (Adli İkili Analiz Kanıtı)

> **Soru:** *"Dosyayı şifreleyip başkasına gönderdim; alıcı usta bir yazılımcı olsa dahi dosyayı çözümleyip anahtara erişebilir mi?"*  
> **Yanıt:** **Hayır — matematiksel ve adli olarak imkânsızdır.**

KilitDoc **sıfır-bilgi (zero-knowledge)** mimarisiyle çalışır. Üretilen `.kdoc` ve `.kdoc.html` dosyalarının içinde **ne erişim anahtarı, ne anahtarın özeti (`SHA-256`), ne de türetilmiş Argon2id anahtarı** bulunur. Dosya yalnızca:
- **54 baytlık açık başlık (AAD):** Sürüm, bayraklar, algoritma kimlikleri, Argon2id maliyet parametreleri (`m`, `t`, `p`), rastgele 128-bit `salt`, rastgele 96-bit `nonce` ve şifreli yük uzunluğu.
- **Şifreli yük (`ciphertext`):** AES-256-GCM (v1) veya Çift Kaskad AES-256-GCM + ChaCha20-Poly1305 (v2) ile şifrelenmiş belge + JSON üst veri.
- **128-bit kimlik doğrulama etiketi (`authTag`):** Herhangi bir 1-bitlik tahrifatı veya yanlış anahtarı anında yakalayan kriptografik etiket.

`tests/standards-audit.test.ts` §1 adli testi, hem v1 hem v2 kapsayıcılarında aşağıdaki **7 kritik öğenin hiçbirinin bulunmadığını** bayt düzeyinde doğrular:
1. Ham erişim anahtarı (UTF-8)
2. Ham erişim anahtarı (UTF-16LE)
3. Anahtarın ham `SHA-256` özeti
4. Anahtarın hex `SHA-256` özeti
5. Türetilmiş 256-bit `Argon2id` anahtarı
6. Orijinal dosya adı (`cok-gizli-rapor-2026.pdf`)
7. Düz metin içerik imzası (`GIZLI_BELGE_ICERIGI_987654`)

Ayrıca **NIST SP 800-22 yaklaşımıyla** (`tests/standards-audit.test.ts` §2), 64 KiB tamamen tekdüze (`0x41`) belgeden üretilen şifreli yükün Shannon entropisi **> 7.95 bit/bayt** ölçülmüş; aynı belge ve aynı anahtarla iki ayrı şifreleme arasındaki Hamming bit uzaklığı `%45–%55` bandında doğrulanmıştır (**IND-CPA**).

---

## 2. Tur 1 — Tespit Edilen ve Giderilen 9 Güvenlik Bulgusu (`SEC-01..SEC-09`)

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

## 3. Tur 2 — Dünya Standartları Kırmızı Takım Sertleştirmeleri (`SEC-10..SEC-14`)

| ID | Şiddet | Bileşen / Dosya | Risk / Saldırı Senaryosu | Uygulanan Düzeltme | Doğrulama |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **SEC-10** | **Yüksek** | `src/main/rateLimiter.ts`, `src/main/ipc.ts` | Çoklu paralel `decrypt-file` / `encrypt-file` IPC çağrılarının Argon2id (256 MiB) RAM tükenmesine (OOM DoS) veya cooldown yarışına yol açması | `RateLimiter` içine global semafor (`maxConcurrent: 2`, `maxQueueSize: 8`) ve dosya-bazlı seri kuyruk (`runSerialized`); `DECRYPT_FILE` kritik bölgesi seri, `SaveDialog` ve disk yazımı kilit dışında | `tests/standards-audit.test.ts` §4 |
| **SEC-11** | **Yüksek** | `src/core/fileHandler.ts`, `src/main/ipc.ts` | Symlink-swap TOCTOU yarışı, büyüyen dosya ile bellek taşması, kaynak/keyfile üzerine yazma (self-overwrite) ve PDF polyglot ön ekleri (`MZ`, `ELF`, `ZIP`, `<script>`) | `O_NOFOLLOW` + `lstat`/`fstat` `dev+ino` doğrulaması, 64 KiB sınırlı parçalı okuma (limit aşımında `zeroize` + `FILE_TOO_LARGE`), `rename` öncesi ikinci `lstat`, `isSameLocalPath` kendini-ezme engeli ve PDF polyglot filtresi | `tests/standards-audit.test.ts` §5 |
| **SEC-12** | **Yüksek** | `src/main/security.ts`, `src/main/ipc.ts`, `src/main/index.ts`, `src/ui/App.tsx`, `src/ui/components/DecryptView.tsx` | Alt çerçeve (subframe) IPC çağrısı, `data:text/html` isteği, Chromium indirme/cihaz izinleri, üretimde DevTools kısayolları ve drop/unload sızıntıları | `assertTrustedIpcEvent` (`senderFrame === sender.mainFrame`), `data:image/*` beyaz listesi, `app.enableSandbox()`, `will-frame-navigate`, `will-download` iptali, cihaz/sertifika reddi, `clearCache`/`clearStorageData`, üretimde menü/context-menu/`F12`/`Ctrl+Shift+I` engeli, global `dragover`/`drop` engeli ve `pagehide`/`beforeunload` girdi temizliği | `tests/standards-audit.test.ts` §6 |
| **SEC-13** | **Orta** | `src/ui/offline-decryptor/decryptor.ts` | Çevrimdışı `.kdoc.html` içinde devasa Base64 yük ile bellek tahsis DoS'u, tarayıcıda hız sınırsız kaba kuvvet denemesi ve sayfa kapanırken anahtarın girdi kutusunda kalması | `MAX_OFFLINE_CONTAINER_BYTES` (116 MiB) tahsis-öncesi sınırı, tarayıcı tarafı `[0, 500, 1500, 3000, 5000]` ms artan bekleme ve `beforeunload`/`pagehide` şifre alanı temizliği | `tests/standards-audit.test.ts` §6 |
| **SEC-14** | **Düşük** | `src/core/container.ts` | Üst veri JSON çözümlemesinde `.toString('utf8')` ile bozuk UTF-8 baytlarının sessizce `U+FFFD` replacement karakterine dönüşmesi | `new TextDecoder('utf-8', { fatal: true })` ile kesin reddi (`CORRUPTED_CONTAINER`) | `tests/standards-audit.test.ts` §5 |

---

## 4. Dünya Standartları Uyumluluk Matrisi

| Standart / Referans | İlgili Kontrol / Gereksinim | KilitDoc Uygulaması | Test / Kanıt |
| :--- | :--- | :--- | :--- |
| **NIST SP 800-38D** | AES-256-GCM AEAD, 96-bit benzersiz IV, 128-bit Auth Tag, AAD bağlama | `encryptAes256Gcm` / `decryptAes256Gcm` + 54B AAD başlık bağlama | `tests/standards-audit.test.ts` §3 (TC-16 KAT) |
| **IETF RFC 9106** | Argon2id bellek-sert KDF (`m=64/128/256 MiB`, `t=3/4`, `p=1`, 128-bit salt) | Node.js OpenSSL `crypto.argon2` + BoringSSL `@noble/hashes` otomatik yedek | `tests/standards-audit.test.ts` §3 (OpenSSL ↔ Noble parite) |
| **IETF RFC 8439** | ChaCha20-Poly1305 AEAD (§2.8.2) & 32-bit sayaç taşma güvenliği | Çift Kaskad dış katman (`crypto` + saf TS RFC 8439 yedek) | `tests/standards-audit.test.ts` §3 (§2.8.2 KAT) |
| **IETF RFC 5869** | HKDF-SHA-512 alan-ayrıştırılmış alt anahtar türetme | `deriveSubkeysHkdfSha512` (AES anahtarı, ChaCha anahtarı ve nonce ayrımı) | `tests/standards-audit.test.ts` §3 (HMAC-SHA-512 çapraz kontrol) |
| **OWASP ASVS v4.0** | Kriptografi (V6), Dosya İşleme (V12), Doğrulama (V5), Hata/Log Gizliliği (V7) | Sıfır-bilgi tasarım, `zeroize`, hata maskeleme, oracle-safe gecikme, katı şema doğrulama | `tests/security-audit.test.ts`, `tests/standards-audit.test.ts` |
| **OWASP Electron Security / Electronegativity** | `contextIsolation`, `sandbox`, `nodeIntegration: false`, `webSecurity`, `enableSandbox`, main-frame IPC, CSP, `will-download`/`will-frame-navigate` | Tüm sertleştirmeler `src/main/index.ts`, `security.ts`, `ipc.ts` ve `preload.ts` içinde aktif | `tests/security-audit.test.ts` §1 & §5, `tests/standards-audit.test.ts` §6 |
| **CWE Top 25 (Seçili)** | CWE-20 (Girdi), CWE-22 (Path Traversal), CWE-79 (XSS), CWE-200 (Bilgi Sızıntısı), CWE-307 (Brute-Force), CWE-327 (Kripto), CWE-330 (CSPRNG), CWE-362/367 (Yarış/TOCTOU), CWE-400 (DoS), CWE-434 (Tehlikeli Dosya) | Tümü Tur 1 ve Tur 2'de savunma katmanları ve regresyon testleriyle kapatıldı | `tests/security-audit.test.ts`, `tests/standards-audit.test.ts` |

---

## 5. Tur 3 — Çoklu Platform (iOS / Android / Windows), Sanal Ortam & Sunucu Saldırı Simülasyonu (`SEC-15..SEC-18`)

| ID | Şiddet | Bileşen / Dosya | Risk / Saldırı Senaryosu | Uygulanan Düzeltme | Doğrulama |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **SEC-15** | **Yüksek** | `src/core/fileHandler.ts`, `src/ui/offline-decryptor/decryptor.ts` | Android (`.apk`, `.xapk`, `.aab`), iOS/macOS (`.mobileconfig`, `.ipa`, `.webloc`, `.command`), Linux/sunucu (`.desktop`, `.appimage`, `.deb`, `.py`, `.php`) uzantıları, NFKC tam-genişlikli uzantı taklitleri (`.ｅｘｅ`, `.ａｐｋ`), NFD Türkçe dosya adları ve Windows `\??\` / sürücü-göreli (`C:gizli.txt`) yollar | Mobil + sunucu uzantıları tehlikeli listeye eklendi, `normalize('NFC')` ve `normalize('NFKC')` uzantı kontrolü ile `.blocked.txt` nötralizasyonu sağlandı; `\??\` ve sürücü-göreli yollar `INVALID_FILE_PATH` ile reddedildi | `tests/cross-platform-attack-sim.test.ts` Protokol A/B/C/D |
| **SEC-16** | **Yüksek** | `src/ui/offline-decryptor/decryptor.ts` | Sunucu/WebView içinde `<iframe>` Clickjacking, Reverse-Tabnabbing (`window.opener`), kısıtlı iOS `WKWebView`/HTTP bağlamında `crypto.subtle` yokluğu, iOS Safari BFCache (`pagehide`) veri kalıntısı ve mobil RAM baskısı | `self !== top` (ve cross-origin `SecurityError`) durumunda sert form kilidi, `window.opener = null`, `data-hosted-origin="true"` işaretlemesi, erken WebCrypto kilidi, `importKey` sonrası anlık `zeroizeBytes(derivedKey)`, Blob öncesi `kdocBytes` sıfırlama, `pagehide` tam temizliği (şifre + başarı metni + `revokeObjectURL`) ve iOS uyumlu 5 sn URL iptal penceresi | `tests/cross-platform-attack-sim.test.ts` Protokol B/C/D |
| **SEC-17** | **Orta** | `src/main/security.ts`, `src/main/index.ts` | Paketli üretim sürümünde debugger/preload/sandbox atlatma bayrakları (`--inspect`, `--remote-debugging-port`, `--disable-web-security`, `--no-sandbox`, `NODE_OPTIONS`, `ELECTRON_RUN_AS_NODE`, `NODE_EXTRA_CA_CERTS`) | `detectDangerousRuntimeFlags` üretimde (`app.isPackaged === true`) riskli bayrak/ortam değişkeni algıladığında `app.exit(1)` ile güvenli kapanır | `tests/cross-platform-attack-sim.test.ts` Protokol A |
| **SEC-18** | **Orta** | `src/main/security.ts`, `src/main/index.ts` | Chromium DNS prefetch / WebRTC / speculative preconnect üzerinden olası alan adı sızıntısı | Üretimde `app.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND, EXCLUDE 127.0.0.1')` ile DNS çözümleyici seviyesinde sıfır-ağ kilidi | `tests/cross-platform-attack-sim.test.ts` Protokol A |

### Platform Bazlı Tehdit & Savunma Özeti
- **Windows (Masaüstü / VM / RDP):** DWM ekran görüntüsü koruması (`setContentProtection`), `ApprovedPathRegistry`, UNC/ADS/`\??\`/sürücü-göreli yol engeli, üretimde DNS + debugger/env kilidi.
- **iOS (Safari / WKWebView / AirDrop / Files):** `.mobileconfig`/`.ipa`/`.webloc`/NFKC engeli, NFD→NFC normalizasyonu, kısıtlı WebView'de erken `SubtleCrypto` kilidi, BFCache (`pagehide`) şifre + SHA-256 + Blob URL temizliği.
- **Android (Chrome / WebView):** `.apk`/`.apks`/`.xapk`/`.aab`/`.dex`/NFKC engeli, MIME beyaz listesi, tarayıcı tarafında artan brute-force gecikmesi (`500→1500→3000→5000 ms`), erken bellek sıfırlama.
- **Sunucu & Sanal Ortam (HTTP / Docker / Multi-Tenant VM):** Clickjacking `<iframe>` sert kilidi, Reverse-Tabnabbing (`window.opener = null`), Linux/sunucu çalıştırılabilir nötralizasyonu, 12-paralel KDF sel (flood) testi (`peakActive <= 2`, taşan istekler anında ret) ve 52 deterministik fuzz mutasyonu (%0 çökme, %0 yanlış kabul).

---

## 6. Tur 4 — Nihai Kapanış Sertleştirmeleri (`SEC-19..SEC-22`) & %100 Kod Tabanı Onayı

| ID | Şiddet | Bileşen / Dosya | Risk / Saldırı Senaryosu | Uygulanan Düzeltme | Doğrulama |
| :---: | :---: | :--- | :--- | :--- | :--- |
| **SEC-19** | **Orta** | `src/shared/qrMatrix.ts` | QR kod matrisi üretimi sırasında View-Once anahtarının UTF-8 baytları, bit dizisi ve Reed-Solomon EC bloklarının bellekten sıfırlanmaması | `payload`, `dataCodewords`, `interleaved`, `bits` ve `ecBlocks` tamponları `finally` bloklarında `fill(0)` ile sıfırlandı | `tests/cross-platform-attack-sim.test.ts` Protokol F |
| **SEC-20** | **Orta** | `src/main/ipc.ts`, `src/main/clipboardGuard.ts` | Non-plain prototipli IPC nesnelerinin (`Date`, `Map`, özel sınıf) kabulü, sürükle-bırak kaydında symlink/dizin onayı ve geçici OS pano kilidi (UAC/ekran kilidi) nedeniyle otomatik temizlemenin iptal olması | `Object.getPrototypeOf` sıkı plain-object doğrulaması, `INTERNAL_REGISTER_DROPPED_FILE` içinde `lstatSync` symlink/dizin reddi ve `ClipboardGuard` geçici kilit hatasında 3×1 sn yeniden deneme mekanizması | `tests/cross-platform-attack-sim.test.ts` Protokol F |
| **SEC-21** | **Orta** | `scripts/build-offline-decryptor.mjs`, `src/core/htmlPackager.ts` | Derleme veya çalışma zamanında çevrimdışı `.kdoc.html` paketine dinamik kod (`eval`, `new Function`), DOM XSS yutakları (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`) veya kalıcı tarayıcı depolama (`localStorage`, `sessionStorage`, `indexedDB`, `document.cookie`) sızması | Çift katmanlı (derleme + runtime) yasaklı desen kontrolü ve `-->`/`\u2028`/`\u2029` satır içi kaçışlarının her iki katmanda eşitlenmesi | `tests/cross-platform-attack-sim.test.ts` Protokol F |
| **SEC-22** | **Düşük** | `src/main/security.ts`, `src/ui/index.html`, `src/core/container.ts`, `src/ui/components/EncryptView.tsx` | Açık `worker-src`/`child-src`/`frame-src`/`media-src` CSP direktiflerinin eksikliği, üst veride null/aşırı uzun dosya adı ve pencere yenileme/kapanışında aktif View-Once oturumunun renderer tarafında erken silinmemesi | Tüm CSP katmanlarına `worker-src 'none'; child-src 'none'; frame-src 'none'; media-src 'none'` eklendi; `packInnerPayload` `\0` / `>1024` reddi ve `EncryptView` `beforeunload`/`pagehide` View-Once imha kancası eklendi | `tests/cross-platform-attack-sim.test.ts` Protokol F |

### %100 Kod Tabanı Kapsam Onayı (46/46 Dosya — 22/22 Bulgu Kapalı)

Tüm kaynak, betik ve yapılandırma dosyaları (`src/core/*`, `src/main/*`, `src/shared/*`, `src/ui/*`, `scripts/*`, `package.json`, `tsconfig*.json`, `vite.config.ts`, `eslint.config.js`) 8 güvenlik alanında eksiksiz taranmış ve **açık kritik/yüksek/orta/düşük bulgu kalmamıştır**:
1. **Kriptografi & Format:** NIST SP 800-38D, RFC 9106, RFC 8439, RFC 5869, Adli Key-Non-Existence, Shannon >7.95, IND-CPA, PADME, Keyfile 2FA.
2. **Bellek & Yaşam Döngüsü:** `zeroize`, View-Once 16-oturum sınırı, QR ara tampon sıfırlama, `ClipboardGuard` yeniden denemeli temizleme, `pagehide`/`beforeunload` silme.
3. **IPC & Yetkilendirme:** `assertTrustedIpcEvent` (main-frame), `ApprovedPathRegistry`, `lstatSync` drop kontrolü, sıkı prototip kontrolü, global semafor + seri kuyruk.
4. **Dosya Sistemi (NTFS/POSIX):** UNC/`\\?\`/`\\.\`/`\??\`/sürücü-göreli/ADS/symlink/TOCTOU `dev+ino`/büyüyen dosya OOM/self-overwrite/PDF polyglot/NFC-NFKC.
5. **Electron & Ağ Yalıtımı:** `contextIsolation`, `sandbox`, `enableSandbox`, `nodeIntegration: false`, DNS kilidi (`host-resolver-rules`), üretim CSP (`worker/child/frame/media: 'none'`), `will-download`/`will-frame-navigate`/debugger/env kilidi.
6. **Çevrimdışı `.kdoc.html` & Mobil (iOS/Android):** `<iframe>` Clickjacking kilidi, Reverse-Tabnabbing, erken `SubtleCrypto` kilidi, BFCache temizliği, Base64 116 MiB sınırı, çift katmanlı XSS/depolama/eval yasağı, mobil uzantı kara listesi.
7. **Saldırı Simülasyonu & Fuzzing:** 52 deterministik mutasyon (%0 çökme, %0 yanlış kabul), 12-paralel KDF sel testi, 3-hatalı Android brute-force testi, iOS WKWebView & BFCache simülasyonları.
8. **Tedarik Zinciri & Gizlilik:** `npm.cmd audit` 0 açık, kilitli sürümler (`^`/`~` yok), kaynak haritaları kapalı (`sourcemap: false`), PII/secret taraması 0 eşleşme.

---

## 7. Devasa Senaryo Ağı & Canlı Electron `45.7.0` (BoringSSL) E2E Savaş Testi

### 7.1 `tests/mega-scenario-network.test.ts` Özeti
- **Ağ 1 (7 Belge Formatı × Tüm Kripto Modları, Gerçek Disk I/O):** `.pdf`, `.docx`, `.doc`, `.rtf`, `.txt`, `.md`, `.csv` belgelerinin tamamı **v1 AES-256-GCM**, **v2 Çift Kaskad + PADME**, **v2 Çift Kaskad + PADME + 512-bit Keyfile 2FA** ve **çevrimdışı `.kdoc.html`** (hem masaüstü hem tarayıcı çözücü) modlarında bayt-bayt doğrulandı; `19 B` `.txt` ve `~3.5 KB` `.pdf` dosyalarının PADME sonrası boyutlarının eşit olduğu kanıtlandı.
- **Ağ 2 (MITM & Kanal Müdahalesi):** Key-swap (`A↔B`), sürüm düşürme (`v2→v1`), KDF maliyet sahteciliği (`t` değişimi + `4 GiB` DoS), HTML çift-payload/enjeksiyon, silahlandırılmış dosya adları (BiDi/traversal/NFKC/mobil/sunucu) ve Keyfile 2FA oracle saldırıları %100 reddedildi.
- **Ağ 3 (Stres & Fırtına):**
  - **254 deterministik ikili saldırı mutasyonu** (`70` kesme + `54` başlık baytı + `60` ciphertext/tag + `70` yapısal/DoS/rastgele) → **254/254 ret, 0 çökme, 0 yanlış kabul**.
  - **20-paralel IPC brute-force/OOM sel fırtınası** → tüm saldırılar reddedildi, fırtına sonrası her iki belge doğru anahtarıyla açıldı.
  - **View-Once kasa kuşatması (50 oturum + 20 sahte ID)** → en fazla 16 aktif oturum, tüm tahliye edilen tamponlar `0x00`.
  - **2.000 CSPRNG anahtar stresi** (4 profil × 4 uzunluk × 125) → **0 çakışma**.

### 7.2 Gerçek Canlı Electron `45.7.0` (`Node v24.23.0`, BoringSSL) Savaş Testi Ölçümleri
| Kontrol / Canlı İşlem | Sonuç | Ölçülen Süre |
| :--- | :---: | :---: |
| Canlı `6/6` KAT Self-Test (`runCryptoSelfTest`) | **6/6 Geçti** | `296.53 ms` |
| PDF — Paranoid (`256 MiB`, `t=4`) + Çift Kaskad + PADME + 512-bit Keyfile 2FA | **Bayt-Bayt Eşleşti** | Mühür: `2857.76 ms` / Açma: `2808.64 ms` |
| DOCX — Yüksek (`128 MiB`, `t=3`) + Çift Kaskad + PADME | **Bayt-Bayt Eşleşti** | Mühür: `1021.44 ms` / Açma: `1025.67 ms` |
| TXT — Standart (`64 MiB`, `t=3`) + Çevrimdışı `.kdoc.html` | **Bayt-Bayt Eşleşti** | Mühür: `525.10 ms` / Açma: `525.65 ms` |
| Adli disk taraması (ham anahtar, `SHA-256(key)`, orijinal ad) | **0 Bayt Sızıntı** | — |
| Canlı saldırı sondaları (tahrifat, eksik/bozuk keyfile, yanlış şifre, UNC, ADS, sürücü-göreli, PDF polyglot) | **8/8 Engellendi** | — |

---

## 8. Dünya Standartları Dosya Şifreleme Protokol Paketi (v3.0)

Mevcut `Argon2id` (RFC 9106) + `AES-256-GCM` (NIST SP 800-38D) + `ChaCha20-Poly1305` (RFC 8439) + `HKDF-SHA-512` (RFC 5869) + `PADME` + `Keyfile 2FA` + `View-Once` altyapısına ek olarak, **sıfır yeni npm bağımlılığı** ile aşağıdaki 7 dünya-standardı protokol çekirdeğe (`src/core/`) eklendi:

| Protokol / Standart | Modül | Sağladığı Koruma |
| :--- | :--- | :--- |
| **XChaCha20-Poly1305 & HChaCha20** (IETF `draft-irtf-cfrg-xchacha-03`) | `src/core/xchacha20poly1305.ts` | 192-bit nonce ile rastgele nonce çakışma riskini pratik olarak sıfırlar (BoringSSL saf TS yedekli) |
| **CMT-4 Key-Committing AEAD & Container Seal MAC** (Bellare-Hoang CRYPTO 2022) | `src/core/keyCommitment.ts` | *Invisible Salamanders* ve çoklu-anahtarlı çakışma saldırılarına karşı şifre çözmeden önce 256-bit sabit zamanlı anahtar taahhüdü |
| **STREAM 64 KiB Parçalı Şifreleme** (age / Tink / libsodium) | `src/core/streamCipher.ts` | Her 64 KiB parçaya `chunkIndex` + `isFinal` + CMT-4 AAD bağlayarak kesme, silme, kopyalama ve yeniden sıralamayı engeller |
| **`.kdoc` v3 Süper Kapsayıcı** (`CMT-4` + `STREAM` + `XChaCha20` / `Cascade AES-XChaCha`) | `src/core/container.ts` | 5 bağımsız doğrulama kapılı kapsayıcı (`v1` ve `v2` ile %100 geriye uyumlu) |
| **Hibrit Kuantum-Sonrası KEM** (`X25519 + ML-KEM-1024`, **NIST FIPS 203** + RFC 7748) | `src/core/postQuantum.ts` | *Harvest Now, Decrypt Later* kuantum tehditlerine karşı klasik + kuantum-sonrası ikili anahtar kapsülleme (`KPK3`) |
| **Hibrit Kuantum-Sonrası Dijital İmza** (`Ed25519 + ML-DSA-65`, **NIST FIPS 204** + RFC 8032) | `src/core/postQuantum.ts` | `.kdoc` kapsayıcıları üzerinde klasik + kuantum-sonrası sıkı VE (`edOk && pqOk`) çift imza doğrulaması (`KSG3`) |
| **Shamir's Secret Sharing ($k$-of-$n$)** (Sabit-zamanlı $GF(256)$) | `src/core/shamir.ts` | Erişim anahtarını veya Keyfile sırrını `K/N` doğrulanabilir (SHA-256 checksum'lı) paylara bölme |
| **Güvenli Dosya İmhası** (NIST SP 800-88) | `src/core/shredder.ts` | TOCTOU korumalı çok-geçişli CSPRNG + `0x00` üzerine yazma, `fsync`, `truncate(0)`, rastgele ada `rename` ve `unlink` |

---

## 9. Bilinen ve Kabul Edilen Tehdit Modeli Sınırları

Kriptografi ve uygulama yalıtımı tam olsa da aşağıdaki dış etmenler tasarım gereği herhangi bir yerel yazılımın tek başına engelleyemeyeceği sınırlardır:
1. **Aktif İşletim Sistemi Zararlıları (Keylogger / Rootkit):** Güvenilmeyen, virüslü bir cihazda klavye girişleri veya açık belgenin kendisi işletim sistemi seviyesinde izlenebilir.
2. **İnsan Kaynaklı Paylaşım Hijyeni:** Şifreli paket ile tek seferlik anahtarın aynı kanaldan gönderilmemesi (out-of-band veya QR kod aktarımı önerilir) ve şifrelenen belgenin orijinal şifresiz kopyasının ortak ortamlarda bırakılmaması kullanıcının sorumluluğundadır.
3. **Kalıcı Bellek (RAM) Sınırları:** JavaScript/V8 ortamında immutable dizgeler (`string`) GC çalışana kadar bellekte kısa süre kalabilir; bu nedenle KilitDoc tüm ikili tamponları (`Buffer` / `Uint8Array`) `zeroize` (`fill(0)`) ile sıfırlar, View-Once oturumlarını sınırlar ve pencere kapanışında oturum/önbellek temizliği uygular.
