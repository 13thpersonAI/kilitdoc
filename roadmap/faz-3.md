# Faz 3 — Tek Seferlik Anahtar (View-Once), Bellek Temizleme, Güvenli IPC ve Dosya Yöneticisi

## 1. Faz Kimliği & Hedef

| Alan | Değer |
| :--- | :--- |
| **Faz Sırası** | `3 / 6` (Anahtar Yaşam Döngüsü, Güvenli Dosya I/O ve IPC Köprüsü) |
| **Ön Koşul** | Faz 1 (Electron güvenlik kabuğu) ve Faz 2 (`src/core` kriptografi motoru) tamamlanmış. |
| **Tahmini Kapsam** | `src/core/{viewOnce,fileHandler}.ts`, `src/main/{ipc,clipboard,preload,index}.ts`, `src/shared/ipc-types.ts`, `tests/lifecycle.test.ts` (~8 dosya) |
| **Ana Hedef** | Anahtarın yalnızca 1 kez gösterilip RAM'den sıfırlanmasını (`View-Once`), güvenli/atomik belge okuma-yazmayı, 30 sn pano otomatik temizlemeyi ve UI'ı kilitlemeyen şema doğrulamalı dar IPC köprüsünü tamamlamak. |

> **Ayrı Sohbet Başlatma Komutu:**  
> `KilitDoc Faz 3'ü uygula. Yalnızca roadmap/faz-3.md ve Bağlam Okuma Listesi'ndeki dosyaları oku; Faz 4'ün tam ekran UI tasarımına geçme.`

---

## 2. Token Dostu Bağlam Okuma Listesi

Bu fazda bağlam şişmesini önlemek için yapay zekâ **yalnızca** şu 5 dosyayı okumalıdır:
1. `roadmap/faz-3.md` *(bu görev listesi)*
2. `SECURITY.md` *(View-Once, sıfır kalıcılık ve tehdit modeli sınırları)*
3. `src/core/index.ts` *(Faz 2 kriptografi API imzaları)*
4. `src/main/index.ts` ve `src/main/preload.ts` *(mevcut Electron güvenlik kabuğu)*
5. `src/shared/ipc-types.ts` *(paylaşılan IPC tip tanımları)*

---

## 3. Bu Fazdaki Kilitli Teknolojiler ve Sürümler

| Teknoloji / Paket | Kilitli Sürüm | Kullanım Amacı |
| :--- | :---: | :--- |
| **Node.js (`node:fs/promises`, `node:path`, `node:crypto`)** | `v24.17.0` | Atomik dosya yazma, path traversal koruması, güvenli tampon sıfırlama |
| **Electron (`ipcMain`, `ipcRenderer`, `dialog`, `clipboard`)** | `45.7.0` | Tip güvenli IPC kanalları, yerel dosya seçici, pano zamanlayıcısı |
| **TypeScript** | `7.0.2` | Şema/tip doğrulamalı IPC sözleşmeleri (`strict: true`, `noUncheckedIndexedAccess: true`) |
| **Vitest / ESLint** | `5.1.2` / `10.17.0` | View-Once yaşam döngüsü, dosya güvenliği ve pano temizleme testleri |

---

## 4. Adım Adım TODO Görev Listesi

### 4.1. Tek Seferlik Anahtar (View-Once) Yöneticisi (`src/core/viewOnce.ts`)
- [ ] `ViewOnceKeyManager` sınıfını oluştur: her şifreleme oturumu için rastgele `sessionId` üret, anahtarı `Buffer` olarak bellekte tut, durumsal makine uygula (`CREATED` → `REVEALED_ONCE` → `DESTROYED`).
- [ ] `revealOnce(sessionId)` uygula: anahtarı yalnızca **1 kez** döndür; ikinci kez çağrıldığında kesinlikle `KEY_ALREADY_CONSUMED` hatası fırlat.
- [ ] `confirmAndDestroy(sessionId)` ve `destroyAll()` uygula: onay alındığında, pencere kapandığında veya zaman aşımında `Buffer.fill(0)` (`zeroize`) ile belleği sıfırla ve haritadan (`Map.delete`) tamamen sil.
- [ ] Sıfır kalıcılık garantisi: diske, `console.log`'a veya hata mesajlarına hiçbir anahtar değeri yazılmadığını denetle.

### 4.2. Güvenli Belge ve Dosya Yöneticisi (`src/core/fileHandler.ts`)
- [ ] Desteklenen belge beyaz listesini (allowlist) tanımla: `.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv` (+ çözme girişi için `.kdoc`); MIME türü eşleme tablosunu oluştur.
- [ ] Dosya boyutu sınır denetimi ekle (varsayılan üst sınır ör. `100 MiB`, boş 0 bayt dosya reddi) ve büyük belgeler için bellek baskısını yöneten güvenli okuma denetimi yaz.
- [ ] Path traversal koruması (`sanitizeOutputFileName`) uygula: `.kdoc` içindeki çözülmüş `originalName` alanından `..`, `/`, `\`, Windows yasak karakterleri (`<>:"|?*`) ve kontrol karakterlerini temizle; çözülen dosya adı yalnızca `path.basename` ile güvenli dizine yazılsın.
- [ ] Opsiyonel anonim dış dosya adı üreteci ekle: kullanıcı etkinleştirdiğinde `belge_<6-hex-csprng>.kdoc` (ör. `belge_7f3a9c.kdoc`) formatında isimlendir.
- [ ] Atomik dosya yazma (`writeFileAtomic`) uygula: geçici `.kdoc.tmp.<rastgele>` dosyasına yaz, `fileHandle.sync()` ile diske boşalt, ardından `fs.rename` ile hedefe taşı; hata durumunda geçici dosyayı sil.

### 4.3. Pano (Clipboard) Otomatik Temizleme Yöneticisi (`src/main/clipboard.ts`)
- [ ] `ClipboardGuard` modülünü yaz: `copySensitiveText(text, ttlSeconds = 30)` ile anahtarı panoya kopyala ve geri sayım zamanlayıcısını başlat.
- [ ] Süre dolduğunda (`30 sn`) veya kullanıcı manuel `clear-clipboard` tetiklediğinde panodaki içerik hâlâ kopyalanan anahtarla eşleşiyorsa (`timingSafeEqual` veya SHA-256 özeti karşılaştırmasıyla — düz metin anahtarı RAM'de uzun süre tutmadan) `clipboard.clear()` çağır.
- [ ] Uygulama kapanışında (`before-quit`) aktif zamanlayıcıyı iptal edip panoyu ve tüm `ViewOnceKeyManager` oturumlarını anında temizle.

### 4.4. Dar, Şema Doğrulamalı Güvenli IPC Köprüsü (`src/main/ipc.ts`, `src/main/preload.ts`)
- [ ] `src/shared/ipc-types.ts` dosyasını genişlet: kesin istek/yanıt tipleri ve ilerleme olay tipi (`OperationProgress`: `reading` → `deriving-key` → `encrypting`/`decrypting` → `writing` → `done`).
- [ ] Her IPC kanalında çalışma zamanı girdi doğrulaması (schema guard) ekle ve yalnızca şu dar 6 `kilitdoc:*` kanalını + 1 ilerleme olayını aç:

| IPC Kanalı | Yön | Girdi (Doğrulamalı) | Çıktı / Güvenlik Kuralı |
| :--- | :---: | :--- | :--- |
| `kilitdoc:select-file` | R → M | `{ mode: 'encrypt' \| 'decrypt' }` | `dialog.showOpenDialog` (uzantı filtresi); `{ canceled, filePath, name, size, ext }` |
| `kilitdoc:encrypt-file` | R → M | `{ inputPath, keyLength, alphabetProfile, anonymousOutputName }` | `showSaveDialog` + asenkron `sealKdoc` + `ViewOnce`; anahtar yalnızca bu ilk yanıtta döner |
| `kilitdoc:decrypt-file` | R → M | `{ inputPath, accessKey }` | Asenkron `openKdoc` + `sanitizeOutputFileName` + atomik yazma; `accessKey` hemen `zeroize` |
| `kilitdoc:copy-key` | R → M | `{ sessionId, autoClearSeconds? }` | Aktif `ViewOnce` oturumundaki ham anahtarı panoya kopyalar ve 30 sn `ClipboardGuard` geri sayımını başlatır (oturumu henüz silmez) |
| `kilitdoc:confirm-key-viewed` | R → M | `{ sessionId }` | Kullanıcı onayı sonrası `ViewOnceKeyManager.confirmAndDestroy(sessionId)` çağrısıyla anahtarı bellekten kalıcı siler |
| `kilitdoc:clear-clipboard` | R → M | *(parametresiz)* | Aktif pano temizliğini anında tetikler, zamanlayıcıyı iptal eder |
| `kilitdoc:progress` | M → R | `{ operationId, stage, percent }` | Tek yönlü ilerleme olayı; UI'ı kilitlemeden aşama bildirimi |

- [ ] `src/main/preload.ts` güncelle: yalnızca bu 6 metot + `onProgress(cb)` (temizleyici `unsubscribe` fonksiyonu döndüren) `contextBridge.exposeInMainWorld('kilitdoc', ...)` ile aç; keyfi dosya yolu okuma/yazma izni verme (yollar yalnızca `dialog` veya doğrulamalı akıştan gelir).
- [ ] `src/main/index.ts` içinde IPC kayıtlarını başlat ve pencere/uygulama kapanış kancalarına `destroyAll()` + `clipboardGuard.clearNow()` bağla.

### 4.5. Yaşam Döngüsü ve Dosya Güvenliği Testleri (`tests/lifecycle.test.ts`)
- [ ] `ViewOnceKeyManager` testleri: ilk okumada anahtar döner, ikinci okumada `KEY_ALREADY_CONSUMED` fırlatır, `confirmAndDestroy` ve `destroyAll` sonrası dahili tampon tamamen `0x00` olur.
- [ ] `fileHandler` testleri: desteklenmeyen uzantı (`.exe`, `.bat`, `.js`) reddi, 0 bayt ve `100 MiB` aşımı reddi, path traversal (`../../evil.pdf`, `C:\Windows\x.txt`) temizleme, `belge_<6-hex>.kdoc` formatı ve atomik yazma başarı/hata temizliği.
- [ ] `ClipboardGuard` testleri: sahte pano adaptörüyle 30 sn sonra eşleşen gizli anahtarın silindiğini, kullanıcı panoya başka metin kopyaladıysa o metnin yanlışlıkla silinmediğini ve `clearNow()` çağrısını doğrula.
- [ ] IPC şema doğrulama testleri: geçersiz `keyLength` (`12`, `64`), bilinmeyen `alphabetProfile`, eksik/yanlış tip parametreler ve yetkisiz uzantıların ana süreçte reddedildiğini doğrula.

### 4.6. Faz 3 Çıktı Dosya Haritası Kontrolü
- [ ] Aşağıdaki modüllerin sorumluluk ayrımına uygun oluştuğunu doğrula:

| Dosya | Sorumluluk |
| :--- | :--- |
| `src/core/viewOnce.ts` | Tek seferlik anahtar durum makinesi ve `zeroize` yaşam döngüsü |
| `src/core/fileHandler.ts` | Uzantı/boyut doğrulama, path traversal temizleme, anonim ad ve atomik yazma |
| `src/main/clipboard.ts` | 30 sn zamanlayıcılı SHA-256 doğrulamalı pano temizleyici (`ClipboardGuard`) |
| `src/main/ipc.ts`, `src/main/preload.ts`, `src/shared/ipc-types.ts` | 5 kanallı dar şema doğrulamalı IPC köprüsü ve ilerleme olayı |
| `tests/lifecycle.test.ts` | View-Once, dosya güvenliği, pano ve IPC şema doğrulama testleri |

---

## 5. 4 Temel İlke Kontrol Noktaları

- **(i) Güvenlik:** Tek seferlik anahtar bellekte en kısa sürede `Buffer.fill(0)` ile yok edilir; path traversal ve keyfi dosya sistemi erişimi engellenir; pano SHA-256 özetiyle kontrol edilerek 30 sn sonra güvenle silinir; IPC yüzeyi 5 dar kanalla sınırlıdır.
- **(ii) Performans ve Hız:** Tüm KDF, şifreleme/çözme ve dosya I/O işlemleri asenkron çalışır; renderer ana iş parçacığı kilitlenmez; atomik yazma yarım kalmış bozuk `.kdoc` dosyalarını önler.
- **(iii) Kullanıcı Deneyimi (UX):** Doğal işletim sistemi dosya seçme/kaydetme diyalogları, gerçek zamanlı aşama ilerleme bildirimleri (`onProgress`), 30 sn pano otomatik temizleme seçeneği ve anlamlı Türkçe hata kodları sunulur.
- **(iv) Front-End Tasarım Kalitesi:** `src/shared/ipc-types.ts` sözleşmesi Faz 4'teki React bileşenlerine doğrudan bağlanabilecek temiz durum tipleri (ilerleme yüzdesi, geri sayım saniyesi, dosya metadata kartı) sağlar.

---

## 6. Kabul Ölçütleri (DoD), Doğrulama ve Commit Şablonu

### Kabul Ölçütleri (Definition of Done)
- [ ] `ViewOnceKeyManager`, `fileHandler`, `ClipboardGuard` ve 5 kanallı dar IPC köprüsü tamamlandı ve `src/main/preload.ts` üzerinden tip güvenli erişiliyor.
- [ ] İkinci kez anahtar okuma isteği kesin reddediliyor, onay/kapanış sonrası tüm anahtar tamponları sıfırlanıyor ve diske/loga hiçbir anahtar yazılmıyor.
- [ ] `tests/core.test.ts` ve `tests/lifecycle.test.ts` dahil tüm testler, `typecheck`, `lint` ve `build` sıfır hatayla geçiyor.

### Yerel Doğrulama Komutları (Windows PowerShell)
```powershell
npm.cmd run typecheck
npm.cmd run lint
npm.cmd run test
npm.cmd run build
```

### GitHub Commit Şablonu
```text
feat(faz-3): View-Once anahtar yasam dongusu, dosya yoneticisi ve guvenli IPC

- Tek seferlik anahtar yonetimi (ViewOnceKeyManager) ve onay/kapanis RAM sifirlama eklendi
- Desteklenen belge dogrulama, path traversal korumasi ve atomik dosya yazma (fileHandler) yazildi
- 30 sn pano otomatik temizleyici (ClipboardGuard) ve 5 kanalli sema dogrulamali IPC koprusu kuruldu
```
