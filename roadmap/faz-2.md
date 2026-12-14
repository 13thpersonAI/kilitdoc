# Faz 2 — Kriptografi Çekirdeği (`src/core`): CSPRNG, Argon2id, AES-256-GCM ve `.kdoc` Kapsayıcısı

## 1. Faz Kimliği & Hedef

| Alan | Değer |
| :--- | :--- |
| **Faz Sırası** | `2 / 6` (Saf Kriptografi Çekirdeği — UI ve Electron Bağımsız) |
| **Ön Koşul** | Faz 1 tamamlanmış; `npm.cmd run test` ve `typecheck` çalışıyor. |
| **Tahmini Kapsam** | `src/core/{memory,keygen,kdf,cipher,container,errors,index}.ts`, `tests/core.test.ts` (~8 dosya) |
| **Ana Hedef** | `PROJE_MAKALESI.md` Bölüm 3.3–3.4 ile %100 uyumlu, harici kripto kütüphanesi olmadan yalnızca Node.js `v24.17.0` yerleşik `node:crypto` API'siyle çalışan, tam testli `.kdoc` şifreleme/çözme motorunu üretmek. |

> **Ayrı Sohbet Başlatma Komutu:**  
> `KilitDoc Faz 2'yi uygula. Yalnızca roadmap/faz-2.md ve Bağlam Okuma Listesi'ndeki dosyaları oku; src/ui veya src/main dosyalarına dokunma.`

---

## 2. Token Dostu Bağlam Okuma Listesi

Bu fazda bağlam şişmesini önlemek için yapay zekâ **yalnızca** şu 4 dosyayı okumalıdır:
1. `roadmap/faz-2.md` *(bu görev listesi)*
2. `PROJE_MAKALESI.md` *(yalnızca Bölüm 3.3 ve 3.4 — satır 167–242: alfabeler, Argon2id, AES-256-GCM, `.kdoc` bayt haritası)*
3. `SECURITY.md` *(kriptografi ve bellek hijyeni ilkeleri)*
4. `package.json` ve `tsconfig.json` *(sürüm ve katı derleyici ayarları)*

---

## 3. Bu Fazdaki Kilitli Teknolojiler ve Sürümler

| Teknoloji / Paket | Kilitli Sürüm | Kullanım Amacı |
| :--- | :---: | :--- |
| **Node.js `node:crypto`** | `v24.17.0` | Yerleşik `argon2` (asenkron RFC 9106), `createCipheriv`/`createDecipheriv` (`aes-256-gcm`), `randomBytes`, `randomInt`, `timingSafeEqual`, `createHash('sha256')` |
| **TypeScript** | `7.0.2` | Katı tipler (`strict: true`, `noUncheckedIndexedAccess: true`), güvenli `Uint8Array`/`Buffer` ayrıştırma |
| **Vitest** | `5.1.2` | Kriptografi, `.kdoc` bayt haritası, tahrifat ve performans birim testleri |
| **ESLint** | `10.17.0` | Statik güvenlik ve tip kalite denetimi |

---

## 4. Adım Adım TODO Görev Listesi

### 4.1. Bellek Temizleme ve Hata Tipleri (`src/core/memory.ts`, `src/core/errors.ts`)
- [x] `src/core/memory.ts` oluştur: `zeroize(...buffers)` (hem `Buffer` hem `Uint8Array` için `.fill(0)`), `withZeroized<T>(buf, fn)` (`try/finally` garantili temizleme) ve `stringToSensitiveBuffer(str)` yardımcılarını yaz.
- [x] `src/core/errors.ts` oluştur: `KilitDocError` taban sınıfı ve deterministik hata kodları (`INVALID_KEY_POLICY`, `INVALID_FORMAT`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_ALGORITHM`, `AUTH_FAILED`, `CORRUPTED_CONTAINER`, `INTEGRITY_MISMATCH`). Hata mesajlarına **asla** anahtar, salt veya düz metin parçası koyma.

### 4.2. CSPRNG Anahtar Üreteci ve Entropi Hesaplayıcı (`src/core/keygen.ts`)
- [x] `PROJE_MAKALESI.md` Bölüm 3.3.1'deki 4 alfabe profilini sabit olarak tanımla:
  - `readable-safe` *(varsayılan, `N=67`)*: `A-Z` (`I`, `O` hariç), `a-z` (`l` hariç), `2-9` (`0`, `1` hariç) + 10 güvenli sembol (`!@#$%&*-_?`).
  - `alphanumeric` (`N=62`): `A-Z`, `a-z`, `0-9`.
  - `extended-safe` (`N=72`): `A-Z`, `a-z`, `0-9` + 10 güvenli sembol.
  - `full-symbol` (`N=78`): `A-Z`, `a-z`, `0-9` + 16 sembol.
- [x] `generateAccessKey(options?)` uygula: `crypto.randomInt(0, alphabet.length)` kullanarak modulo sapmasız (rejection-sampling) üretim; uzunluk sınırı kesinlikle `16 ≤ length ≤ 32` (varsayılan `20`). `Math.random()` kesinlikle yasak.
- [x] `calculateEntropyBits(length, profile)` fonksiyonunu $H = L \times \log_2(N)$ formülüyle yaz ve profil metadatasını döndür.

### 4.3. Asenkron Argon2id KDF Modülü (`src/core/kdf.ts`)
- [x] Varsayılan RFC 9106 maliyet sabitlerini tanımla: `memoryKiB = 65536` (64 MiB), `iterations = 3`, `parallelism = 1`, `dkLen = 32` (256-bit), `saltBytes = 16` (128-bit).
- [x] `deriveKeyArgon2id(passwordBuf, salt, params)` fonksiyonunu Node.js `v24.17.0` yerleşik **asenkron** `crypto.argon2('argon2id', ...)` API'sini `Promise<Buffer>` olarak sarmalayarak uygula (Event Loop / UI bloklamadan çalışır).
- [x] Parametre güvenlik sınır doğrulaması ekle (ör. çözme sırasında kötü niyetli `.kdoc` başlığıyla aşırı `memory` DoS saldırısını engellemek için üst limit: `maxMemoryKiB = 524288`, `maxIterations = 16`, `maxParallelism = 16`).

### 4.4. AES-256-GCM AEAD Motoru (`src/core/cipher.ts`)
- [x] `encryptAes256Gcm(key, plaintext, aad)` uygula: 12 bayt (96-bit) `crypto.randomBytes(12)` Nonce, `aes-256-gcm` (`authTagLength: 16`), `setAAD(aad)` bağlaması, çıktı `{ nonce, ciphertext, authTag }`.
- [x] `decryptAes256Gcm(key, nonce, ciphertext, authTag, aad)` uygula: `setAuthTag(authTag)` ve `setAAD(aad)` sonrası doğrulama başarısız olursa `AUTH_FAILED` fırlat, kısmi düz metin tamponunu `zeroize` et ve hiçbir veri döndürme.
- [x] SHA-256 bütünlük doğrulaması için `crypto.timingSafeEqual` kullanan sabit zamanlı karşılaştırma yardımcısı ekle.

### 4.5. `.kdoc` Big-Endian İkili Kapsayıcı (`src/core/container.ts`)
- [x] `PROJE_MAKALESI.md` Bölüm 3.4 bayt haritasıyla %100 birebir uyumlu **54 baytlık sabit AAD başlık** kodlayıcı/çözücü yaz (tüm çok baytlı tamsayılar Big-Endian):

| Ofset (Bayt) | Boyut | Alan | Kodlama / Varsayılan | Koruma |
| :---: | :---: | :--- | :--- | :---: |
| `0..3` | 4B | `Magic Bytes` | ASCII `KDOC` (`0x4B444F43`) | AAD |
| `4..5` | 2B | `Format Version` | `UInt16BE` (`0x0001`) | AAD |
| `6..7` | 2B | `Flags` | `UInt16BE` (bit bayrakları, varsayılan `0x0000`) | AAD |
| `8` / `9` | 1B + 1B | `KDF ID` / `Cipher ID` | `0x01` (Argon2id) / `0x01` (AES-256-GCM) | AAD |
| `10..13` | 4B | `KDF Memory (m)` | `UInt32BE` (`65536` KiB = 64 MiB) | AAD |
| `14..15` / `16..17` | 2B + 2B | `Iterations (t)` / `Parallelism (p)` | `UInt16BE` (`3`) / `UInt16BE` (`1`) | AAD |
| `18..33` / `34..45` | 16B + 12B | `Salt` / `Nonce (IV)` | CSPRNG 128-bit Salt + 96-bit Nonce | AAD |
| `46..53` | 8B | `Ciphertext Length` | `BigUInt64BE` (`N` bayt) | AAD |
| `54..(54+N-1)` | `N` B | `Encrypted Payload` | `[4B MetaLen + JSON Meta + Belge Baytları]` | Şifreli |
| `(54+N)..(69+N)` | 16B | `GCM Auth Tag` | 128-bit AEAD etiketi (AAD + Ciphertext) | Doğrulama |

- [x] İç düz metin yükünü paketle: `[4B UInt32BE JSON Metadata Uzunluğu] + [UTF-8 JSON: { originalName, extension, mimeType, size, sha256 }] + [Orijinal Belge Baytları]`.
- [x] Yüksek seviye `sealKdoc(plaintextBytes, metadata, keyBuf, options?)` ve `openKdoc(kdocBytes, keyBuf)` fonksiyonlarını yaz: son 16 bayt GCM Auth Tag, başlık (54B) AAD olarak bağlı; açma sonrası SHA-256 eşleşmesini `timingSafeEqual` ile doğrula; tüm ara anahtar tamponlarını `finally` bloğunda `zeroize` et.
- [x] `src/core/index.ts` barrel export dosyasını oluştur.

### 4.6. Kriptografi Birim Testleri (`tests/core.test.ts`)
- [x] Keygen testleri: 4 alfabe profili, `0/O/1/l/I` dışlama doğrulaması, `<16` ve `>32` sınır reddi, 1000 örnekte benzersizlik ve entropi ≥121 bit (varsayılan 20 karakter) kontrolü.
- [x] `.kdoc` bayt haritası testleri: Magic `KDOC`, Big-Endian offset doğrulaması, 54B başlık + `N`B yük + 16B tag toplam boyut kontrolü, şifreli çıktıda orijinal dosya adının düz metin olarak geçmediği (metadata privacy) testi.
- [x] AEAD tahrifat & negatif testleri: yanlış anahtar (1 karakter fark), başlıkta 1 bit flip (AAD), şifreli yükte 1 bit flip, Auth Tag'de 1 bit flip, kesik (truncated) dosya, aşırı `m` parametresi DoS reddi — tamamında `AUTH_FAILED`/`CORRUPTED_CONTAINER` hatası ve sıfır düz metin sızıntısı.
- [x] Anlamsal güvenlik (IND-CPA) testi: aynı dosya iki kez şifrelendiğinde farklı Salt, Nonce ve tamamen farklı şifreli yük üretildiğini doğrula.

---

## 5. 4 Temel İlke Kontrol Noktaları

- **(i) Güvenlik:** Sıfır özel (custom) kripto, %100 RFC 9106 Argon2id + NIST SP 800-38D AES-256-GCM; her şifrelemede benzersiz 128-bit Salt ve 96-bit Nonce; KDF parametre DoS sınırı; tüm ara anahtarlar `finally` içinde `zeroize` ediliyor.
- **(ii) Performans ve Hız:** Asenkron `crypto.argon2` libuv iş parçacığı havuzunda çalışır (UI donması yok); varsayılan `m=65536 KiB, t=3, p=1` ile tek şifreleme/çözme ~200–500 ms; 10 MB belge şifreleme/çözme <1 sn hedefi; gereksiz buffer kopyalarından kaçınılır (`subarray` tercih edilir).
- **(iii) Kullanıcı Deneyimi (UX):** Varsayılan `readable-safe` (`N=67`) alfabesi `0/O`, `1/l/I` karışıklığını önler; kriptografi hataları teknik yığın izi yerine anlamlı hata kodları döndürerek Faz 3–4'te net Türkçe kullanıcı mesajlarına zemin hazırlar.
- **(iv) Front-End Tasarım Kalitesi:** `src/core` tamamen arayüzden ayrık (pure TypeScript) tutulur; entropi değeri, alfabe etiketi ve ilerleme aşamaları için temiz veri tipleri ihraç ederek UI katmanının sade ve tutarlı kalmasını sağlar.

---

## 6. Kabul Ölçütleri (DoD), Doğrulama ve Commit Şablonu

### Kabul Ölçütleri (Definition of Done)
- [x] `src/core` altında `memory.ts`, `errors.ts`, `keygen.ts`, `kdf.ts`, `cipher.ts`, `container.ts`, `index.ts` tamamlandı ve Electron/React importu içermiyor.
- [x] `.kdoc` formatı `PROJE_MAKALESI.md` Bölüm 3.4 tablosundaki 13 alanın tamamıyla bayt bazında birebir eşleşiyor.
- [x] `tests/core.test.ts` içindeki tüm pozitif, negatif, tahrifat ve DoS testleri Vitest `5.1.2` ile %100 geçiyor.

### Yerel Doğrulama Komutları (Windows PowerShell)
```powershell
npm.cmd run typecheck
npm.cmd run lint
npm.cmd run test
```

### GitHub Commit Şablonu
```text
feat(faz-2): CSPRNG, Argon2id, AES-256-GCM ve .kdoc kriptografi cekirdegi

- Bias'siz CSPRNG anahtar ureteci (4 alfabe profili, 16-32 karakter) ve entropi hesaplayici eklendi
- Node.js v24.17.0 yerlesik asenkron Argon2id KDF ve AES-256-GCM AEAD motoru yazildi
- PROJE_MAKALESI Bolum 3.4 uyumlu Big-Endian .kdoc ikili kapsayici ve Vitest birim testleri eklendi
```
