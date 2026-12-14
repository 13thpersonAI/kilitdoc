# Faz 5 — Opsiyonel Çevrimdışı `.kdoc.html` Sıfır-Kurulum Çözücü Paketi

## 1. Faz Kimliği & Hedef

| Alan | Değer |
| :--- | :--- |
| **Faz Sırası** | `5 / 6` (Taşınabilir Sıfır-Kurulum Çevrimdışı Tarayıcı Çözücüsü) |
| **Ön Koşul** | Faz 2 (`src/core/container.ts` `.kdoc` 54B Big-Endian başlık), Faz 3 (IPC dosya akışı) ve Faz 4 (A Kişisi UI) tamamlanmış. |
| **Tahmini Kapsam** | `src/core/htmlPackager.ts`, `src/ui/offline-decryptor/{decryptor.ts,template.ts}`, `src/ui/components/EncryptOptions.tsx` + `src/main/ipc.ts` güncellemesi, `tests/htmlPackager.test.ts` (~6 dosya) |
| **Ana Hedef** | B Kişisinin cihazında KilitDoc kurulu olmasa dahi (masaüstü veya mobil tarayıcıda, internet kapalıyken) tek bir `.kdoc.html` dosyasını açıp anahtarı girerek orijinal belgeyi güvenle çözmesini sağlamak. |

> **Ayrı Sohbet Başlatma Komutu:**  
> `KilitDoc Faz 5'i uygula. Yalnızca roadmap/faz-5.md ve Bağlam Okuma Listesi'ndeki dosyaları oku; .kdoc ikili başlık formatını değiştirmeden %100 uyumlu .kdoc.html paketleyicisini üret.`

---

## 2. Token Dostu Bağlam Okuma Listesi

Bu fazda bağlam şişmesini önlemek için yapay zekâ **yalnızca** şu 5 dosyayı okumalıdır:
1. `roadmap/faz-5.md` *(bu görev listesi)*
2. `src/core/container.ts` *(54 bayt Big-Endian `.kdoc` AAD başlık haritası, Argon2id parametreleri, iç JSON metadata formatı ve 16B GCM Auth Tag yapısı)*
3. `src/shared/ipc-types.ts` *(`encrypt-file` istek tipine `outputFormat: 'kdoc' | 'kdoc-html'` eklemek için)*
4. `src/ui/components/EncryptOptions.tsx` *(A Kişisi çıktı formatı seçicisi entegrasyonu)*
5. `SECURITY.md` *(sıfır-bilgi, ağ yalıtımı ve kurcalama koruması gereksinimleri)*

---

## 3. Bu Fazdaki Kilitli Teknolojiler ve Sürümler

| Teknoloji / Paket | Kilitli Sürüm | Kullanım Amacı |
| :--- | :---: | :--- |
| **`@noble/hashes`** | `2.5.0` | Tarayıcı içi çevrimdışı Argon2id (RFC 9106) anahtar türetme (`.kdoc` ile birebir parametre eşleşmesi) |
| **Web Crypto API (`SubtleCrypto`)** | Tarayıcı Yerleşik | AES-256-GCM + 54B AAD doğrulamalı çözme ve SHA-256 bütünlük kontrolü |
| **TypeScript / Vite** | `7.0.2` / `8.4.3` | Gömülü çözücü betiğini sıfır harici bağımlılıklı tek inline JS çıktısına derleme |
| **React / Tailwind CSS / `lucide-react`** | `19.3.1` / `4.3.5` / `1.91.0` | A Kişisi UI ekranına `.kdoc` / `.kdoc.html` format seçicisi entegrasyonu |
| **Vitest / ESLint / Node.js** | `5.1.2` / `10.17.0` / `v24.17.0` | Çapraz kriptografik uyumluluk testleri ve statik doğrulama |

---

## 4. Adım Adım TODO Görev Listesi

### 4.1. Gömülü Tarayıcı Çözücü Motoru (`src/ui/offline-decryptor/decryptor.ts`)
- [ ] `.kdoc` başlık ayrıştırıcısını tarayıcı uyumlu `DataView` / `Uint8Array` ile uygula: `[0..3]` Magic `KDOC` (`0x4B444F43`), `[4..5]` Version `0x0001`, `[8]` KDF `0x01`, `[9]` Cipher `0x01`, `[10..17]` `m/t/p` parametreleri (DoS üst limit doğrulamasıyla), `[18..33]` 16B Salt, `[34..45]` 12B Nonce, `[46..53]` 8B Ciphertext uzunluğu ve son 16B GCM Auth Tag.
- [ ] `@noble/hashes` `2.5.0` (`@noble/hashes/argon2.js` içinde asenkron `argon2idAsync` — tarayıcı ana iş parçacığını bloke etmeden!) kullanarak **RFC 9106 Argon2id** türetmesini `.kdoc` çekirdeğiyle (`m=65536 KiB`, `t=3`, `p=1`, `dkLen=32`) **%100 özdeş** şekilde uygula.
- [ ] Türetilen 256-bit anahtarı tarayıcı yerleşik `crypto.subtle.importKey` + `crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: header54Bytes, tagLength: 128 }, ...)` ile çöz; Web Crypto `ciphertext || authTag` bitişik düzenine uy.
- [ ] Çözülen iç paketten `[4B UInt32BE JSON Uzunluğu] + [UTF-8 Metadata] + [Orijinal Belge]` ayrıştır; `crypto.subtle.digest('SHA-256', plaintext)` ile `metadata.sha256` bütünlüğünü doğrula.
- [ ] Orijinal belgeyi `Blob` + `URL.createObjectURL` ile `originalName` (güvenli temizlenmiş ad) üzerinden indir, ardından `URL.revokeObjectURL` çağır ve hassas `Uint8Array` anahtar/düz-metin tamponlarını `.fill(0)` ile sıfırla.
- [ ] Vite `8.4.3` ile `decryptor.ts` modülünü tree-shaken, dış import içermeyen tek bir inline IIFE betiği olarak derleyen yapılandırma/yardımcı betiği ekle.

### 4.2. Sıkı Ağ Yalıtımlı ve Duyarlı HTML Şablonu (`src/ui/offline-decryptor/template.ts`)
- [ ] `<head>` bölümüne zorunlu, katı Content-Security-Policy meta etiketini ekle (dışarıya tek bir bayt ağ isteği kesinlikle imkânsız):
  ```html
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; connect-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; object-src 'none'; base-uri 'none'; form-action 'none';">
  ```
- [ ] Masaüstü ve mobil uyumlu (**WhatsApp/e-posta üzerinden telefonda bile açılabilen**) gömülü CSS'li Türkçe çevrimdışı çözücü arayüzünü oluştur:
  - Üst rozet: **"%100 Çevrimdışı Çözücü — İnternet Gerektirmez"**
  - Maskelenebilir/gösterilebilir anahtar giriş alanı (`minlength="16"`, 4'lü blok boşluk/tire temizleme desteği) ve `>= 44px` dokunma hedefli **"Belgeyi Çöz ve İndir"** butonu
  - Çözme sırasında yükleniyor göstergesi; başarıda orijinal dosya adı/boyutu ve güvenli indirme onayı; yanlış anahtar veya bozulmuş pakette sade Türkçe hata kartı
  - `prefers-color-scheme` ile otomatik koyu/açık tema uyumu ve WCAG AA+ kontrast.

### 4.3. HTML Paketleyici Çekirdek Modülü (`src/core/htmlPackager.ts`)
- [ ] `packageToOfflineHtml(kdocBytes: Uint8Array, options?: { documentLabel?: string }): string` fonksiyonunu yaz: ham `.kdoc` yükünü güvenli Base64 olarak göm (ör. `<script id="kilitdoc-payload" type="application/octet-stream">...</script>`), `</script>` ve HTML özel karakter kaçışıyla XSS/injection riskini tamamen kapat.
- [ ] `extractKdocFromHtml(html: string): Uint8Array` yardımcı fonksiyonunu yaz (hem otomatik çapraz testler hem B Kişisinin `.kdoc.html` dosyasını isterse masaüstü KilitDoc ile açabilmesi için).
- [ ] `src/core/index.ts` üzerinden `packageToOfflineHtml` ve `extractKdocFromHtml` fonksiyonlarını dışa aktar; üretilen HTML'de `http://`, `https://`, `fetch(`, `XMLHttpRequest` veya harici kaynak referansı bulunmadığını doğrulayan güvenlik kontrolü ekle.

### 4.4. A Kişisi UI ve IPC Çıktı Formatı Seçicisi Entegrasyonu
- [ ] `src/shared/ipc-types.ts` ve `src/main/ipc.ts` içinde `kilitdoc:encrypt-file` isteğine `outputFormat: 'kdoc' | 'kdoc-html'` (varsayılan `'kdoc'`) alanını ekle; `'kdoc-html'` seçiliyse `sealKdoc` sonrası `packageToOfflineHtml` ile sarıp `.kdoc.html` uzantısıyla atomik yaz.
- [ ] `src/ui/components/EncryptOptions.tsx` bileşenine net iki seçenekli format seçicisi ekle:
  - **`.kdoc` — Standart Kapsayıcı** *(KilitDoc kurulu alıcılar için en küçük dosya boyutu)*
  - **`.kdoc.html` — Sıfır-Kurulum Çevrimdışı Paket** *(Alıcıda uygulama yoksa; bilgisayar veya telefon tarayıcısında internetsiz açılır)*

### 4.5. Çapraz Uyumluluk Testleri (`tests/htmlPackager.test.ts`)
- [ ] Birim ve entegrasyon testlerini yaz: `sealKdoc` → `packageToOfflineHtml` → CSP meta etiketi birebir kontrolü, sıfır harici URL kontrolü, `extractKdocFromHtml` ile bayt-bayt `.kdoc` geri kazanımı.
- [ ] Gömülü çözücü fonksiyonunu (`@noble/hashes` `2.5.0` Argon2id + Web Crypto `SubtleCrypto` AES-256-GCM) doğrudan test ederek masaüstünde üretilen `.kdoc` yükünün aynı anahtarla bayt-bayt çözüldüğünü, yanlış anahtarda ve 1-bit bozulmuş yükte reddedildiğini doğrula.
- [ ] Üretilen gerçek bir `.kdoc.html` dosyasını tarayıcı DevTools **Offline** modunda açarak sıfır ağ isteği (Network sekmesi: 0 request) ve kayıpsız indirmeyi doğrula.

---

## 5. 4 Temel İlke Kontrol Noktaları

- **(i) Güvenlik:** Zorunlu CSP (`default-src 'none'; connect-src 'none'; form-action 'none'`) dış ağ çıkışını tarayıcı motoru düzeyinde imkânsız kılar; 54B AAD başlık ve 16B GCM Auth Tag koruması `.kdoc` ile %100 aynıdır; `</script>` kaçışı XSS'i önler; çözme sonrası `Uint8Array` tamponları sıfırlanır.
- **(ii) Performans ve Hız:** Gömülü çözücü yalnızca gerekli Argon2id alt modülünü içeren tree-shaken paket olarak derlenir; büyük dosyalarda Base64 çözme parçalı (chunked) yapılır; Web Crypto AES-256-GCM tarayıcıda donanım hızlandırmalı çalışır.
- **(iii) Kullanıcı Deneyimi (UX):** B Kişisi hiçbir program kurmadan WhatsApp/e-posta ekindeki `.kdoc.html` dosyasına telefonda bile tıklayıp tek anahtarla orijinal belgeyi indirebilir; A Kişisi tek tıkla hedef alıcıya uygun formatı seçer.
- **(iv) Front-End Tasarım Kalitesi:** Gömülü `.kdoc.html` sayfası KilitDoc tasarım dilini yansıtır; mobilde yatay taşma yapmaz, otomatik koyu/açık tema destekler ve WCAG AA+ kontrast sunar.

---

## 6. Kabul Ölçütleri (DoD), Doğrulama ve Commit Şablonu

### Kabul Ölçütleri (Definition of Done)
- [ ] `src/core/htmlPackager.ts` `.kdoc` ikili verisini tek parça, sıfır-kurulum `.kdoc.html` paketine dönüştürüyor ve zorunlu CSP etiketini eksiksiz içeriyor.
- [ ] `@noble/hashes` `2.5.0` Argon2id + Web Crypto `SubtleCrypto` AES-256-GCM çözücüsü, masaüstünde Node.js `v24.17.0` ile şifrelenen `.kdoc` yükünü bayt-bayt doğrulayarak çözüyor.
- [ ] A Kişisi ekranında `.kdoc` / `.kdoc.html` format seçimi çalışıyor; internet kapalı tarayıcıda açılan `.kdoc.html` dosyası 0 ağ isteğiyle orijinal belgeyi indiriyor.
- [ ] `tests/htmlPackager.test.ts`, `typecheck`, `lint` ve `build` sıfır hata ile geçiyor.

### Yerel Doğrulama Komutları (Windows PowerShell)
```powershell
npm.cmd run typecheck
npm.cmd run lint
npm.cmd exec -- vitest run tests/htmlPackager.test.ts
npm.cmd run build
```

### GitHub Commit Şablonu
```text
feat(faz-5): cevrimdisi .kdoc.html sifir-kurulum cozucu paketi ve UI secicisi

- @noble/hashes 2.5.0 Argon2id + SubtleCrypto AES-256-GCM gomulu tarayici cozucusu eklendi
- Siki CSP ag yalitimli, mobil uyumlu Turkce HTML sablonu ve src/core/htmlPackager.ts yazildi
- A Kisisi arayuzune .kdoc/.kdoc.html format secicisi ve capraz uyumluluk testleri eklendi
```
