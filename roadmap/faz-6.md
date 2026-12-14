# Faz 6 — Kapsamlı Test Paketi, Performans Kıyaslamaları ve Yerel Paketleme Doğrulaması

## 1. Faz Kimliği & Hedef

| Alan | Değer |
| :--- | :--- |
| **Faz Sırası** | `6 / 6` (Aşama E Test Güvencesi & Aşama D(b)–D(c) Yerel Ayağa Kaldırma Hazırlığı) |
| **Ön Koşul** | Faz 1–5'in tamamı (`src/core`, `src/main`, `src/ui`, `.kdoc.html` paketleyici) tamamlanmış. |
| **Tahmini Kapsam** | `samples/{ornek-sozlesme.pdf,ornek-rapor.docx,ornek-not.txt,ornek-tablo.csv}`, `tests/{helpers/syntheticData.ts,crypto-security.test.ts,e2e-edge.test.ts,benchmark.test.ts}` (~8 dosya) |
| **Ana Hedef** | KilitDoc'un kriptografik güvenliğini, uç durum dayanıklılığını, `.kdoc` ↔ `.kdoc.html` çapraz tutarlılığını, performans hedeflerini ve yerel Electron derlemesinin hatasız çalışmasını otomatik testlerle kanıtlamak. |

> **Ayrı Sohbet Başlatma Komutu:**  
> `KilitDoc Faz 6'yı uygula. Yalnızca roadmap/faz-6.md ve Bağlam Okuma Listesi'ndeki dosyaları oku; sentetik test dosyalarını, kapsamlı Vitest/benchmark testlerini yaz ve tüm doğrulama kapılarını çalıştırıp raporla.`

---

## 2. Token Dostu Bağlam Okuma Listesi

Bu fazda bağlam şişmesini önlemek için yapay zekâ **yalnızca** şu 5 dosyayı okumalıdır:
1. `roadmap/faz-6.md` *(bu görev listesi)*
2. `src/core/index.ts` *(tüm dışa aktarılan kripto, View-Once, fileHandler ve htmlPackager imzaları)*
3. `src/core/container.ts` *(54B Big-Endian başlık ofsetleri, AAD ve GCM Tag konumu — bit-flip/truncation testleri için)*
4. `package.json` *(`typecheck`, `lint`, `test`, `build`, `dev` betikleri ve kilitli bağımlılık sürümleri)*
5. `SECURITY.md` *(doğrulanacak sıfır-bilgi, View-Once ve kurcalama koruması ilkeleri)*

---

## 3. Bu Fazdaki Kilitli Teknolojiler ve Sürümler

| Teknoloji / Paket | Kilitli Sürüm | Kullanım Amacı |
| :--- | :---: | :--- |
| **Vitest** | `5.1.2` | Birim, entegrasyon, uç durum, çapraz uyumluluk ve performans kıyaslama koşucusu |
| **`@noble/hashes` & Web Crypto (`SubtleCrypto`)** | `2.5.0` / Yerleşik | `.kdoc` ↔ `.kdoc.html` çapraz kriptografik doğrulama ve SHA-256 bayt-bayt eşleşme |
| **Node.js / npm** | `v24.17.0` / `11.13.0` | Yerleşik `node:crypto`, `performance.now()`, `monitorEventLoopDelay` ile performans ölçümü |
| **TypeScript / ESLint / Vite / Electron** | `7.0.2` / `10.17.0` / `8.4.3` / `45.7.0` | Tam statik analiz, tip denetimi, üretim derlemesi ve yerel uygulama smoke-testi |

---

## 4. Adım Adım TODO Görev Listesi

### 4.1. Sentetik (Kişisel Veri İçermeyen) Test Belgeleri (`samples/`)
- [x] `samples/` klasörüne gerçek kişisel veya kurumsal veri içermeyen küçük, geçerli sentetik test dosyaları oluştur ve `samples/.gitkeep` dosyasını kaldır:
  - `samples/ornek-sozlesme.pdf` (geçerli minimal PDF 1.4 yapısı)
  - `samples/ornek-rapor.docx` (geçerli minimal OOXML/ZIP `.docx` yapısı)
  - `samples/ornek-not.txt` (UTF-8 Türkçe metin)
  - `samples/ornek-tablo.csv` (sentetik satır/sütun veri tablosu)
- [x] `tests/helpers/syntheticData.ts` yardımcısını yaz: **25 MB** sentetik ikili test yükünü (ve `1 MB` / `10 MB` varyantlarını) test çalışma zamanında deterministik üreten fonksiyon ekle; 25 MB ham dosyayı Git deposuna koyma, geçici dosya kullanılırsa `afterAll` içinde sil.

### 4.2. Kriptografik Güvenlik ve View-Once Testleri (`tests/crypto-security.test.ts`)
- [x] **CSPRNG Benzersizlik & Politika:** Arka arkaya **10.000** anahtar üret ve `Set.size === 10000` (0 çakışma) olduğunu doğrula; `< 16` ve `> 32` karakter isteklerinin reddedildiğini, varsayılan uzunluğun `20` olduğunu ve Shannon entropisinin/karakter dağılımının hedeflenen eşiği karşıladığını test et.
- [x] **View-Once & Bellek Sıfırlama:** `ViewOnceKeyManager` üzerinden ilk okumanın anahtarı döndüğünü, ikinci okumanın `KEY_ALREADY_CONSUMED` ile reddedildiğini ve `confirmAndDestroy` / `destroyAll` sonrası dahili `Buffer`/`Uint8Array` tamponunun tamamen `0x00` baytlarına sıfırlandığını doğrula.
- [x] **IND-CPA & Tuz/Nonce Tekilliği:** Aynı belge ve aynı anahtarla ardışık 2 şifrelemenin farklı 16B `salt`, farklı 12B `nonce` ve tamamen farklı ciphertext ürettiğini kanıtla.

### 4.3. Uçtan Uca Belge & Uç Durum Testleri (`tests/e2e-edge.test.ts`)
- [x] **Çoklu Format SHA-256 Bayt-Bayt Eşleşme:** `samples/` içindeki `.pdf`, `.docx`, `.txt`, `.csv` dosyalarını uçtan uca şifrele → çöz; orijinal ve çözülen baytların SHA-256 özetlerinin birebir aynı olduğunu, `originalName` ve `mimeType` alanlarının korunduğunu, şifreli `.kdoc` içinde düz dosya adının sızmadığını doğrula.
- [x] **Kurcalama ve Bozulma Reddi (Negatif Test Matrisi):** Aşağıdaki 6 senaryonun tamamında çözme işleminin hatayla reddedildiğini ve sıfır düz metin sızdırıldığını doğrula:
  - Yanlış anahtar (**tek karakter farkı** dâhil)
  - Ciphertext içinde **1-bit bozulma** (bit-flip)
  - 54B AAD başlığında **1-bit değiştirme**
  - 16B GCM Auth Tag içinde **1-bit bozulma**
  - Kesilmiş (*truncated*) `.kdoc` dosyası
  - Geçersiz `Magic Bytes` veya rastgele ikili çöp veri
- [x] **Özel Uç Durumlar:** Boş (`0` bayt) dosya davranışı (tanımlı politika gereği güvenli reddi veya kontrollü işlenmesi), path traversal içeren meta adı (`../../evil.pdf`) temizliği ve **Türkçe/Unicode dosya adları** (`Şifreli_Sözleşme_2026_ğüşıöçİ.pdf`) ile kayıpsız gidiş-dönüş testi.
- [x] **`.kdoc` ↔ `.kdoc.html` Çapraz Tutarlılık:** Aynı sentetik belgeyi masaüstü çekirdeğiyle şifreleyip `.kdoc.html` paketine dönüştür; tarayıcı çözücü motorunun (`@noble/hashes` `2.5.0` + Web Crypto `SubtleCrypto`) aynı anahtarla birebir aynı SHA-256 özetli belgeyi çözdüğünü, CSP etiketinin eksiksiz olduğunu ve 1-bit bozulmuş paketi reddettiğini doğrula.

### 4.4. Performans Kıyaslamaları (`tests/benchmark.test.ts`)
- [x] **Argon2id Maliyet Ölçümü:** Varsayılan `m=65536 KiB, t=3, p=1` ile Argon2id anahtar türetme süresini ölç (hedef **`200–500 ms`**) ve ortalama/min/maks sonuçlarını konsolda yapılandırılmış tablo olarak raporla.
- [x] **Dosya Boyutu Ölçekleme:** `1 MB`, `10 MB` ve `25 MB` sentetik dosyalar için şifreleme ve çözme sürelerini (`ms` ve `MB/s`) ölç; makul üst süre eşikleriyle regresyon kontrolü ekle.
- [x] **UI / Ana İş Parçacığı Tepki Süresi:** `perf_hooks.monitorEventLoopDelay` kullanarak asenkron Argon2id ve 10 MB şifreleme sırasında Node/Electron olay döngüsünün bloklanmadığını (maksimum gecikme eşiğinin altında kaldığını) doğrula.

### 4.5. Statik Analiz, Derleme ve Yerel Ayağa Kaldırma Kontrol Listesi (Aşama D(b)–D(c))
- [x] Katı tip denetimi (`npm.cmd run typecheck`) ve ESLint `10.17.0` (`npm.cmd run lint`) komutlarını sıfır hata ile geçir.
- [x] Tüm Vitest birim, uç durum, çapraz uyumluluk ve benchmark testlerini (`npm.cmd run test`) %100 başarıyla çalıştır.
- [x] Üretim derlemesini (`npm.cmd run build`) hatasız al ve Electron `45.7.0` uygulamasını yerel ortamda ayağa kaldırarak uçtan uca smoke-test kontrol listesini doğrula:
  - Pencere çevrimdışı/ağsız ve sıfır konsol hatasıyla açılıyor (`contextIsolation: true`, `nodeIntegration: false`)
  - A Kişisi `samples/ornek-sozlesme.pdf` dosyasını hem `.kdoc` hem `.kdoc.html` olarak şifreleyip View-Once onayını ve 30 sn pano sayacını tamamlıyor
  - B Kişisi `.kdoc` dosyasını uygulamada, `.kdoc.html` dosyasını internetsiz tarayıcıda çözüp SHA-256 özeti birebir aynı olan orijinal PDF'i geri alıyor.

---

## 5. 4 Temel İlke Kontrol Noktaları

- **(i) Güvenlik:** 10.000 CSPRNG benzersizlik, View-Once bellek sıfırlama, 6'lı negatif tahrifat matrisi ve `.kdoc.html` CSP/çapraz bütünlük otomatik testlerle sabitlenir; `samples/` içinde gerçek kişisel veri kesinlikle bulunmaz.
- **(ii) Performans ve Hız:** Argon2id `200–500 ms` hedefi, 1/10/25 MB şifreleme-çözme akış hızları ve `monitorEventLoopDelay` ile UI ana iş parçacığı tepki süresi sayısal olarak ölçülür.
- **(iii) Kullanıcı Deneyimi (UX):** Türkçe/Unicode dosya adları, yanlış anahtar, bozuk dosya ve boş dosya uç durumlarının kullanıcıya anlaşılır, güvenli davranış üretmesi testle garanti altına alınır.
- **(iv) Front-End Tasarım Kalitesi:** Üretim derlemesi ve yerel Electron smoke-testi ile A/B akışları, tema geçişi ve erişilebilirlikte son görsel/işlevsel regresyon denetimi tamamlanır.

---

## 6. Kabul Ölçütleri (DoD), Doğrulama ve Commit Şablonu

### Kabul Ölçütleri (Definition of Done)
- [x] `samples/` içinde kişisel veri içermeyen `.pdf`, `.docx`, `.txt`, `.csv` sentetik belgeleri hazır; 25 MB test yükü çalışma zamanında üretilip temizleniyor.
- [x] `tests/` altındaki tüm kriptografi, View-Once, uç durum, `.kdoc` ↔ `.kdoc.html` çapraz tutarlılık ve benchmark testleri Vitest `5.1.2` ile %100 geçiyor.
- [x] `typecheck`, `lint`, `test` ve `build` sıfır hatayla tamamlanıyor; yerel Electron smoke-test akışı eksiksiz doğrulandı.

### Yerel Doğrulama Komutları (Windows PowerShell)
```powershell
npm.cmd run typecheck
npm.cmd run lint
npm.cmd run test
npm.cmd run build
```

### GitHub Commit Şablonu
```text
feat(faz-6): kapsamli kripto/uc-durum testleri, benchmark ve yerel paket dogrulamasi

- Sentetik samples/ test belgeleri ve 25 MB calisma zamani ureticisi eklendi
- 10.000 CSPRNG benzersizlik, View-Once sifirlama, 6'li tahrifat matrisi ve .kdoc/.kdoc.html capraz testleri yazildi
- Argon2id (200-500 ms), 1/10/25 MB hiz, event-loop lag benchmarklari ve yerel build dogrulamasi tamamlandi
```
