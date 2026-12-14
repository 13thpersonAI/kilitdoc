# Faz 4 — Modern Yerel Kullanıcı Arayüzü (`src/ui`): A & B Kişisi Akışları ve Tasarım Sistemi

## 1. Faz Kimliği & Hedef

| Alan | Değer |
| :--- | :--- |
| **Faz Sırası** | `4 / 6` (Yerel Masaüstü Kullanıcı Arayüzü ve Tasarım Sistemi) |
| **Ön Koşul** | Faz 1 (Electron/React iskeleti), Faz 2 (`src/core` kripto motoru) ve Faz 3 (`src/main` dar IPC köprüsü + `ViewOnceKeyManager`) tamamlanmış. |
| **Tahmini Kapsam** | `src/ui/styles/theme.css`, `src/ui/components/{HeaderBar,ThemeToggle,KeyDisplay,FileDropzone,EncryptOptions,ViewOnceKeyModal,DecryptView,StatusBanner}.tsx`, `src/ui/App.tsx` (~10 dosya) |
| **Ana Hedef** | `window.kilitdoc` preload API'si üzerinden çalışan; studio-kalite, %100 çevrimdışı, en fazla 3 adımda tamamlanan **A Kişisi (Şifrele)** ve **B Kişisi (Çöz)** akışlarını, View-Once Anahtar Kasasını ve WCAG AA+ erişilebilirliğini teslim etmek. |

> **Ayrı Sohbet Başlatma Komutu:**  
> `KilitDoc Faz 4'ü uygula. Yalnızca roadmap/faz-4.md ve Bağlam Okuma Listesi'ndeki dosyaları oku; src/core kripto mantığına veya .kdoc.html paketleyiciye dokunma.`

---

## 2. Token Dostu Bağlam Okuma Listesi

Bu fazda bağlam şişmesini önlemek için yapay zekâ **yalnızca** şu 5 dosyayı okumalıdır:
1. `roadmap/faz-4.md` *(bu görev listesi)*
2. `src/shared/ipc-types.ts` *(5 dar IPC kanalı, `OperationProgress` ve hata kodları)*
3. `src/main/preload.ts` *(`window.kilitdoc` köprü imzaları ve `onProgress` aboneliği)*
4. `docs/KULLANIM_SENARYOLARI.md` *(A ve B kişisi etkileşim adımları ve Türkçe mikro metin tonu)*
5. `SECURITY.md` *(View-Once, 30 sn pano temizleme ve sıfır kalıcılık kuralları)*

---

## 3. Bu Fazdaki Kilitli Teknolojiler ve Sürümler

| Teknoloji / Paket | Kilitli Sürüm | Kullanım Amacı |
| :--- | :---: | :--- |
| **React & React DOM** | `19.3.1` | Bileşen tabanlı yerel arayüz, durum yönetimi ve erişilebilir modal/akış kontrolü |
| **Tailwind CSS & `@tailwindcss/vite`** | `4.3.5` | `@theme` tasarım token'ları, koyu/açık tema değişkenleri ve duyarlı düzen |
| **`lucide-react`** | `1.91.0` | Yerel paketli vektör ikonlar (kilit, kalkan, göz, kopyala, dosya türleri; sıfır CDN) |
| **TypeScript / Vite** | `7.0.2` / `8.4.3` | Katı tipli bileşenler (`strict: true`), hızlı yerel geliştirme ve üretim derlemesi |
| **Electron / ESLint** | `45.7.0` / `10.17.0` | `preload` IPC entegrasyonu ve statik kod kalite denetimi |

---

## 4. Adım Adım TODO Görev Listesi

### 4.1. Studio-Kalite Tasarım Sistemi ve Tema Altyapısı (`src/ui/styles/theme.css`)
- [x] Tailwind CSS `4.3.5` `@theme` blokları ile tasarım token'larını tanımla: yüzey katmanları (`--color-bg`, `--color-surface`, `--color-elevated`), vurgu/durum renkleri (`primary`, `success`, `warning`, `danger`), kenarlık, köşe yarıçapı ve ince gölge skalası.
- [x] Koyu (varsayılan) ve açık tema geçişini (`ThemeToggle`) `data-theme="dark" | "light"` üzerinden uygula; her iki temada tüm metin, etiket ve butonlarda **WCAG AA+** (`>= 4.5:1`) kontrast oranını garanti et.
- [x] Anahtar gösterimi için yüksek okunabilirlikli yerel monospace sınıfı (`tabular-nums`, `0/O` ve `1/l/I` görsel ayrışımı) ve **4'lü blok gruplama** bileşeni (`KeyDisplay`) yaz (ör. `Ab3! - Xk9@ - ...`); kopyalama aksiyonunda gruplama ayracı olmadan **temiz ham anahtar** kopyalansın.
- [x] Üst çubuğu (`HeaderBar`) oluştur: **"Belge Şifrele (A Kişisi)"** ve **"Belge Çöz (B Kişisi)"** mod sekmeleri (`role="tablist"`), tema düğmesi ve kalıcı **"%100 Çevrimdışı / Sunucusuz"** güvenlik durum rozeti.
- [x] Net **3 Adım İlerleme Göstergesi** (`StepIndicator`: `1. Belge Seç` → `2. Ayarlar / Anahtar` → `3. Sonuç`) ve yalnızca yerel sistem/gömülü font yığını tanımla (harici CDN font/ikon çağrısı kesinlikle yok).

### 4.2. A Kişisi Akışı — Belge Şifreleme (En Fazla 3 Adım)
- [x] **Adım 1 (`FileDropzone`):** Sürükle-bırak alanı ve `window.kilitdoc.selectFile({ mode: 'encrypt' })` tetikleyicisiyle `.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv` belgelerini al; sürükle-bırak yolu için Electron `45.7.0` uyumlu `webUtils.getPathForFile` preload köprüsünü kullan; desteklenmeyen uzantıda anlık Türkçe doğrulama mesajı göster; seçilen dosyanın adı, boyutu ve tür ikonunu kart olarak sergile.
- [x] **Adım 2 (`EncryptOptions`):** Anahtar uzunluğu seçicisi (`16–32`, varsayılan `20`, canlı entropi bit göstergesi), alfabe profili (varsayılan `readable-safe`) ve opsiyonel **anonim dış ad** (`belge_<hex>.kdoc`) anahtarını sade kartta sun; *"Belgeyi Şifrele ve Anahtar Üret"* birincil aksiyonunu ekle.
- [x] **Adım 3 (İlerleme ve Çıktı):** `window.kilitdoc.onProgress` olayını dinleyerek aşamalı (`reading` → `deriving-key` → `encrypting` → `writing` → `done`) bloklamayan ilerleme göstergesini sun; tamamlanınca kaydedilen `.kdoc` yolunu göster ve derhâl `ViewOnceKeyModal` penceresini aç.

### 4.3. Tek Seferlik Anahtar Kasası Modalı (`ViewOnceKeyModal.tsx`)
- [x] Şifreleme yanıtındaki `oneTimeKey` değerini `KeyDisplay` ile **4'lü blok** formatında, net güvenlik uyarısıyla (*"Bu anahtar yalnızca 1 kez gösterilir ve hiçbir yere kaydedilmez."*) sergile.
- [x] **Tek Tıkla Kopyala** butonunu ekle (`kilitdoc:copy-key` IPC köprüsü ile gruplama ayracı olmadan temiz ham anahtarı kopyala) ve kopyalama anında başlayan **30 saniyelik pano otomatik temizleme geri sayım sayacını** (isteğe bağlı *"Panoyu Şimdi Temizle"* / `kilitdoc:clear-clipboard` butonuyla) göster.
- [x] Modalın `ESC` tuşu, arka plan tıklaması veya üst kapatma simgesiyle kapanmasını kesinlikle engelle; yalnızca *"Anahtarı güvenli şekilde kaydettim, bellekten sil"* onay kutusu işaretlendiğinde etkinleşen **"Onayla ve Bellekten Sil"** butonuyla kapat, `kilitdoc:confirm-key-viewed` çağır ve React state'indeki anahtar referansını anında `""` ile sıfırla.

### 4.4. B Kişisi Akışı — Belge Çözme (En Fazla 3 Adım)
- [x] **Adım 1 (`.kdoc` Seçimi):** `.kdoc` dosyasını sürükle-bırak veya `selectFile({ mode: 'decrypt' })` ile seç; dosya adını ve boyutunu özet kartta göster.
- [x] **Adım 2 (Anahtar Girişi):** Maskelenebilir/gösterilebilir (`password` ↔ `text` göz ikonu) anahtar alanını yaz; yapıştırma sırasında 4'lü blok boşluk/tirelerini kontrollü temizleme seçeneği ve minimum `16` karakter doğrulaması ekle; *"Belgeyi Yerel Olarak Çöz"* butonunu bağla.
- [x] **Adım 3 (Çözme, Kayıt ve Hata Ekranı):** `decryptFile` + `onProgress` ile çözme ilerlemesini göster; başarıda geri yüklenen **orijinal dosya adı** ve kayıt konumuyla temiz başarı ekranı sun, ardından giriş alanındaki anahtarı anında temizle.
- [x] `AUTH_FAILED`, `INVALID_FORMAT`, `CORRUPTED_CONTAINER` ve `INTEGRITY_MISMATCH` hata kodlarını teknik yığın izi göstermeden sade, yönlendirici Türkçe hata kartına (`StatusBanner`) dönüştür; yanlış anahtar sonrasında seçili `.kdoc` dosyasını kaybetmeden anahtar girişini temizleyip anında yeniden denemeye izin ver.
- [x] Başarı ekranına **"Yeni Belge Çöz"** sıfırlama butonunu ekle ve mod geçişlerinde (A ↔ B) hassas form state'lerini temizle.

### 4.5. Erişilebilirlik (A11y) ve Durum Tamlığı
- [x] Tüm sekmeler, sürükle-bırak alanları, anahtar kontrolleri ve butonlarda tam klavye gezintisi (`Tab`, `Shift+Tab`, `Enter`, `Space`) ve görünür `:focus-visible` halkası sağla.
- [x] `ViewOnceKeyModal` içinde **odak yakalama (focus trap)**, `role="dialog"`, `aria-modal="true"`, `aria-labelledby` ve canlı durum duyuruları için `aria-live="polite"` / `aria-live="assertive"` özniteliklerini uygula.
- [x] Her akışta boş (*empty*), yükleniyor (*loading*), başarı (*success*) ve hata (*error*) durumlarını eksiksiz tasarla; `src/ui/` içinde `node:crypto` veya doğrudan kriptografi hesabı bulunmadığını doğrula.

---

## 5. 4 Temel İlke Kontrol Noktaları

- **(i) Güvenlik:** `localStorage`, `sessionStorage`, `IndexedDB` veya `console.log` içine anahtar/dosya içeriği yazılmaz; View-Once onaylandığında hem React state hem `ViewOnceKeyManager` RAM tamponu sıfırlanır; 30 sn pano temizleme geri sayımı aktiftir; sıfır harici CDN/font/ağ isteği.
- **(ii) Performans ve Hız:** Ağır KDF ve AEAD işlemleri ana süreçte asenkron çalıştığından UI ana iş parçacığı donmaz; ilerleme çubuğu ve geri sayım sayacı `60 FPS` akıcılığında kalır; `onProgress` dinleyicileri `useEffect` temizliğinde güvenle kaldırılır.
- **(iii) Kullanıcı Deneyimi (UX):** A ve B akışları en fazla 3 net adımda tamamlanır; teknik kriptografi terimleri anlaşılır Türkçe mikro metinlerle sunulur; yanlış anahtar/bozuk dosya durumları sakin, eyleme dönük mesajlarla yönetilir.
- **(iv) Front-End Tasarım Kalitesi:** Koyu/açık temada tutarlı yüzey hiyerarşisi, WCAG AA+ kontrast, 4'lü blok monospace anahtar sunumu, net görsel ağırlık dağılımı ve gereksiz kalabalıktan arındırılmış studio-kalite düzen.

---

## 6. Kabul Ölçütleri (DoD), Doğrulama ve Commit Şablonu

### Kabul Ölçütleri (Definition of Done)
- [x] `src/ui/` altında `App.tsx`, `theme.css` ve tüm A/B akışı bileşenleri tamamlandı; hiçbir UI dosyası doğrudan `node:crypto` veya dosya sistemi API'si içermiyor.
- [x] Üst sekme geçişi, koyu/açık tema anahtarı ve **"%100 Çevrimdışı / Sunucusuz"** durum göstergesi eksiksiz çalışıyor.
- [x] A Kişisi en fazla 3 adımda belge şifreleyebiliyor; `ViewOnceKeyModal` onay kutusu olmadan kapanmıyor, ham anahtar kopyalıyor ve 30 sn pano temizleme sayacını çalıştırıyor.
- [x] B Kişisi en fazla 3 adımda `.kdoc` dosyasını çözüp orijinal adıyla kaydediyor; yanlış anahtar veya bozuk dosyada sade Türkçe hata ekranı gösteriyor.
- [x] Klavye gezintisi, modal odak yakalama, `typecheck`, `lint` ve `build` sıfır hata ile geçiyor.

### Yerel Doğrulama Komutları (Windows PowerShell)
```powershell
npm.cmd run typecheck
npm.cmd run lint
npm.cmd run build
npm.cmd run dev
```

### GitHub Commit Şablonu
```text
feat(faz-4): yerel A/B kisi akislari, View-Once kasasi ve tasarim sistemi

- Tailwind CSS 4.3.5 @theme tokenlari, koyu/acik tema ve 4'lu blok KeyDisplay eklendi
- 3 adimli A Kisisi sifreleme, View-Once onayli anahtar kasasi ve 30 sn pano sayaci kuruldu
- 3 adimli B Kisisi cozme akisi, Turkce hata ekranlari ve WCAG AA+ erisilebilirlik tamamlandi
```
