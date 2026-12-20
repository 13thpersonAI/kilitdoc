# 🔐 KilitDoc

### Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi

**T.C. Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü**

[![GitHub Repo](https://img.shields.io/badge/GitHub-13thpersonAI%2Fkilitdoc-181717?style=flat-square&logo=github)](https://github.com/13thpersonAI/kilitdoc)
[![Lisans: MIT](https://img.shields.io/badge/Lisans-MIT-2ea44f?style=flat-square)](./LICENSE)
[![Proje Aşaması](https://img.shields.io/badge/A%C5%9Fama-A%2C%20B%2C%20C%20%26%20D%20Tamamland%C4%B1-0969da?style=flat-square)](#proje-gelistirme-asamalari)
[![Çalışma Modeli](https://img.shields.io/badge/%C3%87al%C4%B1%C5%9Fma%20Modeli-Yerel%20%2F%20Sunucusuz%20%2F%20Zero--Knowledge-6f42c1?style=flat-square)](./SECURITY.md)
[![Kriptografi](https://img.shields.io/badge/Kriptografi-AES--256--GCM%20%2B%20Argon2id-d73a49?style=flat-square)](./PROJE_MAKALESI.md)

---

## 📌 Proje Özeti

**KilitDoc**, bireylerin ve kurumların hassas belgelerini (**PDF** `.pdf`, **Word** `.docx`, `.doc`, **Metin** `.txt`, `.md`, `.rtf`, `.csv`) hiçbir bulut sunucusuna, üçüncü taraf hizmete veya internet bağlantısına ihtiyaç duymadan **tamamen yerel (offline / serverless / zero-knowledge)** olarak şifreleyip paylaşabilmesini sağlayan modern bir güvenli belge şifreleme sistemidir.

Sistem, her şifreleme işleminde kriptografik olarak güvenli rastgele sayı üreteci (**CSPRNG**) ile **en az 16 karakter uzunluğunda (varsayılan 20 karakter)** eşsiz bir anahtar üretir. Üretilen bu anahtar göndericiye (**A kişisi**) **yalnızca bir kez (View-Once)** gösterilir; diske, veritabanına, günlük (log) dosyalarına veya herhangi bir sunucuya kesinlikle kaydedilmez. Şifrelenen belge, tüm kriptografik doğrulama üst verilerini kendi içinde taşıyan **`.kdoc`** kapsayıcı formatında (veya alıcının tarayıcısında tamamen çevrimdışı açılabilen opsiyonel **`.kdoc.html`** formatında) üretilir.

### 🔄 Temel Çalışma Prensibi

```mermaid
flowchart LR
    A["A Kişisi (Gönderici): Belgeyi seçer (.pdf, .docx, .txt)"] --> B["Yerel KilitDoc Motoru: CSPRNG 16+ karakter anahtar + Argon2id + AES-256-GCM"]
    B --> C["Tek Seferlik Gösterim (View-Once): Anahtar yalnızca 1 kez gösterilir, kaydedilmez"]
    B --> D["Taşınabilir Şifreli Paket: .kdoc veya .kdoc.html (Doğrulama üst verisi gömülü)"]
    D --> E["Aktarım Kanalı: E-posta, WhatsApp veya USB Flash Bellek"]
    C -. "Ayrı ve Güvenli Kanaldan İletim" .-> F["B Kişisi (Alıcı): Doğru anahtarı girer ve belgeyi yerel çözer"]
    E --> F
```

1. **Belge Seçimi ve Şifreleme (A Kişisi):** Gönderici, KilitDoc uygulamasında koruyacağı belgeyi seçer. Uygulama, CSPRNG ile en az 16 karakterlik (varsayılan 20 karakter) benzersiz bir anahtar üretir ve belgeyi **Argon2id** anahtar türetme + **AES-256-GCM** kimlik doğrulamalı şifreleme algoritmalarıyla yerel bellekte şifreler.
2. **Tek Seferlik Anahtar Gösterimi (View-Once):** Üretilen anahtar A kişisine yalnızca 1 defa gösterilir. Kopyalama veya güvenli not alma işlemi sonrasında anahtar bellekten silinir; hiçbir kalıcı depolama alanına yazılmaz.
3. **Kanaldan Bağımsız Taşıma:** Oluşturulan `.kdoc` (veya opsiyonel `.kdoc.html`) dosyası; **e-posta**, **WhatsApp**, **USB flash bellek** veya herhangi bir dosya aktarım ortamı üzerinden güvenle gönderilebilir.
4. **Yerel Doğrulama ve Çözme (B Kişisi):** Alıcı dosyayı açtığında yalnızca doğru anahtarı girerek bütünlüğü doğrulanmış orijinal belgeye çevrimdışı olarak erişir. Yanlış anahtar girilmesi veya dosyanın değiştirilmesi durumunda şifre çözme işlemi kriptografik olarak reddedilir.

---

## 🎯 Desteklenen Dosya Türleri ve Temel Özellikler

| Özellik | Detay |
| :--- | :--- |
| **Desteklenen Belge Formatları** | PDF (`.pdf`), Word (`.docx`, `.doc`), Metin (`.txt`, `.md`, `.rtf`, `.csv`) |
| **Çalışma Mimarisi** | %100 Yerel / Sunucusuz (Offline, Serverless, Zero-Knowledge) |
| **Anahtar Üretimi** | CSPRNG tabanlı, en az 16 karakter (varsayılan 20 karakter) eşsiz rastgele anahtar |
| **Anahtar Gizliliği** | Yalnızca 1 kez gösterim (*View-Once*); sıfır disk/sunucu kaydı |
| **Şifreleme & KDF** | **AES-256-GCM** veya **Çift Kaskad (`AES-256-GCM` + `ChaCha20-Poly1305` + `HKDF-SHA-512`)** + **Argon2id** (`64 / 128 / 256 MiB` profilleri) |
| **Ultra Pro v2.0 Kalkanları** | **Keyfile 2FA** (512-bit `.kkey` üretici), **PADME** dosya boyutu gizleme, **Windows DWM Ekran Görüntüsü/Kaydı Koruması**, **Çevrimdışı SVG QR Kod**, **Anti-Brute-Force** bekleme ve **Canlı Kriptografi Öz-Testi (6/6 KAT)** |
| **Çıktı Paket Formatları** | Doğrulama üst verisi gömülü `.kdoc` kapsayıcı + opsiyonel çevrimdışı `.kdoc.html` çözücü |
| **Taşıma Kanalları** | E-posta, WhatsApp, USB Flash Bellek, yerel ağ ve bulut paylaşım bağlantıları |

---

<a id="proje-gelistirme-asamalari"></a>

## 📊 Proje Geliştirme Aşamaları ve Onay Durumu

Aşağıdaki tablo, **Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü** proje onay çizelgesindeki **A–F** aşamalarının güncel durumunu göstermektedir:

| Aşama | Aşama Başlığı ve Kapsam Alt Maddeleri | İlgili Çıktılar / Dizinler | Durum |
| :---: | :--- | :--- | :---: |
| **A** | **Proje Dosyası Hazırlığı:** Kapak sayfası, klasör hiyerarşisi, GitHub bağlantıları ve dokümantasyon yapısının eksiksiz oluşturulması | [KAPAK_SAYFASI.md](./KAPAK_SAYFASI.md), [docs/](./docs/DOKUMANTASYON_YAPISI.md), [SECURITY.md](./SECURITY.md), [CONTRIBUTING.md](./CONTRIBUTING.md), [LICENSE](./LICENSE) | ✅ Tamamlandı *(İncelemeye Hazır)* |
| **B** | **Proje Makalesi Kapsamı:** Problem tanımı, çözüm mimarisi, hedef kitle, kazanımlar, kriptografik tasarım, güvenlik analizi ve karşılaştırmalı değerlendirme | [PROJE_MAKALESI.md](./PROJE_MAKALESI.md) | ✅ Tamamlandı *(İncelemeye Hazır)* |
| **C** | **Yol Haritası (Roadmap) & AI Kuralları:** Faz faz TODO (`.md`), kilitli teknoloji sürümleri, token dostu ayrı faz dosyaları (`faz-1.md`..`faz-6.md`), 4 temel ilke (Güvenlik, Performans/Hız, UX, Front-End Tasarım) ve `.cursor/rules` + `.agents/rules` + GitHub akışı | [roadmap/YOL_HARITASI.md](./roadmap/YOL_HARITASI.md), [roadmap/TEKNOLOJI_YIGINI.md](./roadmap/TEKNOLOJI_YIGINI.md), [AGENTS.md](./AGENTS.md), `.cursor/rules/`, `.agents/rules/` | ✅ Tamamlandı *(İncelemeye Hazır)* |
| **D** | **Fazların Sırayla Çalıştırılması ve Uygulama Geliştirme:** Her faz ayrı sohbette çalıştırıldı (`Faz 1`–`Faz 6`); kriptografi çekirdeği (`src/core/`), güvenli Electron kabuğu (`src/main/`), yerel UI (`src/ui/`), `.kdoc`/`.kdoc.html` çözücü, yerel açılış (`1.03s`) ve **91/91** fonksiyonel/uç-durum testi doğrulandı | [docs/ASAMA_D_DOGRULAMA_RAPORU.md](./docs/ASAMA_D_DOGRULAMA_RAPORU.md), `src/`, `tests/`, `samples/` | ✅ Tamamlandı *(İncelemeye Hazır)* |
| **E** | **Test, Doğrulama ve Güvenlik Denetimi:** Birim testleri, entegrasyon testleri, kriptografik test vektörleri, bozulmuş dosya ve yanlış anahtar senaryoları | `tests/`, `samples/` | 📋 Planlandı |
| **F** | **Sonuçlandırma, Paketleme ve Sunum:** Sürüm paketlemesi, son kullanıcı kılavuzu, akademik sunum materyalleri ve nihai teslim | [Releases](https://github.com/13thpersonAI/kilitdoc/releases), `assets/` | 📋 Planlandı |

---

## 📂 Klasör Hiyerarşisi

Depodaki tüm dosya ve dizinlerin güncel, birebir yapısı aşağıda sunulmuştur. Her dizinin görev tanımı ve sonraki aşamalardaki kullanım esasları [docs/KLASOR_HIYERARSISI.md](./docs/KLASOR_HIYERARSISI.md) dosyasında detaylandırılmıştır.

```text
kilitdoc/
├── README.md                        # Proje ana tanıtım ve giriş sayfası
├── KAPAK_SAYFASI.md                 # Resmi akademik proje kapak sayfası ve onay çizelgesi
├── PROJE_MAKALESI.md                # Akademik proje makalesi (Aşama B)
├── AGENTS.md                        # Merkezi AI kodlama asistanı giriş rehberi (Aşama C)
├── SECURITY.md                      # Kriptografik güvenlik politikası ve sıfır-bilgi ilkeleri
├── CONTRIBUTING.md                  # Geliştirme ve faz bazlı katkı kuralları
├── LICENSE                          # MIT Lisansı (2026, 13thpersonAI)
├── .gitignore                       # Git tarafından yoksayılacak dosya ve dizin kuralları
├── .cursor/rules/                   # Cursor AI bağlayıcı kural dosyaları (4 temel ilke)
│   ├── 00-genel-mimari-ve-token-dostu-calisma.mdc
│   ├── 01-guvenlik.mdc
│   ├── 02-performans-ve-hiz.mdc
│   ├── 03-kullanici-deneyimi-ux.mdc
│   └── 04-frontend-tasarim-kalitesi.mdc
├── .agents/rules/                   # Çoklu ajan / Antigravity kural dosyaları (4 temel ilke)
│   ├── 00-genel-mimari.md
│   ├── 01-guvenlik.md
│   ├── 02-performans-ve-hiz.md
│   ├── 03-kullanici-deneyimi-ux.md
│   └── 04-frontend-tasarim-kalitesi.md
├── docs/                            # Proje dokümantasyonu
│   ├── DOKUMANTASYON_YAPISI.md      # Dokümantasyon haritası ve bakım ilkeleri
│   ├── KLASOR_HIYERARSISI.md        # Dizin mimarisi ve adlandırma standartları
│   ├── GITHUB_YAPISI.md             # GitHub depo, dal, commit ve sürüm yönetimi rehberi
│   └── KULLANIM_SENARYOLARI.md      # A kişisinden B kişisine uçtan uca kullanım senaryoları
├── roadmap/                         # Aşama C token dostu faz bazlı yol haritası dizini
│   ├── YOL_HARITASI.md              # Ana yol haritası, 4 ilke matrisi ve faz takip tablosu
│   ├── TEKNOLOJI_YIGINI.md          # Kilitlenmiş teknoloji sürümleri ve mimari kararlar
│   ├── faz-1.md                     # Faz 1: Altyapı, Electron güvenlik kabuğu ve Vite/React/Tailwind
│   ├── faz-2.md                     # Faz 2: Kriptografi çekirdeği (CSPRNG, Argon2id, AES-256-GCM, .kdoc)
│   ├── faz-3.md                     # Faz 3: View-Once, bellek temizleme, güvenli IPC ve dosya yöneticisi
│   ├── faz-4.md                     # Faz 4: Yerel kullanıcı arayüzü ve tasarım sistemi
│   ├── faz-5.md                     # Faz 5: Opsiyonel çevrimdışı .kdoc.html sıfır-kurulum çözücü
│   └── faz-6.md                     # Faz 6: Kapsamlı test paketi, performans ve yerel paketleme
├── src/                             # Aşama D uygulama kaynak kodları dizini
│   ├── core/                        # Kriptografi çekirdeği (AES-256-GCM, Argon2id, CSPRNG, .kdoc)
│   │   └── .gitkeep
│   └── ui/                          # Yerel kullanıcı arayüzü ve çevrimdışı .kdoc.html çözücü
│       └── .gitkeep
├── tests/                           # Aşama E birim, entegrasyon ve kriptografik test dizini
│   └── .gitkeep
├── assets/                          # Görseller, diyagramlar ve kurumsal/proje medya varlıkları
│   └── .gitkeep
└── samples/                         # Kişisel veri içermeyen sentetik test belgeleri (.pdf, .docx, .txt)
    └── .gitkeep
```

---

## 🔗 GitHub Bağlantıları

| Kaynak | GitHub Bağlantısı | Açıklama |
| :--- | :--- | :--- |
| **Ana Depo** | [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc) | Projenin resmi kaynak kodu ve dokümantasyon deposu |
| **Kapak Sayfası** | [KAPAK_SAYFASI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/KAPAK_SAYFASI.md) | Akademik kapak sayfası ve danışman onay çizelgesi |
| **Proje Makalesi** | [PROJE_MAKALESI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/PROJE_MAKALESI.md) | Aşama B kapsamındaki kapsamlı akademik proje makalesi |
| **Yol Haritası (Aşama C)** | [roadmap/YOL_HARITASI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/roadmap/YOL_HARITASI.md) | Token dostu 6 fazlık TODO yol haritası ve 4 temel ilke matrisi |
| **Teknoloji Yığını (Aşama C)** | [roadmap/TEKNOLOJI_YIGINI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/roadmap/TEKNOLOJI_YIGINI.md) | Doğrulanmış kilitli teknoloji sürümleri ve mimari kararlar |
| **AI Kuralları (`.cursor/rules`)** | [.cursor/rules/](https://github.com/13thpersonAI/kilitdoc/tree/main/.cursor/rules) | 4 temel ilkeyi (Güvenlik, Performans, UX, Tasarım) zorlayan AI kuralları |
| **Dokümantasyon** | [docs/](https://github.com/13thpersonAI/kilitdoc/tree/main/docs) | Mimari, klasör, GitHub ve kullanım senaryosu dokümanları |
| **Issues (Görev & Hata Takibi)** | [Issues](https://github.com/13thpersonAI/kilitdoc/issues) | Faz görevleri, hata bildirimleri ve geliştirme önerileri |
| **Commits (İşlem Geçmişi)** | [Commits](https://github.com/13thpersonAI/kilitdoc/commits/main) | Ana dal üzerindeki tüm versiyon değişiklik geçmişi |
| **Pull Requests (Birleştirme İstekleri)** | [Pull Requests](https://github.com/13thpersonAI/kilitdoc/pulls) | Faz bazlı kod inceleme ve birleştirme süreçleri |

---

## 🗺️ Dokümantasyon Haritası

Proje kapsamındaki tüm temel belgelere aşağıdaki göreli bağlantılardan doğrudan erişilebilir:

- 📄 **[KAPAK_SAYFASI.md](./KAPAK_SAYFASI.md)** — Resmi akademik kapak sayfası, öğrenci/danışman bilgi tablosu ve A–F onay çizelgesi.
- 📚 **[PROJE_MAKALESI.md](./PROJE_MAKALESI.md)** — Problem tanımı, çözüm mimarisi, hedef kitle, kazanımlar, kriptografik tasarım ve güvenlik değerlendirmesi.
- 🗺️ **[roadmap/YOL_HARITASI.md](./roadmap/YOL_HARITASI.md)** — Aşama C ana yol haritası, token dostu `faz-1.md`..`faz-6.md` planı ve 4 temel ilke öncelik matrisi.
- ⚙️ **[roadmap/TEKNOLOJI_YIGINI.md](./roadmap/TEKNOLOJI_YIGINI.md)** — Doğrulanmış ve kilitlenmiş teknoloji sürümleri, Electron/CSP sertleştirmesi ve PowerShell komut standartları.
- 🤖 **[AGENTS.md](./AGENTS.md)** — Merkezi AI kodlama asistanı rehberi, `.cursor/rules/` ve `.agents/rules/` haritası.
- ✅ **[docs/ASAMA_D_DOGRULAMA_RAPORU.md](./docs/ASAMA_D_DOGRULAMA_RAPORU.md)** — Aşama D (D-a/D-b/D-c) ayrı sohbet kayıtları, yerel Electron açılış doğrulaması, 91/91 test ve performans sonuçları.
- 🗂️ **[docs/DOKUMANTASYON_YAPISI.md](./docs/DOKUMANTASYON_YAPISI.md)** — Tüm proje belgelerinin kapsamı, hedef kitlesi, aşama eşleştirmesi ve güncelleme ilkeleri.
- 🏗️ **[docs/KLASOR_HIYERARSISI.md](./docs/KLASOR_HIYERARSISI.md)** — Dizin sorumlulukları, dosya adlandırma kuralları ve Aşama C–F genişleme planı.
- 🌿 **[docs/GITHUB_YAPISI.md](./docs/GITHUB_YAPISI.md)** — Dal (branch) stratejisi, Conventional Commits standardı, Issue/PR yönetimi ve sürüm etiketleme rehberi.
- 🧭 **[docs/KULLANIM_SENARYOLARI.md](./docs/KULLANIM_SENARYOLARI.md)** — E-posta, WhatsApp ve USB bellek üzerinden belge paylaşımı ile hata/güvenlik senaryoları.
- 🛡️ **[SECURITY.md](./SECURITY.md)** — Kriptografik güvenlik politikası, sıfır-bilgi (*zero-knowledge*) taahhüdü ve zafiyet bildirim süreci.
- 🤝 **[CONTRIBUTING.md](./CONTRIBUTING.md)** — Geliştirme iş akışı, kod kalitesi ve faz bazlı katkı standartları.
- ⚖️ **[LICENSE](./LICENSE)** — MIT Lisansı tam metni.

---

## 📜 Lisans

Bu proje **MIT Lisansı** altında lisanslanmıştır. Ayrıntılı koşullar için [LICENSE](./LICENSE) dosyasına bakınız.
