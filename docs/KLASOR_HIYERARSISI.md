# 🏗️ Klasör Hiyerarşisi

Bu belge, **KilitDoc** projesinin dizin mimarisini, her klasörün sorumluluk sınırlarını, dosya adlandırma kurallarını ve projenin **Aşama C–F** boyunca nasıl genişleyeceğini açıklar.

---

## 1. Güncel Dizin Ağacı (Aşama A–B)

```text
kilitdoc/
├── README.md                        # Proje ana tanıtım ve giriş sayfası
├── KAPAK_SAYFASI.md                 # Resmi akademik proje kapak sayfası ve onay çizelgesi
├── PROJE_MAKALESI.md                # Akademik proje makalesi (Aşama B)
├── SECURITY.md                      # Kriptografik güvenlik politikası ve sıfır-bilgi ilkeleri
├── CONTRIBUTING.md                  # Geliştirme ve faz bazlı katkı kuralları
├── LICENSE                          # MIT Lisansı (2026, 13thpersonAI)
├── .gitignore                       # Git tarafından yoksayılacak dosya ve dizin kuralları
├── docs/                            # Proje dokümantasyonu
│   ├── DOKUMANTASYON_YAPISI.md      # Dokümantasyon haritası ve bakım ilkeleri
│   ├── KLASOR_HIYERARSISI.md        # Dizin mimarisi ve adlandırma standartları
│   ├── GITHUB_YAPISI.md             # GitHub depo, dal, commit ve sürüm yönetimi rehberi
│   └── KULLANIM_SENARYOLARI.md      # A kişisinden B kişisine uçtan uca kullanım senaryoları
├── roadmap/                         # Aşama C faz bazlı geliştirme yol haritası dizini
│   └── .gitkeep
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

## 2. Dizin Sorumlulukları ve Aşama C–F Genişleme Planı

| Dizin | Sorumluluk Alanı | Mevcut Durum (Aşama A–B) | Aşama C–F'de Nasıl Dolacak? |
| :--- | :--- | :--- | :--- |
| **`/` (Kök Dizin)** | Projenin giriş, akademik kapak, makale, lisans, güvenlik, katkı ve Git yapılandırma dosyaları | Tamamlandı (`README.md`, `KAPAK_SAYFASI.md`, `PROJE_MAKALESI.md`, `SECURITY.md`, `CONTRIBUTING.md`, `LICENSE`, `.gitignore`) | **Aşama D–F:** Seçilen teknoloji yığınına göre bağımlılık/derleme yapılandırma dosyaları (ör. `pyproject.toml`, `package.json` veya `Cargo.toml`) eklenecektir. |
| **`docs/`** | Teknik ve süreçsel proje dokümantasyonu | Tamamlandı (4 temel doküman) | **Aşama D–F:** `.kdoc` ikili kapsayıcı formatı teknik şartnamesi, API/CLI kullanım kılavuzu ve son kullanıcı kılavuzu eklenecektir. |
| **`roadmap/`** | Aşama C kapsamında oluşturulacak faz bazlı geliştirme planları | İskelet hazır (`.gitkeep`) | **Aşama C:** `faz-1.md`, `faz-2.md`, `faz-3.md` gibi faz dosyaları, iş paketleri, zaman çizelgesi ve kabul ölçütleri eklenecektir. |
| **`src/core/`** | Arayüzden tamamen bağımsız kriptografi ve kapsayıcı motoru | İskelet hazır (`.gitkeep`) | **Aşama D:** CSPRNG 16+ karakter (varsayılan 20) anahtar üreteci, Argon2id KDF modülü, AES-256-GCM şifreleme/çözme motoru, `.kdoc` paketleyici/ayrıştırıcı ve dosya uzantısı doğrulayıcı kodları eklenecektir. |
| **`src/ui/`** | Kullanıcı etkileşimi ve çevrimdışı görüntüleme katmanı | İskelet hazır (`.gitkeep`) | **Aşama D:** Yerel masaüstü/web arayüzü, tek seferlik anahtar gösterim (*View-Once*) ekranı, sürükle-bırak belge yükleme bileşeni ve opsiyonel çevrimdışı `.kdoc.html` şablon çözücüsü eklenecektir. |
| **`tests/`** | Otomatik doğrulama, güvenlik ve regresyon testleri | İskelet hazır (`.gitkeep`) | **Aşama E:** Birim testleri, `.pdf`/`.docx`/`.txt` uçtan uca şifreleme-çözme testleri, yanlış anahtar ve bozuk/değiştirilmiş `.kdoc` reddetme testleri, bilinen kriptografik test vektörleri eklenecektir. |
| **`assets/`** | Görsel ve sunum varlıkları | İskelet hazır (`.gitkeep`) | **Aşama D–F:** Mimari diyagramlar, ekran görüntüleri, proje logosu ve akademik sunum görselleri eklenecektir. |
| **`samples/`** | Test amaçlı sentetik örnek belgeler | İskelet hazır (`.gitkeep`) | **Aşama D–E:** Kişisel/gizli veri içermeyen küçük boyutlu örnek `.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv` test dosyaları eklenecektir. |

---

## 3. Mimari Ayrım İlkesi (`src/core` vs `src/ui`)

KilitDoc kaynak kodları, bakım kolaylığı ve güvenlik denetlenebilirliği amacıyla iki net katmana ayrılmıştır:

1. **Çekirdek Katman (`src/core/`):**
   - Kriptografik işlemlerin tamamı burada yer alır.
   - Herhangi bir UI çerçevesine, ağ kütüphanesine veya harici servise bağımlı olamaz.
   - Bağımsız olarak test edilebilir ve denetlenebilir olmalıdır.
2. **Arayüz Katmanı (`src/ui/`):**
   - Yalnızca kullanıcı etkileşimini (dosya seçimi, tek seferlik anahtar gösterimi, kopyalama uyarısı, çözme ekranı) yönetir.
   - Kriptografik hesaplama yapmaz; tüm işlemleri `src/core/` API'si üzerinden yürütür.

---

## 4. Dosya ve Dizin Adlandırma Kuralları

- **Kök Akademik / Standart Dosyalar:** `BÜYÜK_HARF_ALT_ÇİZGİ.md` biçiminde adlandırılır (`README.md`, `KAPAK_SAYFASI.md`, `PROJE_MAKALESI.md`, `SECURITY.md`, `CONTRIBUTING.md`).
- **Dokümantasyon Dosyaları (`docs/`):** Türkçe ASCII karakterlerle `BÜYÜK_HARF_ALT_ÇİZGİ.md` biçiminde adlandırılır (`DOKUMANTASYON_YAPISI.md`, `KLASOR_HIYERARSISI.md`, `GITHUB_YAPISI.md`, `KULLANIM_SENARYOLARI.md`).
- **Yol Haritası Dosyaları (`roadmap/`):** Küçük harf ve tire (`kebab-case`) kullanılır (`faz-1.md`, `faz-2.md` vb.).
- **Kaynak Kod ve Test Dosyaları (`src/`, `tests/`):** Seçilen programlama dilinin standart adlandırma kuralına (`snake_case` veya `kebab-case`) uyulur; Türkçe karakter ve boşluk kullanılmaz.
- **`.gitkeep` Dosyaları:** Git boş dizinleri izlemediği için Aşama C–F dizinlerini korumak amacıyla yerleştirilmiştir. İlgili dizine gerçek içerik eklendiğinde `.gitkeep` dosyası kaldırılabilir.

---

## İlgili Belgeler

- [README.md](../README.md)
- [docs/DOKUMANTASYON_YAPISI.md](./DOKUMANTASYON_YAPISI.md)
- [docs/GITHUB_YAPISI.md](./GITHUB_YAPISI.md)
- [CONTRIBUTING.md](../CONTRIBUTING.md)
