# 🗂️ Dokümantasyon Yapısı

Bu belge, **KilitDoc** projesinde yer alan tüm dokümanların amacını, hedef okuyucu kitlesini, Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü proje onay çizelgesindeki (**A–F**) karşılıklarını ve dokümantasyon bakım ilkelerini tanımlar.

---

## 1. Dokümantasyon Envanteri ve Aşama Eşleştirmesi

| Dosya Yolu | Doküman Adı | Temel Amacı | Hedef Okuyucu | İlgili Aşama | Durum |
| :--- | :--- | :--- | :--- | :---: | :---: |
| [README.md](../README.md) | Proje Giriş Sayfası | Projenin hızlı özeti, çalışma prensibi, A–F onay durumu, klasör ağacı, GitHub bağlantıları ve dokümantasyon haritası | Danışman, değerlendirici, kullanıcı, geliştirici | **A** *(ve sürekli güncel)* | ✅ Hazır |
| [KAPAK_SAYFASI.md](../KAPAK_SAYFASI.md) | Akademik Kapak Sayfası | Kurumsal kimlik bilgileri, öğrenci/danışman bilgi şablonu, dijital erişim bağlantıları ve A–F danışman onay çizelgesi | Danışman, bölüm/kurul değerlendiricisi | **A** | ✅ Hazır |
| [PROJE_MAKALESI.md](../PROJE_MAKALESI.md) | Akademik Proje Makalesi | Problem tanımı, çözüm mimarisi (`AES-256-GCM` + `Argon2id`), hedef kitle, kazanımlar, tehdit modeli ve karşılaştırmalı değerlendirme | Danışman, akademik jüri, araştırmacı | **B** | ✅ Hazır *(İncelemeye Hazır)* |
| [docs/DOKUMANTASYON_YAPISI.md](./DOKUMANTASYON_YAPISI.md) | Dokümantasyon Yapısı | Tüm belgelerin envanteri, sorumluluk sınırları ve güncelleme politikaları | Danışman, geliştirici | **A** | ✅ Hazır |
| [docs/KLASOR_HIYERARSISI.md](./KLASOR_HIYERARSISI.md) | Klasör Hiyerarşisi | Dizin sorumlulukları, adlandırma kuralları ve Aşama C–F genişleme planı | Geliştirici, danışman | **A** | ✅ Hazır |
| [docs/GITHUB_YAPISI.md](./GITHUB_YAPISI.md) | GitHub Yapısı ve Yönetimi | Depo adresi, dal stratejisi, Conventional Commits, Issue/PR ve sürüm etiketleme standartları | Geliştirici, danışman | **A** | ✅ Hazır |
| [docs/KULLANIM_SENARYOLARI.md](./KULLANIM_SENARYOLARI.md) | Kullanım Senaryoları | A kişisinden B kişisine E-posta, WhatsApp, USB paylaşımı ve hata/güvenlik senaryoları | Son kullanıcı, test uzmanı, danışman | **A** *(D–E'de genişler)* | ✅ Hazır |
| [SECURITY.md](../SECURITY.md) | Güvenlik Politikası | Sıfır-bilgi (*zero-knowledge*) taahhüdü, tek seferlik anahtar politikası ve güvenlik açığı bildirim süreci | Güvenlik araştırmacısı, kullanıcı, geliştirici | **A** | ✅ Hazır |
| [CONTRIBUTING.md](../CONTRIBUTING.md) | Katkı Rehberi | Faz bazlı geliştirme kuralları, PR kontrol listesi, kod ve dokümantasyon standartları | Geliştirici | **A** | ✅ Hazır |
| [LICENSE](../LICENSE) | Lisans Belgesi | MIT Lisansı yasal kullanım koşulları (2026, `13thpersonAI`) | Tüm kullanıcılar ve kurumlar | **A** | ✅ Hazır |
| [roadmap/YOL_HARITASI.md](../roadmap/YOL_HARITASI.md) | Ana Yol Haritası | Faz faz TODO takip tablosu, 4 temel ilke matrisi ve token dostu ayrı sohbet çalıştırma protokolü | Danışman, geliştirici, AI ajanlar | **C** | ✅ Hazır *(İncelemeye Hazır)* |
| [roadmap/TEKNOLOJI_YIGINI.md](../roadmap/TEKNOLOJI_YIGINI.md) | Kilitli Teknoloji Yığını | Doğrulanmış teknoloji sürümleri, kriptografi motoru gerekçesi, Electron/CSP sertleştirmesi ve PowerShell komutları | Danışman, geliştirici | **C** | ✅ Hazır *(İncelemeye Hazır)* |
| `roadmap/faz-1.md` .. `faz-6.md` | Token Dostu Faz Dosyaları | Bağlam şişmesini önleyen, her biri tek bir sohbette uygulanabilir 6 bağımsız TODO geliştirme planı | Geliştirici, AI ajanlar | **C** | ✅ Hazır *(İncelemeye Hazır)* |
| [AGENTS.md](../AGENTS.md), `.cursor/rules/*`, `.agents/rules/*` | AI Kural Dosyaları | 4 temel ilkeyi (Güvenlik, Performans/Hız, UX, Front-End Tasarım Kalitesi) zorunlu kılan bağlayıcı kural seti | AI kodlama asistanları, danışman | **C** | ✅ Hazır *(İncelemeye Hazır)* |

---

## 2. Okuma Sırası Önerileri

### 2.1. Danışman ve Akademik Değerlendiriciler İçin
1. [KAPAK_SAYFASI.md](../KAPAK_SAYFASI.md) — Kurumsal bilgiler ve A–F onay çizelgesi
2. [README.md](../README.md) — Genel proje görünümü ve mimari özet
3. [PROJE_MAKALESI.md](../PROJE_MAKALESI.md) — Problem tanımı, çözüm mimarisi, hedef kitle, kazanımlar ve teknik derinlik
4. [docs/KLASOR_HIYERARSISI.md](./KLASOR_HIYERARSISI.md) ve [docs/GITHUB_YAPISI.md](./GITHUB_YAPISI.md) — Mühendislik ve sürüm yönetimi standartları
5. [docs/KULLANIM_SENARYOLARI.md](./KULLANIM_SENARYOLARI.md) — Gerçek dünya kullanım akışları

### 2.2. Geliştiriciler İçin
1. [README.md](../README.md) — Proje özeti ve dizin haritası
2. [docs/KLASOR_HIYERARSISI.md](./KLASOR_HIYERARSISI.md) — Hangi kodun nereye yazılacağı
3. [SECURITY.md](../SECURITY.md) — Kriptografi ve sıfır-bilgi tasarım kuralları
4. [CONTRIBUTING.md](../CONTRIBUTING.md) ve [docs/GITHUB_YAPISI.md](./GITHUB_YAPISI.md) — Dal, commit ve PR kuralları

---

## 3. Dokümantasyon Bakım ve Güncelleme İlkeleri

1. **Tek Doğruluk Kaynağı (Single Source of Truth):**
   - Klasör ağacında veya temel mimaride bir değişiklik yapıldığında [README.md](../README.md) ve [docs/KLASOR_HIYERARSISI.md](./KLASOR_HIYERARSISI.md) aynı commit/PR içinde güncellenir.
   - Aşama ilerlemeleri (A → F) tamamlandıkça [README.md](../README.md) ve [KAPAK_SAYFASI.md](../KAPAK_SAYFASI.md) onay tabloları eş zamanlı olarak güncellenir.
2. **Dil ve Biçim Birliği:**
   - Tüm belgeler açık, resmi ve tutarlı **Türkçe** ile yazılır.
   - Teknik kavramların ilk geçtiği yerde parantez içinde standart İngilizce terimi belirtilir (ör. *kimlik doğrulamalı şifreleme (AEAD)*).
3. **Bağlantı Bütünlüğü:**
   - Depo içi bağlantılar mutlaka **göreli yollar** (`../README.md`, `./GITHUB_YAPISI.md` vb.) ile verilir; böylece hem yerel ortamda hem GitHub üzerinde sorunsuz çalışır.
   - Dış GitHub bağlantılarının tamamı resmi depo adresi olan `https://github.com/13thpersonAI/kilitdoc` tabanını kullanır.
4. **Gizlilik Kuralı:**
   - Hiçbir dokümanda gerçek öğrenci/kişi verileri, gerçek şifreleme anahtarları veya gizli belgelerin içerikleri yer almaz. Örneklerde yalnızca sentetik değerler kullanılır.

---

## İlgili Belgeler

- [README.md](../README.md)
- [KAPAK_SAYFASI.md](../KAPAK_SAYFASI.md)
- [docs/KLASOR_HIYERARSISI.md](./KLASOR_HIYERARSISI.md)
- [docs/GITHUB_YAPISI.md](./GITHUB_YAPISI.md)
