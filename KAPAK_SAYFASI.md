<div align="center">

# T.C.
# BARTIN ÜNİVERSİTESİ
## BARTIN MESLEK YÜKSEKOKULU
### ELEKTRONİK VE OTOMASYON BÖLÜMÜ

---

<br/>

# PROJE DOSYASI KAPAK SAYFASI

## **KilitDoc**
### Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi

*Yerel Çalışan, Sıfır-Bilgi (Zero-Knowledge) Esaslı, AES-256-GCM + Argon2id Tabanlı Taşınabilir Belge Koruma Mimarisi*

<br/>

**Proje Kodu / Kısa Adı:** `KilitDoc`  
**Akademik Yıl:** 2026–2027

</div>

---

## 1. Öğrenci ve Danışman Bilgileri

| Bilgi Alanı | Değer |
| :--- | :--- |
| **Üniversite** | T.C. Bartın Üniversitesi |
| **Birim** | Bartın Meslek Yüksekokulu |
| **Bölüm** | Elektronik ve Otomasyon Bölümü |
| **Proje Adı** | KilitDoc — Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi |
| **Proje Kısa Adı / Kodu** | `KilitDoc` |
| **Öğrenci Adı Soyadı** | `[Öğrenci Adı Soyadı]` |
| **Öğrenci Numarası** | `[Öğrenci Numarası]` |
| **Danışman Öğretim Elemanı** | `[Danışman Öğretim Elemanı Unvan / Adı Soyadı]` |
| **Akademik Yıl / Dönem** | 2026–2027 |
| **Teslim / Güncelleme Tarihi** | `[GG.AA.YYYY]` |

> **Not:** Köşeli parantez (`[...]`) içindeki alanlar, resmi çıktı veya danışman teslimi öncesinde öğrenci tarafından gerçek bilgilerle doldurulmak üzere şablon olarak bırakılmıştır.

---

## 2. GitHub ve Dijital Erişim Bağlantıları

| Dijital Kaynak | URL / Göreli Bağlantı |
| :--- | :--- |
| **GitHub Ana Deposu** | [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc) |
| **GitHub Hesabı** | [https://github.com/13thpersonAI](https://github.com/13thpersonAI) |
| **Proje Ana Sayfası (README)** | [https://github.com/13thpersonAI/kilitdoc/blob/main/README.md](https://github.com/13thpersonAI/kilitdoc/blob/main/README.md) · ([Yerel](./README.md)) |
| **Kapak Sayfası** | [https://github.com/13thpersonAI/kilitdoc/blob/main/KAPAK_SAYFASI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/KAPAK_SAYFASI.md) · ([Yerel](./KAPAK_SAYFASI.md)) |
| **Proje Makalesi (Aşama B)** | [https://github.com/13thpersonAI/kilitdoc/blob/main/PROJE_MAKALESI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/PROJE_MAKALESI.md) · ([Yerel](./PROJE_MAKALESI.md)) |
| **Yol Haritası (Aşama C)** | [https://github.com/13thpersonAI/kilitdoc/blob/main/roadmap/YOL_HARITASI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/roadmap/YOL_HARITASI.md) · ([Yerel](./roadmap/YOL_HARITASI.md)) |
| **Teknoloji Yığını (Aşama C)** | [https://github.com/13thpersonAI/kilitdoc/blob/main/roadmap/TEKNOLOJI_YIGINI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/roadmap/TEKNOLOJI_YIGINI.md) · ([Yerel](./roadmap/TEKNOLOJI_YIGINI.md)) |
| **AI Kural Dosyaları (`.cursor/rules`)** | [https://github.com/13thpersonAI/kilitdoc/tree/main/.cursor/rules](https://github.com/13thpersonAI/kilitdoc/tree/main/.cursor/rules) · ([Yerel](./AGENTS.md)) |
| **Dokümantasyon Dizini** | [https://github.com/13thpersonAI/kilitdoc/tree/main/docs](https://github.com/13thpersonAI/kilitdoc/tree/main/docs) · ([Yerel](./docs/DOKUMANTASYON_YAPISI.md)) |
| **Güvenlik Politikası** | [https://github.com/13thpersonAI/kilitdoc/blob/main/SECURITY.md](https://github.com/13thpersonAI/kilitdoc/blob/main/SECURITY.md) · ([Yerel](./SECURITY.md)) |
| **Issues (Görev Takibi)** | [https://github.com/13thpersonAI/kilitdoc/issues](https://github.com/13thpersonAI/kilitdoc/issues) |
| **Commits (Değişiklik Geçmişi)** | [https://github.com/13thpersonAI/kilitdoc/commits/main](https://github.com/13thpersonAI/kilitdoc/commits/main) |
| **Pull Requests** | [https://github.com/13thpersonAI/kilitdoc/pulls](https://github.com/13thpersonAI/kilitdoc/pulls) |

---

## 3. Proje Özeti

**KilitDoc**, günümüzde e-posta, anlık mesajlaşma uygulamaları (WhatsApp vb.) ve taşınabilir bellekler (USB flash bellek) aracılığıyla aktarılan hassas belgelerin üçüncü taraflarca yetkisiz erişime uğramasını engellemek amacıyla tasarlanan, **tamamen yerel ve sunucusuz (offline / serverless / zero-knowledge)** bir belge şifreleme sistemidir.

Sistem; **PDF** (`.pdf`), **Word** (`.docx`, `.doc`) ve **Metin** (`.txt`, `.md`, `.rtf`, `.csv`) dosyalarını destekler. Gönderici (**A kişisi**) bir belgeyi şifrelediğinde, sistem **CSPRNG** kullanarak en az **16 karakter** (varsayılan **20 karakter**) uzunluğunda eşsiz bir rastgele anahtar üretir ve bu anahtarı göndericiye **yalnızca bir defa (View-Once)** gösterir. Anahtar hiçbir aşamada yerel diske, günlük dosyalarına veya uzak bir sunucuya kaydedilmez. Belge; **Argon2id** anahtar türetme fonksiyonu ve **AES-256-GCM** kimlik doğrulamalı şifreleme algoritması kullanılarak, tüm kriptografik üst verileri kendi bünyesinde barındıran **`.kdoc`** kapsayıcı formatına (veya alıcının tarayıcısında çevrimdışı çalışabilen opsiyonel **`.kdoc.html`** formatına) dönüştürülür. Alıcı (**B kişisi**), dosyayı hangi kanaldan almış olursa olsun, yalnızca doğru anahtarı girerek orijinal içeriği yerel ortamında güvenle çözüp açabilir.

---

## 4. A–F Proje Aşamaları Kontrol ve Danışman Onay Çizelgesi

Bu çizelge, proje sürecinin **Aşama A'dan Aşama F'ye** kadar planlı, denetlenebilir ve danışman onaylı biçimde yürütülmesi için hazırlanmıştır:

| Aşama | Kontrol Sorusu / Aşama Kapsamı | Referans Doküman / Dizin | Hazırlık Durumu | Danışman Onayı | Tarih |
| :---: | :--- | :--- | :---: | :---: | :---: |
| **A** | **Proje dosyası hazır mı?** Kapak sayfası, klasör hiyerarşisi, GitHub bağlantıları ve dokümantasyon yapısı eksiksiz oluşturulmuş mu? | [README.md](./README.md), [KAPAK_SAYFASI.md](./KAPAK_SAYFASI.md), [docs/](./docs/DOKUMANTASYON_YAPISI.md) | ✅ Tamamlandı *(İncelemeye Hazır)* | ☐ Onaylandı / ☐ Revizyon | `[GG.AA.YYYY]` |
| **B** | **Projenin ne olduğunu anlatan makale kapsamı tam anlatabilmiş mi?** `PROJE_MAKALESI.md` dosyasında problem tanımı, çözüm mimarisi, hedef kitle ve kazanımlar açıkça ifade edilmiş mi? | [PROJE_MAKALESI.md](./PROJE_MAKALESI.md) | ✅ Tamamlandı *(İncelemeye Hazır)* | ☐ Onaylandı / ☐ Revizyon | `[GG.AA.YYYY]` |
| **C** | **Yol Haritası (Roadmap) hazır mı?** Faz faz TODO `.md` dosyaları (`faz-1.md`..`faz-6.md`), kilitli teknoloji sürümleri, token dostu yapı, 4 temel ilke (Güvenlik, Performans/Hız, UX, Front-End Tasarım) ve AI kuralları (`.cursor/rules`) ile GitHub akışı hazırlanmış mı? | [roadmap/YOL_HARITASI.md](./roadmap/YOL_HARITASI.md), [roadmap/TEKNOLOJI_YIGINI.md](./roadmap/TEKNOLOJI_YIGINI.md), [AGENTS.md](./AGENTS.md) | ✅ Tamamlandı *(İncelemeye Hazır)* | ☐ Onaylandı / ☐ Revizyon | `[GG.AA.YYYY]` |
| **D** | **Fazlar sırayla çalıştırılmış mı?** Her faz ayrı sohbette çalıştırılıp sistem yerelde hatasız ayağa kaldırılmış, fonksiyonel ve uç durum testleri (**91/91**) yapılmış mı? | [docs/ASAMA_D_DOGRULAMA_RAPORU.md](./docs/ASAMA_D_DOGRULAMA_RAPORU.md), `src/`, `tests/`, `samples/` | ✅ Tamamlandı *(İncelemeye Hazır)* | ☐ Onaylandı / ☐ Revizyon | `[GG.AA.YYYY]` |
| **E** | **Test ve doğrulama yapıldı mı?** Birim/entegrasyon testleri, kriptografik test vektörleri, yanlış anahtar ve bozuk dosya senaryoları doğrulandı mı? | `tests/`, `samples/` | 📋 Planlandı | ☐ Onaylandı / ☐ Revizyon | `[GG.AA.YYYY]` |
| **F** | **Sonuçlandırma ve teslim tamamlandı mı?** Sürüm paketlemesi, son rapor, sunum materyalleri ve GitHub sürüm yayını tamamlandı mı? | `assets/`, [Releases](https://github.com/13thpersonAI/kilitdoc/releases) | 📋 Planlandı | ☐ Onaylandı / ☐ Revizyon | `[GG.AA.YYYY]` |

---

## 5. İmza ve Onay Bloğu

| Rol | Ad Soyad / Unvan | İmza | Tarih |
| :--- | :--- | :---: | :---: |
| **Proje Öğrencisi** | `[Öğrenci Adı Soyadı]` (`[Öğrenci Numarası]`) | __________________ | `[GG.AA.YYYY]` |
| **Proje Danışmanı** | `[Danışman Öğretim Elemanı Unvan / Adı Soyadı]` | __________________ | `[GG.AA.YYYY]` |
