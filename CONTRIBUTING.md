# 🤝 Katkı Rehberi (Contributing Guide)

**KilitDoc** projesine ilgi gösterdiğiniz için teşekkür ederiz. Bu belge, projenin akademik onay çizelgesi (**Aşama A–F**) ile uyumlu biçimde geliştirilmesi, dokümante edilmesi ve test edilmesi için uyulması gereken katkı kurallarını tanımlar.

---

## 1. Proje Geliştirme Disiplini (Aşama Bazlı İlerleme)

KilitDoc, Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü proje süreçlerine uygun olarak **faz/aşama bazlı** geliştirilmektedir:

- **Aşama A:** Proje dosyası, kapak sayfası, klasör hiyerarşisi, GitHub bağlantıları ve dokümantasyon yapısı.
- **Aşama B:** Akademik proje makalesi (`PROJE_MAKALESI.md`).
- **Aşama C:** Faz bazlı geliştirme yol haritası (`roadmap/`).
- **Aşama D:** Kriptografi çekirdeği (`src/core/`) ve yerel arayüz (`src/ui/`) kodlaması.
- **Aşama E:** Birim, entegrasyon ve kriptografik güvenlik testleri (`tests/`, `samples/`).
- **Aşama F:** Sürüm paketlemesi, son kontroller ve sunum.

> **Kural:** Bir önceki aşamanın çıktıları doğrulanmadan sonraki aşamaya ait erken veya plansız değişiklikler doğrudan `main` dalına eklenmez.

---

## 2. Katkı İş Akışı (Workflow)

1. **Issue İnceleme veya Açma:** Yapılacak çalışma için [GitHub Issues](https://github.com/13thpersonAI/kilitdoc/issues) üzerinde ilgili aşama/faz etiketine sahip bir kayıt bulunduğundan emin olun.
2. **Dal (Branch) Oluşturma:** `main` dalından amacına uygun bir dal oluşturun (detaylar için [docs/GITHUB_YAPISI.md](./docs/GITHUB_YAPISI.md)):
   - Yeni özellik / faz geliştirmesi: `feat/faz-1-kripto-cekirdek`
   - Hata düzeltmesi: `fix/argon2-bellek-limiti`
   - Dokümantasyon güncellemesi: `docs/kullanim-senaryolari`
   - Test ekleme: `test/kdoc-bozuk-dosya`
3. **Küçük ve Anlamlı Commit'ler:** Tüm commit mesajlarında **Conventional Commits** standardını kullanın:
   - `feat(core): AES-256-GCM şifreleme akışı eklendi`
   - `docs(readme): aşama onay tablosu güncellendi`
   - `test(core): yanlış anahtar doğrulama testi eklendi`
4. **Pull Request (PR) Açma:** Değişikliklerinizi [Pull Requests](https://github.com/13thpersonAI/kilitdoc/pulls) üzerinden `main` dalına hedefleyerek gönderin ve PR açıklamasında ilgili Issue numarasını (`Closes #12` gibi) belirtin.

---

## 3. Kod, Kriptografi ve Dokümantasyon Standartları

### 3.1. Güvenlik ve Kriptografi Kuralları
- **Özel (kendi icadımız) şifreleme algoritması yazılmaz.** Yalnızca kendini kanıtlamış standart kriptografik kütüphaneler (**AES-256-GCM**, **Argon2id**, sistem **CSPRNG**) kullanılır.
- Üretilen tek seferlik anahtarlar **en az 16 karakter** (varsayılan **20 karakter**) olmalıdır.
- Anahtarlar, düz metin içerikler veya hassas kullanıcı dosyaları hiçbir koşulda loglanmaz, diske yazılmaz ve Git deposuna eklenmez.
- Depoya eklenecek `samples/` test dosyaları yalnızca **sentetik ve gizli veri içermeyen** örnek belgeler olmalıdır.

### 3.2. Dokümantasyon Kuralları
- Tüm proje dokümanları açık, akademik ve hatasız **Türkçe** ile yazılır; teknik terimler gerektiğinde parantez içinde İngilizce karşılığıyla (`sıfır-bilgi (zero-knowledge)`) verilir.
- Yeni bir dizin veya önemli dosya eklendiğinde [README.md](./README.md), [docs/KLASOR_HIYERARSISI.md](./docs/KLASOR_HIYERARSISI.md) ve [docs/DOKUMANTASYON_YAPISI.md](./docs/DOKUMANTASYON_YAPISI.md) belgeleri eş zamanlı güncellenir.
- Tüm Markdown bağlantılarının (göreli yollar ve GitHub URL'leri) kırık olmadığı PR öncesi kontrol edilir.

### 3.3. Test Gereksinimleri (Aşama D–E)
- Kriptografi çekirdeğine eklenen her fonksiyon için pozitif ve negatif (yanlış anahtar, değiştirilmiş dosya, eksik üst veri, sınır değer) testleri yazılmalıdır.
- Tüm testler yerel ortamda çevrimdışı (internet bağlantısı olmadan) çalışabilmelidir.

---

## 4. Pull Request Kontrol Listesi

Bir PR göndermeden önce aşağıdaki maddeleri doğrulayın:

- [ ] Değişiklikler ilgili aşama/faz kapsamına uygun.
- [ ] Kişisel veri, gerçek anahtar veya geçici dosya commit edilmedi (`.gitignore` kurallarına uyuldu).
- [ ] Güvenlik ilkeleri ([SECURITY.md](./SECURITY.md)) ihlal edilmedi.
- [ ] İlgili dokümantasyon ve Markdown bağlantıları güncellendi ve doğrulandı.
- [ ] Commit mesajları Conventional Commits biçimine uygun.

---

## İlgili Bağlantılar

- **GitHub Deposu:** [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc)
- **GitHub Yapısı ve Dal Stratejisi:** [docs/GITHUB_YAPISI.md](./docs/GITHUB_YAPISI.md)
- **Güvenlik Politikası:** [SECURITY.md](./SECURITY.md)
- **Klasör Hiyerarşisi:** [docs/KLASOR_HIYERARSISI.md](./docs/KLASOR_HIYERARSISI.md)
