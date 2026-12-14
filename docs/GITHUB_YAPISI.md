# 🌿 GitHub Yapısı ve Sürüm Yönetimi Rehberi

Bu belge, **KilitDoc** projesinin GitHub deposu üzerindeki organizasyonunu, dal (*branch*) stratejisini, commit standardını, Issue/Pull Request iş akışlarını ve sürüm etiketleme (*tagging*) kurallarını tanımlar.

---

## 1. Resmi GitHub Depo Bilgileri

| Alan | Değer |
| :--- | :--- |
| **Depo Sahibi (GitHub Kullanıcı Adı)** | `13thpersonAI` |
| **Depo Adı** | `kilitdoc` |
| **Resmi Depo URL'si** | [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc) |
| **Varsayılan Ana Dal** | `main` |
| **Lisans** | MIT ([LICENSE](../LICENSE)) |

### Hızlı Erişim Bağlantıları
- **Ana Depo:** [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc)
- **Kapak Sayfası:** [https://github.com/13thpersonAI/kilitdoc/blob/main/KAPAK_SAYFASI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/KAPAK_SAYFASI.md)
- **Proje Makalesi:** [https://github.com/13thpersonAI/kilitdoc/blob/main/PROJE_MAKALESI.md](https://github.com/13thpersonAI/kilitdoc/blob/main/PROJE_MAKALESI.md)
- **Dokümantasyon:** [https://github.com/13thpersonAI/kilitdoc/tree/main/docs](https://github.com/13thpersonAI/kilitdoc/tree/main/docs)
- **Issues:** [https://github.com/13thpersonAI/kilitdoc/issues](https://github.com/13thpersonAI/kilitdoc/issues)
- **Commits:** [https://github.com/13thpersonAI/kilitdoc/commits/main](https://github.com/13thpersonAI/kilitdoc/commits/main)
- **Pull Requests:** [https://github.com/13thpersonAI/kilitdoc/pulls](https://github.com/13thpersonAI/kilitdoc/pulls)
- **Releases:** [https://github.com/13thpersonAI/kilitdoc/releases](https://github.com/13thpersonAI/kilitdoc/releases)

---

## 2. Dal (Branch) Stratejisi

Projede sade, izlenebilir ve akademik fazlarla uyumlu **GitHub Flow** tabanlı bir dal stratejisi uygulanır:

| Dal Adı / Öneki | Amaç | Örnek | Birleştirme Hedefi |
| :--- | :--- | :--- | :--- |
| `main` | Her zaman tutarlı, doğrulanmış ve danışman incelemesine hazır ana dal | `main` | — *(Korunan dal)* |
| `feat/*` | Yeni özellik veya belirli bir geliştirme fazı | `feat/faz-1`, `feat/kdoc-format` | `main` *(PR ile)* |
| `docs/*` | Dokümantasyon ve akademik rapor güncellemeleri | `docs/asama-a-iskelet`, `docs/makale-revizyon` | `main` *(PR ile)* |
| `fix/*` | Hata düzeltmeleri ve güvenlik yamaları | `fix/nonce-uzunluk-kontrolu` | `main` *(PR ile)* |
| `test/*` | Test paketi ve test vektörü geliştirmeleri | `test/aes-gcm-vektorleri` | `main` *(PR ile)* |
| `refactor/*` | Davranış değiştirmeyen kod iyileştirmeleri | `refactor/kdf-parametreleri` | `main` *(PR ile)* |

### Dal Koruma İlkeleri
- `main` dalına doğrudan kırık veya doğrulanmamış kod gönderilmez.
- Her faz tamamlandığında ilgili daldan `main` dalına Pull Request açılır, değişiklikler kontrol edilir ve birleştirme sonrası geçici çalışma dalı silinir.

---

## 3. Conventional Commits Standardı

Commit geçmişinin okunabilir olması ve sürüm notlarının (Changelog) düzenli üretilebilmesi için tüm commit mesajları **[Conventional Commits](https://www.conventionalcommits.org/)** biçimine uyar:

```text
<tip>(<kapsam>): <kısa ve açıklayıcı özet>
```

### İzin Verilen Commit Tipleri

| Tip | Açıklama | Örnek |
| :--- | :--- | :--- |
| `feat` | Yeni özellik veya faz bileşeni eklenmesi | `feat(core): Argon2id anahtar türetme modülü eklendi` |
| `fix` | Hata veya güvenlik açığı düzeltmesi | `fix(ui): tek seferlik anahtar ekranı kapatma hatası giderildi` |
| `docs` | Yalnızca dokümantasyon değişiklikleri | `docs(kapak): A-F onay çizelgesi oluşturuldu` |
| `test` | Test ekleme veya mevcut testleri güncelleme | `test(core): bozulmuş .kdoc dosyası reddetme testi eklendi` |
| `refactor` | Özellik eklemeyen/hata çözmeyen kod düzenlemesi | `refactor(core): kapsayıcı başlık ayrıştırıcısı sadeleştirildi` |
| `chore` | Yapılandırma, `.gitignore`, bağımlılık veya bakım işleri | `chore(repo): proje klasör iskeleti ve .gitignore oluşturuldu` |
| `security` | Kriptografik sıkılaştırma veya güvenlik politikası güncellemesi | `security(core): anahtar tamponu bellek sıfırlaması eklendi` |

---

## 4. Issue ve Pull Request Yönetimi

### 4.1. Issue Etiketleri (Labels)
[GitHub Issues](https://github.com/13thpersonAI/kilitdoc/issues) üzerinde görevlerin takibi için aşağıdaki etiket grupları kullanılır:

- **Aşama Etiketleri:** `asama-a`, `asama-b`, `asama-c`, `asama-d`, `asama-e`, `asama-f`
- **Tür Etiketleri:** `feature`, `bug`, `documentation`, `security`, `testing`
- **Öncelik Etiketleri:** `priority:high`, `priority:medium`, `priority:low`

### 4.2. Pull Request (PR) Süreci
1. PR başlığı Conventional Commits standardında olmalıdır (ör. `feat(core): AES-256-GCM şifreleme motoru`).
2. PR açıklamasında yapılan değişikliklerin özeti, ilişkili Issue (`Closes #<no>`) ve doğrulama adımları yer almalıdır.
3. Kriptografik veya güvenlik etkili PR'larda [SECURITY.md](../SECURITY.md) ilkelerine tam uyum kontrol edilir.
4. Birleştirme (*Merge*) için temiz geçmiş sağlayan **Squash and Merge** veya anlamlı faz geçmişi için **Merge Commit** tercih edilir.

---

## 5. Sürüm Etiketleme (Semantic Versioning & Tagging)

Proje kilometre taşları ve kararlı sürümler **Anlamsal Sürümleme (SemVer — `vMAJOR.MINOR.PATCH`)** ile etiketlenir ve [GitHub Releases](https://github.com/13thpersonAI/kilitdoc/releases) altında yayınlanır:

| Etiket Örneği | Karşılık Geldiği Aşama / Kilometre Taşı | Açıklama |
| :--- | :--- | :--- |
| `v0.1.0-asama-ab` | Aşama A & B Tamamlanması | Proje dosyası, kapak sayfası, dokümantasyon yapısı ve proje makalesi |
| `v0.2.0-roadmap` | Aşama C Tamamlanması | Faz bazlı geliştirme yol haritasının onaylanması |
| `v0.5.0-alpha` | Aşama D İlk Çalışan Çekirdek | `src/core/` kriptografi motoru ve `.kdoc` formatı çalışan prototipi |
| `v0.9.0-rc1` | Aşama E Test & Doğrulama | Tüm birim, entegrasyon ve güvenlik testlerinden geçen sürüm adayı |
| `v1.0.0` | Aşama F Nihai Teslim | Kararlı sürüm, paketlenmiş uygulama ve akademik final teslimi |

---

## İlgili Belgeler

- [README.md](../README.md)
- [CONTRIBUTING.md](../CONTRIBUTING.md)
- [SECURITY.md](../SECURITY.md)
- [docs/KLASOR_HIYERARSISI.md](./KLASOR_HIYERARSISI.md)
