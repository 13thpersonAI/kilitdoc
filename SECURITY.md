# 🛡️ Güvenlik Politikası (Security Policy)

Bu belge, **KilitDoc** projesinin kriptografik güvenlik tasarım ilkelerini, sıfır-bilgi (*zero-knowledge*) taahhüdünü, desteklenen sürümleri ve güvenlik açığı bildirim sürecini tanımlar.

---

## 1. Temel Güvenlik İlkeleri

KilitDoc, tasarım aşamasından itibaren aşağıdaki temel güvenlik prensipleri üzerine inşa edilmiştir:

### 1.1. Sıfır-Bilgi (Zero-Knowledge) ve Tamamen Yerel Çalışma
- KilitDoc **sunucusuz (serverless)** ve **çevrimdışı (offline)** çalışacak şekilde tasarlanmıştır.
- Şifrelenecek belgeler, üretilen anahtarlar, şifre türetme tuzları (*salt*) veya dosya üst verileri hiçbir zaman uzaktaki bir sunucuya, analitik servisine veya telemetri aracına gönderilmez.
- Sistem herhangi bir kullanıcı hesabı, merkezi anahtar yönetim sunucusu veya bulut veritabanı içermez.

### 1.2. Tek Seferlik Anahtar Gösterimi (View-Once) ve Sıfır Kalıcı Kayıt
- Her şifreleme işlemi için işletim sisteminin kriptografik olarak güvenli rastgele sayı üreteci (**CSPRNG**) kullanılarak **en az 16 karakter** (varsayılan **20 karakter**) uzunluğunda benzersiz bir anahtar üretilir.
- Üretilen anahtar, şifreleme tamamlandıktan hemen sonra göndericiye (**A kişisi**) **yalnızca 1 kez (View-Once)** gösterilir.
- Anahtar; yapılandırma dosyalarına, yerel veritabanlarına, geçici dosyalara, önbelleğe veya uygulama günlüklerine (*log*) **asla kaydedilmez**.
- Gönderici anahtarı ekranı kapattıktan sonra kaybederse, sistemin anahtarı kurtarma veya sıfırlama (*recovery / backdoor*) mekanizması yoktur; bu özellik tasarım gereği bir güvenlik güvencesidir.

### 1.3. Kriptografik Mimari ve Bütünlük Doğrulaması
- **Anahtar Türetme (KDF):** Bellek-zor (*memory-hard*) **Argon2id** algoritması ve her dosya için rastgele üretilen benzersiz tuz (*salt*) kullanılır. Böylece GPU/ASIC destekli kaba kuvvet (*brute-force*) saldırılarına karşı yüksek direnç sağlanır.
- **Kimlik Doğrulamalı Şifreleme (AEAD):** Dosya içeriği ve üst verileri **AES-256-GCM** ile şifrelenir. Her şifreleme işleminde benzersiz bir *nonce/IV* üretilir.
- **Kurcalama Koruması:** Şifreli `.kdoc` (veya opsiyonel `.kdoc.html`) dosyasındaki tek bir bitin dahi değiştirilmesi veya yanlış bir anahtar girilmesi durumunda GCM kimlik doğrulama etiketi (*authentication tag*) doğrulanmaz ve çözme işlemi kesinlikle reddedilir.
- **Bellek Hijyeni:** Şifreleme/çözme tamamlandığında hassas anahtar tamponları (*buffer*) bellekten mümkün olan en kısa sürede sıfırlanarak (*zeroization*) temizlenir.

---

## 2. Kapsam ve Tehdit Modeli Sınırları

KilitDoc, belgenin **aktarım sırasında** (e-posta, WhatsApp, USB flash bellek) ve **depolama halinde** (*data at rest*) yetkisiz kişilerce okunmasını veya değiştirilmesini engeller. Ancak aşağıdaki uç nokta riskleri kullanıcının işletim sistemi güvenliği kapsamındadır:

- Gönderici veya alıcı bilgisayarda aktif bir tuş kaydedici (*keylogger*), ekran kaydedici veya zararlı yazılım bulunması.
- Göndericinin tek seferlik anahtarı ve şifreli `.kdoc` dosyasını **aynı güvensiz kanaldan birlikte** paylaşması (örneğin şifreli dosyayı ve anahtarı aynı e-posta gövdesinde göndermek önerilmez; farklı bir kanaldan iletilmesi tavsiye edilir).
- Çözülmüş orijinal belgenin alıcı tarafından güvensiz veya paylaşımlı bir dizinde şifresiz olarak bırakılması.

---

## 3. Desteklenen Sürümler

Proje şu anda **Aşama A & B (Dokümantasyon ve Akademik Mimari Tasarım)** sürecindedir. Aşama D ve F tamamlandıkça sürüm güvenlik desteği aşağıdaki tabloda güncellenecektir:

| Sürüm | Durum | Güvenlik Güncellemesi Desteği |
| :--- | :--- | :---: |
| `0.x` *(Geliştirme / Planlama)* | Aktif Geliştirme Aşaması | ✅ Destekleniyor |
| `1.0.x` *(Planlanan İlk Kararlı Sürüm)* | Aşama F'de Yayınlanacak | ⏳ Planlandı |

---

## 4. Güvenlik Açığı Bildirim Süreci

Projede kriptografik bir zayıflık, mantık hatası, bellek sızıntısı veya güvenlik açığı tespit ederseniz:

1. **Herkese açık Issue açmayın:** Güvenlik açığının kötüye kullanılmasını önlemek için detayları herkese açık olarak paylaşmayın.
2. **GitHub Security Advisories kullanın:** [https://github.com/13thpersonAI/kilitdoc/security/advisories](https://github.com/13thpersonAI/kilitdoc/security/advisories) üzerinden gizli güvenlik bildirimi (*Private Vulnerability Reporting*) oluşturun.
3. **Bildirim içeriğinde şunları paylaşın:**
   - Zafiyetin kısa özeti ve etki alanı (ör. KDF parametreleri, nonce üretimi, dosya ayrıştırıcı).
   - Yeniden üretme adımları (*Proof of Concept* — gerçek kişisel veri içermeyen sentetik dosyalarla).
   - Varsa önerilen düzeltme yaklaşımı.
4. **Yanıt ve Düzeltme Hedefi:** Bildirimler en geç **72 saat** içinde değerlendirilir, doğrulanan bulgular için en kısa sürede yama planlanır ve düzeltme sonrasında sorumlu açıklama (*coordinated disclosure*) yapılır.

---

## İlgili Belgeler

- [README.md](./README.md)
- [PROJE_MAKALESI.md](./PROJE_MAKALESI.md)
- [docs/KULLANIM_SENARYOLARI.md](./docs/KULLANIM_SENARYOLARI.md)
- [docs/GITHUB_YAPISI.md](./docs/GITHUB_YAPISI.md)
