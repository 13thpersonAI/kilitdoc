# 🧭 Kullanım Senaryoları

Bu belge, **KilitDoc** sisteminin gönderici (**A kişisi**) ve alıcı (**B kişisi**) arasındaki gerçek dünya kullanım akışlarını, desteklenen aktarım kanallarını (**E-posta**, **WhatsApp**, **USB Flash Bellek**), tek seferlik anahtar (*View-Once*) uyarısını ve hata/güvenlik senaryolarını adım adım açıklar.

> **Önemli Not:** Aşağıdaki senaryolarda gösterilen tüm dosya adları ve anahtar örnekleri tamamen **sentetiktir** (örnek amaçlıdır). KilitDoc hiçbir aşamada internet bağlantısı veya merkezi sunucu kullanmaz; şifreleme ve çözme işlemleri %100 yerel cihazda gerçekleşir. Ayrıca orijinal belge adı ve uzantısı kapsayıcının **şifreli iç üst verisinde** saklandığından, yüksek gizlilik gerektiren durumlarda dış dosya adı da rastgele/anonim (ör. `belge_7f3a9c.kdoc`) olarak kaydedilebilir; B kişisi doğru anahtarı girdiğinde orijinal dosya adı otomatik olarak geri yüklenir.

---

## Genel Akış Özeti (A Kişisi → B Kişisi)

```mermaid
sequenceDiagram
    actor A as A Kişisi (Gönderici)
    participant KD_A as Yerel KilitDoc (A)
    participant Kanal as Aktarım Kanalı (E-posta / WhatsApp / USB)
    participant KD_B as Yerel KilitDoc / .kdoc.html (B)
    actor B as B Kişisi (Alıcı)

    A->>KD_A: Belgeyi seçer (.pdf / .docx / .txt vb.)
    KD_A->>KD_A: CSPRNG ile 16+ karakter (varsayılan 20) anahtar üretir
    KD_A->>KD_A: Argon2id + AES-256-GCM ile yerel şifreleme yapar
    KD_A-->>A: Paket (.kdoc / .kdoc.html) + TEK SEFERLİK ANAHTAR (View-Once)
    Note over A,KD_A: Anahtar diske/sunucuya kaydedilmez, kapatılınca bellekten silinir!
    A->>Kanal: Şifreli paketi gönderir
    A-->>B: Anahtarı AYRI ve güvenli bir kanaldan iletir
    Kanal->>B: Şifreli paket ulaşır
    B->>KD_B: Paketi açar ve doğru anahtarı girer
    KD_B->>KD_B: Argon2id + AES-256-GCM bütünlük ve anahtar doğrulaması
    KD_B-->>B: Orijinal belge yerel olarak çözülür ve erişime açılır
```

---

## Senaryo 1: E-posta ile Gizli PDF Belgesi Gönderimi

**Amaç:** A kişisi, sözleşme veya mali rapor içeren `sozlesme_taslagi.pdf` dosyasını e-posta sunucularında düz metin olarak kalmadan B kişisine ulaştırmak istiyor.

1. **Belge Seçimi (A Kişisi):** A kişisi, bilgisayarında yerel çalışan KilitDoc uygulamasını açar ve `sozlesme_taslagi.pdf` dosyasını seçer.
2. **Şifreleme ve Paket Üretimi:** A kişisi çıktı formatı olarak **`.kdoc`** (veya B kişisinde KilitDoc kurulu değilse çevrimdışı açılabilen **`.kdoc.html`**) seçeneğini belirler ve **Şifrele** komutunu verir.
3. **Tek Seferlik Anahtarın Alınması:**
   - KilitDoc, CSPRNG ile 20 karakterlik benzersiz bir anahtar üretir (örnek gösterim: `K9m#vP2x!Lq8@rT5nW4z`).
   - Ekranda *"Bu anahtar yalnızca 1 kez gösterilmektedir ve hiçbir yere kaydedilmez."* uyarısı belirir.
   - A kişisi anahtarı kopyalar ve şifreli paket `sozlesme_taslagi.pdf.kdoc` olarak yerel diske kaydedilir.
4. **Çift Kanallı Gönderim:**
   - A kişisi `sozlesme_taslagi.pdf.kdoc` dosyasını **E-posta eki** olarak B kişisine gönderir.
   - Anahtarı ise e-posta gövdesine yazmak yerine **farklı bir kanaldan** (ör. telefon görüşmesi, SMS veya ayrı bir güvenli mesajlaşma kanalı) B kişisine iletir.
5. **Yerel Çözme (B Kişisi):**
   - B kişisi e-posta ekini bilgisayarına indirir, yerel KilitDoc uygulaması ile açar ve A kişisinden aldığı 20 karakterlik anahtarı girer.
   - KilitDoc, dosyaya gömülü doğrulama üst verisiyle Argon2id + AES-256-GCM doğrulamasını çevrimdışı yapar ve orijinal `sozlesme_taslagi.pdf` belgesini B kişisine sunar.

---

## Senaryo 2: WhatsApp Üzerinden Word Belgesi (`.docx` / `.doc`) Paylaşımı

**Amaç:** A kişisi, kurumsal toplantı tutanağını (`toplanti_tutanagi.docx`) WhatsApp üzerinden belge olarak göndermek ancak cihaz yedeklerinde veya yanlış kişiye iletim durumunda içeriğin okunmasını engellemek istiyor.

1. **Yerel Şifreleme (A Kişisi):** A kişisi `toplanti_tutanagi.docx` belgesini KilitDoc ile şifreler. B kişisinin kurulum yapmadan yalnızca modern bir tarayıcıyla çevrimdışı açabilmesi için opsiyonel **`.kdoc.html`** kapsayıcı seçeneğini seçebilir (veya standart `.kdoc` kullanabilir).
2. **Anahtarın Tek Seferlik Gösterimi:** Üretilen 20 karakterlik rastgele anahtar A kişisine yalnızca bir kez gösterilir; ekran kapatıldığında uygulama anahtarı bellekten temizler.
3. **WhatsApp Üzerinden Dosya İletimi:**
   - A kişisi `toplanti_tutanagi.docx.kdoc.html` (veya `.kdoc`) dosyasını WhatsApp'tan **Belge (Document)** olarak gönderir.
   - Tek seferlik anahtarı ise B kişisine sesli arama veya ayrı bir kanal üzerinden bildirir.
4. **Çevrimdışı Açma (B Kişisi):**
   - B kişisi dosyayı cihazına indirir. `.kdoc.html` dosyasına çift tıkladığında yerel tarayıcıda **internet bağlantısına gerek kalmadan** çevrimdışı çözücü arayüzü açılır.
   - B kişisi doğru anahtarı girdiğinde belge tarayıcı belleğinde çözülür ve orijinal `toplanti_tutanagi.docx` dosyası yerel olarak indirilir.

---

## Senaryo 3: USB Flash Bellek ile Gizli Metin Dosyası Taşıma (`.txt`, `.md`, `.rtf`, `.csv`)

**Amaç:** A kişisi, laboratuvar ölçüm verilerini içeren `olcum_verileri.csv` veya gizli notlarını içeren `gizli_notlar.txt` dosyasını fiziksel bir USB flash bellek ile başka bir birime taşımak istiyor. USB belleğin kaybolması veya çalınması durumunda verilerin okunamaması gerekiyor.

1. **Şifreleme:** A kişisi `olcum_verileri.csv` dosyasını KilitDoc ile şifreleyerek `olcum_verileri.csv.kdoc` dosyasını doğrudan USB flash belleğe kaydeder.
2. **Tek Seferlik Anahtarın Güvenli Saklanması:** A kişisi yalnızca bir kez gösterilen anahtarı USB belleğin içine **kaydetmez**; bunun yerine yetkili alıcıya (B kişisine) yüz yüze veya güvenli ayrı bir kanaldan iletir.
3. **Fiziksel Taşıma ve Kayıp Senaryosu:** USB bellek taşıma sırasında kaybolsa veya üçüncü bir kişinin eline geçse dahi, dosya AES-256-GCM + Argon2id ile şifrelendiği ve anahtar bellek içinde bulunmadığı için içerik çözülemez.
4. **Alıcı Tarafında Erişim:** B kişisi USB belleği kendi bilgisayarına takar, internete kapalı (air-gapped) bir ortamda dahi KilitDoc ile doğru anahtarı girerek `olcum_verileri.csv` dosyasına eksiksiz ulaşır.

---

## Senaryo 4: Hata, Güvenlik ve Reddetme Senaryoları

### 4.1. Yanlış Anahtar Girilmesi
- **Durum:** B kişisi tek bir karakteri dahi eksik veya yanlış girer (ör. `0` yerine `O` yazması veya eksik kopyalama).
- **Sistem Davranışı:**
  1. Argon2id ile türetilen anahtar, gömülü AES-256-GCM kimlik doğrulama etiketini (*authentication tag*) doğrulayamaz.
  2. Çözme işlemi **anında ve kesin olarak reddedilir**.
  3. Yarım/bozuk bir çıktı dosyası diske yazılmaz; kullanıcıya *"Anahtar doğrulanamadı veya dosya bozulmuş olabilir."* şeklinde net ve güvenli bir hata mesajı gösterilir.

### 4.2. Bozulmuş veya Kurcalanmış Dosya (Tampering / Corruption)
- **Durum:** Şifreli `.kdoc` dosyası aktarım sırasında eksik indirilmiş, USB bellekte bozulmuş veya kötü niyetli bir üçüncü tarafça içindeki tek bir bayt dahi değiştirilmiştir.
- **Sistem Davranışı:**
  1. Önce kapsayıcı başlık (*header*) ve sihirli bayt (*magic bytes*) kontrolü yapılır.
  2. Ardından AES-256-GCM bütünlük etiketi (AEAD) doğrulanır.
  3. Tek bir bitlik değişiklik dahi bütünlük doğrulamasını geçersiz kılar; KilitDoc dosyayı açmayı reddeder ve bozuk içeriği kesinlikle dışa aktarmaz.

### 4.3. Desteklenmeyen veya Boş Dosya Girişi
- **Durum:** Kullanıcı desteklenen belge formatları (`.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv`) dışında bir dosya seçer veya 0 baytlık boş dosya yükler.
- **Sistem Davranışı:** Şifreleme başlamadan önce kullanıcı uyarılır ve yalnızca geçerli, desteklenen belge türleri işleme alınır.

---

## ⚠️ Tek Seferlik Anahtar (View-Once) Kritik Uyarısı

> **DİKKAT:** KilitDoc **sıfır-bilgi (zero-knowledge)** ve **sunucusuz** mimariyle çalışır.
> - Her şifrelemede üretilen **16+ karakterlik (varsayılan 20 karakter)** eşsiz anahtar, A kişisine **YALNIZCA 1 DEFA** gösterilir.
> - Bu anahtar bilgisayarınıza, tarayıcı geçmişinize, yapılandırma dosyalarına veya herhangi bir sunucuya **ASLA KAYDEDİLMEZ**.
> - Anahtar penceresi kapatıldıktan sonra anahtarı unutursanız veya kaybederseniz, **"Şifremi Unuttum"** veya **"Anahtar Kurtarma"** seçeneği yoktur; şifreli `.kdoc` / `.kdoc.html` dosyası kalıcı olarak açılamaz hale gelir.
> - **Öneri:** Anahtarı kopyaladığınızdan ve alıcıya güvenli bir biçimde ilettiğinizden emin olmadan View-Once penceresini kapatmayın; orijinal belgenizin güvenli yedeğini koruyun.

---

## İlgili Belgeler

- [README.md](../README.md)
- [SECURITY.md](../SECURITY.md)
- [PROJE_MAKALESI.md](../PROJE_MAKALESI.md)
- [docs/DOKUMANTASYON_YAPISI.md](./DOKUMANTASYON_YAPISI.md)
