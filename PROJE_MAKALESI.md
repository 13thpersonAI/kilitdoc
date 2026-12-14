# KilitDoc: Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi

> **Proje Makalesi — Aşama B (Kapsam, Problem Tanımı, Çözüm Mimarisi, Hedef Kitle ve Kazanımlar)**  
> **Kurum:** Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü

| Alan | Bilgi |
| :--- | :--- |
| **Proje Adı** | KilitDoc — Tamamen Yerel (Sunucusuz), Tek Seferlik Anahtarlı Güvenli Belge Şifreleme Sistemi |
| **Kurum** | Bartın Üniversitesi • Bartın Meslek Yüksekokulu • Elektronik ve Otomasyon Bölümü |
| **Proje Yürütücüsü** | [Öğrenci Adı Soyadı] |
| **Öğrenci Numarası** | [Öğrenci Numarası] |
| **Danışman** | [Danışman Öğretim Elemanı] |
| **GitHub Deposu** | [https://github.com/13thpersonAI/kilitdoc](https://github.com/13thpersonAI/kilitdoc) |
| **İlgili Belgeler** | [Kapak Sayfası](./KAPAK_SAYFASI.md) • [Proje Özeti (README)](./README.md) • [Kullanım Senaryoları](./docs/KULLANIM_SENARYOLARI.md) • [Güvenlik Politikası](./SECURITY.md) |
| **Belge Sürümü / Durum** | v1.0 — Aşama B Proje Onay Makalesi |

---

## Özet (Abstract)

Günümüzde kişisel, akademik, ticari ve teknik öneme sahip PDF (`.pdf`), Word (`.docx`, `.doc`) ve metin tabanlı (`.txt`, `.md`, `.rtf`, `.csv`) belgeler günlük iş akışlarında çoğunlukla e-posta, WhatsApp gibi anlık mesajlaşma platformları veya USB/flash bellekler aracılığıyla paylaşılmaktadır. Bu taşıma kanallarının hiçbiri, belgelerin uçtan uca ve depolama anında kalıcı gizliliğini garanti etmemekte; bulut tabanlı mevcut çözümler ise veriyi üçüncü parti sunuculara bağımlı kılarak mahremiyet ve veri sızıntısı risklerini büyütmektedir. Öte yandan, kullanıcıların kendi belirlediği zayıf veya tekrar kullanılan parolalar kaba kuvvet ve sözlük saldırılarına açık kalmakta, klasik açık anahtarlı altyapılar (GPG/PGP) ise teknik bilgisi sınırlı alıcılar için yüksek kullanım engeli oluşturmaktadır.

**KilitDoc**, bu sorunlara çözüm olarak tasarlanmış **tamamen yerel (çevrimdışı / sunucusuz)** çalışan bir belge şifreleme ve doğrulama sistemidir. Sistem; **A kişisi** tarafından seçilen bir belgeyi hiçbir uzak sunucuya, bulut depolama alanına veya merkezi veritabanına bağlanmadan yerel cihazda şifreler. Her şifreleme işlemi için Kriptografik Olarak Güvenli Rastgele Sayı Üreteci (CSPRNG) kullanılarak **en az 16 karakter** uzunluğunda (varsayılan **20 karakter**, yapılandırılabilir **16–32 karakter**, ≥100 bit entropi hedefiyle) eşsiz ve tahmin edilemez bir erişim anahtarı üretilir. Üretilen bu anahtar **yalnızca A kişisine ve yalnızca bir kez (View-Once / Sıfır Kalıcılık)** gösterilir; uygulama tarafından diske, günlük (log) dosyalarına, önbelleğe veya herhangi bir sunucuya asla kaydedilmez.

Kriptografik çekirdek düzeyinde, üretilen anahtar rastgele 128-bit tuz (Salt) ile **Argon2id** bellek-zor (memory-hard) anahtar türetme fonksiyonundan geçirilerek 256-bit simetrik anahtara dönüştürülür ve hem belge içeriği hem de orijinal dosya üst verileri **AES-256-GCM** kimlik doğrulamalı şifreleme (AEAD) algoritması ile kendini tanımlayan `.kdoc` kapsayıcısına paketlenir. Anahtarın kendisi *kesinlikle* şifreli dosyanın içine düz metin olarak yerleştirilmez; bunun yerine yalnızca kriptografik doğrulama parametreleri (Salt, Argon2id maliyet parametreleri, 96-bit Nonce ve 128-bit GCM kimlik doğrulama etiketi) dosyaya tanımlanır. Böylece `.kdoc` dosyası e-posta, WhatsApp veya USB bellek üzerinden **B kişisine** ulaştığında, B kişisi herhangi bir sunucu doğrulamasına ihtiyaç duymadan yalnızca A kişisinden ayrı bir kanaldan (out-of-band) aldığı doğru anahtarı girerek belgeyi doğrulayıp açabilir; yanlış anahtar girilmesi veya dosyanın aktarım sırasında tek bir bit dahi değiştirilmesi durumunda erişim kriptografik olarak reddedilir.

**Anahtar Kelimeler:** Yerel Belge Şifreleme, Sunucusuz Güvenlik, Tek Seferlik Anahtar (View-Once), CSPRNG, Argon2id, AES-256-GCM, AEAD, Kendini Tanımlayan Dosya Kapsayıcısı (`.kdoc`), Çevrimdışı Veri Mahremiyeti.

---

## 1. Problem Tanımı

Dijital belge paylaşımı, bireysel iletişimden kurumsal operasyonlara ve akademik süreçlere kadar modern yaşamın vazgeçilmez bir parçasıdır. Ancak hassas içerikli **PDF** (`.pdf`), **Word** (`.docx`, `.doc`) ve **düz/yapılandırılmış metin** (`.txt`, `.md`, `.rtf`, `.csv`) dosyalarının taraflar arasında aktarımı sırasında ciddi, sistematik ve çoğu zaman göz ardı edilen güvenlik açıkları ortaya çıkmaktadır. Bu çalışmada ele alınan temel problem alanı dört ana boyutta tanımlanmaktadır:

### 1.1. Yaygın Paylaşım Kanallarındaki Yapısal Güvenlik Açıkları

Kullanıcıların büyük çoğunluğu belgelerini en pratik üç kanal üzerinden paylaşmaktadır: **e-posta**, **anlık mesajlaşma uygulamaları (ör. WhatsApp)** ve **fiziksel taşınabilir ortamlar (USB/flash bellekler)**. Bu kanalların her biri dosya gizliliği açısından kritik zafiyetler barındırır:

* **E-posta Aktarımı:** Standart e-posta protokolleri (SMTP/IMAP) varsayılan olarak uçtan uca dosya şifrelemesi sunmaz. Gönderilen bir PDF veya Word belgesi; gönderici sunucusunda, aracı aktarım sunucularında ve alıcı posta kutusunda düz metin (şifresiz ek) halinde yıllarca saklanır. Herhangi bir e-posta hesabının ele geçirilmesi veya yanlış adrese gönderim (misdelivery) doğrudan kalıcı veri ifşasına yol açar.
* **WhatsApp ve Anlık Mesajlaşma Platformları:** İletim sırasında aktarım katmanı veya uygulama düzeyinde şifreleme bulunsa bile, paylaşılan belgeler tarafların telefon/bilgisayar depolama alanlarına, indirilenler klasörüne ve çoğu zaman şifresiz bulut yedeklemelerine (Google Drive, iCloud vb.) açık dosya olarak kaydedilir. Ortak kullanılan bilgisayarlarda açık unutulan web oturumları veya yetkisiz cihaz erişimi tüm paylaşılan belgeleri anında açığa çıkarır.
* **USB / Flash Bellekler:** Kapalı ağ ortamlarında, saha çalışmalarında, laboratuvarlarda veya kurumsal ofislerde sıkça başvurulan USB bellekler; fiziksel kayıp, çalınma veya unutulma durumunda içerisindeki tüm belgelerin herhangi bir koruma katmanı olmadan üçüncü kişilerin eline geçmesine neden olur.

### 1.2. Üçüncü Parti Bulut ve Sunucu Bağımlılığının Mahremiyet Riskleri

Belgeleri güvenli hale getirmek amacıyla kullanılan çevrimiçi dosya şifreleme servisleri, şifreli bağlantı (link) oluşturan bulut platformları veya merkezi anahtar yönetim sistemleri, kullanıcıyı **üçüncü parti bir altyapıya güvenmek zorunda** bırakır. Bu yaklaşımın yol açtığı başlıca riskler şunlardır:

* **Veri Egemenliği Kaybı ve Sızıntı Riski:** Belgelerin veya şifreleme anahtarlarının uzak sunuculara yüklenmesi; sunucu ihlalleri, yanlış yapılandırılmış depolama alanları, kötü niyetli sistem yöneticileri veya veri madenciliği yoluyla gizli verilerin sızmasına zemin hazırlar.
* **Tek Hata Noktası (Single Point of Failure) ve Erişim Sürekliliği:** Sunucu tabanlı sistemlerde servis kapandığında, internet bağlantısı kesildiğinde veya hesap askıya alındığında kullanıcı kendi belgelerine dahi erişemez.
* **Yasal ve Kurumsal Uyumsuzluk (KVKK / GDPR):** Kişisel veriler, sağlık raporları, finansal tablolar veya ticari sırlar içeren belgelerin yurt dışı kaynaklı veya denetlenmeyen bulut sunucularına aktarılması, 6698 sayılı Kişisel Verilerin Korunması Kanunu (KVKK) ve kurumsal bilgi güvenliği politikaları açısından ciddi hukuki sorumluluk doğurur.

### 1.3. Kullanıcı Kaynaklı Zayıf Parola ve Parola Tekrar Kullanımı Sorunu

Mevcut yerel arşivleme veya belge kilitleme araçlarının çoğu (ör. standart ZIP/RAR veya Ofis belge parolası), parolanın **insan kullanıcı tarafından elle belirlenmesini** bekler. Güvenlik araştırmaları, kullanıcıların büyük çoğunluğunun akılda kalması kolay, kısa, sözlük kelimelerinden oluşan veya kişisel bilgiler içeren düşük entropili parolalar seçtiğini göstermektedir. Üstelik aynı parolanın birden fazla belge için tekrar kullanılması (password reuse), tek bir parolanın açığa çıkmasıyla kullanıcının tüm belge arşivinin tehlikeye girmesine yol açar.

### 1.4. Mevcut Kriptografik Araçların Kullanılabilirlik (UX) Engeli

Güçlü kriptografik standartlar sunan araçların (ör. GPG/PGP, OpenSSL komut satırı araçları) önemli bir bölümü, açık/gizli anahtar çifti oluşturma, anahtar imzalama, komut satırı parametreleri yönetme gibi ileri düzey teknik bilgi gerektirir. Özellikle belgeyi teslim alan **B kişisinin** teknik uzman olmadığı günlük senaryolarda bu karmaşıklık benimsenme oranını dramatik biçimde düşürmekte ve kullanıcıları yeniden güvensiz paylaşım yöntemlerine itmektedir.

> [!IMPORTANT]
> **Temel Problem Özeti:** Günümüzde kullanıcıların; hiçbir sunucuya veri yüklemeden, kendi zayıf parolalarını uydurmak zorunda kalmadan, her dosya için kriptografik olarak eşsiz ve tek seferlik gösterilen yüksek entropili bir anahtarla belge şifreleyebileceği ve bu belgeyi e-posta, WhatsApp veya USB bellek gibi sıradan kanallardan teknik bilgisi olmayan bir alıcıya (B kişisine) güvenle ulaştırabileceği basit, taşınabilir ve doğrulanabilir bir yerel çözüme ihtiyaç vardır.

---

## 2. Projenin Amacı ve Temel Güvenlik İsterleri

**KilitDoc** projesinin temel amacı; hassas PDF, Word ve metin belgelerinin taşınma kanalından bağımsız biçimde gizliliğini ve bütünlüğünü koruyan, tamamen yerel çalışan, sıfır sunucu bağımlı ve kullanıcı dostu bir şifreleme sistemi geliştirmektir. Sistemin tasarımı aşağıdaki dört temel güvenlik isteri üzerine inşa edilmiştir:

### 2.1. Tamamen Yerel ve Sunucusuz (Offline / Serverless) Çalışma

* Uygulamanın tüm şifreleme, anahtar üretme, paketleme, doğrulama ve şifre çözme işlemleri **%100 kullanıcının yerel cihazında** gerçekleşir.
* Sistem hiçbir uzak sunucu, bulut depolama hizmeti, harici API, telemetri servisi veya merkezi anahtar veritabanı kullanmaz.
* İnternet bağlantısının tamamen kapalı olduğu yalıtılmış (air-gapped) sistemlerde, laboratuvar bilgisayarlarında ve saha cihazlarında kesintisiz olarak çalışır.

### 2.2. Eşsiz ve Yüksek Entropili Rastgele Anahtar Üretimi

* Kullanıcıdan zayıf bir parola uydurması istenmez; her belge şifreleme işleminde işletim sisteminin kriptografik güvenli rastgele sayı üreteci (**CSPRNG**) kullanılarak tamamen bağımsız ve benzersiz bir erişim anahtarı üretilir.
* Üretilen anahtar **en az 16 karakter** uzunluğundadır. Sistem varsayılan olarak **20 karakter** üretir ve kullanıcının güvenlik gereksinimine göre **16–32 karakter** aralığında yapılandırılabilir; böylece yüksek güvenlikli **≥100 bit entropi** hedefi sağlanır.
* Aynı belge ikinci kez şifrelense dahi hem yeni bir CSPRNG anahtarı hem de yeni rastgele tuz (Salt) ve başlangıç vektörü (Nonce) üretildiğinden ortaya çıkan şifreli dosyalar bit düzeyinde tamamen farklı olur (anlamsal güvenlik / IND-CPA).

### 2.3. Tek Seferlik Anahtar Gösterimi (View-Once / Sıfır Kalıcılık)

* **A kişisi** belgeyi yükleyip şifrelediğinde, sistem tarafından üretilen rastgele anahtar **yalnızca A kişisine ve yalnızca 1 defa** ekranda gösterilir.
* KilitDoc bu anahtarı sabit diske, yapılandırma dosyalarına, sistem kayıtlarına (log), yerel veritabanına, tarayıcı önbelleğine veya herhangi bir uzak sunucuya **asla kaydetmez**.
* A kişisi anahtarı kopyalayıp veya güvenli bir biçimde not alıp onayladığında anahtar ekrandan kalıcı olarak kaldırılır ve uygulamanın RAM belleğindeki ilgili tamponlar sıfırlanarak (zeroization) temizlenir.
* A kişisi, şifreli dosyayı istediği kanaldan (ör. e-posta veya USB) gönderirken, bu anahtarı yalnızca erişim izni vermek istediği **B kişisine** ayrı bir iletişim kanalından (**out-of-band** — ör. farklı bir mesajlaşma uygulaması, SMS, telefon görüşmesi veya yüz yüze) iletir.

### 2.4. Dosyaya Tanımlı Kriptografik Doğrulama ve Kanal Bağımsız Taşınabilirlik

* **Anahtar Dosyada Düz Metin Olarak Saklanmaz:** Güvenlik mimarisinin temel ilkesi gereği, şifreleme anahtarı veya anahtarın doğrudan bir özeti (hash) şifreli dosyanın içine düz metin olarak *kesinlikle* yerleştirilmez.
* **Kriptografik Bağlama (Cryptographic Binding):** Anahtarın kendisi yerine, o anahtardan türetilen simetrik şifreleme anahtarını yeniden oluşturmak ve doğrulamak için gereken herkese açık kriptografik parametreler (128-bit Salt, Argon2id maliyet parametreleri, 96-bit Nonce ve 128-bit AEAD kimlik doğrulama etiketi) doğrudan şifreli `.kdoc` dosyasının başlık ve son ek yapısına tanımlanır.
* **Sunucusuz Doğrulama ve Bütünlük Garantisi:** Şifreli dosya e-posta, WhatsApp veya USB bellek üzerinden B kişisine ulaştığında, B kişisi yerel ortamda dosyayı seçip A kişisinden aldığı anahtarı girer. Girilen anahtar doğruysa kriptografik doğrulama etiketi eşleşir ve orijinal belge (orijinal dosya adı ve uzantısıyla birlikte) eksiksiz biçimde açılır. Anahtar tek bir karakter dahi yanlışsa ya da şifreli dosya aktarım sırasında bozulmuş veya kötü niyetli bir kişi tarafından değiştirilmişse (tampering), sistem erişimi anında reddeder ve bozuk veri üretmez.

---

## 3. Çözüm Mimarisi

KilitDoc mimarisi; modern uygulamalı kriptografi standartlarına dayanan, kendini tanımlayan dosya kapsayıcısı kullanan ve tamamen çevrimdışı çalışabilen modüler bir tasarım sunar.

### 3.1. Uçtan Uca Sistem Akışı

Aşağıdaki akış diyagramı, A kişisinin belgeyi şifrelemesinden B kişisinin belgeyi doğrulayıp açmasına kadar geçen tüm yerel kriptografik süreçleri göstermektedir:

```mermaid
flowchart TD
    A1["A Kişisi: Belge Seçimi (.pdf, .docx, .txt vb.)"] --> A2["CSPRNG ile Eşsiz Rastgele Anahtar Üretimi (16-32 Karakter)"]
    A2 --> A3["Rastgele 128-bit Salt ve 96-bit Nonce Üretimi"]
    A3 --> A4["Argon2id KDF: Anahtar + Salt -> 256-bit Simetrik Anahtar"]
    A4 --> A5["AES-256-GCM Şifreleme (Üst Veri + Belge İçeriği + AAD Başlık)"]
    A5 --> A6["Kendini Tanımlayan .kdoc Dosyasını Diske Yaz"]
    A6 --> A7["Tek Seferlik Gösterim: Anahtarı Yalnızca A Kişisine 1 Kez Göster"]
    A7 --> A8["Onay Sonrası Anahtar ve RAM Tamponlarını Sıfırla (Zeroize)"]

    A6 --> CH1["Kanal 1: E-posta / WhatsApp / USB ile .kdoc Paylaşımı"]
    A7 -. "Ayrı Kanal (Out-of-Band)" .-> CH2["Kanal 2: Anahtarın Yalnızca B Kişisine İletilmesi"]

    CH1 --> B1["B Kişisi: .kdoc Dosyasını Yerel Uygulamaya Yükler"]
    CH2 --> B2["B Kişisi: Aldığı Tek Seferlik Anahtarı Girer"]
    B1 --> B3["Dosya Başlığından KDF Parametreleri, Salt ve Nonce Okunur"]
    B2 --> B4["Argon2id KDF ile 256-bit Aday Anahtar Yeniden Türetilir"]
    B3 --> B4
    B4 --> B5["AES-256-GCM Çözme ve 128-bit Auth Tag + AAD Doğrulaması"]
    B5 --> B6{"Doğrulama Başarılı mı?"}
    B6 -- "Evet" --> B7["Orijinal Belge Bütünlüğü Doğrulanmış Halde Açılır / Kaydedilir"]
    B6 -- "Hayır (Yanlış Anahtar veya Tahrifat)" --> B8["Erişim Anında Reddedilir ve Hata Bildirilir"]
```

### 3.2. A Kişisi → Taşıma Kanalı → B Kişisi Etkileşim Diyagramı

Aşağıdaki sıra diyagramı, aktörler ve bileşenler arasındaki sorumluluk ayrımını, hiçbir adımda sunucu iletişimine yer verilmediğini ve anahtarın yalnızca bir kez gösterilip silindiğini ortaya koymaktadır:

```mermaid
sequenceDiagram
    autonumber
    actor A as A Kişisi (Gönderici)
    participant AppA as KilitDoc Yerel (Cihaz A)
    participant Kanal as Taşıma Kanalı (E-posta / WhatsApp / USB)
    participant OOB as Ayrı Güvenli Kanal (Out-of-Band)
    participant AppB as KilitDoc Yerel (Cihaz B)
    actor B as B Kişisi (Alıcı)

    Note over AppA,AppB: Sunucu, bulut API veya merkezi veritabanı YOKTUR (%100 Çevrimdışı)

    A->>AppA: Gizli belgeyi (.pdf / .docx / .txt) yükler
    AppA->>AppA: CSPRNG ile 20 karakter eşsiz anahtar üretir
    AppA->>AppA: Rastgele Salt (128-bit) ve Nonce (96-bit) üretir
    AppA->>AppA: Argon2id ile 256-bit anahtar türetir + AES-256-GCM şifreler
    AppA-->>A: Şifreli belge.kdoc dosyasını oluşturur
    AppA-->>A: Anahtarı YALNIZCA 1 KEZ gösterir (Diske/Loga KAYDETMEZ)
    A->>AppA: Anahtarı kopyaladığını / not aldığını onaylar
    AppA->>AppA: Ekrandan anahtarı siler ve RAM tamponlarını sıfırlar

    A->>Kanal: belge.kdoc dosyasını paylaşır (E-posta / WhatsApp / USB)
    Kanal-->>B: Şifreli belge.kdoc dosyasını teslim alır
    A->>OOB: Tek seferlik anahtarı yalnızca B kişisine iletir
    OOB-->>B: Anahtarı teslim alır

    B->>AppB: belge.kdoc dosyasını seçer ve anahtarı girer
    AppB->>AppB: Header'dan Salt, KDF parametreleri ve Nonce okur
    AppB->>AppB: Argon2id ile aday anahtarı türetir ve AES-256-GCM Tag doğrular
    alt Anahtar Doğru ve Dosya Bütünlüğü Sağlam
        AppB-->>B: Orijinal belgeyi güvenli biçimde açar / dışa aktarır
    else Yanlış Anahtar veya Değiştirilmiş Dosya
        AppB-->>B: Kriptografik doğrulama reddi (Düz metin üretilmez)
    end
```

### 3.3. Kriptografik Tasarım

KilitDoc, kendi özel (custom) şifreleme algoritmasını icat etmek yerine uluslararası standart kurumları (NIST, IETF/RFC) tarafından yıllardır analiz edilmiş ve kendini kanıtlamış modern kriptografik yapı taşlarını (primitives) güvenli biçimde bir araya getirir.

#### 3.3.1. CSPRNG Anahtar Üretimi, Alfabe Tasarımı ve Entropi Analizi

Anahtar üretimi için standart sahte rastgele sayı üreteçleri (`rand()`, `Math.random()` gibi öngörülebilir PRNG'ler) kesinlikle yasaklanmıştır. Bunun yerine yalnızca işletim sistemi çekirdeğinin kriptografik entropi havuzundan beslenen **CSPRNG** kaynakları (ör. OS `CryptGenRandom` / `BCryptGenRandom`, `/dev/urandom`, `getrandom()`, `os.urandom`, Web Crypto `crypto.getRandomValues`) ve modulo sapmasını (modulo bias) ortadan kaldıran reddetme örneklemesi (**rejection sampling**) kullanılır.

Bir anahtarın kaba kuvvet saldırılarına karşı direnci, karakter kümesi büyüklüğü ($N$) ve anahtar uzunluğu ($L$) üzerinden hesaplanan Shannon entropisi ($H$) ile ifade edilir:

$$H = L \times \log_2(N) \quad (\text{bit})$$

| Alfabe Profili | Karakter Kümesi ($N$) | Karakter Başına Entropi ($\log_2 N$) | 16 Karakter (Minimum) | 20 Karakter (Varsayılan) | 32 Karakter (Yüksek Güvenlik) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Alfanümerik (A-Z, a-z, 0-9)** | 62 | 5,954 bit | 95,27 bit | **119,08 bit** | 190,53 bit |
| **Okunabilir Güvenli Alfabe** (`0/O`, `1/l/I` hariç + 10 sembol) | 67 | 6,066 bit | 97,06 bit | **121,32 bit** | 194,11 bit |
| **Genişletilmiş Güvenli Alfabe** (A-Z, a-z, 0-9 + 10 güvenli sembol) | 72 | 6,170 bit | 98,72 bit | **123,40 bit** | 197,44 bit |
| **Tam Sembollü Alfabe** (A-Z, a-z, 0-9 + 16 sembol) | 78 | 6,285 bit | **100,57 bit** | **125,71 bit** | 201,13 bit |

* **Varsayılan Güvenlik Politikası:** KilitDoc, varsayılan olarak **20 karakter** uzunluğunda ve `0/O`, `1/l/I` gibi görsel olarak karıştırılabilen karakterleri dışlayan **Okunabilir Güvenli Alfabe** ($N=67$) ile anahtar üretir (kullanıcı isterse diğer alfabe profillerini de seçebilir). Bu varsayılan ayar **~121,3 bit entropi** sağlayarak ≥100 bit güvenlik hedefini fazlasıyla aşar ve hem elle aktarımda yazım hatalarını önler hem de kaba kuvvet saldırılarını matematiksel olarak imkânsız kılar ($67^{20} \approx 3,3 \times 10^{36}$ olası anahtar).
* **Minimum Sınır Garantisi:** Kullanıcı uzunluğu minimum **16 karakter** olarak seçtiğinde dahi sistem en az ~95–100,6 bit entropi sunar; Argon2id bellek-zor anahtar türetme katmanıyla birleştiğinde çevrimdışı kırılma maliyeti astronomik düzeyde kalır.

#### 3.3.2. Bellek-Zor Anahtar Türetme Fonksiyonu: Argon2id

Üretilen rastgele erişim anahtarı doğrudan şifreleme anahtarı olarak kullanılmaz; önce **RFC 9106** standardında tanımlı **Argon2id** Anahtar Türetme Fonksiyonundan (KDF) geçirilir:

$$K_{256} = \text{Argon2id}\bigl(\text{Anahtar},\; \text{Salt}_{128},\; m,\; t,\; p,\; \text{dkLen}=32\bigr)$$

* **Neden Argon2id?** 2015 Password Hashing Competition (PHC) kazananı olan Argon2id, veri bağımsız (Argon2i — yan kanal saldırılarına dirençli) ve veri bağımlı (Argon2d — GPU/ASIC donanım hızlandırmasına dirençli) yaklaşımları hibrit olarak birleştirir.
* **Benzersiz 128-bit Salt:** Her şifreleme işleminde CSPRNG ile üretilen 16 baytlık (128-bit) benzersiz tuz (Salt), ön hesaplamalı gökkuşağı tablosu (rainbow table) saldırılarını tamamen etkisiz kılar.
* **Önerilen Varsayılan Maliyet Parametreleri:** Bellek maliyeti $m = 65536\text{ KiB}$ ($64\text{ MiB}$), iterasyon sayısı $t = 3$, paralellik derecesi $p = 1$ (veya çok çekirdekli profilde $p = 4$), türetilen anahtar uzunluğu 32 bayt (256 bit). Bu parametreler hem sıradan bir kullanıcı cihazında milisaniyeler (~200–500 ms) içinde açılış konforu sağlar hem de saldırganın yüksek paralel GPU kümeleriyle saniyede milyonlarca deneme yapmasını bellek darboğazına takarak engeller.

#### 3.3.3. Kimlik Doğrulamalı Şifreleme (AEAD): AES-256-GCM

Belge içeriği ve gizli üst veriler, **NIST SP 800-38D** standardındaki **AES-256-GCM** (Galois/Counter Mode) algoritmasıyla şifrelenir:

$$(C,\; T_{128}) = \text{AES-256-GCM-Encrypt}\bigl(K_{256},\; \text{Nonce}_{96},\; P,\; \text{AAD}\bigr)$$

* **Gizlilik (Confidentiality):** 256-bit anahtarlı AES sayaç modu (CTR) ile belge baytları ve orijinal dosya üst verileri (dosya adı, uzantı, MIME türü, boyut) tamamen anlamsız şifreli veriye ($C$) dönüştürülür.
* **Bütünlük ve Otantiklik (Integrity & Authenticity):** GCM modunun ürettiği 128-bit GHASH Kimlik Doğrulama Etiketi ($T_{128}$), hem şifreli yükün ($C$) hem de **Ek Doğrulanmış Veri (AAD — Additional Authenticated Data)** olarak bağlanan `.kdoc` başlık (Header) baytlarının tamamını korur. Böylece saldırgan başlık içindeki sürüm numarasını, KDF maliyet parametrelerini veya Salt/Nonce değerlerini dahi değiştiremez.
* **Benzersiz 96-bit Nonce:** Her dosya için yeni bir anahtar ve CSPRNG kaynaklı 12 baytlık (96-bit) Nonce üretildiğinden, GCM modunda kritik kabul edilen Nonce tekrar kullanımı (nonce reuse) riski tasarım gereği sıfırdır.

#### 3.3.4. "Anahtar Dosyada Saklanmadığı Halde Dosya Doğru Anahtarı Nasıl Tanır?"

Bu soru, sunucusuz kriptografinin en sık merak edilen noktasıdır ve hem kavramsal hem matematiksel olarak net biçimde açıklanmalıdır:

* **Sezgisel Açıklama (Mühürlü Kasa Analojisi):** Şifreli `.kdoc` dosyası, içerisinde anahtarın bir kopyasını barındırmaz. Nasıl ki fiziksel bir çelik kasanın içinde kendi anahtarı saklanmaz, yalnızca o anahtarın diş profiliyle uyuşan kilit mekanizması bulunursa; `.kdoc` dosyasının içinde de anahtarın kendisi değil, yalnızca doğru anahtar girildiğinde matematiksel olarak tutarlı sonuç veren **kriptografik kilit parametreleri (Salt, Nonce ve 128-bit GCM Mühür Etiketi)** bulunur.
* **Matematiksel Doğrulama Mekanizması:**
  1. B kişisi bir aday anahtar ($P'$) girdiğinde uygulama, `.kdoc` dosyasının başlığındaki açık parametreleri (Salt, $m$, $t$, $p$) kullanarak aday simetrik anahtarı ($K'_{256}$) yeniden hesaplar.
  2. Ardından AES-256-GCM çözme motoru, şifreli veriyi ($C$) ve başlık baytlarını ($\text{AAD}$) kullanarak beklenen 128-bit doğrulama etiketini ($T'_{128}$) hesaplar ve dosyada kayıtlı gerçek etiketle ($T_{128}$) sabit zamanlı (constant-time) olarak karşılaştırır.
  3. Eğer $P' = P$ ise $K'_{256} = K_{256}$ olur, $T'_{128} = T_{128}$ eşitliği sağlanır ve orijinal belge açığa çıkar.
  4. Eğer $P'$ tek bir karakter dahi yanlışsa $K'_{256}$ tamamen farklı çıkar; ya da dosya yolda 1 bit bile bozulmuşsa $T'_{128} \neq T_{128}$ olur. Bu durumda GCM doğrulaması başarısız olur ($2^{-128}$ sahtecilik olasılığıyla), hiçbir düz metin çıktısı üretilmez ve kullanıcıya erişim reddi bildirilir.

### 3.4. Kendini Tanımlayan Dosya Kapsayıcı Yapısı (`.kdoc` Formatı)

KilitDoc, taşınma kanalından bağımsız çalışabilmek için tüm kriptografik parametreleri ve şifrelenmiş belgeyi tek bir ikili (binary) kapsayıcıda birleştiren **`.kdoc`** dosya formatını tanımlar. Tüm çok baytlı tamsayı alanları **Big-Endian (Ağ Bayt Sırası)** formatında kodlanır.

| Sıra | Alan Adı | Boyut (Bayt) | Durum | Açıklama |
| :---: | :--- | :---: | :---: | :--- |
| 1 | `Magic Bytes` | 4 | Açık (AAD) | Sabit dosya imzası: ASCII `KDOC` (`0x4B 0x44 0x4F 0x43`) |
| 2 | `Format Version` | 2 | Açık (AAD) | Kapsayıcı sürümü (ör. `0x0001` = v1.0; ileriye dönük uyumluluk) |
| 3 | `Flags` | 2 | Açık (AAD) | Özellik bit bayrakları (ör. sıkıştırma durumu, alfabe profili meta bilgisi) |
| 4 | `KDF Algorithm ID` | 1 | Açık (AAD) | `0x01` = Argon2id (gelecekte algoritmik çeviklik için) |
| 5 | `Cipher Algorithm ID` | 1 | Açık (AAD) | `0x01` = AES-256-GCM |
| 6 | `KDF Memory (m)` | 4 | Açık (AAD) | KiB cinsinden Argon2id bellek maliyeti (varsayılan: `65536` = 64 MiB) |
| 7 | `KDF Iterations (t)` | 2 | Açık (AAD) | Argon2id iterasyon sayısı (varsayılan: `3`) |
| 8 | `KDF Parallelism (p)` | 2 | Açık (AAD) | Argon2id paralellik derecesi (varsayılan: `1`) |
| 9 | `Salt` | 16 | Açık (AAD) | CSPRNG ile üretilmiş 128-bit benzersiz rastgele tuz |
| 10 | `Nonce (IV)` | 12 | Açık (AAD) | CSPRNG ile üretilmiş 96-bit benzersiz GCM başlangıç vektörü |
| 11 | `Ciphertext Length` | 8 | Açık (AAD) | Şifrelenmiş iç yükün (üst veri + belge) bayt cinsinden toplam uzunluğu |
| 12 | `Encrypted Payload` | Değişken ($N$) | **Şifreli** | AES-256-GCM ile şifrelenmiş `[Üst Veri Uzunluğu (4B) + JSON Üst Veri (orijinal dosya adı, uzantı, MIME türü, boyut, SHA-256 özeti) + Orijinal Belge Baytları]` |
| 13 | `GCM Auth Tag` | 16 | Doğrulama | 128-bit AEAD kimlik doğrulama etiketi (Alan 1–11 AAD + Alan 12 Ciphertext üzerinden hesaplanır) |

> [!TIP]
> **Üst Veri Gizliliği (Metadata Privacy):** Orijinal belgenin gerçek adı (ör. `2026_Maas_Bordrosu_Gizli.pdf`), uzantısı ve dosya boyutu şifreli yük (`Encrypted Payload`) içine gömülür. Dolayısıyla yüksek gizlilik gerektiren durumlarda dış dosya adı da anonim/rastgele (ör. `belge_7f3a9c.kdoc`) olarak kaydedildiğinde, şifreli `.kdoc` dosyasını ele geçiren yetkisiz bir kişi belgenin içeriğini okuyamadığı gibi orijinal dosya adını veya belge türünü de dosya yapısından çıkaramaz; doğru anahtar girildiğinde orijinal ad otomatik olarak geri yüklenir.

### 3.5. Çift Kullanım Modu (Uygulama Modu ve Opsiyonel Çevrimdışı `.kdoc.html` Modu)

KilitDoc, hem düzenli kullanıcılar hem de teknik kurulum yapmak istemeyen alıcılar için iki tamamlayıcı çalışma modunu destekleyecek biçimde tasarlanmıştır:

1. **Birincil Mod — Yerel KilitDoc Uygulaması (`.kdoc` Kapsayıcısı):**
   * Gönderici (A kişisi) ve alıcı (B kişisi) yerel KilitDoc uygulamasını kullanarak standart ikili `.kdoc` dosyalarını yüksek hızda ve büyük dosya boyutlarında şifreleyip çözebilir.
   * Yerel sistem çağrılarıyla güvenli bellek temizleme, toplu doğrulama ve işletim sistemi dosya ilişkilendirmesi (çift tıklamayla `.kdoc` açma) avantajı sunar.
2. **Opsiyonel Sıfır-Kurulum Modu — Kendini Açan Çevrimdışı Paket (`.kdoc.html`):**
   * Alıcı B kişisinin bilgisayarında veya mobil cihazında KilitDoc uygulaması kurulu olmadığında devreye alınabilecek mimari genişleme yeteneğidir.
   * Bu modda şifreli `.kdoc` yükü, gömülü ve tamamen çevrimdışı çalışan minimal bir HTML/JS/WASM çözücü arayüzüyle tek bir `.kdoc.html` dosyasında paketlenir.
   * B kişisi dosyayı internet bağlantısı kapalıyken dahi herhangi bir modern web tarayıcısında açar; gömülü **Web Crypto API** (AES-256-GCM) ve yerel **Argon2id WASM** modülü sayesinde hiçbir sunucuya istek göndermeden (sıkı `Content-Security-Policy: default-src 'none'; connect-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; style-src 'unsafe-inline'` ağ yalıtımı korumasıyla) anahtarı girip orijinal belgeyi yerel olarak indirebilir.

### 3.6. Katmanlı Yazılım Mimarisi

Bakım kolaylığı, bağımsız güvenlik denetimi ve test edilebilirlik sağlamak amacıyla KilitDoc yazılım mimarisi sorumluluk ayrımı (Separation of Concerns) prensibine göre dört ana katmana ayrılmıştır:

```mermaid
flowchart LR
    UI["Yerel Kullanıcı Arayüzü (src/ui)"] --> KM["Tek Seferlik Anahtar ve Bellek Temizleme Modülü"]
    UI --> FM["Dosya ve .kdoc Kapsayıcı Yöneticisi"]
    KM --> CORE["Kriptografi Çekirdeği (src/core)"]
    FM --> CORE
    CORE --> OS["İşletim Sistemi CSPRNG ve Yerel Dosya Sistemi"]
```

* **Kriptografi Çekirdeği (`src/core`):** CSPRNG anahtar üreteci, Argon2id anahtar türetme sarmalayıcısı, AES-256-GCM şifreleme/çözme motoru ve sabit zamanlı doğrulama rutinlerini içerir. Arayüzden tamamen bağımsızdır ve birim testleriyle (unit/vector tests) doğrulanabilir.
* **Dosya ve Kapsayıcı Yöneticisi:** Desteklenen belge türlerinin (`.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv`) okunması, üst veri paketlemesi, `.kdoc` ikili başlık oluşturma/ayrıştırma ve atomik dosya yazma işlemlerini yürütür.
* **Tek Seferlik Anahtar ve Bellek Temizleme Modülü:** Üretilen anahtarın yalnızca bir kez görüntülenmesini (View-Once yaşam döngüsü), kopyalama sonrası isteğe bağlı pano (clipboard) zaman aşımıyla temizlenmesini ve işlem bitiminde hassas bellek tamponlarının (key buffers) sıfırlanmasını yönetir.
* **Yerel Kullanıcı Arayüzü (`src/ui`):** A kişisi için "Dosya Seç → Şifrele → Anahtarı 1 Kez Gör ve Onayla", B kişisi için "Dosya Seç → Anahtarı Gir → Doğrula ve Aç" biçiminde en fazla üç adımda tamamlanan sade, Türkçe ve erişilebilir arayüzü sunar.

> [!NOTE]
> Bu makale Aşama B (Proje Kapsamı ve Mimari Tasarım) belgesidir. Kesin programlama dili/çerçeve sürümleri, kütüphane kilitlemeleri ve uygulama faz takvimi bir sonraki adım olan **Aşama C (Yol Haritası)** belgesinde netleştirilecektir.

### 3.7. Tehdit Modeli ve Güvenlik Analizi

KilitDoc'un güvenlik dayanıklılığı, olası saldırı ve hata senaryolarına karşı aşağıdaki tehdit modeli tablosunda sistematik olarak değerlendirilmiştir:

| Tehdit / Risk Senaryosu | Saldırganın Yeteneği / Etki | KilitDoc Savunma Mekanizması | Kalan Risk ve Kullanıcı Sorumluluğu |
| :--- | :--- | :--- | :--- |
| **Ele Geçirilen Şifreli Dosya** (E-posta / WhatsApp sızıntısı) | Saldırgan `.kdoc` dosyasının tam kopyasına sahiptir. | AES-256-GCM şifreleme + şifreli üst veri sayesinde ne belge içeriği ne de orijinal dosya adı okunabilir. | Anahtar aynı kanaldan (ör. aynı e-posta içinde) gönderilmemelidir (out-of-band ilkesi). |
| **Kayıp veya Çalıntı USB Bellek** | Fiziksel cihaza tam ve sınırsız çevrimdışı erişim. | Anahtar USB'de veya dosyada saklanmadığından veriler kriptografik olarak erişilemez kalır. | USB'de orijinal şifresiz kopyanın bırakılmaması gerekir. |
| **Çevrimdışı Kaba Kuvvet (Brute-Force) ve Sözlük Saldırısı** | Yüksek güçlü GPU/ASIC kümeleriyle şifre denemesi. | CSPRNG ile ≥16 (varsayılan 20) karakter (~121 bit entropi) + Argon2id bellek-zor KDF + 128-bit Salt. | Mevcut ve öngörülebilir donanım gücüyle kırılması hesaplamalı olarak imkânsızdır. |
| **Dosya Tahrifatı / Ortadaki Adam (Tampering / MITM)** | Aktarım sırasında dosyanın başlığına veya içeriğine müdahale. | AES-256-GCM 128-bit Auth Tag ve AAD başlık koruması tek bir bit değişikliğini dahi yakalar ve reddeder. | Hizmet reddi (dosyanın bozulması) durumunda A kişisinden dosyanın yeniden alınması gerekir. |
| **Tek Seferlik Anahtarın Kaybolması** | A veya B kişisi anahtarı kaydetmeyi unutur/kaybeder. | Tasarım gereği arka kapı (backdoor) veya sunucu kurtarma mekanizması yoktur; gizlilik korunur. | Anahtar kaybolursa `.kdoc` dosyası açılamaz; A kişisi orijinal belgeden yeni anahtarla yeniden şifrelemelidir. |
| **Bellek (RAM) ve Pano (Clipboard) Kalıntısı** | Cihazda sonradan yapılan adli bellek incelemesi veya pano okuma. | Onay sonrası bellek sıfırlama (zeroization), diske/loga sıfır yazım ve opsiyonel pano otomatik temizleme. | İşletim sistemi düzeyinde aktif zararlı yazılım (keylogger / ekran kaydedici) bulunan güvensiz cihazlar kapsam dışıdır. |

---

## 4. Hedef Kitle

KilitDoc, teknik uzmanlık gerektirmeyen yalın kullanım akışı ve güçlü kriptografik garantileri sayesinde hem bireysel hem de kurumsal/akademik ölçekte geniş bir kullanıcı kitlesine hitap etmektedir:

| Hedef Kitle Segmenti | Tipik Hassas Belgeler | Yaygın Paylaşım Kanalı | KilitDoc Kullanım Senaryosu ve Sağladığı Değer |
| :--- | :--- | :--- | :--- |
| **Bireysel Kullanıcılar** | Kimlik fotokopileri (`.pdf`), kira/satış sözleşmeleri (`.docx`), banka dekontları, kişisel notlar (`.txt`) | WhatsApp, E-posta | Emlakçı, banka veya aile bireyiyle paylaşılan belgelerin sohbet geçmişinde veya e-posta sunucularında kalıcı olarak açık kalmasını önler. |
| **Akademisyenler ve Öğrenciler** | Sınav soruları (`.docx`, `.pdf`), tez/makale taslakları, hakem değerlendirmeleri, deney veri setleri (`.csv`, `.txt`) | E-posta, USB Bellek | Sınav veya proje dosyalarının basım merkezine ya da danışmana USB/e-posta ile taşınması sırasında erken sızmasını engeller. |
| **KOBİ, Muhasebe, Hukuk ve İK Uzmanları** | Maaş bordroları, gizlilik sözleşmeleri (NDA), dava dilekçeleri, mali tablolar (`.pdf`, `.docx`, `.csv`) | E-posta, Kurumsal Mesajlaşma | KVKK kapsamındaki personel ve müşteri belgelerini harici bulut servislerine yüklemeden yerel olarak korur. |
| **Sağlık ve Finans Çalışanları** | Hasta epikriz/tetkik raporları (`.pdf`), reçete kayıtları, kredi/risk analiz raporları | E-posta, USB Bellek | Yüksek mahremiyet gerektiren tıbbi ve mali kayıtların yanlış alıcı veya kayıp medya kaynaklı ifşasını engeller. |
| **Kapalı Ağ ve Saha/Otomasyon Personeli** | PLC/SCADA yapılandırma çıktıları (`.txt`, `.csv`), teknik bakım raporları (`.pdf`), elektrik/elektronik şema belgeleri | USB / Flash Bellek (Çevrimdışı) | İnternet erişimi olmayan fabrika, laboratuvar ve saha ortamlarında USB ile taşınan kritik teknik belgelerin güvenliğini sağlar. |

---

## 5. Kazanımlar ve Beklenen Etkiler

KilitDoc projesinin başarıyla hayata geçirilmesiyle dört temel boyutta ölçülebilir kazanımlar hedeflenmektedir:

### 5.1. Güvenlik ve Mahremiyet Kazanımları

* **Sıfır Güven (Zero-Trust) Taşıma Katmanı:** E-posta sunucuları, anlık mesajlaşma bulut yedekleri veya fiziksel USB bellekler güvenilmez kabul edilse dahi, belge gizliliği ve bütünlüğü kriptografik olarak garanti altına alınır.
* **İnsan Kaynaklı Parola Zafiyetlerinin Ortadan Kaldırılması:** Zayıf parola seçimi ve parola tekrar kullanımı riski, her belge için otomatik üretilen yüksek entropili CSPRNG anahtarları sayesinde tamamen giderilir.
* **Sıfır Kalıcılık ve Minimum Saldırı Yüzeyi:** Merkezi sunucu, veritabanı veya yerel anahtar deposu bulunmadığı için toplu veri ihlali (mass data breach) senaryosu yapısal olarak imkânsız hale gelir.
* **KVKK ve Kurumsal Mahremiyet Uyumu:** Hassas kişisel ve ticari verilerin üçüncü parti yurt dışı sunuculara aktarılmadan tamamen yerel ortamda korunmasına somut katkı sunar.

### 5.2. Kullanıcı Deneyimi (UX) ve Erişilebilirlik Kazanımları

* **Teknik Bilgi Gerektirmeyen Kullanım:** Anahtar çifti oluşturma, sertifika yönetimi veya komut satırı bilgisi gerektirmeden herkesin saniyeler içinde uygulayabileceği sezgisel bir iş akışı (A kişisi şifreler ve anahtarı 1 kez görür → B kişisi anahtarı girip açar) sağlar.
* **Kanal ve Platform Bağımsız Taşınabilirlik:** Tek dosya yapısındaki `.kdoc` kapsayıcısı (ve opsiyonel `.kdoc.html` sıfır-kurulum paketi) sayesinde alıcı tarafında karmaşık kurulum süreçleri en aza indirilir.

### 5.3. Teknik ve Akademik Mühendislik Kazanımları

* **Uygulamalı Kriptografi Yetkinliği:** CSPRNG, Argon2id, AES-256-GCM, AAD bütünlük bağlaması, ikili dosya formatı tasarımı ve güvenli bellek yönetimi gibi modern bilgi güvenliği kavramlarının uçtan uca çalışan gerçek bir mühendislik ürününe dönüştürülmesini sağlar.
* **Açık Kaynak ve Denetlenebilirlik:** Şeffaf ve modüler yazılım mimarisi (Kerckhoffs İlkesi gereği güvenliği gizli algoritmaya değil, yalnızca anahtarın gizliliğine dayandırma yaklaşımı) sayesinde akademik inceleme ve bağımsız güvenlik testlerine açık bir referans proje oluşturur.
* **Bartın MYO Elektronik ve Otomasyon Perspektifi:** Özellikle çevrimdışı çalışan endüstriyel otomasyon, gömülü sistem ve laboratuvar ortamlarında USB/yerel ağ üzerinden taşınan hassas teknik dokümantasyonun korunmasına yönelik yerli ve özgün bir araç kazandırır.

### 5.4. Ekonomik ve Operasyonel Kazanımlar

* **Sıfır Altyapı ve İşletme Maliyeti:** Sunucu barındırma, bulut depolama aboneliği, veritabanı yönetimi veya lisans maliyeti olmaksızın tamamen ücretsiz ve sürdürülebilir biçimde çalışır.
* **Kurumsal Maliyetten Tasarruf:** KOBİ'ler, okullar ve bireyler için pahalı kurumsal DLP (Veri Sızıntısı Önleme) veya ücretli bulut şifreleme aboneliklerine hafif, çevrimdışı ve pratik bir alternatif oluşturur.

---

## 6. Mevcut Çözümlerle Karşılaştırma

KilitDoc'un mevcut yaygın dosya koruma yaklaşımlarına göre teknik ve pratik üstünlükleri aşağıdaki tabloda karşılaştırılmıştır:

| Değerlendirme Kriteri | KilitDoc (Önerilen Sistem) | Standart ZIP / RAR Şifreleme | Bulut Paylaşım Servisleri (Drive, WeTransfer vb.) | GPG / PGP Araçları |
| :--- | :---: | :---: | :---: | :---: |
| **Tamamen Yerel / Çevrimdışı Çalışma** | Evet (%100 Sunucusuz) | Evet | Hayır (İnternet ve Sunucu Zorunlu) | Evet |
| **Otomatik CSPRNG Eşsiz Anahtar (≥16 Karakter)** | Evet (Varsayılan 20 Karakter, ≥120 bit) | Hayır (Kullanıcı Zayıf Parola Girer) | Genellikle Yok / Opsiyonel Kısa Şifre | Anahtar Çifti Yönetimi Gerekir |
| **Tek Seferlik Anahtar Gösterimi (View-Once)** | Evet (Sıfır Kalıcılık) | Hayır | Kısmi (Sunucu Tarafında Kayıtlı) | Hayır |
| **Bellek-Zor KDF Koruması (Argon2id)** | Evet (Argon2id + 128-bit Salt) | Çoğunlukla Hayır (Eski ZIPCrypto/PBKDF2) | Sunucuya Bağlı (Opak) | Kısmi (S2K / Değişken) |
| **Kimlik Doğrulamalı Şifreleme (AEAD / Bütünlük)** | Evet (AES-256-GCM + AAD) | Çoğunlukla Hayır / Zayıf | Aktarım Katmanında (TLS) | Evet (MDC / AEAD) |
| **Orijinal Dosya Adı / Üst Veri Gizliliği** | Evet (Tamamen Şifreli) | Varsayılan Olarak Hayır (Arşiv Listesi Açık) | Hayır (Sunucu Dosya Adını Görür) | Kısmi |
| **B Kişisi İçin Kullanım Kolaylığı** | Çok Yüksek (Tek Adımda Anahtar Girişi) | Orta (Arşiv Aracı Gerekli) | Yüksek (Hesap/Link Gerekebilir) | Düşük (Teknik Uzmanlık Gerekli) |
| **E-posta / WhatsApp / USB Kanal Bağımsızlığı** | Tam (Kendini Tanımlayan `.kdoc`) | Tam | Hayır (Yalnızca Bulut Bağlantısı) | Tam |

---

## 7. Sonuç ve Sonraki Aşamalar

Bu makalede; hassas PDF, Word ve metin belgelerinin günlük iletişim kanalları üzerinden paylaşılmasında yaşanan mahremiyet, sunucu bağımlılığı, zayıf parola ve kullanılabilirlik problemleri analiz edilmiş ve bu sorunları kökten çözen **KilitDoc** sisteminin kapsamı, kriptografik çözüm mimarisi, hedef kitlesi ve kazanımları bütüncül olarak ortaya konulmuştur.

KilitDoc; **CSPRNG tabanlı ≥16 karakterlik eşsiz anahtar üretimi**, **tek seferlik anahtar gösterimi (sıfır kalıcılık)**, **Argon2id bellek-zor anahtar türetme**, **AES-256-GCM kimlik doğrulamalı şifreleme** ve **kendini tanımlayan `.kdoc` kapsayıcı formatı** sayesinde, hiçbir sunucuya ihtiyaç duymadan yüksek güvenlikli ve pratik bir belge paylaşım standardı sunmaktadır.

Proje onay çizelgesi (A–F aşamaları) doğrultusunda sonraki adımlar şu şekilde planlanmıştır:

1. **Aşama C — Faz Bazlı Yol Haritası ve Teknoloji Kilitleme (`roadmap/faz-1.md`, `roadmap/faz-2.md` vb.):** Programlama dili, kriptografi kütüphaneleri, arayüz mimarisi, bağlam dostu faz bazlı iş paketleri, AI kural dosyaları, test kriterleri ve zaman planının kesinleştirilmesi.
2. **Aşama D — Faz Bazlı Uygulama Geliştirme:** `src/core` kriptografi çekirdeği, `.kdoc` kapsayıcı yöneticisi, tek seferlik anahtar/bellek temizleme modülü ve yerel kullanıcı arayüzünün fazlar halinde kodlanması.
3. **Aşama E — Kriptografik Doğrulama ve Güvenlik Testleri:** Bilinen cevap test vektörleri (KAT), yanlış anahtar ve bit-tahrifatı red testleri, entropi doğrulamaları ve farklı dosya türleri (`.pdf`, `.docx`, `.txt`) üzerinde uçtan uca senaryo testlerinin icrası.
4. **Aşama F — Paketleme, Dokümantasyon ve Final Sunumu:** Son kullanıcı kurulum/çalıştırma paketlerinin hazırlanması, [Kullanım Senaryoları](./docs/KULLANIM_SENARYOLARI.md) ve [Güvenlik Politikası](./SECURITY.md) belgeleriyle birlikte final tesliminin gerçekleştirilmesi.

---

## Kaynakça ve Referans Standartlar

1. **NIST SP 800-38D:** Dworkin, M. (2007). *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. National Institute of Standards and Technology.
2. **IETF RFC 9106:** Biryukov, A., Dinu, D., Khovratovich, D., & Josefsson, S. (2021). *Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications*. Internet Engineering Task Force.
3. **NIST SP 800-90A Rev. 1:** Barker, E., & Kelsey, J. (2015). *Recommendation for Random Number Generation Using Deterministic Random Bit Generators*. National Institute of Standards and Technology.
4. **OWASP Password Storage Cheat Sheet:** Open Worldwide Application Security Project — *Argon2id Parametre Önerileri ve Bellek-Zor KDF Standartları*.
5. **Kerckhoffs, A. (1883):** *La cryptographie militaire*, Journal des sciences militaires (Kriptografik sistemlerin açık tasarım ve anahtar gizliliği ilkesi).
6. **6698 Sayılı KVKK:** *Kişisel Verilerin Korunması Kanunu*, T.C. Resmî Gazete, Sayı: 29677, 2016.
