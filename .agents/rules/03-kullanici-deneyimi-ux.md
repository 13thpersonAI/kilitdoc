# 03 — Kullanıcı Deneyimi (UX) Kuralları (İlke iii)

> **Eşdeğer Cursor Kuralı:** `.cursor/rules/03-kullanici-deneyimi-ux.mdc`

## 1. Maksimum 3 Adımlı Ana Akışlar
- **A Kişisi (Şifrele):**
  1. Belge Seç (sürükle-bırak veya dosya seçici; `.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv`)
  2. Şifrele (tek birincil eylem, canlı aşama metni)
  3. Tek Seferlik Anahtarı Al (*View-Once* kasa)
- **B Kişisi (Çöz):**
  1. `.kdoc` Paketini Seç
  2. Tek Seferlik Anahtarı Gir (görsel ayraçlara toleranslı yapıştırma + görünür/gizli geçişi)
  3. Orijinal Belgeyi Kaydet / Klasörde Göster
- **YAPMA:** Şifreleme öncesinde kullanıcıyı kriptografi parametreleri (salt, iterasyon, cipher) seçmeye zorlama.

## 2. View-Once (Tek Seferlik Anahtar) Güvenlik Akışı
- **YAP:** Açık Türkçe uyarı göster: anahtar yalnızca 1 kez görüntülenir, kaydedilmez, kapatıldığında geri alınamaz.
- **YAP:** Tek tıkla kopyalama, anında "Kopyalandı" onayı ve canlı **30 saniyelik pano temizleme geri sayımı** (+ "Şimdi Temizle" düğmesi) sun.
- **YAP:** Kazara kapatmayı engelle: dışarı tıklama veya `Esc` ile modalı kapatma; "Anahtarı güvenli bir yere kaydettim" onay kutusu işaretlenmeden kapatma düğmesini etkinleştirme.
- **YAP:** Şifreli belge ile anahtarı farklı iletişim kanallarından paylaşma ipucu ekle.

## 3. Sürükle-Bırak ve Anlık Geri Bildirim
- **YAP:** Desteklenen 7 formatı (`.pdf`, `.docx`, `.doc`, `.txt`, `.md`, `.rtf`, `.csv`) görsel etiketlerle göster.
- **YAP:** `drag-over` durumunda anında çerçeve/yüzey tepkisi ver; seçili dosyanın adını, uzantısını ve okunabilir boyutunu göster.
- **YAPMA:** Geçersiz uzantı veya aşırı büyük dosya bırakıldığında sessizce yoksayma; anında kibar Türkçe geri bildirim ver.

## 4. Türkçe Hata Mesajları ve Erişilebilirlik
- **YAP:** Hataları yalın, kibar, çözüm yönlendiren Türkçe cümlelerle ver; kriptografik bilgi (yanlış anahtar vs bozuk tag ayrımı) veya yığın izi sızdırma.
- **YAP:** Tam klavye navigasyonu (`Tab`, `Enter`, `Space`, görünür `focus-visible` halkası), *View-Once* modalında *focus trap*, dinamik duyurular için `aria-live="polite"` / `role="alert"` ve semantik HTML öğeleri kullan.
- **YAPMA:** Tıklanabilir `<div>` ile klavye erişilebilirliğini bozma.
