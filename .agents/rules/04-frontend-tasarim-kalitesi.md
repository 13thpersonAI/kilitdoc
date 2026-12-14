# 04 — Front-End Tasarım Kalitesi Kuralları (İlke iv)

> **Eşdeğer Cursor Kuralı:** `.cursor/rules/04-frontend-tasarim-kalitesi.mdc`

## 1. Studio-Kalite Tasarım Sistemi (Tailwind CSS `4.3.5`)
- **YAP:** Tüm renk, yüzey, kenarlık, yarıçap ve boşluk değerlerini merkezi Tailwind CSS `4.3.5` `@theme` / `--kd-*` tasarım token'ları üzerinden yönet.
- **YAP:** Hem **Koyu (Obsidian Vault)** hem **Açık (Porcelain Paper)** temalarını eksiksiz destekle (`prefers-color-scheme` uyumu + tek tıkla tema geçişi).
- **YAP:** Tüm metinlerde **WCAG AA+ (≥ 4.5:1)**, büyük başlık ve etkileşimli kenarlıklarda **≥ 3:1** kontrast oranını koru.
- **YAPMA:** Bileşen içinde dağınık, token dışı rastgele hex renkler kullanma.

## 2. Çevrimdışı Tipografi ve 4'lü Anahtar Blok Gruplama
- **YAP (Sıfır Dış CDN):** Yalnızca yerel sistem yazı tiplerini kullan (Google Fonts / dış font CDN YASAK):
  - UI Sans: `system-ui, -apple-system, "Segoe UI Variable", "Segoe UI", Roboto, sans-serif`
  - Monospace (Anahtar): `"Cascadia Mono", "JetBrains Mono", "SFMono-Regular", Consolas, ui-monospace, monospace`
- **YAP:** 20 karakterlik tek seferlik anahtarı yüksek ayırt edicilikte monospace yazı tipi ve **4'erli görsel bloklar** (`XXXX – XXXX – XXXX – XXXX – XXXX`) halinde göster; sayaç ve boyutlarda `tabular-nums` kullan.
- **YAPMA:** Anahtarı bitişik düz metin veya sans-serif yazı tipiyle gösterme.

## 3. Eksiksiz 6 Durum Tasarımı
Her akışta şu 6 görsel durum tutarlı ve rafine tasarlanmalıdır:
1. `idle` (boş/hazır + çevrimdışı güven rozeti + desteklenen 7 uzantı)
2. `drag-over` (canlı çerçeve + dolgu + "Bırakın" çağrısı)
3. `loading` (kilitli kontroller + deterministik aşama metni)
4. `success` (doğrulama rozeti + dosya özeti + "Klasörde Göster")
5. `error` (`role="alert"` + sakin kırmızı vurgu + "Tekrar Dene")
6. `view-once-modal` (4'lü anahtar bloğu + tek tıkla kopyala + 30 sn ilerleme çubuğu + onay kutusu kilidi)

## 4. Görsel Hiyerarşi ve Mikro-Etkileşimler
- **YAP:** Ferah, kalabalıktan uzak düzen (`max-w-2xl`/`max-w-3xl`, cömert iç boşluk, ekranda 1 ana CTA), tutarlı `lucide-react` `1.91.0` ikonları (`strokeWidth={1.75}`), 150–220 ms amaçlı mikro-etkileşimler.
- **YAP:** `prefers-reduced-motion: reduce` (`motion-reduce:`) tercihine tam saygı göster; minimum `960×680` pencere boyutunda taşma/kesilme olmamasını doğrula.
- **YAPMA:** Aşırı görsel gürültü, neon parlamalar veya dikkat dağıtan sürekli animasyonlar ekleme.
