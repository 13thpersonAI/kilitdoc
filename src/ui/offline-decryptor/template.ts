export const CANONICAL_OFFLINE_CSP =
  "default-src 'none'; connect-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; object-src 'none'; base-uri 'none'; form-action 'none';" as const;

export const OFFLINE_PAYLOAD_SCRIPT_ID = 'kilitdoc-payload' as const;

export interface OfflineDecryptorTemplateInput {
  readonly base64Payload: string;
  readonly inlineScript: string;
  readonly documentLabel?: string;
}

const HTML_ESCAPE_MAP: Readonly<Record<string, string>> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
};

/**
 * HTML metin ve öznitelik bağlamları için tüm özel karakterleri güvenli varlıklara dönüştürür.
 */
export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => HTML_ESCAPE_MAP[char] ?? char);
}

/**
 * Satır içi `<script>` bloklarında HTML ayrıştırıcısının betiği erken kapatmasını
 * (`</script>` veya `<!--`) kesin olarak engeller.
 */
export function escapeInlineScriptContent(script: string): string {
  return script
    .replace(/<\/script/gi, '<\\/script')
    .replace(/<!--/g, '<\\!--')
    .replace(/-->/g, '--\\>')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function sanitizeDisplayLabel(label: string | undefined): string {
  if (typeof label !== 'string') {
    return 'Şifreli KilitDoc Belgesi';
  }
  let cleaned = '';
  for (let i = 0; i < label.length; i += 1) {
    const code = label.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) {
      cleaned += label[i];
    }
  }
  const trimmed = cleaned.trim().slice(0, 120);
  return trimmed.length > 0 ? trimmed : 'Şifreli KilitDoc Belgesi';
}

const OFFLINE_STYLES = `
:root {
  color-scheme: light dark;
  --kd-bg: #f4f6fb;
  --kd-surface: #ffffff;
  --kd-surface-subtle: #f8fafc;
  --kd-border: #dce3ee;
  --kd-border-strong: #c2ccdc;
  --kd-text: #0f172a;
  --kd-text-muted: #475569;
  --kd-primary: #4338ca;
  --kd-primary-hover: #3730a3;
  --kd-primary-fg: #ffffff;
  --kd-primary-soft: #eef2ff;
  --kd-success: #15803d;
  --kd-success-soft: #ecfdf3;
  --kd-success-border: #86efac;
  --kd-warning: #b45309;
  --kd-warning-soft: #fffbeb;
  --kd-danger: #b91c1c;
  --kd-danger-soft: #fef2f2;
  --kd-danger-border: #fca5a5;
  --kd-shadow: 0 12px 32px -12px rgba(15, 23, 42, 0.14), 0 2px 6px rgba(15, 23, 42, 0.06);
  --kd-font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --kd-font-mono: ui-monospace, "SFMono-Regular", "Cascadia Mono", "Consolas", "Liberation Mono", Menlo, monospace;
}

@media (prefers-color-scheme: dark) {
  :root {
    --kd-bg: #0b1120;
    --kd-surface: #111827;
    --kd-surface-subtle: #182234;
    --kd-border: #263248;
    --kd-border-strong: #374764;
    --kd-text: #f1f5f9;
    --kd-text-muted: #94a3b8;
    --kd-primary: #6366f1;
    --kd-primary-hover: #818cf8;
    --kd-primary-fg: #ffffff;
    --kd-primary-soft: rgba(99, 102, 241, 0.16);
    --kd-success: #4ade80;
    --kd-success-soft: rgba(34, 197, 94, 0.14);
    --kd-success-border: rgba(74, 222, 128, 0.35);
    --kd-warning: #fbbf24;
    --kd-warning-soft: rgba(251, 191, 36, 0.14);
    --kd-danger: #f87171;
    --kd-danger-soft: rgba(248, 113, 113, 0.14);
    --kd-danger-border: rgba(248, 113, 113, 0.38);
    --kd-shadow: 0 18px 40px -16px rgba(0, 0, 0, 0.65), 0 2px 8px rgba(0, 0, 0, 0.4);
  }
}

*, *::before, *::after {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  width: 100%;
  min-height: 100%;
  background-color: var(--kd-bg);
  color: var(--kd-text);
  font-family: var(--kd-font-sans);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  overflow-x: hidden;
}

body {
  display: flex;
  align-items: center;
  justify-content: center;
  padding: 20px 16px;
}

.kd-shell {
  width: 100%;
  max-width: 520px;
}

.kd-card {
  background: var(--kd-surface);
  border: 1px solid var(--kd-border);
  border-radius: 16px;
  box-shadow: var(--kd-shadow);
  padding: 24px;
}

@media (max-width: 480px) {
  body {
    padding: 12px 10px;
    align-items: flex-start;
  }
  .kd-card {
    padding: 18px 16px;
    border-radius: 14px;
  }
}

.kd-badge-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 18px;
}

.kd-offline-badge {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 6px 12px;
  border-radius: 999px;
  background: var(--kd-success-soft);
  border: 1px solid var(--kd-success-border);
  color: var(--kd-success);
  font-size: 12px;
  font-weight: 700;
  letter-spacing: 0.01em;
}

.kd-brand {
  display: flex;
  align-items: center;
  gap: 12px;
  margin-bottom: 10px;
}

.kd-logo {
  width: 42px;
  height: 42px;
  border-radius: 11px;
  background: var(--kd-primary-soft);
  color: var(--kd-primary);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  border: 1px solid var(--kd-border);
}

.kd-title {
  margin: 0;
  font-size: 20px;
  font-weight: 700;
  letter-spacing: -0.015em;
  color: var(--kd-text);
}

.kd-subtitle {
  margin: 6px 0 0;
  font-size: 14px;
  color: var(--kd-text-muted);
}

.kd-doc-chip {
  margin-top: 16px;
  padding: 10px 12px;
  border-radius: 10px;
  background: var(--kd-surface-subtle);
  border: 1px solid var(--kd-border);
  display: flex;
  align-items: center;
  gap: 10px;
  font-size: 13px;
  color: var(--kd-text);
  word-break: break-word;
}

.kd-doc-chip svg {
  color: var(--kd-primary);
  flex-shrink: 0;
}

.kd-form {
  margin-top: 20px;
}

.kd-label-row {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 8px;
}

.kd-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--kd-text);
}

.kd-char-badge {
  font-family: var(--kd-font-mono);
  font-size: 12px;
  font-weight: 600;
  padding: 2px 10px;
  border-radius: 999px;
  border: 1px solid var(--kd-border);
  background: var(--kd-surface-subtle);
  color: var(--kd-text-muted);
  font-variant-numeric: tabular-nums;
}

.kd-char-badge[data-state="valid"] {
  background: var(--kd-success-soft);
  border-color: var(--kd-success-border);
  color: var(--kd-success);
}

.kd-char-badge[data-state="short"] {
  background: var(--kd-warning-soft);
  border-color: var(--kd-warning);
  color: var(--kd-warning);
}

.kd-input-wrap {
  position: relative;
  display: flex;
  align-items: center;
}

.kd-input {
  width: 100%;
  min-height: 48px;
  padding: 12px 52px 12px 14px;
  border-radius: 11px;
  border: 1.5px solid var(--kd-border-strong);
  background: var(--kd-surface);
  color: var(--kd-text);
  font-family: var(--kd-font-mono);
  font-size: 15px;
  letter-spacing: 0.04em;
  outline: none;
  transition: border-color 150ms ease, box-shadow 150ms ease;
}

.kd-input::placeholder {
  font-family: var(--kd-font-sans);
  letter-spacing: normal;
  font-size: 13px;
  color: var(--kd-text-muted);
}

.kd-input:focus {
  border-color: var(--kd-primary);
  box-shadow: 0 0 0 3px var(--kd-primary-soft);
}

.kd-input:disabled {
  opacity: 0.6;
}

.kd-eye-btn {
  position: absolute;
  right: 4px;
  min-width: 44px;
  min-height: 44px;
  border: none;
  border-radius: 9px;
  background: transparent;
  color: var(--kd-text-muted);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  transition: background-color 150ms ease, color 150ms ease;
}

.kd-eye-btn:hover:not(:disabled) {
  background: var(--kd-surface-subtle);
  color: var(--kd-text);
}

.kd-eye-btn:focus-visible {
  outline: 2px solid var(--kd-primary);
  outline-offset: 1px;
}

.kd-checkbox-row {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 10px;
  font-size: 12.5px;
  color: var(--kd-text-muted);
  cursor: pointer;
  min-height: 32px;
}

.kd-checkbox-row input {
  width: 17px;
  height: 17px;
  accent-color: var(--kd-primary);
  flex-shrink: 0;
}

.kd-submit {
  margin-top: 16px;
  width: 100%;
  min-height: 48px;
  padding: 12px 18px;
  border: none;
  border-radius: 11px;
  background: var(--kd-primary);
  color: var(--kd-primary-fg);
  font-family: var(--kd-font-sans);
  font-size: 15px;
  font-weight: 600;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 9px;
  transition: background-color 150ms ease, opacity 150ms ease, transform 120ms ease;
}

.kd-submit:hover:not(:disabled) {
  background: var(--kd-primary-hover);
}

.kd-submit:active:not(:disabled) {
  transform: scale(0.99);
}

.kd-submit:disabled {
  opacity: 0.45;
  cursor: not-allowed;
}

.kd-submit:focus-visible {
  outline: 2px solid var(--kd-primary);
  outline-offset: 2px;
}

.kd-status {
  margin-top: 16px;
  padding: 14px 16px;
  border-radius: 12px;
  font-size: 13.5px;
}

.kd-status[hidden] {
  display: none;
}

.kd-loading {
  background: var(--kd-surface-subtle);
  border: 1px solid var(--kd-border);
}

.kd-loading-head {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 600;
  color: var(--kd-text);
  font-size: 13.5px;
}

.kd-spinner {
  width: 18px;
  height: 18px;
  border-radius: 50%;
  border: 2.5px solid var(--kd-border-strong);
  border-top-color: var(--kd-primary);
  animation: kd-spin 0.8s linear infinite;
  flex-shrink: 0;
}

@keyframes kd-spin {
  to {
    transform: rotate(360deg);
  }
}

.kd-progress-track {
  margin-top: 10px;
  width: 100%;
  height: 7px;
  border-radius: 999px;
  background: var(--kd-border);
  overflow: hidden;
}

.kd-progress-bar {
  height: 100%;
  width: 0%;
  border-radius: 999px;
  background: var(--kd-primary);
  transition: width 160ms ease;
}

.kd-error {
  background: var(--kd-danger-soft);
  border: 1px solid var(--kd-danger-border);
  color: var(--kd-danger);
}

.kd-error-title {
  margin: 0 0 4px;
  font-size: 14px;
  font-weight: 700;
}

.kd-error-msg {
  margin: 0;
  font-size: 13px;
  color: var(--kd-text);
}

.kd-success {
  background: var(--kd-success-soft);
  border: 1px solid var(--kd-success-border);
}

.kd-success-title {
  margin: 0 0 8px;
  font-size: 14px;
  font-weight: 700;
  color: var(--kd-success);
  display: flex;
  align-items: center;
  gap: 7px;
}

.kd-success-grid {
  margin: 0;
  display: grid;
  grid-template-columns: 1fr;
  gap: 6px;
  font-size: 13px;
}

.kd-success-row {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 6px;
  padding-top: 6px;
  border-top: 1px solid var(--kd-border);
}

.kd-success-label {
  color: var(--kd-text-muted);
  font-size: 12px;
}

.kd-success-value {
  color: var(--kd-text);
  font-weight: 600;
  font-family: var(--kd-font-mono);
  word-break: break-all;
}

.kd-footer {
  margin-top: 18px;
  padding-top: 14px;
  border-top: 1px solid var(--kd-border);
  font-size: 11.5px;
  color: var(--kd-text-muted);
  text-align: center;
}

.kd-noscript {
  margin-top: 16px;
  padding: 12px 14px;
  border-radius: 10px;
  background: var(--kd-danger-soft);
  border: 1px solid var(--kd-danger-border);
  color: var(--kd-danger);
  font-size: 13px;
  font-weight: 600;
}

@media (prefers-reduced-motion: reduce) {
  .kd-spinner {
    animation: none;
  }
  .kd-submit, .kd-input, .kd-progress-bar, .kd-eye-btn {
    transition: none;
  }
}
`.trim();

/**
 * Sıkı Content-Security-Policy ağ yalıtımlı, masaüstü ve mobil uyumlu
 * tek-dosya çevrimdışı `.kdoc.html` çözücü sayfasını oluşturur.
 */
export function renderOfflineDecryptorHtml(
  input: OfflineDecryptorTemplateInput,
): string {
  const safeLabel = escapeHtml(sanitizeDisplayLabel(input.documentLabel));
  const safePayload = escapeInlineScriptContent(input.base64Payload);
  const safeScript = escapeInlineScriptContent(input.inlineScript);

  return `<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta http-equiv="Content-Security-Policy" content="${CANONICAL_OFFLINE_CSP}">
  <meta name="referrer" content="no-referrer">
  <title>KilitDoc Çevrimdışı Çözücü — ${safeLabel}</title>
  <style>${OFFLINE_STYLES}</style>
</head>
<body>
  <main class="kd-shell">
    <section class="kd-card" aria-labelledby="kd-page-title">
      <div class="kd-badge-row">
        <span class="kd-offline-badge">
          <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"></path>
            <path d="m9 12 2 2 4-4"></path>
          </svg>
          %100 Çevrimdışı Çözücü — İnternet Gerektirmez
        </span>
      </div>

      <div class="kd-brand">
        <div class="kd-logo" aria-hidden="true">
          <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 10 0v4"></path>
          </svg>
        </div>
        <div>
          <h1 id="kd-page-title" class="kd-title">KilitDoc Güvenli Belge Çözücü</h1>
        </div>
      </div>

      <p class="kd-subtitle">
        Bu dosya şifreli belgenizi kendi içinde taşır. Çözme işlemi tamamen cihazınızın tarayıcısında, sıfır ağ erişimiyle gerçekleştirilir.
      </p>

      <div class="kd-doc-chip" aria-label="Paket etiketi">
        <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
          <path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"></path>
          <polyline points="14 2 14 8 20 8"></polyline>
        </svg>
        <span>${safeLabel}</span>
      </div>

      <noscript>
        <div class="kd-noscript" role="alert">
          Bu çevrimdışı belgeyi çözebilmek için tarayıcınızda JavaScript etkin olmalıdır. İnternet bağlantısı gerekmez.
        </div>
      </noscript>

      <form id="kilitdoc-form" class="kd-form" novalidate>
        <div class="kd-label-row">
          <label for="kilitdoc-key" class="kd-label">Tek Seferlik Erişim Anahtarı</label>
          <span id="kilitdoc-char-badge" class="kd-char-badge" data-state="empty">0 / en az 16 krk</span>
        </div>

        <div class="kd-input-wrap">
          <input
            id="kilitdoc-key"
            name="accessKey"
            type="password"
            minlength="16"
            maxlength="256"
            required
            autocomplete="off"
            autocorrect="off"
            autocapitalize="off"
            spellcheck="false"
            placeholder="Göndericiden aldığınız 16–32 karakterlik anahtarı girin"
            class="kd-input"
          >
          <button
            id="kilitdoc-toggle-key"
            type="button"
            class="kd-eye-btn"
            aria-label="Anahtarı göster"
            aria-pressed="false"
          >
            <svg id="kilitdoc-eye-open" width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7Z"></path>
              <circle cx="12" cy="12" r="3"></circle>
            </svg>
            <svg id="kilitdoc-eye-closed" hidden width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
              <path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"></path>
              <path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c7 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"></path>
              <path d="M6.61 6.61A13.526 13.526 0 0 0 2 12s3 7 10 7a9.74 9.74 0 0 0 5.39-1.61"></path>
              <line x1="2" y1="2" x2="22" y2="22"></line>
            </svg>
          </button>
        </div>

        <label class="kd-checkbox-row">
          <input id="kilitdoc-auto-clean" type="checkbox" checked>
          <span>4&apos;lü blok boşluk ve tire ayraçlarını otomatik temizle</span>
        </label>

        <button id="kilitdoc-submit" type="submit" class="kd-submit" disabled>
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <rect x="3" y="11" width="18" height="11" rx="2" ry="2"></rect>
            <path d="M7 11V7a5 5 0 0 1 9.9-1"></path>
          </svg>
          Belgeyi Çöz ve İndir
        </button>
      </form>

      <div id="kilitdoc-loading" class="kd-status kd-loading" role="status" aria-live="polite" hidden>
        <div class="kd-loading-head">
          <span class="kd-spinner" aria-hidden="true"></span>
          <span id="kilitdoc-progress-label">Argon2id ile anahtar türetiliyor…</span>
        </div>
        <div class="kd-progress-track" aria-hidden="true">
          <div id="kilitdoc-progress-bar" class="kd-progress-bar"></div>
        </div>
      </div>

      <div id="kilitdoc-error" class="kd-status kd-error" role="alert" hidden>
        <p class="kd-error-title">Belge Açılamadı</p>
        <p id="kilitdoc-error-msg" class="kd-error-msg"></p>
      </div>

      <div id="kilitdoc-success" class="kd-status kd-success" role="status" aria-live="polite" hidden>
        <p class="kd-success-title">
          <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"></path>
            <polyline points="22 4 12 14.01 9 11.01"></polyline>
          </svg>
          Belge Doğrulandı ve İndirildi
        </p>
        <div class="kd-success-grid">
          <div class="kd-success-row">
            <span class="kd-success-label">Orijinal Dosya</span>
            <span id="kilitdoc-success-name" class="kd-success-value"></span>
          </div>
          <div class="kd-success-row">
            <span class="kd-success-label">Boyut ve Tür</span>
            <span id="kilitdoc-success-meta" class="kd-success-value"></span>
          </div>
          <div class="kd-success-row">
            <span class="kd-success-label">SHA-256 Bütünlük</span>
            <span id="kilitdoc-success-sha" class="kd-success-value"></span>
          </div>
        </div>
      </div>

      <footer class="kd-footer">
        Argon2id + AES-256-GCM (54B AAD) · Sıfır-Bilgi Çevrimdışı Paket · KilitDoc
      </footer>
    </section>
  </main>

  <script id="${OFFLINE_PAYLOAD_SCRIPT_ID}" type="application/octet-stream">${safePayload}</script>
  <script>${safeScript}</script>
</body>
</html>
`;
}
