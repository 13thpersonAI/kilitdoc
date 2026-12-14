import { useEffect, useState } from 'react';
import {
  FileKey2,
  KeyRound,
  Lock,
  Moon,
  ShieldCheck,
  Sun,
  Unlock,
} from 'lucide-react';
import type { AppRuntimeInfo } from '../shared/ipc-types';

type ActiveTab = 'encrypt' | 'decrypt';
type ThemeMode = 'dark' | 'light';

const SUPPORTED_FORMATS = ['.pdf', '.docx', '.doc', '.txt', '.md', '.rtf', '.csv'] as const;

function getInitialTheme(): ThemeMode {
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
  }
  return 'dark';
}

export function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('encrypt');
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [appInfo, setAppInfo] = useState<AppRuntimeInfo | null>(null);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    let cancelled = false;
    const bridge = window.kilitdoc;
    if (!bridge) {
      return undefined;
    }

    void bridge
      .getAppInfo()
      .then((info) => {
        if (!cancelled) {
          setAppInfo(info);
        }
      })
      .catch(() => {
        // Köprü yanıt vermezse güvenli varsayılan çevrimdışı durum korunur.
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const toggleTheme = (): void => {
    setTheme((current) => (current === 'dark' ? 'light' : 'dark'));
  };

  return (
    <div className="flex min-h-screen flex-col bg-kd-bg text-kd-text">
      <header className="border-b border-kd-border bg-kd-surface/90 backdrop-blur-sm">
        <div className="mx-auto flex w-full max-w-4xl items-center justify-between gap-4 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-control bg-kd-primary-soft text-kd-primary">
              <FileKey2 className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
            </div>
            <div>
              <h1 className="text-base font-semibold tracking-tight">KilitDoc</h1>
              <p className="text-xs text-kd-text-muted">
                Yerel, Sıfır-Bilgi Belge Şifreleme Kasası
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span
              className="inline-flex items-center gap-1.5 rounded-full border border-kd-border bg-kd-emerald-soft px-3 py-1 text-xs font-medium text-kd-emerald"
              aria-label="Uygulama yüzde yüz çevrimdışı ve sunucusuz çalışıyor"
            >
              <ShieldCheck className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
              %100 Çevrimdışı / Sunucusuz
            </span>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === 'dark' ? 'Açık temaya geç' : 'Koyu temaya geç'}
              className="inline-flex h-9 w-9 items-center justify-center rounded-control border border-kd-border bg-kd-surface-subtle text-kd-text transition-colors hover:border-kd-border-strong"
            >
              {theme === 'dark' ? (
                <Sun className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
              )}
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-6 py-8">
        <div className="rounded-card border border-kd-border bg-kd-surface p-6 sm:p-8">
          <div
            role="tablist"
            aria-label="İşlem modu"
            className="grid grid-cols-2 gap-2 rounded-control bg-kd-surface-subtle p-1"
          >
            <button
              id="tab-encrypt"
              type="button"
              role="tab"
              aria-selected={activeTab === 'encrypt'}
              aria-controls="panel-encrypt"
              onClick={() => setActiveTab('encrypt')}
              className={`inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold transition-colors ${
                activeTab === 'encrypt'
                  ? 'bg-kd-surface text-kd-text shadow-xs ring-1 ring-kd-border'
                  : 'text-kd-text-muted hover:text-kd-text'
              }`}
            >
              <Lock className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
              Şifrele (A Kişisi)
            </button>

            <button
              id="tab-decrypt"
              type="button"
              role="tab"
              aria-selected={activeTab === 'decrypt'}
              aria-controls="panel-decrypt"
              onClick={() => setActiveTab('decrypt')}
              className={`inline-flex items-center justify-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold transition-colors ${
                activeTab === 'decrypt'
                  ? 'bg-kd-surface text-kd-text shadow-xs ring-1 ring-kd-border'
                  : 'text-kd-text-muted hover:text-kd-text'
              }`}
            >
              <Unlock className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
              Şifre Çöz (B Kişisi)
            </button>
          </div>

          {activeTab === 'encrypt' ? (
            <section
              id="panel-encrypt"
              role="tabpanel"
              aria-labelledby="tab-encrypt"
              className="mt-6 space-y-6"
            >
              <div className="space-y-2">
                <h2 className="text-xl font-semibold tracking-tight">
                  Belgenizi Yerel Olarak Şifreleyin
                </h2>
                <p className="text-sm leading-relaxed text-kd-text-muted">
                  Seçtiğiniz belge cihazınızdan çıkmadan Argon2id ve AES-256-GCM ile
                  şifrelenir. Üretilen tek seferlik CSPRNG anahtarı yalnızca bir kez
                  gösterilir ve asla diske kaydedilmez.
                </p>
              </div>

              <div className="rounded-control border border-dashed border-kd-border-strong bg-kd-surface-subtle/60 p-8 text-center">
                <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-kd-primary-soft text-kd-primary">
                  <Lock className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
                </div>
                <p className="mt-4 text-sm font-medium">
                  Şifreleme iş akışı güvenli kabuk üzerinde hazırlandı
                </p>
                <p className="mt-1 text-xs text-kd-text-muted">
                  Kriptografi çekirdeği ve dosya seçici sonraki fazlarda etkinleştirilecektir.
                </p>
                <div className="mt-5 flex flex-wrap items-center justify-center gap-2">
                  {SUPPORTED_FORMATS.map((ext) => (
                    <span
                      key={ext}
                      className="rounded-md border border-kd-border bg-kd-surface px-2.5 py-1 font-mono text-xs text-kd-text-muted"
                    >
                      {ext}
                    </span>
                  ))}
                </div>
              </div>
            </section>
          ) : (
            <section
              id="panel-decrypt"
              role="tabpanel"
              aria-labelledby="tab-decrypt"
              className="mt-6 space-y-6"
            >
              <div className="space-y-2">
                <h2 className="text-xl font-semibold tracking-tight">
                  Şifreli .kdoc Paketini Çözün
                </h2>
                <p className="text-sm leading-relaxed text-kd-text-muted">
                  Size iletilen <span className="font-mono text-kd-text">.kdoc</span>{' '}
                  paketini ve farklı kanaldan aldığınız tek seferlik anahtarı girerek
                  bütünlüğü doğrulanmış orijinal belgeyi geri elde edin.
                </p>
              </div>

              <div className="rounded-control border border-dashed border-kd-border-strong bg-kd-surface-subtle/60 p-8 text-center">
                <div className="mx-auto flex h-12 w-12 items-center justify-center rounded-full bg-kd-amber-soft text-kd-amber">
                  <KeyRound className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
                </div>
                <p className="mt-4 text-sm font-medium">
                  Kimlik doğrulamalı çözme paneli iskeleti hazır
                </p>
                <p className="mt-1 text-xs text-kd-text-muted">
                  Yanlış anahtar veya 1-bit tahrifat durumunda işlem kesin olarak reddedilir.
                </p>
              </div>
            </section>
          )}

          <div className="mt-6 grid grid-cols-1 gap-3 border-t border-kd-border pt-6 sm:grid-cols-3">
            <div className="rounded-control bg-kd-surface-subtle p-3.5">
              <p className="text-xs font-medium text-kd-text-muted">Anahtar Türetme</p>
              <p className="mt-1 font-mono text-xs font-semibold tabular-nums">
                Argon2id (64 MiB · t=3)
              </p>
            </div>
            <div className="rounded-control bg-kd-surface-subtle p-3.5">
              <p className="text-xs font-medium text-kd-text-muted">Şifreleme & Bütünlük</p>
              <p className="mt-1 font-mono text-xs font-semibold tabular-nums">
                AES-256-GCM + AAD
              </p>
            </div>
            <div className="rounded-control bg-kd-surface-subtle p-3.5">
              <p className="text-xs font-medium text-kd-text-muted">Anahtar Politikası</p>
              <p className="mt-1 font-mono text-xs font-semibold tabular-nums">
                CSPRNG · View-Once
              </p>
            </div>
          </div>
        </div>
      </main>

      <footer className="border-t border-kd-border bg-kd-surface/70">
        <div className="mx-auto flex w-full max-w-4xl flex-wrap items-center justify-between gap-2 px-6 py-3 text-xs text-kd-text-muted">
          <span>
            Dış ağ bağlantısı kapalı · Sandbox &amp; Context Isolation etkin
          </span>
          <span className="font-mono tabular-nums">
            {appInfo
              ? `${appInfo.appName} v${appInfo.version} · Electron ${appInfo.electronVersion}`
              : 'KilitDoc v0.2.0 · Yerel Kabuk'}
          </span>
        </div>
      </footer>
    </div>
  );
}
