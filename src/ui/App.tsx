import { useCallback, useEffect, useState } from 'react';
import type { AppRuntimeInfo, SelectFileMode } from '../shared/ipc-types';
import { DecryptView } from './components/DecryptView';
import { EncryptView } from './components/EncryptView';
import { HeaderBar } from './components/HeaderBar';
import { SelfTestModal } from './components/SelfTestModal';
import type { ThemeMode } from './components/ThemeToggle';

export function App() {
  const [activeMode, setActiveMode] = useState<SelectFileMode>('encrypt');
  const [theme, setTheme] = useState<ThemeMode>('dark');
  const [appInfo, setAppInfo] = useState<AppRuntimeInfo | null>(null);
  const [isNavigationLocked, setIsNavigationLocked] = useState<boolean>(false);
  const [contentProtectionEnabled, setContentProtectionEnabled] =
    useState<boolean>(true);
  const [contentProtectionBusy, setContentProtectionBusy] =
    useState<boolean>(false);
  const [isSelfTestOpen, setIsSelfTestOpen] = useState<boolean>(false);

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
        // Köprü yanıt vermezse güvenli varsayılan çevrimdışı bilgi gösterilir.
      });

    void bridge
      .getContentProtection()
      .then((state) => {
        if (!cancelled) {
          setContentProtectionEnabled(state.enabled);
        }
      })
      .catch(() => {
        // Köprü yanıt vermezse varsayılan koruma durumu korunur.
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const handleToggleTheme = useCallback((): void => {
    setTheme((current) => (current === 'dark' ? 'light' : 'dark'));
  }, []);

  const handleToggleContentProtection = useCallback((): void => {
    const bridge = window.kilitdoc;
    const nextEnabled = !contentProtectionEnabled;
    if (!bridge) {
      setContentProtectionEnabled(nextEnabled);
      return;
    }

    setContentProtectionBusy(true);
    void bridge
      .setContentProtection({ enabled: nextEnabled })
      .then((state) => {
        setContentProtectionEnabled(state.enabled);
      })
      .catch(() => {
        // Hata durumunda mevcut gerçek durum korunur.
      })
      .finally(() => {
        setContentProtectionBusy(false);
      });
  }, [contentProtectionEnabled]);

  const handleModeChange = useCallback(
    (nextMode: SelectFileMode): void => {
      if (isNavigationLocked || nextMode === activeMode) {
        return;
      }
      setActiveMode(nextMode);
    },
    [activeMode, isNavigationLocked],
  );

  return (
    <div className="flex min-h-screen flex-col bg-kd-bg text-kd-text">
      <HeaderBar
        activeMode={activeMode}
        onModeChange={handleModeChange}
        modeSwitchDisabled={isNavigationLocked}
        theme={theme}
        onToggleTheme={handleToggleTheme}
        contentProtectionEnabled={contentProtectionEnabled}
        contentProtectionBusy={contentProtectionBusy}
        onToggleContentProtection={handleToggleContentProtection}
        onOpenSelfTest={() => setIsSelfTestOpen(true)}
      />

      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-6 py-7">
        <div className="rounded-card border border-kd-border bg-kd-surface p-6 shadow-card sm:p-7">
          {activeMode === 'encrypt' ? (
            <EncryptView
              key="encrypt-view"
              onNavigationLockChange={setIsNavigationLocked}
              onContentProtectionSync={setContentProtectionEnabled}
            />
          ) : (
            <DecryptView
              key="decrypt-view"
              onNavigationLockChange={setIsNavigationLocked}
            />
          )}

          <div
            aria-label="Kriptografik güvenlik özeti"
            className="mt-6 grid grid-cols-2 gap-2.5 border-t border-kd-border pt-5 sm:grid-cols-4"
          >
            <div className="rounded-control border border-kd-border bg-kd-surface-subtle/60 px-3 py-2.5">
              <p className="text-[11px] font-medium text-kd-text-muted">
                Anahtar Türetme
              </p>
              <p className="mt-0.5 font-mono text-xs font-semibold text-kd-text tabular-nums">
                Argon2id (64–256 MiB)
              </p>
            </div>

            <div className="rounded-control border border-kd-border bg-kd-surface-subtle/60 px-3 py-2.5">
              <p className="text-[11px] font-medium text-kd-text-muted">
                Çift Kaskad AEAD
              </p>
              <p className="mt-0.5 font-mono text-xs font-semibold text-kd-text tabular-nums">
                AES-GCM + ChaCha20
              </p>
            </div>

            <div className="rounded-control border border-kd-border bg-kd-surface-subtle/60 px-3 py-2.5">
              <p className="text-[11px] font-medium text-kd-text-muted">
                Gizlilik &amp; 2FA
              </p>
              <p className="mt-0.5 font-mono text-xs font-semibold text-kd-text tabular-nums">
                PADME · Keyfile 2FA
              </p>
            </div>

            <div className="rounded-control border border-kd-border bg-kd-surface-subtle/60 px-3 py-2.5">
              <p className="text-[11px] font-medium text-kd-text-muted">
                Kasa &amp; Ekran
              </p>
              <p className="mt-0.5 font-mono text-xs font-semibold text-kd-text tabular-nums">
                View-Once · DWM Koru
              </p>
            </div>
          </div>
        </div>
      </main>

      <footer className="border-t border-kd-border bg-kd-surface/80">
        <div className="mx-auto flex w-full max-w-5xl flex-wrap items-center justify-between gap-2 px-6 py-3 text-xs text-kd-text-muted">
          <span>
            Dış ağ bağlantısı kapalı · Sandbox, Context Isolation &amp; Ekran
            Koruması etkin
          </span>
          <span className="font-mono tabular-nums">
            {appInfo
              ? `${appInfo.appName} v${appInfo.version} · Electron ${appInfo.electronVersion}`
              : 'KilitDoc v2.0 · Yerel Masaüstü'}
          </span>
        </div>
      </footer>

      {isSelfTestOpen ? (
        <SelfTestModal onClose={() => setIsSelfTestOpen(false)} />
      ) : null}
    </div>
  );
}
