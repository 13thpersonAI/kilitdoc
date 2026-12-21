import { useCallback, useEffect, useState } from 'react';
import type { AppRuntimeInfo, SelectFileMode } from '../shared/ipc-types';
import { DecryptView } from './components/DecryptView';
import { EncryptView } from './components/EncryptView';
import { HeaderBar } from './components/HeaderBar';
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

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    const preventWindowDrop = (event: DragEvent): void => {
      event.preventDefault();
    };
    window.addEventListener('dragover', preventWindowDrop);
    window.addEventListener('drop', preventWindowDrop);
    return () => {
      window.removeEventListener('dragover', preventWindowDrop);
      window.removeEventListener('drop', preventWindowDrop);
    };
  }, []);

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
        // Köprü yanıt vermezse varsayılan sürüm metni kullanılır.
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
        // Hata durumunda mevcut durum korunur.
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
        appVersion={appInfo?.version ?? '2.0'}
      />

      <main className="mx-auto flex w-full max-w-[540px] flex-1 flex-col justify-center px-5 py-10">
        <div className="rounded-card border border-kd-border bg-kd-surface p-7 shadow-card sm:p-8">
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
        </div>
      </main>

      <footer className="flex w-full justify-end px-6 py-4">
        <span className="select-none text-[11px] font-medium tracking-wide text-kd-text-muted/70">
          Powered by 13th
        </span>
      </footer>
    </div>
  );
}
