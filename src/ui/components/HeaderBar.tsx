import { useEffect, useRef, useState, type KeyboardEvent } from 'react';
import {
  Activity,
  ChevronRight,
  Lock,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import type { SelectFileMode } from '../../shared/ipc-types';
import { ThemeToggle, type ThemeMode } from './ThemeToggle';

interface HeaderBarProps {
  readonly activeMode: SelectFileMode;
  readonly onModeChange: (mode: SelectFileMode) => void;
  readonly modeSwitchDisabled?: boolean;
  readonly theme: ThemeMode;
  readonly onToggleTheme: () => void;
  readonly contentProtectionEnabled: boolean;
  readonly contentProtectionBusy?: boolean;
  readonly onToggleContentProtection: () => void;
  readonly onOpenSelfTest: () => void;
  readonly appVersion?: string;
}

export function HeaderBar({
  activeMode,
  onModeChange,
  modeSwitchDisabled = false,
  theme,
  onToggleTheme,
  contentProtectionEnabled,
  contentProtectionBusy = false,
  onToggleContentProtection,
  onOpenSelfTest,
  appVersion = '2.0',
}: HeaderBarProps) {
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const popoverContainerRef = useRef<HTMLDivElement | null>(null);
  const settingsButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!isSettingsOpen) {
      return undefined;
    }

    const handlePointerDown = (event: MouseEvent): void => {
      const container = popoverContainerRef.current;
      if (container && !container.contains(event.target as Node)) {
        setIsSettingsOpen(false);
      }
    };

    const handleKeyDown = (event: globalThis.KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setIsSettingsOpen(false);
        settingsButtonRef.current?.focus();
      }
    };

    window.addEventListener('mousedown', handlePointerDown);
    window.addEventListener('keydown', handleKeyDown);
    return () => {
      window.removeEventListener('mousedown', handlePointerDown);
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isSettingsOpen]);

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>): void => {
    if (modeSwitchDisabled) {
      return;
    }
    if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
      event.preventDefault();
      const nextMode: SelectFileMode =
        activeMode === 'encrypt' ? 'decrypt' : 'encrypt';
      onModeChange(nextMode);
      const nextTab = document.getElementById(`tab-${nextMode}`);
      nextTab?.focus();
    }
  };

  return (
    <header className="sticky top-0 z-20 border-b border-kd-border bg-kd-bg/85 backdrop-blur-md">
      <div className="mx-auto grid h-16 w-full max-w-4xl grid-cols-3 items-center px-5 sm:px-8">
        {/* Sol: Sade Marka */}
        <div className="flex items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-xl bg-kd-primary-soft text-kd-primary">
            <Lock className="h-4 w-4" strokeWidth={2} aria-hidden="true" />
          </div>
          <span className="text-[15px] font-semibold tracking-tight text-kd-text">
            KilitDoc
          </span>
        </div>

        {/* Orta: Yumuşak Hap Sekme Geçişi */}
        <nav
          aria-label="İşlem seçimi"
          className="flex items-center justify-center"
        >
          <div
            role="tablist"
            aria-label="Dosya işlemleri"
            className="inline-flex items-center rounded-full border border-kd-border bg-kd-pill-track p-1"
          >
            <button
              id="tab-encrypt"
              type="button"
              role="tab"
              aria-selected={activeMode === 'encrypt'}
              aria-controls="panel-encrypt"
              tabIndex={activeMode === 'encrypt' ? 0 : -1}
              disabled={modeSwitchDisabled}
              onClick={() => onModeChange('encrypt')}
              onKeyDown={handleTabKeyDown}
              className={`rounded-full px-5 py-1.5 text-[13px] font-medium whitespace-nowrap transition-all duration-150 ${
                activeMode === 'encrypt'
                  ? 'bg-kd-pill-active text-kd-text shadow-xs'
                  : 'text-kd-text-muted hover:text-kd-text'
              } disabled:opacity-55`}
            >
              Şifrele
            </button>

            <button
              id="tab-decrypt"
              type="button"
              role="tab"
              aria-selected={activeMode === 'decrypt'}
              aria-controls="panel-decrypt"
              tabIndex={activeMode === 'decrypt' ? 0 : -1}
              disabled={modeSwitchDisabled}
              onClick={() => onModeChange('decrypt')}
              onKeyDown={handleTabKeyDown}
              className={`rounded-full px-5 py-1.5 text-[13px] font-medium whitespace-nowrap transition-all duration-150 ${
                activeMode === 'decrypt'
                  ? 'bg-kd-pill-active text-kd-text shadow-xs'
                  : 'text-kd-text-muted hover:text-kd-text'
              } disabled:opacity-55`}
            >
              Aç
            </button>
          </div>
        </nav>

        {/* Sağ: Yalnızca 2 Sessiz İkon Düğmesi */}
        <div className="flex items-center justify-end gap-1">
          <ThemeToggle theme={theme} onToggle={onToggleTheme} />

          <div ref={popoverContainerRef} className="relative">
            <button
              ref={settingsButtonRef}
              type="button"
              aria-label="Güvenlik ve ayarlar"
              aria-expanded={isSettingsOpen}
              aria-haspopup="dialog"
              title="Güvenlik ve ayarlar"
              onClick={() => setIsSettingsOpen((open) => !open)}
              className={`relative inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full transition-colors duration-150 ${
                isSettingsOpen
                  ? 'bg-kd-elevated text-kd-text'
                  : 'text-kd-text-muted hover:bg-kd-elevated hover:text-kd-text'
              }`}
            >
              {contentProtectionEnabled ? (
                <ShieldCheck
                  className="h-[18px] w-[18px]"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              ) : (
                <Shield
                  className="h-[18px] w-[18px]"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
              )}
              {contentProtectionEnabled ? (
                <span
                  aria-hidden="true"
                  className="absolute top-1.5 right-1.5 h-1.5 w-1.5 rounded-full bg-kd-success"
                />
              ) : null}
            </button>

            {isSettingsOpen ? (
              <div
                role="dialog"
                aria-label="Güvenlik ve ayarlar"
                className="absolute right-0 mt-2.5 w-80 overflow-hidden rounded-2xl border border-kd-border-strong bg-kd-surface shadow-elevated"
              >
                <div className="border-b border-kd-border px-4 py-3">
                  <p className="text-[13px] font-semibold text-kd-text">
                    Güvenlik &amp; Ayarlar
                  </p>
                </div>

                <div className="divide-y divide-kd-border">
                  {/* Ekran Görüntüsü Koruması */}
                  <div className="flex items-start justify-between gap-3 px-4 py-3.5">
                    <div className="space-y-0.5">
                      <span
                        id="kd-screen-protection-label"
                        className="block text-[13px] font-medium text-kd-text"
                      >
                        Ekran Görüntüsü Koruması
                      </span>
                      <p className="text-xs leading-relaxed text-kd-text-muted">
                        Ekran kaydı ve paylaşımında pencereyi gizler
                      </p>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={contentProtectionEnabled}
                      aria-labelledby="kd-screen-protection-label"
                      disabled={contentProtectionBusy}
                      onClick={onToggleContentProtection}
                      className={`relative mt-0.5 inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-150 disabled:opacity-50 ${
                        contentProtectionEnabled
                          ? 'bg-kd-primary'
                          : 'bg-kd-border-strong'
                      }`}
                    >
                      <span
                        aria-hidden="true"
                        className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow-xs transition-transform duration-150 ${
                          contentProtectionEnabled
                            ? 'translate-x-[18px]'
                            : 'translate-x-[3px]'
                        }`}
                      />
                    </button>
                  </div>

                  {/* Sistem Güvenlik Testi */}
                  <button
                    type="button"
                    disabled={modeSwitchDisabled}
                    onClick={() => {
                      setIsSettingsOpen(false);
                      onOpenSelfTest();
                    }}
                    className="flex w-full items-center justify-between gap-3 px-4 py-3.5 text-left transition-colors duration-150 hover:bg-kd-elevated disabled:opacity-50"
                  >
                    <div className="flex items-start gap-2.5">
                      <Activity
                        className="mt-0.5 h-4 w-4 shrink-0 text-kd-text-muted"
                        strokeWidth={1.75}
                        aria-hidden="true"
                      />
                      <div className="space-y-0.5">
                        <span className="block text-[13px] font-medium text-kd-text">
                          Sistem Güvenlik Testi
                        </span>
                        <span className="block text-xs text-kd-text-muted">
                          Şifreleme motorunu canlı test et
                        </span>
                      </div>
                    </div>
                    <ChevronRight
                      className="h-4 w-4 shrink-0 text-kd-text-muted"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                  </button>
                </div>

                <div className="border-t border-kd-border bg-kd-elevated/50 px-4 py-2.5">
                  <p className="text-[11px] text-kd-text-muted">
                    KilitDoc v{appVersion} · Çevrimdışı
                  </p>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </header>
  );
}
