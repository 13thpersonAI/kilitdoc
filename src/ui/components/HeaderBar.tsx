import type { KeyboardEvent } from 'react';
import {
  Activity,
  EyeOff,
  FileKey2,
  Lock,
  Shield,
  ShieldCheck,
  Unlock,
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
}: HeaderBarProps) {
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
    <header className="sticky top-0 z-20 border-b border-kd-border bg-kd-surface/95 backdrop-blur-md">
      <div className="mx-auto flex w-full max-w-5xl flex-wrap items-center justify-between gap-3 px-6 py-3">
        {/* Marka */}
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-control border border-kd-border bg-kd-primary-soft text-kd-primary">
            <FileKey2 className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <h1 className="truncate text-base font-semibold tracking-tight text-kd-text">
              KilitDoc
            </h1>
            <p className="truncate text-xs text-kd-text-muted">
              Yerel · Sıfır-Bilgi Belge Kasası
            </p>
          </div>
        </div>

        {/* Mod Seçimi */}
        <nav aria-label="İşlem modu seçimi" className="shrink-0">
          <div
            role="tablist"
            aria-label="Belge işlem modları"
            className="inline-flex items-center gap-1 rounded-control border border-kd-border bg-kd-surface-subtle p-1"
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
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap transition-colors duration-150 ${
                activeMode === 'encrypt'
                  ? 'bg-kd-surface text-kd-text shadow-xs ring-1 ring-kd-border'
                  : 'text-kd-text-muted hover:text-kd-text'
              } disabled:opacity-60`}
            >
              <Lock
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              Belge Şifrele (A)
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
              className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold whitespace-nowrap transition-colors duration-150 ${
                activeMode === 'decrypt'
                  ? 'bg-kd-surface text-kd-text shadow-xs ring-1 ring-kd-border'
                  : 'text-kd-text-muted hover:text-kd-text'
              } disabled:opacity-60`}
            >
              <Unlock
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              Belge Çöz (B)
            </button>
          </div>
        </nav>

        {/* Güvenlik Kontrolleri ve Tema */}
        <div className="flex shrink-0 items-center gap-2">
          <button
            type="button"
            disabled={contentProtectionBusy}
            aria-pressed={contentProtectionEnabled}
            aria-label={
              contentProtectionEnabled
                ? 'Ekran görüntüsü ve ekran kaydı koruması aktif, kapatmak için tıklayın'
                : 'Ekran görüntüsü ve ekran kaydı koruması kapalı, açmak için tıklayın'
            }
            title="Ekran görüntüsü ve ekran kaydı koruması (Windows DWM)"
            onClick={onToggleContentProtection}
            className={`inline-flex h-9 items-center gap-1.5 rounded-control border px-2.5 text-xs font-semibold whitespace-nowrap transition-colors duration-150 disabled:opacity-55 ${
              contentProtectionEnabled
                ? 'border-kd-success/40 bg-kd-success-soft text-kd-success hover:border-kd-success/65'
                : 'border-kd-border bg-kd-surface-subtle text-kd-text-muted hover:border-kd-border-strong hover:text-kd-text'
            }`}
          >
            {contentProtectionEnabled ? (
              <Shield
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={2}
                aria-hidden="true"
              />
            ) : (
              <EyeOff
                className="h-3.5 w-3.5 shrink-0"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            )}
            <span className="hidden sm:inline">Ekran Koruması</span>
          </button>

          <button
            type="button"
            disabled={modeSwitchDisabled}
            aria-label="Canlı kriptografi öz-testini aç"
            title="Canlı Kriptografi Öz-Testi (6 Kalkan)"
            onClick={onOpenSelfTest}
            className="inline-flex h-9 items-center gap-1.5 rounded-control border border-kd-border bg-kd-surface-subtle px-2.5 text-xs font-semibold whitespace-nowrap text-kd-text transition-colors duration-150 hover:border-kd-primary/60 hover:bg-kd-elevated disabled:opacity-50"
          >
            <Activity
              className="h-3.5 w-3.5 shrink-0 text-kd-primary"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span>Öz-Test</span>
          </button>

          <span
            className="hidden items-center gap-1.5 rounded-pill border border-kd-border bg-kd-success-soft px-2.5 py-1.5 text-xs font-medium whitespace-nowrap text-kd-success lg:inline-flex"
            aria-label="Uygulama yüzde yüz çevrimdışı ve sunucusuz çalışıyor"
          >
            <ShieldCheck
              className="h-3.5 w-3.5 shrink-0"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            %100 Çevrimdışı
          </span>

          <ThemeToggle theme={theme} onToggle={onToggleTheme} />
        </div>
      </div>
    </header>
  );
}
