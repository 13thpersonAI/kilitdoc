import type { KeyboardEvent } from 'react';
import { FileKey2, Lock, ShieldCheck, Unlock } from 'lucide-react';
import type { SelectFileMode } from '../../shared/ipc-types';
import { ThemeToggle, type ThemeMode } from './ThemeToggle';

interface HeaderBarProps {
  readonly activeMode: SelectFileMode;
  readonly onModeChange: (mode: SelectFileMode) => void;
  readonly modeSwitchDisabled?: boolean;
  readonly theme: ThemeMode;
  readonly onToggleTheme: () => void;
}

export function HeaderBar({
  activeMode,
  onModeChange,
  modeSwitchDisabled = false,
  theme,
  onToggleTheme,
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
      <div className="mx-auto flex w-full max-w-4xl items-center justify-between gap-4 px-6 py-3.5">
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
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold whitespace-nowrap transition-colors duration-150 ${
                activeMode === 'encrypt'
                  ? 'bg-kd-surface text-kd-text shadow-xs ring-1 ring-kd-border'
                  : 'text-kd-text-muted hover:text-kd-text'
              } disabled:opacity-60`}
            >
              <Lock className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
              Belge Şifrele (A Kişisi)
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
              className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold whitespace-nowrap transition-colors duration-150 ${
                activeMode === 'decrypt'
                  ? 'bg-kd-surface text-kd-text shadow-xs ring-1 ring-kd-border'
                  : 'text-kd-text-muted hover:text-kd-text'
              } disabled:opacity-60`}
            >
              <Unlock className="h-3.5 w-3.5 shrink-0" strokeWidth={1.75} aria-hidden="true" />
              Belge Çöz (B Kişisi)
            </button>
          </div>
        </nav>

        <div className="flex shrink-0 items-center gap-2.5">
          <span
            className="inline-flex items-center gap-1.5 rounded-pill border border-kd-border bg-kd-success-soft px-3 py-1.5 text-xs font-medium whitespace-nowrap text-kd-success"
            aria-label="Uygulama yüzde yüz çevrimdışı ve sunucusuz çalışıyor"
          >
            <ShieldCheck
              className="h-3.5 w-3.5 shrink-0"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            %100 Çevrimdışı / Sunucusuz
          </span>

          <ThemeToggle theme={theme} onToggle={onToggleTheme} />
        </div>
      </div>
    </header>
  );
}
