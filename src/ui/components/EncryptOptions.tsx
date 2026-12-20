import { useState } from 'react';
import {
  Check,
  ChevronDown,
  FileKey2,
  Lock,
  X,
} from 'lucide-react';
import type {
  EncryptOutputFormat,
  IpcCipherMode,
  IpcSecurityProfile,
} from '../../shared/ipc-types';
import {
  formatBytes,
  type SelectedKeyfileSummary,
} from '../utils/uiHelpers';

interface EncryptOptionsProps {
  readonly keyLength: number;
  readonly anonymousOutputName: boolean;
  readonly outputFormat: EncryptOutputFormat;
  readonly securityProfile: IpcSecurityProfile;
  readonly enablePadding: boolean;
  readonly selectedKeyfile: SelectedKeyfileSummary | null;
  readonly isSelectingKeyfile: boolean;
  readonly isGeneratingKeyfile: boolean;
  readonly canSubmit: boolean;
  readonly isBusy: boolean;
  readonly onKeyLengthChange: (length: number) => void;
  readonly onAnonymousOutputNameChange: (value: boolean) => void;
  readonly onOutputFormatChange: (format: EncryptOutputFormat) => void;
  readonly onProtectionLevelChange: (
    profile: IpcSecurityProfile,
    cipherMode: IpcCipherMode,
  ) => void;
  readonly onEnablePaddingChange: (enabled: boolean) => void;
  readonly onSelectKeyfile: () => void;
  readonly onGenerateKeyfile: () => void;
  readonly onClearKeyfile: () => void;
  readonly onEncrypt: () => void;
}

const KEY_LENGTH_PRESETS = [16, 20, 24, 32] as const;

const FORMAT_OPTIONS: ReadonlyArray<{
  readonly id: EncryptOutputFormat;
  readonly title: string;
  readonly subtitle: string;
}> = [
  {
    id: 'kdoc',
    title: 'Standart (.kdoc)',
    subtitle: 'KilitDoc ile açılır',
  },
  {
    id: 'kdoc-html',
    title: 'Tarayıcıda Açılır (.kdoc.html)',
    subtitle: 'Kurulum gerekmez',
  },
];

const PROTECTION_LEVELS: ReadonlyArray<{
  readonly id: IpcSecurityProfile;
  readonly label: string;
  readonly kdocSubtitle: string;
  readonly htmlSubtitle: string;
  readonly cipherMode: IpcCipherMode;
}> = [
  {
    id: 'standard',
    label: 'Standart',
    kdocSubtitle: 'Hızlı ve güçlü',
    htmlSubtitle: 'Hızlı ve güçlü',
    cipherMode: 'aes-256-gcm',
  },
  {
    id: 'high',
    label: 'Yüksek',
    kdocSubtitle: 'Ekstra güçlü',
    htmlSubtitle: 'Ekstra güçlü',
    cipherMode: 'aes-256-gcm',
  },
  {
    id: 'paranoid',
    label: 'Maksimum',
    kdocSubtitle: 'Çift şifreleme',
    htmlSubtitle: 'En yüksek koruma',
    cipherMode: 'cascade-aes-chacha',
  },
];

export function EncryptOptions({
  keyLength,
  anonymousOutputName,
  outputFormat,
  securityProfile,
  enablePadding,
  selectedKeyfile,
  isSelectingKeyfile,
  isGeneratingKeyfile,
  canSubmit,
  isBusy,
  onKeyLengthChange,
  onAnonymousOutputNameChange,
  onOutputFormatChange,
  onProtectionLevelChange,
  onEnablePaddingChange,
  onSelectKeyfile,
  onGenerateKeyfile,
  onClearKeyfile,
  onEncrypt,
}: EncryptOptionsProps) {
  const [isAdvancedOpen, setIsAdvancedOpen] = useState(false);

  const isHtmlMode = outputFormat === 'kdoc-html';
  const effectiveEnablePadding = isHtmlMode ? false : enablePadding;
  const effectiveKeyfile = isHtmlMode ? null : selectedKeyfile;
  const keyfileDisabled =
    isBusy || isHtmlMode || isSelectingKeyfile || isGeneratingKeyfile;

  const hasCustomAdvanced =
    securityProfile !== 'standard' ||
    keyLength !== 20 ||
    anonymousOutputName ||
    (!isHtmlMode && !enablePadding) ||
    effectiveKeyfile !== null;

  return (
    <div className="space-y-5">
      {/* Sade 2'li paylaşım biçimi seçimi */}
      <div
        role="radiogroup"
        aria-label="Paylaşım biçimi"
        className="grid grid-cols-1 gap-2.5 sm:grid-cols-2"
      >
        {FORMAT_OPTIONS.map((option) => {
          const isSelected = outputFormat === option.id;
          return (
            <button
              key={option.id}
              type="button"
              role="radio"
              aria-checked={isSelected}
              disabled={isBusy}
              onClick={() => onOutputFormatChange(option.id)}
              className={`flex items-center justify-between gap-2 rounded-control border px-3.5 py-3 text-left transition-colors duration-150 disabled:opacity-50 ${
                isSelected
                  ? 'border-kd-primary bg-kd-primary-soft'
                  : 'border-kd-border bg-kd-elevated/50 hover:border-kd-border-strong hover:bg-kd-elevated'
              }`}
            >
              <div className="min-w-0">
                <span className="block truncate text-[13px] font-medium text-kd-text">
                  {option.title}
                </span>
                <span className="mt-0.5 block text-xs text-kd-text-muted">
                  {option.subtitle}
                </span>
              </div>

              <span
                aria-hidden="true"
                className={`flex h-4 w-4 shrink-0 items-center justify-center rounded-full border transition-colors duration-150 ${
                  isSelected
                    ? 'border-kd-primary bg-kd-primary text-kd-primary-fg'
                    : 'border-kd-border-strong'
                }`}
              >
                {isSelected ? <Check className="h-2.5 w-2.5" strokeWidth={3} /> : null}
              </span>
            </button>
          );
        })}
      </div>

      {/* Tek büyük, net birincil düğme */}
      <button
        type="button"
        disabled={!canSubmit || isBusy}
        onClick={onEncrypt}
        className="inline-flex w-full items-center justify-center gap-2 rounded-control bg-kd-primary px-5 py-3 text-sm font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover active:scale-[0.995] disabled:opacity-45"
      >
        <Lock className="h-4 w-4" strokeWidth={2} aria-hidden="true" />
        Dosyayı Şifrele
      </button>

      {/* Varsayılan olarak KAPALI tek satırlık Gelişmiş Ayarlar çekmecesi */}
      <div className="pt-1">
        <button
          type="button"
          aria-expanded={isAdvancedOpen}
          aria-controls="kd-advanced-options"
          disabled={isBusy}
          onClick={() => setIsAdvancedOpen((open) => !open)}
          className="mx-auto flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium text-kd-text-muted transition-colors duration-150 hover:text-kd-text disabled:opacity-50"
        >
          <span>Gelişmiş güvenlik ayarları</span>
          {hasCustomAdvanced && !isAdvancedOpen ? (
            <span
              aria-hidden="true"
              className="h-1.5 w-1.5 rounded-full bg-kd-primary"
            />
          ) : null}
          <ChevronDown
            className={`h-3.5 w-3.5 transition-transform duration-150 ${
              isAdvancedOpen ? 'rotate-180' : ''
            }`}
            strokeWidth={1.75}
            aria-hidden="true"
          />
        </button>

        {isAdvancedOpen ? (
          <div
            id="kd-advanced-options"
            className="mt-3 space-y-5 rounded-control border border-kd-border bg-kd-elevated/55 p-4"
          >
            {/* 1. Koruma Seviyesi */}
            <div className="space-y-2">
              <span
                id="kd-protection-level-label"
                className="block text-xs font-medium text-kd-text"
              >
                Koruma Seviyesi
              </span>

              <div
                role="radiogroup"
                aria-labelledby="kd-protection-level-label"
                className="grid grid-cols-3 gap-2"
              >
                {PROTECTION_LEVELS.map((level) => {
                  const isSelected = securityProfile === level.id;
                  return (
                    <button
                      key={level.id}
                      type="button"
                      role="radio"
                      aria-checked={isSelected}
                      disabled={isBusy}
                      onClick={() =>
                        onProtectionLevelChange(
                          level.id,
                          isHtmlMode ? 'aes-256-gcm' : level.cipherMode,
                        )
                      }
                      className={`rounded-lg border px-2.5 py-2.5 text-left transition-colors duration-150 disabled:opacity-50 ${
                        isSelected
                          ? 'border-kd-primary bg-kd-primary-soft'
                          : 'border-kd-border bg-kd-surface hover:border-kd-border-strong'
                      }`}
                    >
                      <span className="block text-xs font-medium text-kd-text">
                        {level.label}
                      </span>
                      <span className="mt-0.5 block text-[11px] text-kd-text-muted">
                        {isHtmlMode ? level.htmlSubtitle : level.kdocSubtitle}
                      </span>
                    </button>
                  );
                })}
              </div>

              {isHtmlMode && securityProfile === 'paranoid' ? (
                <p className="text-[11px] text-kd-text-muted">
                  Tarayıcıda açılan dosyalarda çift şifreleme yerine en yüksek
                  tek katmanlı koruma kullanılır.
                </p>
              ) : null}
            </div>

            {/* 2. Şifre Uzunluğu */}
            <div className="space-y-2 border-t border-kd-border pt-4">
              <div className="flex items-center justify-between">
                <span
                  id="kd-key-length-label"
                  className="text-xs font-medium text-kd-text"
                >
                  Şifre Uzunluğu
                </span>
                <span className="text-[11px] text-kd-text-muted tabular-nums">
                  {keyLength} karakter
                </span>
              </div>

              <div
                role="radiogroup"
                aria-labelledby="kd-key-length-label"
                className="grid grid-cols-4 gap-1.5"
              >
                {KEY_LENGTH_PRESETS.map((preset) => {
                  const isSelected = keyLength === preset;
                  return (
                    <button
                      key={preset}
                      type="button"
                      role="radio"
                      aria-checked={isSelected}
                      disabled={isBusy}
                      onClick={() => onKeyLengthChange(preset)}
                      className={`rounded-lg border py-1.5 text-xs font-medium tabular-nums transition-colors duration-150 disabled:opacity-50 ${
                        isSelected
                          ? 'border-kd-primary bg-kd-primary-soft text-kd-primary'
                          : 'border-kd-border bg-kd-surface text-kd-text-muted hover:border-kd-border-strong hover:text-kd-text'
                      }`}
                    >
                      {preset}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* 3. Ek Gizlilik */}
            <div className="space-y-3 border-t border-kd-border pt-4">
              <span className="block text-xs font-medium text-kd-text">
                Ek Gizlilik
              </span>

              <div className="flex items-center justify-between gap-3">
                <div>
                  <span
                    id="kd-hide-name-label"
                    className="block text-xs text-kd-text"
                  >
                    Dosya adını gizle
                  </span>
                  <span className="block text-[11px] text-kd-text-muted">
                    Kaydederken anonim bir ad önerilir
                  </span>
                </div>

                <button
                  type="button"
                  role="switch"
                  aria-checked={anonymousOutputName}
                  aria-labelledby="kd-hide-name-label"
                  disabled={isBusy}
                  onClick={() =>
                    onAnonymousOutputNameChange(!anonymousOutputName)
                  }
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-150 disabled:opacity-50 ${
                    anonymousOutputName
                      ? 'bg-kd-primary'
                      : 'bg-kd-border-strong'
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow-xs transition-transform duration-150 ${
                      anonymousOutputName
                        ? 'translate-x-[18px]'
                        : 'translate-x-[3px]'
                    }`}
                  />
                </button>
              </div>

              <div
                className={`flex items-center justify-between gap-3 ${
                  isHtmlMode ? 'opacity-50' : ''
                }`}
              >
                <div>
                  <span
                    id="kd-hide-size-label"
                    className="block text-xs text-kd-text"
                  >
                    Dosya boyutunu gizle
                  </span>
                  <span className="block text-[11px] text-kd-text-muted">
                    {isHtmlMode
                      ? 'Yalnızca standart (.kdoc) biçiminde kullanılır'
                      : 'Gerçek dosya boyutu dışarıdan anlaşılmaz'}
                  </span>
                </div>

                <button
                  type="button"
                  role="switch"
                  aria-checked={effectiveEnablePadding}
                  aria-labelledby="kd-hide-size-label"
                  disabled={isBusy || isHtmlMode}
                  onClick={() => onEnablePaddingChange(!enablePadding)}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors duration-150 disabled:opacity-50 ${
                    effectiveEnablePadding
                      ? 'bg-kd-primary'
                      : 'bg-kd-border-strong'
                  }`}
                >
                  <span
                    aria-hidden="true"
                    className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow-xs transition-transform duration-150 ${
                      effectiveEnablePadding
                        ? 'translate-x-[18px]'
                        : 'translate-x-[3px]'
                    }`}
                  />
                </button>
              </div>
            </div>

            {/* 4. Ek Anahtar Dosyası (İsteğe bağlı) */}
            <div
              className={`space-y-2.5 border-t border-kd-border pt-4 ${
                isHtmlMode ? 'opacity-50' : ''
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <span className="block text-xs font-medium text-kd-text">
                    Ek Anahtar Dosyası (İsteğe bağlı)
                  </span>
                  <span className="block text-[11px] text-kd-text-muted">
                    {isHtmlMode
                      ? 'Yalnızca standart (.kdoc) biçiminde kullanılır'
                      : 'Şifreye ek olarak ikinci bir dosya ister'}
                  </span>
                </div>

                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    disabled={keyfileDisabled}
                    onClick={onSelectKeyfile}
                    className="rounded-lg border border-kd-border bg-kd-surface px-2.5 py-1.5 text-xs font-medium text-kd-text transition-colors duration-150 hover:border-kd-border-strong disabled:opacity-50"
                  >
                    {isSelectingKeyfile ? 'Seçiliyor…' : 'Dosya Seç'}
                  </button>

                  <button
                    type="button"
                    disabled={keyfileDisabled}
                    onClick={onGenerateKeyfile}
                    className="rounded-lg border border-kd-border bg-kd-surface px-2.5 py-1.5 text-xs font-medium text-kd-text transition-colors duration-150 hover:border-kd-border-strong disabled:opacity-50"
                  >
                    {isGeneratingKeyfile ? 'Oluşturuluyor…' : 'Yeni Oluştur'}
                  </button>
                </div>
              </div>

              {effectiveKeyfile ? (
                <div className="flex items-center justify-between gap-2 rounded-lg border border-kd-border bg-kd-surface px-3 py-2">
                  <div className="flex min-w-0 items-center gap-2">
                    <FileKey2
                      className="h-4 w-4 shrink-0 text-kd-primary"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                    <span className="truncate text-xs font-medium text-kd-text">
                      {effectiveKeyfile.name}
                    </span>
                    <span className="shrink-0 text-[11px] text-kd-text-muted tabular-nums">
                      {formatBytes(effectiveKeyfile.size)}
                    </span>
                  </div>

                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={onClearKeyfile}
                    aria-label="Ek anahtar dosyasını kaldır"
                    className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-kd-text-muted transition-colors hover:bg-kd-elevated hover:text-kd-text disabled:opacity-50"
                  >
                    <X className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
                  </button>
                </div>
              ) : null}
            </div>
          </div>
        ) : null}
      </div>
    </div>
  );
}
