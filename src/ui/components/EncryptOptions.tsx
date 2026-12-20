import {
  CheckCircle2,
  Cpu,
  EyeOff,
  FileKey2,
  FileLock2,
  FolderOpen,
  Info,
  KeyRound,
  Layers,
  Lock,
  MonitorSmartphone,
  Shield,
  ShieldCheck,
  Sparkles,
  X,
} from 'lucide-react';
import type {
  EncryptOutputFormat,
  IpcAlphabetProfileId,
  IpcCipherMode,
  IpcSecurityProfile,
} from '../../shared/ipc-types';
import {
  calculateEntropyBits,
  formatBytes,
  getEntropyStrengthLabel,
  KEY_MAX_LENGTH,
  KEY_MIN_LENGTH,
  UI_ALPHABET_PROFILES,
  UI_CIPHER_MODES,
  UI_SECURITY_PROFILES,
  type SelectedKeyfileSummary,
} from '../utils/uiHelpers';

interface EncryptOptionsProps {
  readonly keyLength: number;
  readonly alphabetProfile: IpcAlphabetProfileId;
  readonly anonymousOutputName: boolean;
  readonly outputFormat: EncryptOutputFormat;
  readonly securityProfile: IpcSecurityProfile;
  readonly cipherMode: IpcCipherMode;
  readonly enablePadding: boolean;
  readonly selectedKeyfile: SelectedKeyfileSummary | null;
  readonly isSelectingKeyfile: boolean;
  readonly isGeneratingKeyfile: boolean;
  readonly canSubmit: boolean;
  readonly isBusy: boolean;
  readonly onKeyLengthChange: (length: number) => void;
  readonly onAlphabetProfileChange: (profile: IpcAlphabetProfileId) => void;
  readonly onAnonymousOutputNameChange: (value: boolean) => void;
  readonly onOutputFormatChange: (format: EncryptOutputFormat) => void;
  readonly onSecurityProfileChange: (profile: IpcSecurityProfile) => void;
  readonly onCipherModeChange: (mode: IpcCipherMode) => void;
  readonly onEnablePaddingChange: (enabled: boolean) => void;
  readonly onSelectKeyfile: () => void;
  readonly onGenerateKeyfile: () => void;
  readonly onClearKeyfile: () => void;
  readonly onEncrypt: () => void;
}

const KEY_LENGTH_PRESETS = [16, 20, 24, 32] as const;

const OUTPUT_FORMAT_OPTIONS: ReadonlyArray<{
  readonly id: EncryptOutputFormat;
  readonly extLabel: string;
  readonly title: string;
  readonly description: string;
}> = [
  {
    id: 'kdoc',
    extLabel: '.kdoc',
    title: 'Standart Kapsayıcı (v2.0 Tam Kalkan)',
    description:
      'Çift Kaskad, PADME boyut gizleme ve Keyfile 2FA destekli en küçük boyutlu kapsayıcı',
  },
  {
    id: 'kdoc-html',
    extLabel: '.kdoc.html',
    title: 'Sıfır-Kurulum Çevrimdışı Paket',
    description:
      'Alıcıda uygulama yoksa; bilgisayar veya telefon tarayıcısında internetsiz açılır',
  },
];

export function EncryptOptions({
  keyLength,
  alphabetProfile,
  anonymousOutputName,
  outputFormat,
  securityProfile,
  cipherMode,
  enablePadding,
  selectedKeyfile,
  isSelectingKeyfile,
  isGeneratingKeyfile,
  canSubmit,
  isBusy,
  onKeyLengthChange,
  onAlphabetProfileChange,
  onAnonymousOutputNameChange,
  onOutputFormatChange,
  onSecurityProfileChange,
  onCipherModeChange,
  onEnablePaddingChange,
  onSelectKeyfile,
  onGenerateKeyfile,
  onClearKeyfile,
  onEncrypt,
}: EncryptOptionsProps) {
  const entropyBits = calculateEntropyBits(keyLength, alphabetProfile);
  const strength = getEntropyStrengthLabel(entropyBits);
  const selectedProfile =
    UI_ALPHABET_PROFILES.find((item) => item.id === alphabetProfile) ??
    UI_ALPHABET_PROFILES[0];

  const isHtmlMode = outputFormat === 'kdoc-html';
  const effectiveCipherMode: IpcCipherMode = isHtmlMode
    ? 'aes-256-gcm'
    : cipherMode;
  const effectiveEnablePadding = isHtmlMode ? false : enablePadding;
  const effectiveKeyfile = isHtmlMode ? null : selectedKeyfile;
  const keyfileControlsDisabled =
    isBusy || isHtmlMode || isSelectingKeyfile || isGeneratingKeyfile;

  return (
    <section
      aria-label="Şifreleme ve tek seferlik anahtar ayarları"
      className="space-y-4 rounded-control border border-kd-border bg-kd-surface-subtle/50 p-5"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <KeyRound
            className="h-4 w-4 text-kd-primary"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <h3 className="text-sm font-semibold text-kd-text">
            Tek Seferlik Anahtar ve Güvenlik Kalkanları
          </h3>
        </div>

        <span className="inline-flex items-center gap-1.5 rounded-pill border border-kd-border bg-kd-success-soft px-2.5 py-0.5 font-mono text-xs font-semibold text-kd-success tabular-nums">
          <ShieldCheck
            className="h-3.5 w-3.5"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          {entropyBits.toFixed(1)} bit · {strength.label}
        </span>
      </div>

      {/* Anahtar Uzunluğu Seçici */}
      <div className="space-y-2.5 rounded-control border border-kd-border bg-kd-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <label
            htmlFor="kd-key-length"
            className="text-xs font-semibold text-kd-text"
          >
            Anahtar Uzunluğu (CSPRNG)
          </label>

          <div className="flex items-center gap-1.5">
            {KEY_LENGTH_PRESETS.map((preset) => (
              <button
                key={preset}
                type="button"
                disabled={isBusy}
                onClick={() => onKeyLengthChange(preset)}
                className={`rounded-md px-2 py-0.5 font-mono text-xs font-semibold tabular-nums transition-colors duration-150 ${
                  keyLength === preset
                    ? 'bg-kd-primary text-kd-primary-fg'
                    : 'border border-kd-border bg-kd-surface-subtle text-kd-text-muted hover:text-kd-text'
                }`}
              >
                {preset}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-3">
          <input
            id="kd-key-length"
            type="range"
            min={KEY_MIN_LENGTH}
            max={KEY_MAX_LENGTH}
            step={1}
            value={keyLength}
            disabled={isBusy}
            onChange={(event) => onKeyLengthChange(Number(event.target.value))}
            aria-valuetext={`${keyLength} karakter, yaklaşık ${entropyBits.toFixed(1)} bit entropi`}
            className="kd-range w-full"
          />
          <span className="w-16 shrink-0 text-right font-mono text-sm font-semibold text-kd-text tabular-nums">
            {keyLength} krk
          </span>
        </div>

        <div className="flex items-center justify-between text-[11px] text-kd-text-muted tabular-nums">
          <span>En az {KEY_MIN_LENGTH} karakter</span>
          <span>Varsayılan: 20 karakter (5 × 4 blok)</span>
          <span>En fazla {KEY_MAX_LENGTH} karakter</span>
        </div>
      </div>

      {/* Çıktı Paketi Formatı Seçicisi */}
      <div className="space-y-2.5 rounded-control border border-kd-border bg-kd-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <span
            id="kd-output-format-label"
            className="text-xs font-semibold text-kd-text"
          >
            Çıktı Paketi Formatı
          </span>
          <span className="text-[11px] text-kd-text-muted">
            v2.0 Ultra Pro kalkanları için .kdoc önerilir
          </span>
        </div>

        <div
          role="radiogroup"
          aria-labelledby="kd-output-format-label"
          className="grid grid-cols-1 gap-2.5 sm:grid-cols-2"
        >
          {OUTPUT_FORMAT_OPTIONS.map((option) => {
            const isSelected = outputFormat === option.id;
            return (
              <button
                key={option.id}
                type="button"
                role="radio"
                aria-checked={isSelected}
                disabled={isBusy}
                onClick={() => onOutputFormatChange(option.id)}
                className={`group flex items-start gap-3 rounded-control border p-3.5 text-left transition-colors duration-150 disabled:opacity-50 ${
                  isSelected
                    ? 'border-kd-primary bg-kd-primary-soft/65 shadow-xs'
                    : 'border-kd-border bg-kd-surface-subtle/60 hover:border-kd-border-strong hover:bg-kd-surface-subtle'
                }`}
              >
                <div
                  className={`mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border transition-colors duration-150 ${
                    isSelected
                      ? 'border-kd-primary/40 bg-kd-primary text-kd-primary-fg'
                      : 'border-kd-border bg-kd-surface text-kd-text-muted group-hover:text-kd-text'
                  }`}
                >
                  {option.id === 'kdoc' ? (
                    <FileLock2
                      className="h-4 w-4"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                  ) : (
                    <MonitorSmartphone
                      className="h-4 w-4"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                  )}
                </div>

                <div className="min-w-0 flex-1 space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-kd-text">
                      <span className="font-mono text-kd-primary">
                        {option.extLabel}
                      </span>{' '}
                      — {option.title}
                    </span>
                    {isSelected ? (
                      <CheckCircle2
                        className="h-4 w-4 shrink-0 text-kd-primary"
                        strokeWidth={2}
                        aria-hidden="true"
                      />
                    ) : null}
                  </div>
                  <p className="text-[11px] leading-relaxed text-kd-text-muted">
                    {option.description}
                  </p>
                </div>
              </button>
            );
          })}
        </div>

        {isHtmlMode ? (
          <div
            role="note"
            className="flex items-start gap-2.5 rounded-lg border border-kd-primary/35 bg-kd-primary-soft/55 px-3 py-2.5 text-xs text-kd-text"
          >
            <Info
              className="mt-0.5 h-4 w-4 shrink-0 text-kd-primary"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <p className="leading-relaxed">
              <span className="font-mono font-semibold text-kd-primary">
                .kdoc.html
              </span>{' '}
              çevrimdışı tarayıcı paketi AES-256-GCM modunu kullanır; Argon2id
              profilleri aktiftir.
            </p>
          </div>
        ) : null}
      </div>

      {/* Argon2id Güvenlik Seviyesi Seçicisi (3'lü kart) */}
      <div className="space-y-2.5 rounded-control border border-kd-border bg-kd-surface p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-1.5">
            <Cpu
              className="h-3.5 w-3.5 text-kd-primary"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span
              id="kd-argon2-profile-label"
              className="text-xs font-semibold text-kd-text"
            >
              Argon2id Güvenlik Seviyesi (KDF)
            </span>
          </div>
          <span className="text-[11px] text-kd-text-muted">
            Bellek-sert kaba kuvvet savunması
          </span>
        </div>

        <div
          role="radiogroup"
          aria-labelledby="kd-argon2-profile-label"
          className="grid grid-cols-1 gap-2 sm:grid-cols-3"
        >
          {UI_SECURITY_PROFILES.map((profile) => {
            const isSelected = securityProfile === profile.id;
            return (
              <button
                key={profile.id}
                type="button"
                role="radio"
                aria-checked={isSelected}
                disabled={isBusy}
                onClick={() => onSecurityProfileChange(profile.id)}
                className={`flex flex-col items-start rounded-control border p-3 text-left transition-colors duration-150 disabled:opacity-50 ${
                  isSelected
                    ? 'border-kd-primary bg-kd-primary-soft/65 shadow-xs'
                    : 'border-kd-border bg-kd-surface-subtle/60 hover:border-kd-border-strong hover:bg-kd-surface-subtle'
                }`}
              >
                <div className="flex w-full items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-kd-text">
                    {profile.label}
                  </span>
                  {isSelected ? (
                    <CheckCircle2
                      className="h-3.5 w-3.5 shrink-0 text-kd-primary"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                  ) : null}
                </div>
                <span className="mt-1 font-mono text-[11px] font-semibold text-kd-primary tabular-nums">
                  {profile.paramsLabel}
                </span>
                <span className="mt-0.5 text-[11px] text-kd-text-muted">
                  {profile.description}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Şifreleme Motoru + PADME Dolgu */}
      <div className="space-y-3 rounded-control border border-kd-border bg-kd-surface p-4">
        <div className="space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-1.5">
              <Layers
                className="h-3.5 w-3.5 text-kd-primary"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <span
                id="kd-cipher-mode-label"
                className="text-xs font-semibold text-kd-text"
              >
                Şifreleme Motoru
              </span>
            </div>
            {isHtmlMode ? (
              <span className="rounded-pill border border-kd-border bg-kd-surface-subtle px-2 py-0.5 text-[10px] font-semibold text-kd-text-muted">
                .kdoc.html uyumu: AES-256-GCM
              </span>
            ) : null}
          </div>

          <div
            role="radiogroup"
            aria-labelledby="kd-cipher-mode-label"
            className="grid grid-cols-1 gap-2.5 sm:grid-cols-2"
          >
            {UI_CIPHER_MODES.map((mode) => {
              const isSelected = effectiveCipherMode === mode.id;
              const isModeDisabled =
                isBusy || (isHtmlMode && mode.id === 'cascade-aes-chacha');
              return (
                <button
                  key={mode.id}
                  type="button"
                  role="radio"
                  aria-checked={isSelected}
                  disabled={isModeDisabled}
                  onClick={() => onCipherModeChange(mode.id)}
                  className={`flex flex-col items-start rounded-control border p-3 text-left transition-colors duration-150 disabled:opacity-45 ${
                    isSelected
                      ? 'border-kd-primary bg-kd-primary-soft/65 shadow-xs'
                      : 'border-kd-border bg-kd-surface-subtle/60 hover:border-kd-border-strong hover:bg-kd-surface-subtle'
                  }`}
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-kd-text">
                      {mode.label}
                    </span>
                    {isSelected ? (
                      <CheckCircle2
                        className="h-3.5 w-3.5 shrink-0 text-kd-primary"
                        strokeWidth={2}
                        aria-hidden="true"
                      />
                    ) : null}
                  </div>
                  <span className="mt-1 font-mono text-[11px] font-medium text-kd-primary">
                    {mode.subtitle}
                  </span>
                  <span className="mt-0.5 text-[11px] leading-relaxed text-kd-text-muted">
                    {mode.description}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* PADME Boyut Gizleme Switch'i */}
        <div
          className={`flex items-start justify-between gap-4 border-t border-kd-border pt-3.5 ${
            isHtmlMode ? 'opacity-55' : ''
          }`}
        >
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-1.5">
              <Shield
                className="h-3.5 w-3.5 text-kd-success"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <span
                id="kd-padme-padding-label"
                className="text-xs font-semibold text-kd-text"
              >
                Dosya Boyutu Gizleme (PADME Dolgu)
              </span>
              {!isHtmlMode && effectiveEnablePadding ? (
                <span className="rounded-pill border border-kd-success/35 bg-kd-success-soft px-2 py-0.5 text-[10px] font-semibold text-kd-success">
                  Aktif
                </span>
              ) : null}
            </div>
            <p className="text-[11px] leading-relaxed text-kd-text-muted">
              Gerçek dosya boyutunu PADME algoritmasıyla CSPRNG dolgusuyla
              gizleyerek boyut parmak izi analizini engeller.
            </p>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={effectiveEnablePadding}
            aria-labelledby="kd-padme-padding-label"
            disabled={isBusy || isHtmlMode}
            onClick={() => onEnablePaddingChange(!enablePadding)}
            className={`relative mt-0.5 inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors duration-150 disabled:opacity-50 ${
              effectiveEnablePadding
                ? 'border-kd-primary bg-kd-primary'
                : 'border-kd-border-strong bg-kd-surface-subtle'
            }`}
          >
            <span
              aria-hidden="true"
              className={`inline-block h-4 w-4 rounded-full shadow-xs transition-transform duration-150 ${
                effectiveEnablePadding
                  ? 'translate-x-5.5 bg-kd-primary-fg'
                  : 'translate-x-1 bg-kd-text-muted'
              }`}
            />
          </button>
        </div>

        {/* 2. Faktör Anahtar Dosyası (Keyfile) */}
        <div
          className={`space-y-2.5 border-t border-kd-border pt-3.5 ${
            isHtmlMode ? 'opacity-55' : ''
          }`}
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="space-y-0.5">
              <div className="flex items-center gap-1.5">
                <FileKey2
                  className="h-3.5 w-3.5 text-kd-warning"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                <span className="text-xs font-semibold text-kd-text">
                  2. Faktör Anahtar Dosyası (Keyfile) — Opsiyonel
                </span>
              </div>
              <p className="text-[11px] leading-relaxed text-kd-text-muted">
                Tek seferlik anahtara ek olarak bir dosya (ör.{' '}
                <span className="font-mono text-kd-text">.kkey</span>)
                bağlayarak 2FA koruması ekleyin.
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={keyfileControlsDisabled}
                onClick={onSelectKeyfile}
                className="inline-flex items-center gap-1.5 rounded-lg border border-kd-border-strong bg-kd-surface-subtle px-3 py-1.5 text-xs font-semibold text-kd-text transition-colors duration-150 hover:border-kd-primary hover:bg-kd-elevated disabled:opacity-50"
              >
                <FolderOpen
                  className="h-3.5 w-3.5 text-kd-primary"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                {isSelectingKeyfile ? 'Seçiliyor…' : 'Dosya Seç'}
              </button>

              <button
                type="button"
                disabled={keyfileControlsDisabled}
                onClick={onGenerateKeyfile}
                className="inline-flex items-center gap-1.5 rounded-lg border border-kd-warning/40 bg-kd-warning-soft/75 px-3 py-1.5 text-xs font-semibold text-kd-warning transition-colors duration-150 hover:border-kd-warning/70 disabled:opacity-50"
              >
                <Sparkles
                  className="h-3.5 w-3.5"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                {isGeneratingKeyfile ? 'Üretiliyor…' : 'Yeni .kkey Üret'}
              </button>
            </div>
          </div>

          {effectiveKeyfile ? (
            <div className="flex items-center justify-between gap-3 rounded-lg border border-kd-warning/40 bg-kd-warning-soft/50 px-3 py-2">
              <div className="flex min-w-0 items-center gap-2">
                <FileKey2
                  className="h-4 w-4 shrink-0 text-kd-warning"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                <span className="truncate font-mono text-xs font-semibold text-kd-text">
                  {effectiveKeyfile.name}
                </span>
                <span className="shrink-0 rounded-pill border border-kd-border bg-kd-surface px-2 py-0.5 font-mono text-[11px] font-medium text-kd-text-muted tabular-nums">
                  {formatBytes(effectiveKeyfile.size)}
                </span>
              </div>

              <button
                type="button"
                disabled={isBusy}
                onClick={onClearKeyfile}
                aria-label="Seçili Keyfile dosyasını kaldır"
                className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-kd-border bg-kd-surface text-kd-text-muted transition-colors duration-150 hover:border-kd-danger/45 hover:bg-kd-danger-soft hover:text-kd-danger disabled:opacity-50"
              >
                <X className="h-3.5 w-3.5" strokeWidth={2} aria-hidden="true" />
              </button>
            </div>
          ) : null}
        </div>
      </div>

      {/* Alfabe Profili + Anonim Dış Dosya Adı */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="space-y-1.5 rounded-control border border-kd-border bg-kd-surface p-3.5">
          <label
            htmlFor="kd-alphabet-profile"
            className="block text-xs font-semibold text-kd-text"
          >
            Alfabe Profili
          </label>
          <select
            id="kd-alphabet-profile"
            value={alphabetProfile}
            disabled={isBusy}
            onChange={(event) =>
              onAlphabetProfileChange(event.target.value as IpcAlphabetProfileId)
            }
            className="w-full rounded-lg border border-kd-border-strong bg-kd-surface-subtle px-3 py-2 text-xs font-medium text-kd-text transition-colors duration-150 focus:border-kd-primary"
          >
            {UI_ALPHABET_PROFILES.map((profile) => (
              <option key={profile.id} value={profile.id}>
                {profile.name} (N={profile.size})
              </option>
            ))}
          </select>
          <p className="text-[11px] leading-relaxed text-kd-text-muted">
            {selectedProfile?.description}
          </p>
        </div>

        <div className="flex flex-col justify-between gap-2 rounded-control border border-kd-border bg-kd-surface p-3.5">
          <div className="flex items-start justify-between gap-3">
            <div className="space-y-1">
              <div className="flex items-center gap-1.5">
                <EyeOff
                  className="h-3.5 w-3.5 text-kd-primary"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                <span
                  id="kd-anon-name-label"
                  className="text-xs font-semibold text-kd-text"
                >
                  Anonim Dış Dosya Adı
                </span>
              </div>
              <p className="text-[11px] leading-relaxed text-kd-text-muted">
                Dış dosya adı{' '}
                <span className="font-mono text-kd-text">
                  belge_&lt;hex&gt;
                  {outputFormat === 'kdoc-html' ? '.kdoc.html' : '.kdoc'}
                </span>{' '}
                olarak önerilir; orijinal ad şifreli iç üst veride korunur.
              </p>
            </div>

            <button
              type="button"
              role="switch"
              aria-checked={anonymousOutputName}
              aria-labelledby="kd-anon-name-label"
              disabled={isBusy}
              onClick={() => onAnonymousOutputNameChange(!anonymousOutputName)}
              className={`relative mt-0.5 inline-flex h-6 w-11 shrink-0 items-center rounded-full border transition-colors duration-150 ${
                anonymousOutputName
                  ? 'border-kd-primary bg-kd-primary'
                  : 'border-kd-border-strong bg-kd-surface-subtle'
              }`}
            >
              <span
                aria-hidden="true"
                className={`inline-block h-4 w-4 rounded-full shadow-xs transition-transform duration-150 ${
                  anonymousOutputName
                    ? 'translate-x-5.5 bg-kd-primary-fg'
                    : 'translate-x-1 bg-kd-text-muted'
                }`}
              />
            </button>
          </div>
        </div>
      </div>

      {/* Birincil CTA */}
      <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
        <p className="text-xs text-kd-text-muted">
          Kaydetme konumunu seçtiğinizde{' '}
          {effectiveCipherMode === 'cascade-aes-chacha'
            ? 'Argon2id + Çift Kaskad AEAD'
            : 'Argon2id + AES-256-GCM'}{' '}
          şifrelemesi başlar.
        </p>

        <button
          type="button"
          disabled={!canSubmit || isBusy}
          onClick={onEncrypt}
          className="inline-flex items-center justify-center gap-2 rounded-control bg-kd-primary px-5 py-2.5 text-sm font-semibold text-kd-primary-fg shadow-xs transition-colors duration-150 hover:bg-kd-primary-hover active:scale-[0.99] disabled:opacity-45"
        >
          <Lock className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
          Belgeyi Şifrele ve Anahtar Üret
        </button>
      </div>
    </section>
  );
}
