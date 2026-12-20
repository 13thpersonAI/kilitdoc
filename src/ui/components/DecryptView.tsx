import {
  useEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type FormEvent,
} from 'react';
import {
  CheckCircle2,
  Eye,
  EyeOff,
  FileCheck2,
  FileKey2,
  FolderOpen,
  KeyRound,
  Loader2,
  RotateCcw,
  ShieldCheck,
  Unlock,
  X,
} from 'lucide-react';
import type {
  InspectKdocResult,
  IpcCipherMode,
  OperationProgress,
} from '../../shared/ipc-types';
import {
  createOperationId,
  formatBytes,
  formatFingerprintShort,
  formatKdocInspectionBadges,
  KEY_MIN_LENGTH,
  mapErrorToUserMessage,
  sanitizePastedKey,
  type SecurityBadgeTone,
  type SelectedFileSummary,
  type SelectedKeyfileSummary,
} from '../utils/uiHelpers';
import { FileDropzone } from './FileDropzone';
import { ProgressPanel } from './ProgressPanel';
import { StatusBanner } from './StatusBanner';
import { StepIndicator, type StepItem } from './StepIndicator';

interface DecryptViewProps {
  readonly onNavigationLockChange: (locked: boolean) => void;
}

interface CompletedDecryptionSummary {
  readonly outputPath: string;
  readonly outputFileName: string;
  readonly originalName: string;
  readonly size: number;
  readonly ext: string;
  readonly sha256: string;
  readonly createdAt: string;
  readonly cipherMode: IpcCipherMode;
}

const DECRYPT_STEPS: readonly [StepItem, StepItem, StepItem] = [
  { number: 1, label: 'Paket Seç' },
  { number: 2, label: 'Anahtar Gir' },
  { number: 3, label: 'Sonuç' },
];

function getBadgeToneClasses(tone: SecurityBadgeTone): string {
  switch (tone) {
    case 'primary':
      return 'border-kd-primary/35 bg-kd-primary-soft text-kd-primary';
    case 'success':
      return 'border-kd-success/35 bg-kd-success-soft text-kd-success';
    case 'warning':
      return 'border-kd-warning/40 bg-kd-warning-soft text-kd-warning';
    default:
      return 'border-kd-border bg-kd-surface text-kd-text-muted';
  }
}

export function DecryptView({ onNavigationLockChange }: DecryptViewProps) {
  const [selectedFile, setSelectedFile] = useState<SelectedFileSummary | null>(
    null,
  );
  const [inspectedInfo, setInspectedInfo] = useState<InspectKdocResult | null>(
    null,
  );
  const [isInspecting, setIsInspecting] = useState<boolean>(false);
  const [selectedKeyfile, setSelectedKeyfile] =
    useState<SelectedKeyfileSummary | null>(null);
  const [isSelectingKeyfile, setIsSelectingKeyfile] = useState<boolean>(false);

  const [accessKey, setAccessKey] = useState<string>('');
  const [showKey, setShowKey] = useState<boolean>(false);
  const [autoCleanSeparators, setAutoCleanSeparators] =
    useState<boolean>(true);

  const [isDecrypting, setIsDecrypting] = useState<boolean>(false);
  const [progress, setProgress] = useState<OperationProgress | null>(null);
  const [completedSummary, setCompletedSummary] =
    useState<CompletedDecryptionSummary | null>(null);
  const [errorState, setErrorState] = useState<{
    readonly title: string;
    readonly message: string;
  } | null>(null);

  const activeOperationIdRef = useRef<string | null>(null);
  const inspectRequestIdRef = useRef<number>(0);
  const keyInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    onNavigationLockChange(isDecrypting);
  }, [isDecrypting, onNavigationLockChange]);

  // Mod değişiminde veya unmount anında hassas anahtar, keyfile ve kilit durumunu sıfırla
  useEffect(() => {
    return () => {
      activeOperationIdRef.current = null;
      inspectRequestIdRef.current += 1;
      onNavigationLockChange(false);
    };
  }, [onNavigationLockChange]);

  useEffect(() => {
    const bridge = window.kilitdoc;
    if (!bridge) {
      return undefined;
    }

    const unsubscribe = bridge.onProgress((payload) => {
      if (payload.mode !== 'decrypt') {
        return;
      }
      if (
        activeOperationIdRef.current !== null &&
        payload.operationId !== activeOperationIdRef.current
      ) {
        return;
      }
      setProgress(payload);
    });

    return () => {
      unsubscribe();
    };
  }, []);

  const effectiveKey = sanitizePastedKey(accessKey, autoCleanSeparators);
  const isKeyLengthValid = effectiveKey.length >= KEY_MIN_LENGTH;
  const requiresKeyfile = inspectedInfo?.requiresKeyfile === true;
  const isMissingRequiredKeyfile = requiresKeyfile && selectedKeyfile === null;

  const inspectSelectedFile = async (
    file: SelectedFileSummary,
  ): Promise<void> => {
    const bridge = window.kilitdoc;
    if (!bridge) {
      return;
    }

    const requestId = inspectRequestIdRef.current + 1;
    inspectRequestIdRef.current = requestId;
    setIsInspecting(true);
    setInspectedInfo(null);

    try {
      const info = await bridge.inspectKdoc({ inputPath: file.filePath });
      if (inspectRequestIdRef.current === requestId) {
        setInspectedInfo(info);
      }
    } catch (error: unknown) {
      if (inspectRequestIdRef.current === requestId) {
        const mapped = mapErrorToUserMessage(error, 'decrypt');
        setErrorState({ title: mapped.title, message: mapped.message });
      }
    } finally {
      if (inspectRequestIdRef.current === requestId) {
        setIsInspecting(false);
      }
    }
  };

  const handleFileSelected = (file: SelectedFileSummary): void => {
    setErrorState(null);
    setCompletedSummary(null);
    setSelectedKeyfile(null);
    setSelectedFile(file);
    void inspectSelectedFile(file);
    window.setTimeout(() => {
      keyInputRef.current?.focus();
    }, 0);
  };

  const handleFileCleared = (): void => {
    inspectRequestIdRef.current += 1;
    setErrorState(null);
    setSelectedFile(null);
    setInspectedInfo(null);
    setIsInspecting(false);
    setSelectedKeyfile(null);
    setAccessKey('');
    setShowKey(false);
  };

  const handleSelectKeyfile = async (): Promise<void> => {
    if (isDecrypting || isSelectingKeyfile) {
      return;
    }
    const bridge = window.kilitdoc;
    if (!bridge) {
      setErrorState({
        title: 'Masaüstü köprüsü hazır değil',
        message:
          'Anahtar dosyası seçimi yalnızca KilitDoc Electron masaüstü uygulamasında çalışır.',
      });
      return;
    }

    setErrorState(null);
    setIsSelectingKeyfile(true);
    try {
      const result = await bridge.selectKeyfile();
      if (!result.canceled) {
        setSelectedKeyfile({
          filePath: result.filePath,
          name: result.name,
          size: result.size,
        });
      }
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'general');
      setErrorState({ title: mapped.title, message: mapped.message });
    } finally {
      setIsSelectingKeyfile(false);
    }
  };

  const handleKeyPaste = (event: ClipboardEvent<HTMLInputElement>): void => {
    const pasted = event.clipboardData.getData('text');
    if (!pasted) {
      return;
    }
    event.preventDefault();
    const cleaned = sanitizePastedKey(pasted, autoCleanSeparators);
    setAccessKey(cleaned);
    setErrorState(null);
  };

  const handleDecryptSubmit = async (
    event: FormEvent<HTMLFormElement>,
  ): Promise<void> => {
    event.preventDefault();

    if (!selectedFile || isDecrypting || isInspecting) {
      return;
    }

    if (isMissingRequiredKeyfile) {
      setErrorState({
        title: '2. Faktör Anahtar Dosyası (Keyfile) Gerekli',
        message:
          'Bu belge 2. Faktör Anahtar Dosyası (Keyfile) ile korunuyor. Lütfen çözme işlemine geçmeden önce ilgili anahtar dosyasını seçin.',
      });
      return;
    }

    if (!isKeyLengthValid) {
      setErrorState({
        title: 'Anahtar çok kısa',
        message: `Tek seferlik erişim anahtarı en az ${KEY_MIN_LENGTH} karakter olmalıdır. Lütfen anahtarın tamamını girdiğinizden emin olun.`,
      });
      keyInputRef.current?.focus();
      return;
    }

    const bridge = window.kilitdoc;
    if (!bridge) {
      setErrorState({
        title: 'Masaüstü köprüsü hazır değil',
        message:
          'Şifre çözme işlemi yalnızca KilitDoc Electron masaüstü uygulaması içinde çalıştırılabilir.',
      });
      return;
    }

    const operationId = createOperationId();
    activeOperationIdRef.current = operationId;
    setErrorState(null);
    setCompletedSummary(null);
    setIsDecrypting(true);
    setProgress({
      operationId,
      mode: 'decrypt',
      stage: 'reading',
      percent: 15,
    });

    const detectedCipherMode: IpcCipherMode =
      inspectedInfo?.cipherMode ?? 'aes-256-gcm';

    try {
      const result = await bridge.decryptFile({
        inputPath: selectedFile.filePath,
        accessKey: effectiveKey,
        operationId,
        ...(selectedKeyfile ? { keyfilePath: selectedKeyfile.filePath } : {}),
      });

      if (result.canceled) {
        // Kaydetme iptali: sessizce önceki duruma dön (hata alarmı gösterme)
        setProgress(null);
        return;
      }

      // Başarı anında giriş alanındaki anahtarı ve keyfile seçimini anında temizle
      setAccessKey('');
      setShowKey(false);
      setSelectedKeyfile(null);
      setProgress(null);
      setCompletedSummary({
        outputPath: result.outputPath,
        outputFileName: result.outputFileName,
        originalName: result.originalName,
        size: result.size,
        ext: result.ext,
        sha256: result.sha256,
        createdAt: result.createdAt,
        cipherMode: detectedCipherMode,
      });
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'decrypt');
      // Yanlış anahtar veya bütünlük reddi sonrasında seçili .kdoc korunur, anahtar alanı temizlenir
      setAccessKey('');
      setShowKey(false);
      setProgress(null);
      setErrorState({ title: mapped.title, message: mapped.message });
      window.setTimeout(() => {
        keyInputRef.current?.focus();
      }, 0);
    } finally {
      activeOperationIdRef.current = null;
      setIsDecrypting(false);
    }
  };

  const handleResetFlow = (): void => {
    inspectRequestIdRef.current += 1;
    setSelectedFile(null);
    setInspectedInfo(null);
    setIsInspecting(false);
    setSelectedKeyfile(null);
    setAccessKey('');
    setShowKey(false);
    setCompletedSummary(null);
    setProgress(null);
    setErrorState(null);
  };

  const currentStep: 1 | 2 | 3 =
    completedSummary !== null || isDecrypting
      ? 3
      : selectedFile !== null
        ? 2
        : 1;

  const inspectionBadges = inspectedInfo
    ? formatKdocInspectionBadges(inspectedInfo)
    : [];

  return (
    <section
      id="panel-decrypt"
      role="tabpanel"
      aria-labelledby="tab-decrypt"
      className="space-y-6"
    >
      <div className="space-y-1.5">
        <h2 className="text-xl font-semibold tracking-tight text-kd-text">
          Şifreli .kdoc Paketini Yerel Olarak Çözün
        </h2>
        <p className="text-sm leading-relaxed text-kd-text-muted">
          Size iletilen <span className="font-mono text-kd-text">.kdoc</span>{' '}
          kapsayıcısını veya{' '}
          <span className="font-mono text-kd-text">.kdoc.html</span> paketini
          seçin ve farklı kanaldan aldığınız tek seferlik anahtarı girin. Yanlış
          anahtar veya 1-bitlik bozulmada işlem kesin olarak reddedilir.
        </p>
      </div>

      <StepIndicator
        steps={DECRYPT_STEPS}
        currentStep={currentStep}
        allCompleted={completedSummary !== null && !isDecrypting}
      />

      {errorState ? (
        <StatusBanner
          variant="error"
          title={errorState.title}
          message={errorState.message}
          actionLabel="Anahtarı Yeniden Gir"
          onAction={() => {
            setErrorState(null);
            keyInputRef.current?.focus();
          }}
          onDismiss={() => setErrorState(null)}
        />
      ) : null}

      {isDecrypting ? (
        <ProgressPanel
          mode="decrypt"
          progress={progress}
          fileName={selectedFile?.name ?? ''}
        />
      ) : completedSummary ? (
        <div className="space-y-5 rounded-control border border-kd-success/35 bg-kd-elevated p-6 shadow-elevated">
          <div className="flex items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-control bg-kd-success-soft text-kd-success">
              <CheckCircle2
                className="h-5 w-5"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            </div>

            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-base font-semibold text-kd-text">
                  Belge Bütünlüğü Doğrulandı ve Çözüldü
                </h3>
                <span className="inline-flex items-center gap-1 rounded-pill border border-kd-success/35 bg-kd-success-soft px-2.5 py-0.5 text-[11px] font-semibold text-kd-success">
                  <ShieldCheck
                    className="h-3 w-3"
                    strokeWidth={2}
                    aria-hidden="true"
                  />
                  {completedSummary.cipherMode === 'cascade-aes-chacha'
                    ? 'Çift Kaskad + SHA-256 Geçti'
                    : 'AES-256-GCM + SHA-256 Geçti'}
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-kd-text-muted">
                Orijinal belge eksiksiz geri yüklendi ve giriş alanındaki
                erişim anahtarı bellekten temizlendi.
              </p>
            </div>
          </div>

          <dl className="grid grid-cols-1 gap-3 rounded-control border border-kd-border bg-kd-surface p-4 sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Geri Yüklenen Orijinal Dosya Adı
              </dt>
              <dd className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-kd-text">
                <FileCheck2
                  className="h-3.5 w-3.5 shrink-0 text-kd-success"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                <span className="truncate">
                  {completedSummary.originalName}
                </span>
              </dd>
            </div>

            <div>
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Boyut ve Tür
              </dt>
              <dd className="mt-1 font-mono text-xs font-semibold text-kd-text tabular-nums">
                {formatBytes(completedSummary.size)} ·{' '}
                {completedSummary.ext.toUpperCase()}
              </dd>
            </div>

            <div className="min-w-0 sm:col-span-2">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Kaydedilen Konum
              </dt>
              <dd className="mt-1 truncate font-mono text-xs text-kd-text">
                {completedSummary.outputPath}
              </dd>
            </div>

            <div className="min-w-0 sm:col-span-2">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Doğrulanan SHA-256 Parmak İzi
              </dt>
              <dd className="mt-1 font-mono text-xs text-kd-text tabular-nums">
                {formatFingerprintShort(completedSummary.sha256)}
              </dd>
            </div>
          </dl>

          <div className="flex justify-end">
            <button
              type="button"
              onClick={handleResetFlow}
              className="inline-flex items-center gap-2 rounded-control bg-kd-primary px-4 py-2.5 text-sm font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover"
            >
              <RotateCcw
                className="h-4 w-4"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              Yeni Belge Çöz
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <div className="space-y-2.5">
            <FileDropzone
              mode="decrypt"
              selectedFile={selectedFile}
              disabled={isDecrypting}
              onFileSelected={handleFileSelected}
              onFileCleared={handleFileCleared}
              onValidationError={(title, message) =>
                setErrorState({ title, message })
              }
            />

            {/* Kapsayıcı Güvenlik Rozetleri Şeridi (inspectKdoc) */}
            {selectedFile && (isInspecting || inspectionBadges.length > 0) ? (
              <div
                aria-label="Kapsayıcı güvenlik parametreleri"
                className="flex flex-wrap items-center justify-between gap-2 rounded-control border border-kd-border bg-kd-surface-subtle/70 px-4 py-2.5"
              >
                {isInspecting ? (
                  <span className="inline-flex items-center gap-2 text-xs text-kd-text-muted">
                    <Loader2
                      className="h-3.5 w-3.5 animate-spin text-kd-primary"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                    Kapsayıcı güvenlik başlığı inceleniyor…
                  </span>
                ) : (
                  <>
                    <span className="text-[11px] font-semibold text-kd-text-muted">
                      Kapsayıcı Güvenlik Profili
                    </span>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {inspectionBadges.map((badge) => (
                        <span
                          key={badge.id}
                          className={`inline-flex items-center rounded-pill border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${getBadgeToneClasses(badge.tone)}`}
                        >
                          {badge.label}
                        </span>
                      ))}
                    </div>
                  </>
                )}
              </div>
            ) : null}
          </div>

          <form
            onSubmit={(event) => {
              void handleDecryptSubmit(event);
            }}
            className="space-y-4 rounded-control border border-kd-border bg-kd-surface-subtle/50 p-5"
          >
            {/* 2. Faktör Anahtar Dosyası (Keyfile) Zorunlu Kartı */}
            {requiresKeyfile ? (
              <div
                role="region"
                aria-label="2. Faktör Anahtar Dosyası seçimi"
                className={`space-y-3 rounded-control border p-4 ${
                  selectedKeyfile
                    ? 'border-kd-success/40 bg-kd-success-soft/45'
                    : 'border-kd-warning/45 bg-kd-warning-soft/65'
                }`}
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="flex min-w-0 items-start gap-2.5">
                    <FileKey2
                      className={`mt-0.5 h-4 w-4 shrink-0 ${
                        selectedKeyfile ? 'text-kd-success' : 'text-kd-warning'
                      }`}
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                    <div className="min-w-0">
                      <h3 className="text-xs font-semibold text-kd-text">
                        2. Faktör Anahtar Dosyası (Keyfile) Seç
                      </h3>
                      <p className="mt-0.5 text-[11px] leading-relaxed text-kd-text-muted">
                        Bu kapsayıcı 2FA Keyfile koruması içeriyor. Çözme
                        işlemini başlatmak için şifrelemede kullanılan Keyfile
                        dosyasını seçin.
                      </p>
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isDecrypting || isSelectingKeyfile}
                    onClick={() => {
                      void handleSelectKeyfile();
                    }}
                    className="inline-flex shrink-0 items-center gap-1.5 rounded-lg border border-kd-border-strong bg-kd-surface px-3 py-1.5 text-xs font-semibold text-kd-text transition-colors duration-150 hover:border-kd-primary hover:bg-kd-elevated disabled:opacity-50"
                  >
                    <FolderOpen
                      className="h-3.5 w-3.5 text-kd-primary"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                    {isSelectingKeyfile
                      ? 'Seçiliyor…'
                      : selectedKeyfile
                        ? 'Keyfile Değiştir'
                        : 'Keyfile Seç'}
                  </button>
                </div>

                {selectedKeyfile ? (
                  <div className="flex items-center justify-between gap-3 rounded-lg border border-kd-success/35 bg-kd-surface px-3 py-2">
                    <div className="flex min-w-0 items-center gap-2">
                      <CheckCircle2
                        className="h-4 w-4 shrink-0 text-kd-success"
                        strokeWidth={2}
                        aria-hidden="true"
                      />
                      <span className="truncate font-mono text-xs font-semibold text-kd-text">
                        {selectedKeyfile.name}
                      </span>
                      <span className="shrink-0 rounded-pill border border-kd-border bg-kd-surface-subtle px-2 py-0.5 font-mono text-[11px] text-kd-text-muted tabular-nums">
                        {formatBytes(selectedKeyfile.size)}
                      </span>
                    </div>

                    <button
                      type="button"
                      disabled={isDecrypting}
                      onClick={() => setSelectedKeyfile(null)}
                      aria-label="Seçili Keyfile dosyasını kaldır"
                      className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md border border-kd-border bg-kd-surface-subtle text-kd-text-muted transition-colors duration-150 hover:border-kd-danger/45 hover:bg-kd-danger-soft hover:text-kd-danger disabled:opacity-50"
                    >
                      <X
                        className="h-3.5 w-3.5"
                        strokeWidth={2}
                        aria-hidden="true"
                      />
                    </button>
                  </div>
                ) : (
                  <p className="text-xs font-medium text-kd-warning">
                    Çözme butonunu etkinleştirmek için lütfen ilgili 2. Faktör
                    Anahtar Dosyasını seçin.
                  </p>
                )}
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-between gap-2">
              <label
                htmlFor="kd-decrypt-key-input"
                className="flex items-center gap-2 text-sm font-semibold text-kd-text"
              >
                <KeyRound
                  className="h-4 w-4 text-kd-primary"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                Tek Seferlik Erişim Anahtarı
              </label>

              <span
                className={`rounded-pill border px-2.5 py-0.5 font-mono text-xs font-semibold tabular-nums ${
                  effectiveKey.length === 0
                    ? 'border-kd-border bg-kd-surface text-kd-text-muted'
                    : isKeyLengthValid
                      ? 'border-kd-success/35 bg-kd-success-soft text-kd-success'
                      : 'border-kd-warning/40 bg-kd-warning-soft text-kd-warning'
                }`}
              >
                {effectiveKey.length} / en az {KEY_MIN_LENGTH} krk
              </span>
            </div>

            <div className="relative">
              <input
                ref={keyInputRef}
                id="kd-decrypt-key-input"
                type={showKey ? 'text' : 'password'}
                value={accessKey}
                disabled={isDecrypting}
                autoComplete="off"
                autoCorrect="off"
                autoCapitalize="off"
                spellCheck={false}
                placeholder="A kişisinden aldığınız 16–32 karakterlik anahtarı yapıştırın"
                onPaste={handleKeyPaste}
                onChange={(event) => {
                  setAccessKey(event.target.value);
                  if (errorState) {
                    setErrorState(null);
                  }
                }}
                aria-describedby="kd-decrypt-key-hint"
                className="kd-key-mono w-full rounded-control border border-kd-border-strong bg-kd-surface py-3 pr-12 pl-4 text-sm text-kd-text placeholder:font-sans placeholder:tracking-normal placeholder:text-kd-text-muted focus:border-kd-primary disabled:opacity-55"
              />

              <button
                type="button"
                disabled={isDecrypting}
                onClick={() => setShowKey((current) => !current)}
                aria-label={showKey ? 'Anahtarı gizle' : 'Anahtarı göster'}
                aria-pressed={showKey}
                className="absolute top-1/2 right-2.5 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-lg text-kd-text-muted transition-colors duration-150 hover:bg-kd-surface-subtle hover:text-kd-text"
              >
                {showKey ? (
                  <EyeOff
                    className="h-4 w-4"
                    strokeWidth={1.75}
                    aria-hidden="true"
                  />
                ) : (
                  <Eye
                    className="h-4 w-4"
                    strokeWidth={1.75}
                    aria-hidden="true"
                  />
                )}
              </button>
            </div>

            <div
              id="kd-decrypt-key-hint"
              className="flex flex-wrap items-center justify-between gap-2"
            >
              <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-kd-text-muted">
                <input
                  type="checkbox"
                  checked={autoCleanSeparators}
                  disabled={isDecrypting}
                  onChange={(event) =>
                    setAutoCleanSeparators(event.target.checked)
                  }
                  className="h-3.5 w-3.5 accent-kd-primary"
                />
                <span>
                  4&apos;lü blok boşluk ve ayraçlarını (ör.{' '}
                  <span className="font-mono text-kd-text">Ab3! - Xk9@</span>)
                  otomatik temizle
                </span>
              </label>

              {accessKey.length > 0 ? (
                <button
                  type="button"
                  disabled={isDecrypting}
                  onClick={() => setAccessKey('')}
                  className="text-xs font-medium text-kd-text-muted underline-offset-2 hover:text-kd-text hover:underline"
                >
                  Temizle
                </button>
              ) : null}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <p className="text-xs text-kd-text-muted">
                {isMissingRequiredKeyfile
                  ? 'Devam etmek için önce 2. Faktör Anahtar Dosyasını (Keyfile) seçin.'
                  : 'Doğrulama tamamen çevrimdışı yapılır; anahtar hiçbir yere kaydedilmez.'}
              </p>

              <button
                type="submit"
                disabled={
                  selectedFile === null ||
                  !isKeyLengthValid ||
                  isMissingRequiredKeyfile ||
                  isInspecting ||
                  isDecrypting
                }
                className="inline-flex items-center justify-center gap-2 rounded-control bg-kd-primary px-5 py-2.5 text-sm font-semibold text-kd-primary-fg shadow-xs transition-colors duration-150 hover:bg-kd-primary-hover active:scale-[0.99] disabled:opacity-45"
              >
                <Unlock
                  className="h-4 w-4"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                Belgeyi Yerel Olarak Çöz
              </button>
            </div>
          </form>
        </div>
      )}
    </section>
  );
}
