import { useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
  FileLock2,
  PlusCircle,
  ShieldCheck,
} from 'lucide-react';
import type {
  EncryptOutputFormat,
  IpcAlphabetProfileId,
  IpcCipherMode,
  IpcSecurityProfile,
  OperationProgress,
} from '../../shared/ipc-types';
import {
  createOperationId,
  DEFAULT_ALPHABET_PROFILE,
  DEFAULT_CIPHER_MODE,
  DEFAULT_ENABLE_PADDING,
  DEFAULT_OUTPUT_FORMAT,
  DEFAULT_SECURITY_PROFILE,
  formatBytes,
  formatEncryptionShieldBadges,
  formatFingerprintShort,
  KEY_DEFAULT_LENGTH,
  mapErrorToUserMessage,
  type SecurityBadgeTone,
  type SelectedFileSummary,
  type SelectedKeyfileSummary,
} from '../utils/uiHelpers';
import { EncryptOptions } from './EncryptOptions';
import { FileDropzone } from './FileDropzone';
import { ProgressPanel } from './ProgressPanel';
import { StatusBanner } from './StatusBanner';
import { StepIndicator, type StepItem } from './StepIndicator';
import { ViewOnceKeyModal } from './ViewOnceKeyModal';

interface EncryptViewProps {
  readonly onNavigationLockChange: (locked: boolean) => void;
  readonly onContentProtectionSync?: (enabled: boolean) => void;
}

interface ActiveViewOnceSession {
  readonly sessionId: string;
  readonly oneTimeKey: string;
  readonly entropyBits: number;
  readonly outputFileName: string;
  readonly usedKeyfile: boolean;
  readonly keyfileName?: string;
}

interface CompletedEncryptionSummary {
  readonly outputFormat: EncryptOutputFormat;
  readonly securityProfile: IpcSecurityProfile;
  readonly cipherMode: IpcCipherMode;
  readonly isPadded: boolean;
  readonly usedKeyfile: boolean;
  readonly outputPath: string;
  readonly outputFileName: string;
  readonly outputSize: number;
  readonly originalName: string;
  readonly originalSize: number;
  readonly sha256: string;
  readonly keyLength: number;
  readonly entropyBits: number;
}

const ENCRYPT_STEPS: readonly [StepItem, StepItem, StepItem] = [
  { number: 1, label: 'Belge Seç' },
  { number: 2, label: 'Ayarlar' },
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

export function EncryptView({
  onNavigationLockChange,
  onContentProtectionSync,
}: EncryptViewProps) {
  const [selectedFile, setSelectedFile] = useState<SelectedFileSummary | null>(
    null,
  );
  const [keyLength, setKeyLength] = useState<number>(KEY_DEFAULT_LENGTH);
  const [alphabetProfile, setAlphabetProfile] = useState<IpcAlphabetProfileId>(
    DEFAULT_ALPHABET_PROFILE,
  );
  const [anonymousOutputName, setAnonymousOutputName] =
    useState<boolean>(false);
  const [outputFormat, setOutputFormat] = useState<EncryptOutputFormat>(
    DEFAULT_OUTPUT_FORMAT,
  );
  const [securityProfile, setSecurityProfile] = useState<IpcSecurityProfile>(
    DEFAULT_SECURITY_PROFILE,
  );
  const [cipherMode, setCipherMode] =
    useState<IpcCipherMode>(DEFAULT_CIPHER_MODE);
  const [enablePadding, setEnablePadding] = useState<boolean>(
    DEFAULT_ENABLE_PADDING,
  );
  const [selectedKeyfile, setSelectedKeyfile] =
    useState<SelectedKeyfileSummary | null>(null);
  const [isSelectingKeyfile, setIsSelectingKeyfile] = useState<boolean>(false);
  const [isGeneratingKeyfile, setIsGeneratingKeyfile] =
    useState<boolean>(false);

  const [isEncrypting, setIsEncrypting] = useState<boolean>(false);
  const [progress, setProgress] = useState<OperationProgress | null>(null);
  const [viewOnceSession, setViewOnceSession] =
    useState<ActiveViewOnceSession | null>(null);
  const [completedSummary, setCompletedSummary] =
    useState<CompletedEncryptionSummary | null>(null);
  const [errorState, setErrorState] = useState<{
    readonly title: string;
    readonly message: string;
  } | null>(null);

  const activeOperationIdRef = useRef<string | null>(null);

  // İşlem sürerken veya View-Once kasası açıkken sekme geçişini kilitle
  useEffect(() => {
    onNavigationLockChange(isEncrypting || viewOnceSession !== null);
  }, [isEncrypting, viewOnceSession, onNavigationLockChange]);

  // Bileşen ayrılırken kilit ve hassas referansları temizle
  useEffect(() => {
    return () => {
      activeOperationIdRef.current = null;
      onNavigationLockChange(false);
    };
  }, [onNavigationLockChange]);

  // Ana süreçten gelen deterministik ilerleme olaylarını dinle
  useEffect(() => {
    const bridge = window.kilitdoc;
    if (!bridge) {
      return undefined;
    }

    const unsubscribe = bridge.onProgress((payload) => {
      if (payload.mode !== 'encrypt') {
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

  const handleFileSelected = (file: SelectedFileSummary): void => {
    setErrorState(null);
    setCompletedSummary(null);
    setSelectedFile(file);
  };

  const handleFileCleared = (): void => {
    setErrorState(null);
    setSelectedFile(null);
  };

  const handleSelectKeyfile = async (): Promise<void> => {
    if (isEncrypting || isSelectingKeyfile || isGeneratingKeyfile) {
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

  const handleGenerateKeyfile = async (): Promise<void> => {
    if (isEncrypting || isSelectingKeyfile || isGeneratingKeyfile) {
      return;
    }
    const bridge = window.kilitdoc;
    if (!bridge) {
      setErrorState({
        title: 'Masaüstü köprüsü hazır değil',
        message:
          'Yeni .kkey anahtar dosyası üretimi yalnızca KilitDoc Electron masaüstü uygulamasında çalışır.',
      });
      return;
    }

    setErrorState(null);
    setIsGeneratingKeyfile(true);
    try {
      const result = await bridge.generateKeyfile();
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
      setIsGeneratingKeyfile(false);
    }
  };

  const handleEncrypt = async (): Promise<void> => {
    if (!selectedFile || isEncrypting) {
      return;
    }

    const bridge = window.kilitdoc;
    if (!bridge) {
      setErrorState({
        title: 'Masaüstü köprüsü hazır değil',
        message:
          'Şifreleme işlemi yalnızca KilitDoc Electron masaüstü uygulaması içinde çalıştırılabilir.',
      });
      return;
    }

    const isHtmlMode = outputFormat === 'kdoc-html';
    const effectiveCipherMode: IpcCipherMode = isHtmlMode
      ? 'aes-256-gcm'
      : cipherMode;
    const effectiveEnablePadding = isHtmlMode ? false : enablePadding;
    const effectiveKeyfile = isHtmlMode ? null : selectedKeyfile;

    const operationId = createOperationId();
    activeOperationIdRef.current = operationId;
    setErrorState(null);
    setCompletedSummary(null);
    setIsEncrypting(true);
    setProgress({
      operationId,
      mode: 'encrypt',
      stage: 'reading',
      percent: 10,
    });

    try {
      const result = await bridge.encryptFile({
        inputPath: selectedFile.filePath,
        keyLength,
        alphabetProfile,
        anonymousOutputName,
        outputFormat,
        operationId,
        securityProfile,
        cipherMode: effectiveCipherMode,
        enablePadding: effectiveEnablePadding,
        ...(effectiveKeyfile ? { keyfilePath: effectiveKeyfile.filePath } : {}),
      });

      if (result.canceled) {
        // Kaydetme iptali: sessizce önceki duruma dön (hata alarmı gösterme)
        setProgress(null);
        return;
      }

      setCompletedSummary({
        outputFormat: result.outputFormat,
        securityProfile: result.securityProfile,
        cipherMode: result.cipherMode,
        isPadded: result.isPadded,
        usedKeyfile: result.usedKeyfile,
        outputPath: result.outputPath,
        outputFileName: result.outputFileName,
        outputSize: result.outputSize,
        originalName: result.originalName,
        originalSize: result.originalSize,
        sha256: result.sha256,
        keyLength: result.keyLength,
        entropyBits: result.entropyBits,
      });

      setViewOnceSession({
        sessionId: result.sessionId,
        oneTimeKey: result.oneTimeKey,
        entropyBits: result.entropyBits,
        outputFileName: result.outputFileName,
        usedKeyfile: result.usedKeyfile,
        ...(effectiveKeyfile ? { keyfileName: effectiveKeyfile.name } : {}),
      });
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'encrypt');
      setErrorState({ title: mapped.title, message: mapped.message });
    } finally {
      activeOperationIdRef.current = null;
      setIsEncrypting(false);
    }
  };

  const handleViewOnceConfirmed = (): void => {
    // React state'indeki tek seferlik anahtar referansını anında "" ile sıfırla ve oturumu kapat
    setViewOnceSession((current) =>
      current ? { ...current, oneTimeKey: '' } : null,
    );
    setViewOnceSession(null);
    setProgress(null);
  };

  const handleResetFlow = (): void => {
    setSelectedFile(null);
    setSelectedKeyfile(null);
    setCompletedSummary(null);
    setViewOnceSession(null);
    setProgress(null);
    setErrorState(null);
  };

  const currentStep: 1 | 2 | 3 =
    completedSummary !== null || isEncrypting
      ? 3
      : selectedFile !== null
        ? 2
        : 1;

  const isCompletedAndConfirmed =
    completedSummary !== null && viewOnceSession === null && !isEncrypting;

  const summaryShieldBadges = completedSummary
    ? formatEncryptionShieldBadges({
        securityProfile: completedSummary.securityProfile,
        cipherMode: completedSummary.cipherMode,
        isPadded: completedSummary.isPadded,
        usedKeyfile: completedSummary.usedKeyfile,
      })
    : [];

  return (
    <section
      id="panel-encrypt"
      role="tabpanel"
      aria-labelledby="tab-encrypt"
      className="space-y-6"
    >
      <div className="space-y-1.5">
        <h2 className="text-xl font-semibold tracking-tight text-kd-text">
          Belgenizi Yerel Olarak Şifreleyin
        </h2>
        <p className="text-sm leading-relaxed text-kd-text-muted">
          Belgeniz cihazınızdan çıkmadan Argon2id ve AES-256-GCM / Çift Kaskad
          AEAD ile <span className="font-mono text-kd-text">.kdoc</span>{' '}
          kapsayıcısına veya sıfır-kurulum{' '}
          <span className="font-mono text-kd-text">.kdoc.html</span> paketine
          dönüştürülür. Tek seferlik CSPRNG anahtarı yalnızca bir kez gösterilir
          ve asla diske kaydedilmez.
        </p>
      </div>

      <StepIndicator
        steps={ENCRYPT_STEPS}
        currentStep={currentStep}
        allCompleted={isCompletedAndConfirmed}
      />

      {errorState ? (
        <StatusBanner
          variant="error"
          title={errorState.title}
          message={errorState.message}
          onDismiss={() => setErrorState(null)}
        />
      ) : null}

      {isEncrypting ? (
        <ProgressPanel
          mode="encrypt"
          progress={progress}
          fileName={selectedFile?.name ?? ''}
        />
      ) : isCompletedAndConfirmed && completedSummary ? (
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
                  {completedSummary.outputFormat === 'kdoc-html'
                    ? 'Çevrimdışı .kdoc.html Paketi Hazır'
                    : 'Şifreli .kdoc Paketi Hazır'}
                </h3>
                <span className="inline-flex items-center gap-1 rounded-pill border border-kd-success/35 bg-kd-success-soft px-2.5 py-0.5 text-[11px] font-semibold text-kd-success">
                  <ShieldCheck
                    className="h-3 w-3"
                    strokeWidth={2}
                    aria-hidden="true"
                  />
                  Anahtar Bellekten Silindi
                </span>
              </div>
              <p className="mt-1 text-xs leading-relaxed text-kd-text-muted">
                Şifreli kapsayıcı atomik olarak diske yazıldı ve tek seferlik
                anahtar uygulama belleğinden kalıcı olarak temizlendi.
              </p>

              {/* Uygulanan v2.0 Kalkan Rozetleri */}
              <div
                aria-label="Uygulanan güvenlik kalkanları"
                className="mt-3 flex flex-wrap items-center gap-1.5"
              >
                {summaryShieldBadges.map((badge) => (
                  <span
                    key={badge.id}
                    className={`inline-flex items-center rounded-pill border px-2.5 py-0.5 font-mono text-[11px] font-semibold ${getBadgeToneClasses(badge.tone)}`}
                  >
                    {badge.label}
                  </span>
                ))}
              </div>
            </div>
          </div>

          <dl className="grid grid-cols-1 gap-3 rounded-control border border-kd-border bg-kd-surface p-4 sm:grid-cols-2">
            <div className="min-w-0">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Kaydedilen Kapsayıcı
              </dt>
              <dd className="mt-1 flex items-center gap-1.5 font-mono text-xs font-semibold text-kd-text">
                <FileLock2
                  className="h-3.5 w-3.5 shrink-0 text-kd-primary"
                  strokeWidth={1.75}
                  aria-hidden="true"
                />
                <span className="truncate">
                  {completedSummary.outputFileName}
                </span>
              </dd>
            </div>

            <div>
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Paket Boyutu / Anahtar Güvenliği
              </dt>
              <dd className="mt-1 font-mono text-xs font-semibold text-kd-text tabular-nums">
                {formatBytes(completedSummary.outputSize)} ·{' '}
                {completedSummary.keyLength} krk (
                {completedSummary.entropyBits.toFixed(1)} bit)
              </dd>
            </div>

            <div className="min-w-0 sm:col-span-2">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Kayıt Konumu
              </dt>
              <dd className="mt-1 truncate font-mono text-xs text-kd-text">
                {completedSummary.outputPath}
              </dd>
            </div>

            <div className="min-w-0">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                Orijinal Belge (Şifreli Üst Veride)
              </dt>
              <dd className="mt-1 truncate text-xs font-medium text-kd-text tabular-nums">
                {completedSummary.originalName} (
                {formatBytes(completedSummary.originalSize)})
              </dd>
            </div>

            <div className="min-w-0">
              <dt className="text-[11px] font-medium text-kd-text-muted">
                SHA-256 Bütünlük Parmak İzi
              </dt>
              <dd className="mt-1 font-mono text-xs text-kd-text tabular-nums">
                {formatFingerprintShort(completedSummary.sha256)}
              </dd>
            </div>
          </dl>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <p className="text-xs text-kd-text-muted">
              {completedSummary.outputFormat === 'kdoc-html'
                ? 'Paketi e-posta veya WhatsApp ile iletin; alıcı bilgisayar veya telefon tarayıcısında internetsiz açabilir.'
                : completedSummary.usedKeyfile
                  ? 'Paketi, tek seferlik anahtarı ve 2. faktör Keyfile dosyasını B kişisine ayrı güvenli kanallardan iletin.'
                  : 'Paketi B kişisine e-posta, WhatsApp veya USB ile güvenle iletebilirsiniz.'}
            </p>
            <button
              type="button"
              onClick={handleResetFlow}
              className="inline-flex items-center gap-2 rounded-control bg-kd-primary px-4 py-2.5 text-sm font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover"
            >
              <PlusCircle
                className="h-4 w-4"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              Yeni Belge Şifrele
            </button>
          </div>
        </div>
      ) : (
        <div className="space-y-4">
          <FileDropzone
            mode="encrypt"
            selectedFile={selectedFile}
            disabled={isEncrypting}
            onFileSelected={handleFileSelected}
            onFileCleared={handleFileCleared}
            onValidationError={(title, message) =>
              setErrorState({ title, message })
            }
          />

          <EncryptOptions
            keyLength={keyLength}
            alphabetProfile={alphabetProfile}
            anonymousOutputName={anonymousOutputName}
            outputFormat={outputFormat}
            securityProfile={securityProfile}
            cipherMode={cipherMode}
            enablePadding={enablePadding}
            selectedKeyfile={selectedKeyfile}
            isSelectingKeyfile={isSelectingKeyfile}
            isGeneratingKeyfile={isGeneratingKeyfile}
            canSubmit={selectedFile !== null}
            isBusy={isEncrypting}
            onKeyLengthChange={setKeyLength}
            onAlphabetProfileChange={setAlphabetProfile}
            onAnonymousOutputNameChange={setAnonymousOutputName}
            onOutputFormatChange={setOutputFormat}
            onSecurityProfileChange={setSecurityProfile}
            onCipherModeChange={setCipherMode}
            onEnablePaddingChange={setEnablePadding}
            onSelectKeyfile={() => {
              void handleSelectKeyfile();
            }}
            onGenerateKeyfile={() => {
              void handleGenerateKeyfile();
            }}
            onClearKeyfile={() => setSelectedKeyfile(null)}
            onEncrypt={() => {
              void handleEncrypt();
            }}
          />
        </div>
      )}

      {viewOnceSession ? (
        <ViewOnceKeyModal
          sessionId={viewOnceSession.sessionId}
          oneTimeKey={viewOnceSession.oneTimeKey}
          entropyBits={viewOnceSession.entropyBits}
          outputFileName={viewOnceSession.outputFileName}
          usedKeyfile={viewOnceSession.usedKeyfile}
          {...(viewOnceSession.keyfileName
            ? { keyfileName: viewOnceSession.keyfileName }
            : {})}
          {...(onContentProtectionSync ? { onContentProtectionSync } : {})}
          onConfirmed={handleViewOnceConfirmed}
        />
      ) : null}
    </section>
  );
}
