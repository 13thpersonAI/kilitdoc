import { useEffect, useRef, useState } from 'react';
import { Check, FileLock2 } from 'lucide-react';
import type {
  EncryptOutputFormat,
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
  KEY_DEFAULT_LENGTH,
  mapErrorToUserMessage,
  type SelectedFileSummary,
  type SelectedKeyfileSummary,
} from '../utils/uiHelpers';
import { EncryptOptions } from './EncryptOptions';
import { FileDropzone } from './FileDropzone';
import { ProgressPanel } from './ProgressPanel';
import { StatusBanner } from './StatusBanner';
import { ViewOnceKeyModal } from './ViewOnceKeyModal';

interface EncryptViewProps {
  readonly onNavigationLockChange: (locked: boolean) => void;
  readonly onContentProtectionSync?: (enabled: boolean) => void;
}

interface ActiveViewOnceSession {
  readonly sessionId: string;
  readonly oneTimeKey: string;
  readonly outputFileName: string;
  readonly usedKeyfile: boolean;
  readonly keyfileName?: string;
}

interface CompletedEncryptionSummary {
  readonly outputFileName: string;
  readonly outputSize: number;
}

export function EncryptView({
  onNavigationLockChange,
  onContentProtectionSync,
}: EncryptViewProps) {
  const [selectedFile, setSelectedFile] = useState<SelectedFileSummary | null>(
    null,
  );
  const [keyLength, setKeyLength] = useState<number>(KEY_DEFAULT_LENGTH);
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
  const viewOnceSessionRef = useRef<ActiveViewOnceSession | null>(null);

  useEffect(() => {
    viewOnceSessionRef.current = viewOnceSession;
  }, [viewOnceSession]);

  // Pencere/sayfa kapanırken aktif View-Once oturumu varsa savunma amaçlı yok et
  useEffect(() => {
    const destroyActiveViewOnce = (): void => {
      const current = viewOnceSessionRef.current;
      if (!current) {
        return;
      }
      viewOnceSessionRef.current = null;
      void window.kilitdoc
        ?.confirmKeyViewed({ sessionId: current.sessionId })
        .catch(() => undefined);
      setViewOnceSession(null);
    };
    window.addEventListener('beforeunload', destroyActiveViewOnce);
    window.addEventListener('pagehide', destroyActiveViewOnce);
    return () => {
      window.removeEventListener('beforeunload', destroyActiveViewOnce);
      window.removeEventListener('pagehide', destroyActiveViewOnce);
    };
  }, []);

  // İşlem sürerken veya şifre penceresi açıkken sekme geçişini kilitle
  useEffect(() => {
    onNavigationLockChange(isEncrypting || viewOnceSession !== null);
  }, [isEncrypting, viewOnceSession, onNavigationLockChange]);

  useEffect(() => {
    return () => {
      activeOperationIdRef.current = null;
      onNavigationLockChange(false);
    };
  }, [onNavigationLockChange]);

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

  const handleOutputFormatChange = (nextFormat: EncryptOutputFormat): void => {
    setOutputFormat(nextFormat);
    if (nextFormat === 'kdoc-html') {
      setCipherMode('aes-256-gcm');
    } else if (securityProfile === 'paranoid') {
      setCipherMode('cascade-aes-chacha');
    }
  };

  const handleProtectionLevelChange = (
    nextProfile: IpcSecurityProfile,
    nextCipherMode: IpcCipherMode,
  ): void => {
    setSecurityProfile(nextProfile);
    setCipherMode(nextCipherMode);
  };

  const handleSelectKeyfile = async (): Promise<void> => {
    if (isEncrypting || isSelectingKeyfile || isGeneratingKeyfile) {
      return;
    }
    const bridge = window.kilitdoc;
    if (!bridge) {
      setErrorState({
        title: 'İşlem başlatılamadı',
        message: 'Ek anahtar dosyası seçimi yalnızca masaüstü uygulamasında çalışır.',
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
        title: 'İşlem başlatılamadı',
        message: 'Yeni anahtar dosyası yalnızca masaüstü uygulamasında oluşturulabilir.',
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
        title: 'Şifreleme başlatılamadı',
        message: 'Lütfen KilitDoc masaüstü uygulamasını yeniden başlatıp tekrar deneyin.',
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
        alphabetProfile: DEFAULT_ALPHABET_PROFILE,
        anonymousOutputName,
        outputFormat,
        operationId,
        securityProfile,
        cipherMode: effectiveCipherMode,
        enablePadding: effectiveEnablePadding,
        ...(effectiveKeyfile ? { keyfilePath: effectiveKeyfile.filePath } : {}),
      });

      if (result.canceled) {
        setProgress(null);
        return;
      }

      setCompletedSummary({
        outputFileName: result.outputFileName,
        outputSize: result.outputSize,
      });

      setViewOnceSession({
        sessionId: result.sessionId,
        oneTimeKey: result.oneTimeKey,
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

  const isCompletedAndConfirmed =
    completedSummary !== null && viewOnceSession === null && !isEncrypting;

  return (
    <section
      id="panel-encrypt"
      role="tabpanel"
      aria-labelledby="tab-encrypt"
      className="space-y-6"
    >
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
        <div className="flex flex-col items-center py-6 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-full bg-kd-success-soft text-kd-success">
            <Check className="h-6 w-6" strokeWidth={2.25} aria-hidden="true" />
          </div>

          <h2 className="mt-5 text-xl font-semibold tracking-tight text-kd-text">
            Dosyanız Şifrelendi
          </h2>

          <p className="mt-1.5 text-sm text-kd-text-muted">
            Şifreli dosya kaydedildi ve erişim şifresi bellekten silindi.
          </p>

          <div className="mt-6 flex w-full items-center justify-center gap-2.5 rounded-control border border-kd-border bg-kd-elevated px-4 py-3">
            <FileLock2
              className="h-4 w-4 shrink-0 text-kd-primary"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span className="truncate text-sm font-medium text-kd-text">
              {completedSummary.outputFileName}
            </span>
            <span className="shrink-0 text-xs text-kd-text-muted tabular-nums">
              {formatBytes(completedSummary.outputSize)}
            </span>
          </div>

          <button
            type="button"
            onClick={handleResetFlow}
            className="mt-6 inline-flex w-full items-center justify-center rounded-control bg-kd-primary px-5 py-3 text-sm font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover"
          >
            Başka Dosya Şifrele
          </button>
        </div>
      ) : (
        <>
          <div className="space-y-1">
            <h1 className="text-xl font-semibold tracking-tight text-kd-text">
              Dosya Şifrele
            </h1>
            <p className="text-sm text-kd-text-muted">
              Belgenizi tek seferlik bir şifreyle güvenle kilitleyin.
            </p>
          </div>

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

            {selectedFile ? (
              <EncryptOptions
                keyLength={keyLength}
                anonymousOutputName={anonymousOutputName}
                outputFormat={outputFormat}
                securityProfile={securityProfile}
                enablePadding={enablePadding}
                selectedKeyfile={selectedKeyfile}
                isSelectingKeyfile={isSelectingKeyfile}
                isGeneratingKeyfile={isGeneratingKeyfile}
                canSubmit={selectedFile !== null}
                isBusy={isEncrypting}
                onKeyLengthChange={setKeyLength}
                onAnonymousOutputNameChange={setAnonymousOutputName}
                onOutputFormatChange={handleOutputFormatChange}
                onProtectionLevelChange={handleProtectionLevelChange}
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
            ) : null}
          </div>
        </>
      )}

      {viewOnceSession ? (
        <ViewOnceKeyModal
          sessionId={viewOnceSession.sessionId}
          oneTimeKey={viewOnceSession.oneTimeKey}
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
