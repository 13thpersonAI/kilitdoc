import {
  useEffect,
  useRef,
  useState,
  type ClipboardEvent,
  type FormEvent,
} from 'react';
import {
  Check,
  Eye,
  EyeOff,
  FileCheck2,
  FileKey2,
  Loader2,
  Unlock,
  X,
} from 'lucide-react';
import type {
  InspectKdocResult,
  OperationProgress,
} from '../../shared/ipc-types';
import {
  createOperationId,
  formatBytes,
  KEY_MIN_LENGTH,
  mapErrorToUserMessage,
  sanitizePastedKey,
  type SelectedFileSummary,
  type SelectedKeyfileSummary,
} from '../utils/uiHelpers';
import { FileDropzone } from './FileDropzone';
import { ProgressPanel } from './ProgressPanel';
import { StatusBanner } from './StatusBanner';

interface DecryptViewProps {
  readonly onNavigationLockChange: (locked: boolean) => void;
}

interface CompletedDecryptionSummary {
  readonly originalName: string;
  readonly size: number;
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

  useEffect(() => {
    const inputEl = keyInputRef.current;
    const wipeInput = (): void => {
      setAccessKey('');
      setShowKey(false);
      if (keyInputRef.current) {
        keyInputRef.current.value = '';
      }
      if (inputEl) {
        inputEl.value = '';
      }
    };
    window.addEventListener('beforeunload', wipeInput);
    window.addEventListener('pagehide', wipeInput);
    return () => {
      window.removeEventListener('beforeunload', wipeInput);
      window.removeEventListener('pagehide', wipeInput);
      if (inputEl) {
        inputEl.value = '';
      }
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

  const effectiveKey = sanitizePastedKey(accessKey, true);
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

  const handleKeyPaste = (event: ClipboardEvent<HTMLInputElement>): void => {
    const pasted = event.clipboardData.getData('text');
    if (!pasted) {
      return;
    }
    event.preventDefault();
    const cleaned = sanitizePastedKey(pasted, true);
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
        title: 'Ek Anahtar Dosyası Gerekli',
        message: 'Devam etmek için şifrelemede kullanılan ek anahtar dosyasını seçin.',
      });
      return;
    }

    if (!isKeyLengthValid) {
      setErrorState({
        title: 'Şifre eksik görünüyor',
        message: `Erişim şifresi en az ${KEY_MIN_LENGTH} karakter olmalıdır.`,
      });
      keyInputRef.current?.focus();
      return;
    }

    const bridge = window.kilitdoc;
    if (!bridge) {
      setErrorState({
        title: 'Dosya açılamadı',
        message: 'Lütfen KilitDoc masaüstü uygulamasını yeniden başlatıp tekrar deneyin.',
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

    try {
      const result = await bridge.decryptFile({
        inputPath: selectedFile.filePath,
        accessKey: effectiveKey,
        operationId,
        ...(selectedKeyfile ? { keyfilePath: selectedKeyfile.filePath } : {}),
      });

      if (result.canceled) {
        setProgress(null);
        return;
      }

      setAccessKey('');
      setShowKey(false);
      setSelectedKeyfile(null);
      setProgress(null);
      setCompletedSummary({
        originalName: result.originalName,
        size: result.size,
      });
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'decrypt');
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

  return (
    <section
      id="panel-decrypt"
      role="tabpanel"
      aria-labelledby="tab-decrypt"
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

      {isDecrypting ? (
        <ProgressPanel
          mode="decrypt"
          progress={progress}
          fileName={selectedFile?.name ?? ''}
        />
      ) : completedSummary ? (
        <div className="flex flex-col items-center py-6 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-full bg-kd-success-soft text-kd-success">
            <Check className="h-6 w-6" strokeWidth={2.25} aria-hidden="true" />
          </div>

          <h2 className="mt-5 text-xl font-semibold tracking-tight text-kd-text">
            Dosya Açıldı
          </h2>

          <p className="mt-1.5 text-sm text-kd-text-muted">
            Orijinal belgeniz güvenle kaydedildi.
          </p>

          <div className="mt-6 flex w-full items-center justify-center gap-2.5 rounded-control border border-kd-border bg-kd-elevated px-4 py-3">
            <FileCheck2
              className="h-4 w-4 shrink-0 text-kd-success"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span className="truncate text-sm font-medium text-kd-text">
              {completedSummary.originalName}
            </span>
            <span className="shrink-0 text-xs text-kd-text-muted tabular-nums">
              {formatBytes(completedSummary.size)}
            </span>
          </div>

          <button
            type="button"
            onClick={handleResetFlow}
            className="mt-6 inline-flex w-full items-center justify-center rounded-control bg-kd-primary px-5 py-3 text-sm font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover"
          >
            Başka Dosya Aç
          </button>
        </div>
      ) : (
        <>
          <div className="space-y-1">
            <h1 className="text-xl font-semibold tracking-tight text-kd-text">
              Şifreli Dosya Aç
            </h1>
            <p className="text-sm text-kd-text-muted">
              Kilitli belgeyi erişim şifresiyle açın.
            </p>
          </div>

          <div className="space-y-4">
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

            {selectedFile ? (
              <form
                onSubmit={(event) => {
                  void handleDecryptSubmit(event);
                }}
                className="space-y-4"
              >
                {isInspecting ? (
                  <div className="flex items-center gap-2 text-xs text-kd-text-muted">
                    <Loader2
                      className="h-3.5 w-3.5 animate-spin text-kd-primary motion-reduce:animate-none"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                    <span>Dosya kontrol ediliyor…</span>
                  </div>
                ) : null}

                {/* Ek Anahtar Dosyası Gerekli Kartı */}
                {requiresKeyfile ? (
                  <div
                    role="region"
                    aria-label="Ek anahtar dosyası gerekli"
                    className={`space-y-2.5 rounded-control border px-4 py-3.5 ${
                      selectedKeyfile
                        ? 'border-kd-success/30 bg-kd-success-soft'
                        : 'border-kd-border-strong bg-kd-elevated'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-3">
                      <div className="flex min-w-0 items-center gap-2.5">
                        <FileKey2
                          className={`h-4 w-4 shrink-0 ${
                            selectedKeyfile
                              ? 'text-kd-success'
                              : 'text-kd-primary'
                          }`}
                          strokeWidth={1.75}
                          aria-hidden="true"
                        />
                        <div className="min-w-0">
                          <p className="text-xs font-medium text-kd-text">
                            Ek Anahtar Dosyası Gerekli
                          </p>
                          <p className="text-[11px] text-kd-text-muted">
                            {selectedKeyfile
                              ? `${selectedKeyfile.name} (${formatBytes(selectedKeyfile.size)})`
                              : 'Bu dosya ek bir anahtar dosyasıyla korunuyor'}
                          </p>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-1">
                        <button
                          type="button"
                          disabled={isDecrypting || isSelectingKeyfile}
                          onClick={() => {
                            void handleSelectKeyfile();
                          }}
                          className="rounded-lg border border-kd-border bg-kd-surface px-2.5 py-1.5 text-xs font-medium text-kd-text transition-colors duration-150 hover:border-kd-border-strong disabled:opacity-50"
                        >
                          {isSelectingKeyfile
                            ? 'Seçiliyor…'
                            : selectedKeyfile
                              ? 'Değiştir'
                              : 'Dosya Seç'}
                        </button>

                        {selectedKeyfile ? (
                          <button
                            type="button"
                            disabled={isDecrypting}
                            onClick={() => setSelectedKeyfile(null)}
                            aria-label="Seçili anahtar dosyasını kaldır"
                            className="inline-flex h-7 w-7 items-center justify-center rounded-lg text-kd-text-muted transition-colors hover:bg-kd-surface hover:text-kd-text disabled:opacity-50"
                          >
                            <X
                              className="h-3.5 w-3.5"
                              strokeWidth={1.75}
                              aria-hidden="true"
                            />
                          </button>
                        ) : null}
                      </div>
                    </div>
                  </div>
                ) : null}

                {/* Tek, Temiz Erişim Şifresi Girişi */}
                <div className="space-y-1.5">
                  <label
                    htmlFor="kd-decrypt-key-input"
                    className="block text-xs font-medium text-kd-text-muted"
                  >
                    Erişim şifresi
                  </label>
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
                      placeholder="Erişim şifresini girin"
                      onPaste={handleKeyPaste}
                      onChange={(event) => {
                        setAccessKey(event.target.value);
                        if (errorState) {
                          setErrorState(null);
                        }
                      }}
                      className="kd-key-mono w-full rounded-control border border-kd-border-strong bg-kd-elevated py-3 pr-11 pl-3.5 text-sm text-kd-text placeholder:font-sans placeholder:tracking-normal placeholder:text-kd-text-muted/80 focus:border-kd-primary focus:bg-kd-surface disabled:opacity-55"
                    />

                    <button
                      type="button"
                      disabled={isDecrypting}
                      onClick={() => setShowKey((current) => !current)}
                      aria-label={showKey ? 'Şifreyi gizle' : 'Şifreyi göster'}
                      aria-pressed={showKey}
                      className="absolute top-1/2 right-2 inline-flex h-8 w-8 -translate-y-1/2 items-center justify-center rounded-lg text-kd-text-muted transition-colors duration-150 hover:bg-kd-surface hover:text-kd-text"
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
                </div>

                {/* Tek Büyük Birincil Buton */}
                <button
                  type="submit"
                  disabled={
                    selectedFile === null ||
                    !isKeyLengthValid ||
                    isMissingRequiredKeyfile ||
                    isInspecting ||
                    isDecrypting
                  }
                  className="inline-flex w-full items-center justify-center gap-2 rounded-control bg-kd-primary px-5 py-3 text-sm font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover active:scale-[0.995] disabled:opacity-45"
                >
                  <Unlock className="h-4 w-4" strokeWidth={2} aria-hidden="true" />
                  Dosyayı Aç
                </button>
              </form>
            ) : null}
          </div>
        </>
      )}
    </section>
  );
}
