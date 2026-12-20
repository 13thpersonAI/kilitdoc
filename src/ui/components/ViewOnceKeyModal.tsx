import { useEffect, useRef, useState } from 'react';
import { Check, Copy, FileKey2, KeyRound, QrCode } from 'lucide-react';
import {
  DEFAULT_CLIPBOARD_CLEAR_SECONDS,
  mapErrorToUserMessage,
} from '../utils/uiHelpers';
import { KeyDisplay } from './KeyDisplay';
import { QrCodeSvg } from './QrCodeSvg';
import { StatusBanner } from './StatusBanner';

interface ViewOnceKeyModalProps {
  readonly sessionId: string;
  readonly oneTimeKey: string;
  readonly outputFileName: string;
  readonly usedKeyfile?: boolean;
  readonly keyfileName?: string;
  readonly onContentProtectionSync?: (enabled: boolean) => void;
  readonly onConfirmed: () => void;
}

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  '[href]',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export function ViewOnceKeyModal({
  sessionId,
  oneTimeKey,
  outputFileName,
  usedKeyfile = false,
  keyfileName,
  onContentProtectionSync,
  onConfirmed,
}: ViewOnceKeyModalProps) {
  const [hasConfirmedSave, setHasConfirmedSave] = useState(false);
  const [showQrCode, setShowQrCode] = useState(false);
  const [isCopying, setIsCopying] = useState(false);
  const [isClearingClipboard, setIsClearingClipboard] = useState(false);
  const [isConfirming, setIsConfirming] = useState(false);
  const [copiedJustNow, setCopiedJustNow] = useState(false);
  const [clipboardClearedNotice, setClipboardClearedNotice] = useState(false);
  const [clipboardExpiresAt, setClipboardExpiresAt] = useState<number | null>(
    null,
  );
  const [clipboardTotalSeconds, setClipboardTotalSeconds] = useState<number>(
    DEFAULT_CLIPBOARD_CLEAR_SECONDS,
  );
  const [remainingMs, setRemainingMs] = useState<number>(0);
  const [escapeHint, setEscapeHint] = useState(false);
  const [modalError, setModalError] = useState<{
    readonly title: string;
    readonly message: string;
  } | null>(null);

  const dialogRef = useRef<HTMLDivElement | null>(null);
  const copyButtonRef = useRef<HTMLButtonElement | null>(null);

  // Modal açıkken ekran görüntüsü koruması kapalıysa otomatik etkinleştir; kapandığında geri al
  useEffect(() => {
    const bridge = window.kilitdoc;
    if (!bridge) {
      return undefined;
    }

    let cancelled = false;
    let shouldRestoreDisabled = false;

    void bridge
      .getContentProtection()
      .then((state) => {
        if (cancelled) {
          return undefined;
        }
        if (!state.enabled) {
          shouldRestoreDisabled = true;
          return bridge
            .setContentProtection({ enabled: true })
            .then((nextState) => {
              if (!cancelled) {
                onContentProtectionSync?.(nextState.enabled);
              }
            });
        }
        return undefined;
      })
      .catch(() => {
        // Mevcut pencere koruması sürdürülür.
      });

    return () => {
      cancelled = true;
      if (shouldRestoreDisabled) {
        void bridge
          .setContentProtection({ enabled: false })
          .then((restored) => {
            onContentProtectionSync?.(restored.enabled);
          })
          .catch(() => {
            // Güvenli varsayılan korunur.
          });
      }
    };
  }, [onContentProtectionSync]);

  // Odak yakalama ve ESC / pencere kapatma kilidi
  useEffect(() => {
    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    copyButtonRef.current?.focus();

    const handleKeyDown = (event: globalThis.KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        setEscapeHint(true);
        return;
      }

      if (event.key !== 'Tab') {
        return;
      }

      const container = dialogRef.current;
      if (!container) {
        return;
      }

      const focusable = Array.from(
        container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR),
      );
      if (focusable.length === 0) {
        event.preventDefault();
        return;
      }

      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (!first || !last) {
        return;
      }

      const active = document.activeElement;
      if (event.shiftKey) {
        if (active === first || !container.contains(active)) {
          event.preventDefault();
          last.focus();
        }
      } else if (active === last || !container.contains(active)) {
        event.preventDefault();
        first.focus();
      }
    };

    const handleBeforeUnload = (event: BeforeUnloadEvent): void => {
      event.preventDefault();
      event.returnValue = '';
    };

    window.addEventListener('keydown', handleKeyDown, true);
    window.addEventListener('beforeunload', handleBeforeUnload);

    return () => {
      window.removeEventListener('keydown', handleKeyDown, true);
      window.removeEventListener('beforeunload', handleBeforeUnload);
      previouslyFocused?.focus();
    };
  }, []);

  // Pano otomatik temizleme geri sayımı
  useEffect(() => {
    if (clipboardExpiresAt === null) {
      return undefined;
    }

    const updateRemaining = (): void => {
      const nextMs = Math.max(0, clipboardExpiresAt - Date.now());
      setRemainingMs(nextMs);
      if (nextMs === 0) {
        setClipboardExpiresAt(null);
        setCopiedJustNow(false);
        setClipboardClearedNotice(true);
      }
    };

    updateRemaining();
    const timer = window.setInterval(updateRemaining, 100);
    return () => {
      window.clearInterval(timer);
    };
  }, [clipboardExpiresAt]);

  const handleCopyKey = async (): Promise<void> => {
    if (isCopying || isConfirming) {
      return;
    }
    setModalError(null);
    setClipboardClearedNotice(false);

    const bridge = window.kilitdoc;
    if (!bridge) {
      setModalError({
        title: 'Kopyalama yapılamadı',
        message: 'Pano erişimi yalnızca KilitDoc masaüstü uygulamasında çalışır.',
      });
      return;
    }

    setIsCopying(true);
    try {
      const result = await bridge.copyKey({
        sessionId,
        autoClearSeconds: DEFAULT_CLIPBOARD_CLEAR_SECONDS,
      });
      setCopiedJustNow(true);
      setClipboardTotalSeconds(result.autoClearSeconds);
      setClipboardExpiresAt(result.expiresAt);
      setRemainingMs(Math.max(0, result.expiresAt - Date.now()));
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'general');
      setModalError({ title: mapped.title, message: mapped.message });
    } finally {
      setIsCopying(false);
    }
  };

  const handleClearClipboardNow = async (): Promise<void> => {
    if (isClearingClipboard) {
      return;
    }
    setModalError(null);

    const bridge = window.kilitdoc;
    if (!bridge) {
      return;
    }

    setIsClearingClipboard(true);
    try {
      await bridge.clearClipboard();
      setClipboardExpiresAt(null);
      setRemainingMs(0);
      setCopiedJustNow(false);
      setClipboardClearedNotice(true);
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'general');
      setModalError({ title: mapped.title, message: mapped.message });
    } finally {
      setIsClearingClipboard(false);
    }
  };

  const handleConfirmAndDestroy = async (): Promise<void> => {
    if (!hasConfirmedSave || isConfirming) {
      return;
    }
    setModalError(null);
    setIsConfirming(true);

    try {
      const bridge = window.kilitdoc;
      if (bridge) {
        await bridge.confirmKeyViewed({ sessionId });
      }
      onConfirmed();
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, 'general');
      setModalError({ title: mapped.title, message: mapped.message });
      setIsConfirming(false);
    }
  };

  const remainingSeconds = Math.ceil(remainingMs / 1000);
  const progressPercent =
    clipboardExpiresAt !== null && clipboardTotalSeconds > 0
      ? Math.min(
          100,
          Math.max(0, (remainingMs / (clipboardTotalSeconds * 1000)) * 100),
        )
      : 0;

  return (
    <div
      className="kd-backdrop fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-xs"
      role="presentation"
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="view-once-title"
        aria-describedby="view-once-desc"
        className="max-h-[92vh] w-full max-w-[460px] overflow-y-auto rounded-card border border-kd-border-strong bg-kd-surface p-7 shadow-modal"
      >
        {/* Başlık — Üst kapatma (X) düğmesi güvenlik gereği yoktur */}
        <div className="flex flex-col items-center text-center">
          <div className="flex h-11 w-11 items-center justify-center rounded-2xl bg-kd-primary-soft text-kd-primary">
            <KeyRound className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
          </div>

          <h2
            id="view-once-title"
            className="mt-4 text-lg font-semibold tracking-tight text-kd-text"
          >
            Erişim Şifreniz Hazır
          </h2>

          <p
            id="view-once-desc"
            className="mt-1.5 text-[13px] leading-relaxed text-kd-text-muted"
          >
            Bu şifre yalnızca bir kez gösterilir ve kaydedilmez. Dosyayı açacak
            kişiye ayrı bir kanaldan iletin.
          </p>

          <p className="mt-2 max-w-full truncate text-xs text-kd-text-muted/80">
            {outputFileName}
          </p>
        </div>

        {/* 4'lü Blok Şifre Kartı */}
        <div className="mt-5">
          <KeyDisplay rawKey={oneTimeKey} />
        </div>

        {/* Aksiyon Satırı: Şifreyi Kopyala + QR Kod */}
        <div className="mt-4 flex items-center gap-2">
          <button
            ref={copyButtonRef}
            type="button"
            disabled={isCopying || isConfirming}
            onClick={() => {
              void handleCopyKey();
            }}
            className={`inline-flex flex-1 items-center justify-center gap-2 rounded-control px-4 py-2.5 text-[13px] font-semibold transition-colors duration-150 disabled:opacity-50 ${
              copiedJustNow
                ? 'bg-kd-success-soft text-kd-success ring-1 ring-kd-success/30'
                : 'bg-kd-primary text-kd-primary-fg hover:bg-kd-primary-hover'
            }`}
          >
            {copiedJustNow ? (
              <>
                <Check className="h-4 w-4 shrink-0" strokeWidth={2} aria-hidden="true" />
                <span className="truncate tabular-nums">
                  Kopyalandı · {remainingSeconds} sn sonra silinecek
                </span>
              </>
            ) : (
              <>
                <Copy className="h-4 w-4 shrink-0" strokeWidth={1.75} aria-hidden="true" />
                <span>{isCopying ? 'Kopyalanıyor…' : 'Şifreyi Kopyala'}</span>
              </>
            )}
          </button>

          <button
            type="button"
            aria-expanded={showQrCode}
            disabled={isConfirming}
            onClick={() => setShowQrCode((current) => !current)}
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-control border px-3.5 py-2.5 text-[13px] font-medium transition-colors duration-150 disabled:opacity-50 ${
              showQrCode
                ? 'border-kd-primary bg-kd-primary-soft text-kd-primary'
                : 'border-kd-border bg-kd-elevated text-kd-text hover:border-kd-border-strong'
            }`}
          >
            <QrCode className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
            <span>QR Kod</span>
          </button>
        </div>

        {/* İnce Pano Geri Sayım Çizgisi */}
        <div aria-live="polite" className="mt-2.5">
          {clipboardExpiresAt !== null ? (
            <div className="space-y-1.5">
              <div
                role="progressbar"
                aria-label="Pano otomatik temizleme geri sayımı"
                aria-valuenow={remainingSeconds}
                aria-valuemin={0}
                aria-valuemax={clipboardTotalSeconds}
                className="h-1 w-full overflow-hidden rounded-full bg-kd-elevated"
              >
                <div
                  className="h-full rounded-full bg-kd-success transition-[width] duration-100 ease-linear"
                  style={{ width: `${progressPercent}%` }}
                />
              </div>
              <div className="flex items-center justify-between text-[11px] text-kd-text-muted">
                <span>Panodan otomatik olarak silinecek</span>
                <button
                  type="button"
                  disabled={isClearingClipboard || isConfirming}
                  onClick={() => {
                    void handleClearClipboardNow();
                  }}
                  className="font-medium text-kd-text-muted underline underline-offset-2 transition-colors hover:text-kd-text disabled:opacity-50"
                >
                  Şimdi temizle
                </button>
              </div>
            </div>
          ) : clipboardClearedNotice ? (
            <p className="text-center text-xs text-kd-success">
              Pano temizlendi.
            </p>
          ) : null}
        </div>

        {/* Yerel QR Kod Alanı */}
        {showQrCode ? (
          <div className="mt-4 flex flex-col items-center gap-3 rounded-control border border-kd-border bg-kd-elevated/60 p-4 text-center">
            <div className="rounded-xl bg-white p-2.5 shadow-xs">
              <QrCodeSvg value={oneTimeKey} size={160} />
            </div>
            <p className="text-xs text-kd-text-muted">
              Telefon kamerasıyla okutarak şifreyi aktarabilirsiniz
            </p>
          </div>
        ) : null}

        {/* Ek Anahtar Dosyası 1 Satırlık Hatırlatma */}
        {usedKeyfile ? (
          <div
            role="note"
            className="mt-4 flex items-center gap-2 rounded-control border border-kd-border bg-kd-elevated/60 px-3 py-2.5 text-xs text-kd-text-muted"
          >
            <FileKey2
              className="h-4 w-4 shrink-0 text-kd-primary"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <span className="truncate">
              Ek anahtar dosyası{' '}
              {keyfileName ? (
                <strong className="font-medium text-kd-text">{keyfileName}</strong>
              ) : null}{' '}
              de dosyayı açarken gerekecektir.
            </span>
          </div>
        ) : null}

        {/* ESC Engelleme İpucu */}
        {escapeHint ? (
          <p
            role="status"
            aria-live="polite"
            className="mt-3 text-center text-xs text-kd-text-muted"
          >
            Pencereyi kapatmak için şifreyi aldığınızı aşağıda onaylayın.
          </p>
        ) : null}

        {modalError ? (
          <div className="mt-3">
            <StatusBanner
              variant="error"
              title={modalError.title}
              message={modalError.message}
              onDismiss={() => setModalError(null)}
            />
          </div>
        ) : null}

        {/* Alt Onay ve Kapatma */}
        <div className="mt-6 space-y-3.5 border-t border-kd-border pt-5">
          <label className="flex cursor-pointer items-center gap-2.5 select-none">
            <input
              type="checkbox"
              checked={hasConfirmedSave}
              disabled={isConfirming}
              onChange={(event) => {
                setHasConfirmedSave(event.target.checked);
                if (event.target.checked) {
                  setEscapeHint(false);
                }
              }}
              className="h-4 w-4 shrink-0 rounded accent-kd-primary"
            />
            <span className="text-[13px] font-medium text-kd-text">
              Şifreyi güvenli bir yere aldım
            </span>
          </label>

          <button
            type="button"
            disabled={!hasConfirmedSave || isConfirming}
            onClick={() => {
              void handleConfirmAndDestroy();
            }}
            className="inline-flex w-full items-center justify-center rounded-control bg-kd-text px-5 py-2.5 text-sm font-semibold text-kd-bg transition-opacity duration-150 hover:opacity-90 disabled:opacity-35"
          >
            {isConfirming ? 'Kapatılıyor…' : 'Tamam, Kapat'}
          </button>
        </div>
      </div>
    </div>
  );
}
