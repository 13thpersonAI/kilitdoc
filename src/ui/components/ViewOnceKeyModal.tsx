import { useEffect, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Copy,
  Eraser,
  FileKey2,
  QrCode,
  Shield,
  ShieldAlert,
  Timer,
  Trash2,
} from 'lucide-react';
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
  readonly entropyBits: number;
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
  entropyBits,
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

  // Modal açıldığında ekran kaydı koruması kapalıysa otomatik etkinleştir; kapandığında önceki tercihe dön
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
        // Ekran koruması sorgusu başarısız olursa mevcut pencere koruması sürdürülür.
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
            // Geri yükleme başarısız olursa güvenli varsayılan korunur.
          });
      }
    };
  }, [onContentProtectionSync]);

  // Odak yakalama (focus trap) ve ESC ile kazara kapatmayı kesin engelleme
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

  // 30 saniyelik pano temizleme geri sayım sayacı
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
        title: 'Pano köprüsü bulunamadı',
        message:
          'Güvenli pano kopyalama yalnızca KilitDoc masaüstü uygulamasında çalışır.',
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
        aria-describedby="view-once-warning"
        className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-card border border-kd-border-strong bg-kd-surface p-6 shadow-modal sm:p-7"
      >
        {/* Başlık — Üst kapatma çarpısı (X) güvenlik gereği KESİNLİKLE yoktur */}
        <div className="flex items-start gap-3.5">
          <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-control border border-kd-warning/40 bg-kd-warning-soft text-kd-warning">
            <ShieldAlert
              className="h-5 w-5"
              strokeWidth={1.75}
              aria-hidden="true"
            />
          </div>

          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h2
                id="view-once-title"
                className="text-lg font-semibold tracking-tight text-kd-text"
              >
                Tek Seferlik Erişim Anahtarı (View-Once)
              </h2>
              <span className="rounded-pill border border-kd-warning/40 bg-kd-warning-soft px-2.5 py-0.5 text-[11px] font-semibold text-kd-warning">
                Yalnızca 1 Kez Gösterilir
              </span>
              <span className="inline-flex items-center gap-1 rounded-pill border border-kd-success/40 bg-kd-success-soft px-2.5 py-0.5 text-[11px] font-semibold text-kd-success">
                <Shield
                  className="h-3 w-3"
                  strokeWidth={2}
                  aria-hidden="true"
                />
                Ekran Kaydı Koruması Aktif
              </span>
            </div>
            <p className="mt-1 truncate text-xs text-kd-text-muted">
              Şifreli paket kaydedildi:{' '}
              <span className="font-mono font-medium text-kd-text">
                {outputFileName}
              </span>
            </p>
          </div>
        </div>

        {/* Kritik Güvenlik Uyarısı */}
        <div
          id="view-once-warning"
          className="mt-4 flex items-start gap-3 rounded-control border border-kd-warning/40 bg-kd-warning-soft/80 p-3.5"
        >
          <AlertTriangle
            className="mt-0.5 h-4 w-4 shrink-0 text-kd-warning"
            strokeWidth={1.75}
            aria-hidden="true"
          />
          <p className="text-xs leading-relaxed font-medium text-kd-text">
            Bu anahtar yalnızca 1 kez gösterilir ve hiçbir yere kaydedilmez.
            Pencereyi kapattığınızda tekrar görüntülenemez ve anahtar kurtarma
            seçeneği yoktur.
          </p>
        </div>

        {/* Keyfile 2FA Hatırlatma Rozeti */}
        {usedKeyfile ? (
          <div
            role="note"
            className="mt-3 flex items-start gap-3 rounded-control border border-kd-primary/40 bg-kd-primary-soft/65 p-3.5"
          >
            <FileKey2
              className="mt-0.5 h-4 w-4 shrink-0 text-kd-primary"
              strokeWidth={1.75}
              aria-hidden="true"
            />
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded-pill border border-kd-primary/40 bg-kd-surface px-2 py-0.5 text-[11px] font-semibold text-kd-primary">
                  Keyfile 2FA Etkin
                </span>
                {keyfileName ? (
                  <span className="truncate font-mono text-[11px] font-medium text-kd-text">
                    {keyfileName}
                  </span>
                ) : null}
              </div>
              <p className="text-xs leading-relaxed text-kd-text">
                B kişisinin dosyayı açabilmesi için bu anahtara ek olarak
                seçilen Keyfile dosyasına da ihtiyacı vardır.
              </p>
            </div>
          </div>
        ) : null}

        {/* 4'lü Blok Monospace Anahtar Kartı */}
        <div className="mt-5">
          <KeyDisplay rawKey={oneTimeKey} entropyBits={entropyBits} />
        </div>

        {/* Çevrimdışı QR Kod Alanı (Hava Boşluklu Aktarım) */}
        <div className="mt-4 rounded-control border border-kd-border bg-kd-surface-subtle/50 p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <QrCode
                className="h-4 w-4 text-kd-primary"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              <span className="text-xs font-semibold text-kd-text">
                Çevrimdışı QR Kod (Hava Boşluklu Aktarım)
              </span>
            </div>

            <button
              type="button"
              aria-expanded={showQrCode}
              disabled={isConfirming}
              onClick={() => setShowQrCode((current) => !current)}
              className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors duration-150 disabled:opacity-50 ${
                showQrCode
                  ? 'border-kd-primary bg-kd-primary-soft text-kd-primary'
                  : 'border-kd-border-strong bg-kd-surface text-kd-text hover:border-kd-primary hover:bg-kd-elevated'
              }`}
            >
              <QrCode
                className="h-3.5 w-3.5"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              {showQrCode ? 'QR Kodu Gizle' : 'QR Kod Göster'}
            </button>
          </div>

          {showQrCode ? (
            <div className="mt-3.5 flex flex-col items-center gap-4 border-t border-kd-border pt-3.5 sm:flex-row sm:items-center">
              <div className="shrink-0 rounded-control border border-kd-border-strong bg-white p-2 shadow-xs">
                <QrCodeSvg value={oneTimeKey} size={172} />
              </div>

              <div className="space-y-2 text-center sm:text-left">
                <p className="text-xs leading-relaxed font-medium text-kd-text">
                  Hava boşluklu (air-gapped) aktarım: B kişisi bu QR kodu
                  telefon kamerasıyla doğrudan okutabilir.
                </p>
                <p className="text-[11px] leading-relaxed text-kd-text-muted">
                  QR kod %100 yerel olarak cihazınızda inline SVG biçiminde
                  üretilir; hiçbir harici servise veya ağa veri gönderilmez.
                </p>
              </div>
            </div>
          ) : null}
        </div>

        {/* Tek Tıkla Kopyala ve 30 sn Pano Temizleme Geri Sayımı */}
        <div className="mt-4 space-y-3 rounded-control border border-kd-border bg-kd-surface-subtle/60 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2.5">
            <button
              ref={copyButtonRef}
              type="button"
              disabled={isCopying || isConfirming}
              onClick={() => {
                void handleCopyKey();
              }}
              className={`inline-flex items-center justify-center gap-2 rounded-control px-4 py-2 text-xs font-semibold transition-colors duration-150 ${
                copiedJustNow
                  ? 'border border-kd-success/40 bg-kd-success-soft text-kd-success'
                  : 'bg-kd-primary text-kd-primary-fg hover:bg-kd-primary-hover'
              } disabled:opacity-50`}
            >
              {copiedJustNow ? (
                <>
                  <Check
                    className="h-4 w-4"
                    strokeWidth={2}
                    aria-hidden="true"
                  />
                  Ham Anahtar Kopyalandı
                </>
              ) : (
                <>
                  <Copy
                    className="h-4 w-4"
                    strokeWidth={1.75}
                    aria-hidden="true"
                  />
                  {isCopying ? 'Kopyalanıyor…' : 'Tek Tıkla Kopyala'}
                </>
              )}
            </button>

            <button
              type="button"
              disabled={isClearingClipboard || isConfirming}
              onClick={() => {
                void handleClearClipboardNow();
              }}
              className="inline-flex items-center gap-1.5 rounded-control border border-kd-border-strong bg-kd-surface px-3 py-2 text-xs font-semibold text-kd-text transition-colors duration-150 hover:border-kd-warning/50 hover:bg-kd-elevated disabled:opacity-50"
            >
              <Eraser
                className="h-3.5 w-3.5 text-kd-text-muted"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              Panoyu Şimdi Temizle
            </button>
          </div>

          <div aria-live="polite" className="min-h-[1.25rem]">
            {clipboardExpiresAt !== null ? (
              <div className="space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="inline-flex items-center gap-1.5 font-medium text-kd-warning">
                    <Timer
                      className="h-3.5 w-3.5"
                      strokeWidth={1.75}
                      aria-hidden="true"
                    />
                    Pano güvenliği için otomatik temizleme sayacı
                  </span>
                  <span className="font-mono font-semibold text-kd-text tabular-nums">
                    {remainingSeconds} sn kaldı
                  </span>
                </div>
                <div
                  role="progressbar"
                  aria-label="Pano otomatik temizleme geri sayımı"
                  aria-valuenow={remainingSeconds}
                  aria-valuemin={0}
                  aria-valuemax={clipboardTotalSeconds}
                  className="h-1.5 w-full overflow-hidden rounded-full bg-kd-surface"
                >
                  <div
                    className="h-full rounded-full bg-kd-warning transition-[width] duration-100 ease-linear"
                    style={{ width: `${progressPercent}%` }}
                  />
                </div>
              </div>
            ) : clipboardClearedNotice ? (
              <p className="text-xs font-medium text-kd-success">
                Pano temizlendi — panodaki tek seferlik anahtar kaldırıldı.
              </p>
            ) : (
              <p className="text-xs text-kd-text-muted">
                Kopyalandığında pano güvenliğiniz için 30 saniye sonra otomatik
                temizlenir.
              </p>
            )}
          </div>
        </div>

        {/* Ayrı Kanal İpucu */}
        <p className="mt-3 text-xs text-kd-text-muted">
          <strong className="font-semibold text-kd-text">Güvenlik İpucu:</strong>{' '}
          Şifreli <span className="font-mono">.kdoc</span> dosyasını (ör.
          e-posta) ve bu anahtarı (ör. SMS, telefon veya ayrı mesajlaşma) farklı
          kanallardan paylaşın.
        </p>

        {/* ESC Engelleme Hatırlatması */}
        {escapeHint ? (
          <p
            role="status"
            aria-live="polite"
            className="mt-3 rounded-lg border border-kd-warning/35 bg-kd-warning-soft/60 px-3 py-2 text-xs font-medium text-kd-text"
          >
            Güvenliğiniz için bu kasa ESC tuşu veya dışarıya tıklanarak
            kapatılamaz. Lütfen anahtarı kaydettiğinizi aşağıdaki onay kutusuyla
            doğrulayın.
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

        {/* Zorunlu Onay Kutusu ve Kapatma Aksiyonu */}
        <div className="mt-5 space-y-4 border-t border-kd-border pt-4">
          <label className="flex cursor-pointer items-start gap-3 rounded-control border border-kd-border bg-kd-surface-subtle/50 p-3.5 transition-colors duration-150 hover:border-kd-border-strong">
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
              className="mt-0.5 h-4 w-4 shrink-0 accent-kd-primary"
            />
            <span className="text-xs leading-relaxed font-medium text-kd-text">
              Anahtarı güvenli şekilde kaydettim, bellekten sil — pencere
              kapandığında bu anahtarın bir daha görüntülenemeyeceğini
              anlıyorum.
            </span>
          </label>

          <div className="flex justify-end">
            <button
              type="button"
              disabled={!hasConfirmedSave || isConfirming}
              onClick={() => {
                void handleConfirmAndDestroy();
              }}
              className="inline-flex items-center justify-center gap-2 rounded-control bg-kd-danger-bg px-5 py-2.5 text-sm font-semibold text-kd-danger-fg shadow-xs transition-opacity duration-150 hover:opacity-90 disabled:opacity-40"
            >
              <Trash2
                className="h-4 w-4"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              {isConfirming
                ? 'Bellekten Siliniyor…'
                : 'Onayla ve Bellekten Sil'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
