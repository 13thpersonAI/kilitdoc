import { useCallback, useEffect, useRef, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  Loader2,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  X,
  XCircle,
} from 'lucide-react';
import type { CryptoSelfTestReport } from '../../shared/ipc-types';
import { mapErrorToUserMessage } from '../utils/uiHelpers';
import { StatusBanner } from './StatusBanner';

interface SelfTestModalProps {
  readonly onClose: () => void;
}

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  'input:not([disabled])',
  '[href]',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

export function SelfTestModal({ onClose }: SelfTestModalProps) {
  const [report, setReport] = useState<CryptoSelfTestReport | null>(null);
  const [isRunning, setIsRunning] = useState<boolean>(true);
  const [runTrigger, setRunTrigger] = useState<number>(0);
  const [errorState, setErrorState] = useState<{
    readonly title: string;
    readonly message: string;
  } | null>(null);

  const dialogRef = useRef<HTMLDivElement | null>(null);
  const closeButtonRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    let cancelled = false;
    const bridge = window.kilitdoc;

    if (!bridge) {
      void Promise.resolve().then(() => {
        if (!cancelled) {
          setIsRunning(false);
          setErrorState({
            title: 'Masaüstü köprüsü hazır değil',
            message:
              'Canlı kriptografi öz-testi yalnızca KilitDoc Electron masaüstü uygulaması içinde çalıştırılabilir.',
          });
        }
      });
      return () => {
        cancelled = true;
      };
    }

    void bridge
      .runSelfTest()
      .then((nextReport) => {
        if (!cancelled) {
          setReport(nextReport);
        }
      })
      .catch((error: unknown) => {
        if (!cancelled) {
          const mapped = mapErrorToUserMessage(error, 'general');
          setErrorState({ title: mapped.title, message: mapped.message });
        }
      })
      .finally(() => {
        if (!cancelled) {
          setIsRunning(false);
        }
      });

    return () => {
      cancelled = true;
    };
  }, [runTrigger]);

  const handleRerunSelfTest = useCallback((): void => {
    setErrorState(null);
    setIsRunning(true);
    setRunTrigger((count) => count + 1);
  }, []);

  // ESC ile kapatma ve focus trap yönetimi
  useEffect(() => {
    const previouslyFocused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;

    closeButtonRef.current?.focus();

    const handleKeyDown = (event: globalThis.KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        onClose();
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

    window.addEventListener('keydown', handleKeyDown, true);
    return () => {
      window.removeEventListener('keydown', handleKeyDown, true);
      previouslyFocused?.focus();
    };
  }, [onClose]);

  const totalChecks = report?.checks.length ?? 0;
  const passedChecks = report
    ? report.checks.filter((item) => item.passed).length
    : 0;

  return (
    <div
      className="kd-backdrop fixed inset-0 z-50 flex items-center justify-center p-4 backdrop-blur-xs"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) {
          onClose();
        }
      }}
    >
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby="selftest-modal-title"
        aria-describedby="selftest-modal-desc"
        className="flex max-h-[90vh] w-full max-w-2xl flex-col rounded-card border border-kd-border-strong bg-kd-surface shadow-modal"
      >
        {/* Başlık */}
        <div className="flex items-start justify-between gap-4 border-b border-kd-border px-6 py-5">
          <div className="flex min-w-0 items-start gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-control border border-kd-primary/35 bg-kd-primary-soft text-kd-primary">
              <Activity
                className="h-5 w-5"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            </div>

            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h2
                  id="selftest-modal-title"
                  className="text-lg font-semibold tracking-tight text-kd-text"
                >
                  Canlı Kriptografi Öz-Testi
                </h2>
                <span className="rounded-pill border border-kd-border bg-kd-surface-subtle px-2.5 py-0.5 font-mono text-[11px] font-semibold text-kd-text-muted">
                  KAT · 6 Kalkan
                </span>
              </div>
              <p
                id="selftest-modal-desc"
                className="mt-1 text-xs leading-relaxed text-kd-text-muted"
              >
                Uygulama çalışma zamanında CSPRNG, Argon2id+HKDF, AES-256-GCM,
                Çift Kaskad, 1-bit tahrifat reddi ve PADME/Keyfile/Zeroization
                kalkanlarını gerçek vektörlerle doğrular.
              </p>
            </div>
          </div>

          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Öz-test penceresini kapat"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-kd-border bg-kd-surface-subtle text-kd-text-muted transition-colors duration-150 hover:border-kd-border-strong hover:text-kd-text"
          >
            <X className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>

        {/* İçerik */}
        <div className="flex-1 space-y-4 overflow-y-auto px-6 py-5">
          {errorState ? (
            <StatusBanner
              variant="error"
              title={errorState.title}
              message={errorState.message}
              onDismiss={() => setErrorState(null)}
            />
          ) : null}

          {isRunning && !report ? (
            <div
              role="status"
              aria-live="polite"
              className="flex flex-col items-center justify-center gap-3 rounded-control border border-kd-border bg-kd-surface-subtle/60 px-6 py-12 text-center"
            >
              <div className="flex h-12 w-12 items-center justify-center rounded-full bg-kd-primary-soft text-kd-primary">
                <Loader2
                  className="h-6 w-6 animate-spin"
                  strokeWidth={2}
                  aria-hidden="true"
                />
              </div>
              <div>
                <p className="text-sm font-semibold text-kd-text">
                  Kriptografik Öz-Test Çalıştırılıyor…
                </p>
                <p className="mt-1 text-xs text-kd-text-muted">
                  6 bağımsız güvenlik kontrolü canlı olarak doğrulanıyor.
                </p>
              </div>
            </div>
          ) : report ? (
            <>
              {/* Genel Durum Rozeti */}
              <div
                role="status"
                aria-live="polite"
                className={`flex flex-wrap items-center justify-between gap-3 rounded-control border px-4 py-3.5 ${
                  report.passed
                    ? 'border-kd-success/40 bg-kd-success-soft/80'
                    : 'border-kd-danger/45 bg-kd-danger-soft/80'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  {report.passed ? (
                    <ShieldCheck
                      className="h-5 w-5 shrink-0 text-kd-success"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                  ) : (
                    <ShieldAlert
                      className="h-5 w-5 shrink-0 text-kd-danger"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                  )}
                  <span
                    className={`text-sm font-semibold ${
                      report.passed ? 'text-kd-success' : 'text-kd-danger'
                    }`}
                  >
                    {report.passed
                      ? `${passedChecks}/${totalChecks} Başarılı — Tüm Kalkanlar Aktif`
                      : `${passedChecks}/${totalChecks} Başarılı — Kriptografik Uyarı`}
                  </span>
                </div>

                <span className="inline-flex items-center gap-1.5 rounded-pill border border-kd-border bg-kd-surface px-2.5 py-1 font-mono text-xs font-semibold text-kd-text tabular-nums">
                  <Clock
                    className="h-3.5 w-3.5 text-kd-text-muted"
                    strokeWidth={1.75}
                    aria-hidden="true"
                  />
                  Toplam {report.totalDurationMs.toFixed(1)} ms
                </span>
              </div>

              {/* 6 Kontrol Listesi */}
              <ul
                aria-label="Kriptografi öz-test sonuçları"
                className={`space-y-2.5 transition-opacity duration-150 ${
                  isRunning ? 'opacity-65' : 'opacity-100'
                }`}
              >
                {report.checks.map((check, index) => (
                  <li
                    key={check.id}
                    className={`rounded-control border p-3.5 ${
                      check.passed
                        ? 'border-kd-border bg-kd-surface-subtle/60'
                        : 'border-kd-danger/40 bg-kd-danger-soft/40'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-3">
                      <div className="flex min-w-0 items-start gap-2.5">
                        {check.passed ? (
                          <CheckCircle2
                            className="mt-0.5 h-4 w-4 shrink-0 text-kd-success"
                            strokeWidth={2}
                            aria-hidden="true"
                          />
                        ) : (
                          <XCircle
                            className="mt-0.5 h-4 w-4 shrink-0 text-kd-danger"
                            strokeWidth={2}
                            aria-hidden="true"
                          />
                        )}

                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-mono text-[11px] font-semibold text-kd-text-muted tabular-nums">
                              0{index + 1}
                            </span>
                            <h3 className="text-xs font-semibold text-kd-text">
                              {check.name}
                            </h3>
                          </div>
                          <p className="mt-1 text-xs leading-relaxed text-kd-text-muted">
                            {check.detail}
                          </p>
                        </div>
                      </div>

                      <div className="flex shrink-0 items-center gap-2">
                        <span
                          className={`rounded-pill border px-2 py-0.5 text-[11px] font-semibold ${
                            check.passed
                              ? 'border-kd-success/35 bg-kd-success-soft text-kd-success'
                              : 'border-kd-danger/40 bg-kd-danger-soft text-kd-danger'
                          }`}
                        >
                          {check.passed ? 'Geçti' : 'Hata'}
                        </span>
                        <span className="min-w-[4.25rem] text-right font-mono text-[11px] font-semibold text-kd-text-muted tabular-nums">
                          {check.durationMs.toFixed(1)} ms
                        </span>
                      </div>
                    </div>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </div>

        {/* Alt Aksiyonlar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-kd-border px-6 py-4">
          <span className="text-[11px] text-kd-text-muted">
            Test verileri bellekte geçici üretilir ve 0x00 ile sıfırlanır.
          </span>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              disabled={isRunning}
              onClick={handleRerunSelfTest}
              className="inline-flex items-center gap-1.5 rounded-control border border-kd-border-strong bg-kd-surface-subtle px-3.5 py-2 text-xs font-semibold text-kd-text transition-colors duration-150 hover:border-kd-primary hover:bg-kd-elevated disabled:opacity-50"
            >
              <RotateCw
                className={`h-3.5 w-3.5 text-kd-primary ${
                  isRunning ? 'animate-spin' : ''
                }`}
                strokeWidth={1.75}
                aria-hidden="true"
              />
              {isRunning
                ? 'Çalıştırılıyor…'
                : report
                  ? 'Tekrar Çalıştır'
                  : 'Öz-Testi Çalıştır'}
            </button>

            <button
              type="button"
              onClick={onClose}
              className="inline-flex items-center justify-center rounded-control bg-kd-primary px-4 py-2 text-xs font-semibold text-kd-primary-fg transition-colors duration-150 hover:bg-kd-primary-hover"
            >
              Kapat
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
