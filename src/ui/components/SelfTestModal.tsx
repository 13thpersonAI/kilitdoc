import { useCallback, useEffect, useRef, useState } from 'react';
import {
  CheckCircle2,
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
            title: 'Test başlatılamadı',
            message:
              'Güvenlik testi yalnızca KilitDoc masaüstü uygulamasında çalıştırılabilir.',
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
        className="flex max-h-[88vh] w-full max-w-[500px] flex-col overflow-hidden rounded-card border border-kd-border-strong bg-kd-surface shadow-modal"
      >
        {/* Başlık */}
        <div className="flex items-start justify-between gap-4 border-b border-kd-border px-6 py-5">
          <div>
            <h2
              id="selftest-modal-title"
              className="text-base font-semibold tracking-tight text-kd-text"
            >
              Sistem Güvenlik Testi
            </h2>
            <p
              id="selftest-modal-desc"
              className="mt-1 text-xs text-kd-text-muted"
            >
              Şifreleme motorunun tüm güvenlik kontrollerini canlı olarak
              doğrular.
            </p>
          </div>

          <button
            ref={closeButtonRef}
            type="button"
            onClick={onClose}
            aria-label="Test penceresini kapat"
            className="inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-lg text-kd-text-muted transition-colors duration-150 hover:bg-kd-elevated hover:text-kd-text"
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
              className="flex flex-col items-center justify-center py-10 text-center"
            >
              <Loader2
                className="h-6 w-6 animate-spin text-kd-primary motion-reduce:animate-none"
                strokeWidth={2}
                aria-hidden="true"
              />
              <p className="mt-3 text-sm font-medium text-kd-text">
                Güvenlik kontrolleri çalıştırılıyor…
              </p>
            </div>
          ) : report ? (
            <>
              {/* Özet Durum */}
              <div
                role="status"
                aria-live="polite"
                className={`flex items-center justify-between gap-3 rounded-control border px-4 py-3 ${
                  report.passed
                    ? 'border-kd-success/25 bg-kd-success-soft'
                    : 'border-kd-danger/25 bg-kd-danger-soft'
                }`}
              >
                <div className="flex items-center gap-2.5">
                  {report.passed ? (
                    <ShieldCheck
                      className="h-4 w-4 shrink-0 text-kd-success"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                  ) : (
                    <ShieldAlert
                      className="h-4 w-4 shrink-0 text-kd-danger"
                      strokeWidth={2}
                      aria-hidden="true"
                    />
                  )}
                  <span
                    className={`text-[13px] font-semibold ${
                      report.passed ? 'text-kd-success' : 'text-kd-danger'
                    }`}
                  >
                    {report.passed
                      ? `${passedChecks}/${totalChecks} kontrol başarılı`
                      : `${passedChecks}/${totalChecks} kontrol geçti`}
                  </span>
                </div>

                <span className="font-mono text-xs text-kd-text-muted tabular-nums">
                  {report.totalDurationMs.toFixed(1)} ms
                </span>
              </div>

              {/* Kontrol Listesi */}
              <ul
                aria-label="Güvenlik test sonuçları"
                className={`divide-y divide-kd-border rounded-control border border-kd-border bg-kd-elevated/50 transition-opacity duration-150 ${
                  isRunning ? 'opacity-60' : 'opacity-100'
                }`}
              >
                {report.checks.map((check) => (
                  <li
                    key={check.id}
                    className="flex items-start justify-between gap-3 px-4 py-3"
                  >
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
                        <p className="text-xs font-medium text-kd-text">
                          {check.name}
                        </p>
                        <p className="mt-0.5 text-[11px] leading-relaxed text-kd-text-muted">
                          {check.detail}
                        </p>
                      </div>
                    </div>

                    <span className="shrink-0 font-mono text-[11px] text-kd-text-muted tabular-nums">
                      {check.durationMs.toFixed(1)} ms
                    </span>
                  </li>
                ))}
              </ul>
            </>
          ) : null}
        </div>

        {/* Alt Aksiyonlar */}
        <div className="flex items-center justify-end gap-2 border-t border-kd-border px-6 py-4">
          <button
            type="button"
            disabled={isRunning}
            onClick={handleRerunSelfTest}
            className="inline-flex items-center gap-1.5 rounded-control border border-kd-border bg-kd-elevated px-3.5 py-2 text-xs font-medium text-kd-text transition-colors duration-150 hover:border-kd-border-strong disabled:opacity-50"
          >
            <RotateCw
              className={`h-3.5 w-3.5 ${
                isRunning ? 'animate-spin motion-reduce:animate-none' : ''
              }`}
              strokeWidth={1.75}
              aria-hidden="true"
            />
            {isRunning ? 'Test ediliyor…' : 'Tekrar Test Et'}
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
  );
}
