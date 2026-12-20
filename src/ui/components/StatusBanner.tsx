import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Info,
  X,
} from 'lucide-react';

export type StatusBannerVariant = 'error' | 'success' | 'warning' | 'info';

interface StatusBannerProps {
  readonly variant: StatusBannerVariant;
  readonly title: string;
  readonly message: string;
  readonly actionLabel?: string;
  readonly onAction?: () => void;
  readonly onDismiss?: () => void;
}

const VARIANT_STYLES: Readonly<
  Record<
    StatusBannerVariant,
    {
      readonly container: string;
      readonly icon: string;
      readonly title: string;
    }
  >
> = {
  error: {
    container: 'border-kd-danger/25 bg-kd-danger-soft',
    icon: 'text-kd-danger',
    title: 'text-kd-danger',
  },
  success: {
    container: 'border-kd-success/25 bg-kd-success-soft',
    icon: 'text-kd-success',
    title: 'text-kd-success',
  },
  warning: {
    container: 'border-kd-warning/25 bg-kd-warning-soft',
    icon: 'text-kd-warning',
    title: 'text-kd-warning',
  },
  info: {
    container: 'border-kd-primary/25 bg-kd-primary-soft',
    icon: 'text-kd-primary',
    title: 'text-kd-primary',
  },
};

export function StatusBanner({
  variant,
  title,
  message,
  actionLabel,
  onAction,
  onDismiss,
}: StatusBannerProps) {
  const styles = VARIANT_STYLES[variant];
  const isUrgent = variant === 'error' || variant === 'warning';

  return (
    <div
      role={isUrgent ? 'alert' : 'status'}
      aria-live={isUrgent ? 'assertive' : 'polite'}
      className={`flex items-start gap-3 rounded-control border px-3.5 py-3 transition-colors duration-150 ${styles.container}`}
    >
      <div className={`mt-0.5 shrink-0 ${styles.icon}`}>
        {variant === 'error' && (
          <AlertCircle className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        )}
        {variant === 'warning' && (
          <AlertTriangle className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        )}
        {variant === 'success' && (
          <CheckCircle2 className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        )}
        {variant === 'info' && (
          <Info className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
        )}
      </div>

      <div className="min-w-0 flex-1 space-y-0.5">
        <p className={`text-[13px] font-semibold ${styles.title}`}>{title}</p>
        <p className="text-xs leading-relaxed text-kd-text-muted">{message}</p>

        {actionLabel && onAction ? (
          <div className="pt-1.5">
            <button
              type="button"
              onClick={onAction}
              className="text-xs font-medium text-kd-text underline decoration-kd-border-strong underline-offset-4 transition-colors hover:decoration-kd-text"
            >
              {actionLabel}
            </button>
          </div>
        ) : null}
      </div>

      {onDismiss ? (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Bildirimi kapat"
          className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-kd-text-muted transition-colors duration-150 hover:bg-kd-surface/60 hover:text-kd-text"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}
