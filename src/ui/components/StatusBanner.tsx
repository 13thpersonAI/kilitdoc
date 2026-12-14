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
      readonly iconWrap: string;
      readonly title: string;
    }
  >
> = {
  error: {
    container: 'border-kd-danger/35 bg-kd-danger-soft/70',
    iconWrap: 'bg-kd-danger/15 text-kd-danger',
    title: 'text-kd-danger',
  },
  success: {
    container: 'border-kd-success/35 bg-kd-success-soft/70',
    iconWrap: 'bg-kd-success/15 text-kd-success',
    title: 'text-kd-success',
  },
  warning: {
    container: 'border-kd-warning/40 bg-kd-warning-soft/70',
    iconWrap: 'bg-kd-warning/15 text-kd-warning',
    title: 'text-kd-warning',
  },
  info: {
    container: 'border-kd-primary/35 bg-kd-primary-soft/70',
    iconWrap: 'bg-kd-primary/15 text-kd-primary',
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
      className={`flex items-start gap-3.5 rounded-control border p-4 transition-colors duration-150 ${styles.container}`}
    >
      <div
        className={`flex h-9 w-9 shrink-0 items-center justify-center rounded-lg ${styles.iconWrap}`}
      >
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

      <div className="min-w-0 flex-1 space-y-1">
        <p className={`text-sm font-semibold ${styles.title}`}>{title}</p>
        <p className="text-xs leading-relaxed text-kd-text">{message}</p>

        {actionLabel && onAction ? (
          <div className="pt-2">
            <button
              type="button"
              onClick={onAction}
              className="inline-flex items-center rounded-lg border border-kd-border-strong bg-kd-surface px-3 py-1.5 text-xs font-semibold text-kd-text transition-colors duration-150 hover:bg-kd-elevated"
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
          className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-md text-kd-text-muted transition-colors duration-150 hover:bg-kd-surface/70 hover:text-kd-text"
        >
          <X className="h-3.5 w-3.5" strokeWidth={1.75} aria-hidden="true" />
        </button>
      ) : null}
    </div>
  );
}
