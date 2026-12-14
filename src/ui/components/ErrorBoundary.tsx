import { Component, type ErrorInfo, type ReactNode } from 'react';
import { AlertTriangle, RotateCcw } from 'lucide-react';

interface ErrorBoundaryProps {
  readonly children: ReactNode;
}

interface ErrorBoundaryState {
  readonly hasError: boolean;
}

export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  public override state: ErrorBoundaryState = {
    hasError: false,
  };

  public static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  public override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // Güvenlik ilkesi gereği hassas iç durum veya yığın bilgisi günlüğe yazılmaz.
  }

  private readonly handleReset = (): void => {
    this.setState({ hasError: false });
  };

  public override render(): ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    return (
      <div className="flex min-h-screen items-center justify-center bg-kd-bg p-6 text-kd-text">
        <section
          role="alert"
          className="w-full max-w-lg rounded-card border border-kd-border bg-kd-surface p-8 shadow-sm"
        >
          <div className="flex items-start gap-4">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-control bg-kd-danger-soft text-kd-danger">
              <AlertTriangle className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
            </div>
            <div className="space-y-2">
              <h1 className="text-lg font-semibold tracking-tight">
                Arayüzde beklenmeyen bir durum oluştu
              </h1>
              <p className="text-sm leading-relaxed text-kd-text-muted">
                Güvenliğiniz için oturum durumu sıfırlandı ve hiçbir belge veya anahtar
                diske kaydedilmedi. Çalışmaya devam etmek için arayüzü yeniden
                başlatabilirsiniz.
              </p>
            </div>
          </div>

          <div className="mt-6 flex justify-end">
            <button
              type="button"
              onClick={this.handleReset}
              className="inline-flex items-center gap-2 rounded-control bg-kd-primary px-4 py-2.5 text-sm font-semibold text-kd-primary-fg transition-colors hover:bg-kd-primary-hover"
            >
              <RotateCcw className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
              Arayüzü Yeniden Başlat
            </button>
          </div>
        </section>
      </div>
    );
  }
}
