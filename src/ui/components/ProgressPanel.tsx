import { Loader2 } from 'lucide-react';
import type {
  OperationProgress,
  OperationStage,
  SelectFileMode,
} from '../../shared/ipc-types';
import { getProgressStageInfo } from '../utils/uiHelpers';

interface ProgressPanelProps {
  readonly mode: SelectFileMode;
  readonly progress: OperationProgress | null;
  readonly fileName: string;
}

export function ProgressPanel({
  mode,
  progress,
  fileName,
}: ProgressPanelProps) {
  const activeStage: OperationStage = progress?.stage ?? 'reading';
  const safePercent = Math.min(100, Math.max(8, progress?.percent ?? 12));
  const stageInfo = getProgressStageInfo(activeStage, mode);

  return (
    <section
      aria-live="polite"
      aria-busy={activeStage !== 'done'}
      className="flex flex-col items-center py-8 text-center"
    >
      <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-kd-primary-soft text-kd-primary">
        <Loader2
          className="h-5 w-5 animate-spin motion-reduce:animate-none"
          strokeWidth={2}
          aria-hidden="true"
        />
      </div>

      <h3 className="mt-5 text-base font-semibold tracking-tight text-kd-text">
        {mode === 'encrypt' ? 'Dosyanız şifreleniyor…' : 'Dosyanız açılıyor…'}
      </h3>

      <p className="mt-1.5 text-sm text-kd-text-muted">{stageInfo.label}</p>

      <div className="mt-6 w-full max-w-xs space-y-2">
        <div
          role="progressbar"
          aria-label={stageInfo.label}
          aria-valuenow={safePercent}
          aria-valuemin={0}
          aria-valuemax={100}
          className="h-1.5 w-full overflow-hidden rounded-full bg-kd-elevated"
        >
          <div
            className="h-full rounded-full bg-kd-primary transition-[width] duration-200 ease-out"
            style={{ width: `${safePercent}%` }}
          />
        </div>

        {fileName ? (
          <p className="truncate text-xs text-kd-text-muted">{fileName}</p>
        ) : null}
      </div>
    </section>
  );
}
