import { Check, Loader2 } from 'lucide-react';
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

const ENCRYPT_STAGES: readonly OperationStage[] = [
  'reading',
  'deriving-key',
  'encrypting',
  'writing',
  'done',
];

const DECRYPT_STAGES: readonly OperationStage[] = [
  'reading',
  'deriving-key',
  'decrypting',
  'writing',
  'done',
];

export function ProgressPanel({
  mode,
  progress,
  fileName,
}: ProgressPanelProps) {
  const stages = mode === 'encrypt' ? ENCRYPT_STAGES : DECRYPT_STAGES;
  const activeStage: OperationStage = progress?.stage ?? 'reading';
  const activeIndex = Math.max(0, stages.indexOf(activeStage));
  const safePercent = Math.min(100, Math.max(5, progress?.percent ?? 12));
  const stageInfo = getProgressStageInfo(activeStage, mode);

  return (
    <section
      aria-live="polite"
      aria-busy={activeStage !== 'done'}
      className="space-y-5 rounded-control border border-kd-primary/35 bg-kd-elevated p-5 shadow-elevated"
    >
      <div className="flex items-start justify-between gap-4">
        <div className="flex items-start gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-control bg-kd-primary-soft text-kd-primary">
            <Loader2
              className="h-5 w-5 animate-spin motion-reduce:animate-none"
              strokeWidth={1.75}
              aria-hidden="true"
            />
          </div>
          <div className="min-w-0">
            <h3 className="text-sm font-semibold text-kd-text">
              {stageInfo.label}
            </h3>
            <p className="mt-0.5 text-xs text-kd-text-muted">
              {stageInfo.detail}
            </p>
            <p className="mt-1 truncate font-mono text-xs text-kd-text-muted">
              {fileName}
            </p>
          </div>
        </div>

        <span className="shrink-0 rounded-pill border border-kd-border bg-kd-surface px-2.5 py-1 font-mono text-xs font-semibold text-kd-primary tabular-nums">
          %{safePercent}
        </span>
      </div>

      <div
        role="progressbar"
        aria-label={stageInfo.label}
        aria-valuenow={safePercent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-2 w-full overflow-hidden rounded-full bg-kd-surface-subtle"
      >
        <div
          className="h-full rounded-full bg-kd-primary transition-[width] duration-200 ease-out"
          style={{ width: `${safePercent}%` }}
        />
      </div>

      <ol className="grid grid-cols-5 gap-2">
        {stages.map((stage, index) => {
          const info = getProgressStageInfo(stage, mode);
          const isCompleted = index < activeIndex || activeStage === 'done';
          const isCurrent = index === activeIndex && activeStage !== 'done';

          return (
            <li
              key={stage}
              className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition-colors duration-150 ${
                isCompleted
                  ? 'border-kd-success/35 bg-kd-success-soft/60 text-kd-success'
                  : isCurrent
                    ? 'border-kd-primary/50 bg-kd-primary-soft/70 text-kd-text'
                    : 'border-kd-border bg-kd-surface/60 text-kd-text-muted'
              }`}
            >
              {isCompleted ? (
                <Check
                  className="h-3 w-3 shrink-0"
                  strokeWidth={2.25}
                  aria-hidden="true"
                />
              ) : (
                <span
                  className={`h-1.5 w-1.5 shrink-0 rounded-full ${
                    isCurrent ? 'bg-kd-primary' : 'bg-kd-border-strong'
                  }`}
                  aria-hidden="true"
                />
              )}
              <span className="truncate">{info.label}</span>
            </li>
          );
        })}
      </ol>
    </section>
  );
}
