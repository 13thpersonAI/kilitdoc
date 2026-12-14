import { Check } from 'lucide-react';

export interface StepItem {
  readonly number: 1 | 2 | 3;
  readonly label: string;
}

interface StepIndicatorProps {
  readonly steps: readonly [StepItem, StepItem, StepItem];
  readonly currentStep: 1 | 2 | 3;
  readonly allCompleted?: boolean;
}

export function StepIndicator({
  steps,
  currentStep,
  allCompleted = false,
}: StepIndicatorProps) {
  return (
    <nav aria-label="İşlem adımları">
      <ol className="grid grid-cols-3 gap-2.5">
        {steps.map((step) => {
          const isCompleted = allCompleted || step.number < currentStep;
          const isActive = !allCompleted && step.number === currentStep;

          return (
            <li
              key={step.number}
              aria-current={isActive ? 'step' : undefined}
              className={`flex items-center gap-2.5 rounded-control border px-3.5 py-2.5 transition-colors duration-150 ${
                isActive
                  ? 'border-kd-primary/50 bg-kd-primary-soft/70 text-kd-text'
                  : isCompleted
                    ? 'border-kd-success/35 bg-kd-success-soft/50 text-kd-text'
                    : 'border-kd-border bg-kd-surface-subtle/60 text-kd-text-muted'
              }`}
            >
              <span
                className={`flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-xs font-semibold tabular-nums transition-colors duration-150 ${
                  isCompleted
                    ? 'bg-kd-success text-kd-primary-fg'
                    : isActive
                      ? 'bg-kd-primary text-kd-primary-fg'
                      : 'border border-kd-border-strong bg-kd-surface text-kd-text-muted'
                }`}
              >
                {isCompleted ? (
                  <Check className="h-3.5 w-3.5" strokeWidth={2.25} aria-hidden="true" />
                ) : (
                  step.number
                )}
              </span>

              <span className="truncate text-xs font-semibold">
                {step.number}. {step.label}
              </span>
            </li>
          );
        })}
      </ol>
    </nav>
  );
}
