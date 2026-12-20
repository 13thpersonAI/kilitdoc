import { Fragment } from 'react';
import { splitKeyIntoBlocks } from '../utils/uiHelpers';

interface KeyDisplayProps {
  readonly rawKey: string;
  readonly blockSize?: number;
}

export function KeyDisplay({ rawKey, blockSize = 4 }: KeyDisplayProps) {
  const blocks = splitKeyIntoBlocks(rawKey, blockSize);

  return (
    <div
      className="rounded-control border border-kd-border bg-kd-elevated px-4 py-5"
      aria-label={`${rawKey.length} karakterlik erişim şifresi, 4 karakterlik bloklar halinde`}
    >
      <div className="flex flex-wrap items-center justify-center gap-y-2">
        {blocks.map((block, index) => (
          <Fragment key={`${index}-${block.length}`}>
            <span className="kd-key-mono inline-flex items-center justify-center rounded-lg bg-kd-surface px-2.5 py-1.5 text-[17px] font-semibold text-kd-text ring-1 ring-kd-border select-all sm:text-[18px]">
              {block}
            </span>
            {index < blocks.length - 1 ? (
              <span
                aria-hidden="true"
                className="px-1 font-mono text-xs text-kd-text-muted/60 select-none"
              >
                –
              </span>
            ) : null}
          </Fragment>
        ))}
      </div>
    </div>
  );
}
