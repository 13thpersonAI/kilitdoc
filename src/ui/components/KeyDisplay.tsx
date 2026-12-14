import { Fragment } from 'react';
import { splitKeyIntoBlocks } from '../utils/uiHelpers';

interface KeyDisplayProps {
  readonly rawKey: string;
  readonly blockSize?: number;
  readonly entropyBits?: number;
}

export function KeyDisplay({
  rawKey,
  blockSize = 4,
  entropyBits,
}: KeyDisplayProps) {
  const blocks = splitKeyIntoBlocks(rawKey, blockSize);

  return (
    <div className="space-y-2.5">
      <div
        className="rounded-control border border-kd-border-strong bg-kd-bg/90 p-4 shadow-inner"
        aria-label={`Tek seferlik ${rawKey.length} karakterlik erişim anahtarı, 4 karakterlik bloklar halinde`}
      >
        <div className="flex flex-wrap items-center justify-center gap-y-2.5">
          {blocks.map((block, index) => (
            <Fragment key={`${index}-${block.length}`}>
              <span className="kd-key-mono inline-flex items-center justify-center rounded-lg border border-kd-border bg-kd-surface px-3 py-2 text-lg font-semibold text-kd-text shadow-xs select-all sm:text-xl">
                {block}
              </span>
              {index < blocks.length - 1 ? (
                <span
                  aria-hidden="true"
                  className="px-1.5 font-mono text-sm font-semibold text-kd-text-muted select-none"
                >
                  -
                </span>
              ) : null}
            </Fragment>
          ))}
        </div>
      </div>

      <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-kd-text-muted">
        <span>
          Görsel okunabilirlik için 4&apos;lü bloklara ayrılmıştır; kopyalama
          işlemi ayraç olmadan temiz ham anahtarı kopyalar.
        </span>
        <span className="font-mono font-medium text-kd-text tabular-nums">
          {rawKey.length} karakter
          {typeof entropyBits === 'number'
            ? ` · ${entropyBits.toFixed(1)} bit`
            : ''}
        </span>
      </div>
    </div>
  );
}
