import { useMemo } from 'react';
import { generateQrMatrix } from '../../shared/qrMatrix';

const QR_QUIET_ZONE_MODULES = 4;

interface QrCodeSvgProps {
  readonly value: string;
  readonly size?: number;
  readonly className?: string;
  readonly ariaLabel?: string;
}

interface ComputedQrSvg {
  readonly viewBoxSize: number;
  readonly pathData: string;
  readonly version: number;
}

function buildQrSvgPath(
  modules: ReadonlyArray<ReadonlyArray<boolean>>,
  quietZone: number,
): string {
  const segments: string[] = [];
  const size = modules.length;

  for (let row = 0; row < size; row += 1) {
    const modRow = modules[row];
    if (!modRow) {
      continue;
    }
    for (let col = 0; col < size; col += 1) {
      if (modRow[col] === true) {
        segments.push(`M${col + quietZone} ${row + quietZone}h1v1h-1z`);
      }
    }
  }

  return segments.join('');
}

export function QrCodeSvg({
  value,
  size = 184,
  className,
  ariaLabel = 'Tek seferlik erişim anahtarı QR kodu',
}: QrCodeSvgProps) {
  const computed = useMemo<ComputedQrSvg | null>(() => {
    if (!value) {
      return null;
    }
    try {
      const matrix = generateQrMatrix(value);
      const viewBoxSize = matrix.size + QR_QUIET_ZONE_MODULES * 2;
      const pathData = buildQrSvgPath(matrix.modules, QR_QUIET_ZONE_MODULES);
      return {
        viewBoxSize,
        pathData,
        version: matrix.version,
      };
    } catch {
      return null;
    }
  }, [value]);

  if (!computed) {
    return (
      <div
        role="alert"
        className="flex items-center justify-center rounded-lg border border-kd-border bg-kd-surface-subtle p-4 text-center text-xs text-kd-text-muted"
        style={{ width: size, height: size }}
      >
        QR kod oluşturulamadı.
      </div>
    );
  }

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${computed.viewBoxSize} ${computed.viewBoxSize}`}
      shapeRendering="crispEdges"
      role="img"
      aria-label={ariaLabel}
      data-qr-version={computed.version}
      className={
        className ??
        'block shrink-0 rounded-lg border border-kd-border-strong bg-white shadow-xs'
      }
    >
      <rect
        x={0}
        y={0}
        width={computed.viewBoxSize}
        height={computed.viewBoxSize}
        fill="#ffffff"
      />
      <path d={computed.pathData} fill="#000000" />
    </svg>
  );
}
