export type SensitiveBuffer = Buffer | Uint8Array;

/**
 * Verilen hassas bellek tamponlarının yalnızca kendi bayt aralığını sıfırlar.
 * Node.js Buffer havuzundaki (slab) diğer dilimlere dokunmadan güvenli temizleme yapar.
 */
export function zeroize(
  ...buffers: ReadonlyArray<SensitiveBuffer | null | undefined>
): void {
  for (const buffer of buffers) {
    if (buffer !== null && buffer !== undefined && buffer.byteLength > 0) {
      buffer.fill(0);
    }
  }
}

/**
 * Hassas tamponu verilen asenkron veya senkron işlem boyunca kullandırır ve
 * işlem hata fırlatsa dahi `finally` bloğunda tamponu mutlaka sıfırlar.
 */
export async function withZeroized<TBuffer extends SensitiveBuffer, TResult>(
  buffer: TBuffer,
  fn: (buf: TBuffer) => TResult | Promise<TResult>,
): Promise<TResult> {
  try {
    return await fn(buffer);
  } finally {
    zeroize(buffer);
  }
}

/**
 * Senkron işlemler için `try/finally` garantili tampon sıfırlama yardımcısı.
 */
export function withZeroizedSync<TBuffer extends SensitiveBuffer, TResult>(
  buffer: TBuffer,
  fn: (buf: TBuffer) => TResult,
): TResult {
  try {
    return fn(buffer);
  } finally {
    zeroize(buffer);
  }
}

/**
 * Hassas bir dizgiyi (ör. tek seferlik erişim anahtarı) Node.js paylaşımlı Buffer havuzundan
 * bağımsız, doğrudan sıfırlanabilir yeni bir UTF-8 Buffer'a dönüştürür.
 */
export function stringToSensitiveBuffer(value: string): Buffer {
  const byteLength = Buffer.byteLength(value, 'utf8');
  const buffer = Buffer.alloc(byteLength);
  if (byteLength > 0) {
    buffer.write(value, 0, byteLength, 'utf8');
  }
  return buffer;
}
