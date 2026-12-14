import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

export const ONE_MB_BYTES = 1 * 1024 * 1024;
export const TEN_MB_BYTES = 10 * 1024 * 1024;
export const TWENTY_FIVE_MB_BYTES = 25 * 1024 * 1024;

const PDF_SYNTHETIC_PREFIX = Buffer.from(
  '%PDF-1.4\n%KilitDoc-Synthetic-Benchmark-Payload\n',
  'ascii',
);
const PDF_SYNTHETIC_SUFFIX = Buffer.from('\n%%EOF\n', 'ascii');

/**
 * Çalışma zamanında deterministik sentetik ikili tampon üretir.
 * Depoda 25 MB gibi büyük statik dosyalar tutmamak için xorshift32 tabanlı
 * hızlı ve tekrarlanabilir dolgu uygular (kriptografik amaçlı değildir;
 * yalnızca kıyaslama/yük test verisi üretir ve Math.random() kullanmaz).
 */
export function createDeterministicBuffer(
  sizeBytes: number,
  seed = 0x4b444f43,
): Buffer {
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes < 0) {
    throw new RangeError('sizeBytes negatif olmayan güvenli bir tamsayı olmalıdır.');
  }

  const out = Buffer.allocUnsafe(sizeBytes);
  if (sizeBytes === 0) {
    return out;
  }

  let state = seed >>> 0;
  if (state === 0) {
    state = 0x9e3779b9;
  }

  const wordCount = Math.floor(sizeBytes / 4);
  const words = new Uint32Array(out.buffer, out.byteOffset, wordCount);
  for (let i = 0; i < wordCount; i += 1) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    words[i] = state >>> 0;
  }

  let tailOffset = wordCount * 4;
  while (tailOffset < sizeBytes) {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    out[tailOffset] = state & 0xff;
    tailOffset += 1;
  }

  return out;
}

/**
 * Geçerli `%PDF-1.4` sihirli başlığı ve `%%EOF` bitişi taşıyan deterministik
 * sentetik PDF tamponu üretir (ör. 1 MB, 10 MB, 25 MB kıyaslama testleri).
 */
export function createSyntheticPdfBuffer(
  sizeBytes: number,
  seed = 0x50444631,
): Buffer {
  const minRequired =
    PDF_SYNTHETIC_PREFIX.byteLength + PDF_SYNTHETIC_SUFFIX.byteLength;
  if (!Number.isSafeInteger(sizeBytes) || sizeBytes < minRequired) {
    throw new RangeError(
      `Sentetik PDF tamponu en az ${minRequired} bayt olmalıdır.`,
    );
  }

  const buf = createDeterministicBuffer(sizeBytes, seed);
  PDF_SYNTHETIC_PREFIX.copy(buf, 0);
  PDF_SYNTHETIC_SUFFIX.copy(
    buf,
    sizeBytes - PDF_SYNTHETIC_SUFFIX.byteLength,
  );
  return buf;
}

export function create1MbSyntheticBuffer(): Buffer {
  return createSyntheticPdfBuffer(ONE_MB_BYTES, 0x01010101);
}

export function create10MbSyntheticBuffer(): Buffer {
  return createSyntheticPdfBuffer(TEN_MB_BYTES, 0x0a0a0a0a);
}

export function create25MbSyntheticBuffer(): Buffer {
  return createSyntheticPdfBuffer(TWENTY_FIVE_MB_BYTES, 0x19191919);
}

export interface TempSyntheticFileHandle {
  readonly dirPath: string;
  readonly filePath: string;
  readonly sizeBytes: number;
  cleanup: () => Promise<void>;
}

/**
 * Çalışma zamanında üretilen sentetik veriyi geçici bir dizine yazar ve
 * test bitiminde (`afterAll` / `afterEach`) güvenle temizlemek için tutamak döner.
 */
export async function writeTempSyntheticFile(
  fileName: string,
  buffer: Buffer,
): Promise<TempSyntheticFileHandle> {
  const dirPath = await fs.mkdtemp(path.join(os.tmpdir(), 'kilitdoc-synth-'));
  const filePath = path.join(dirPath, fileName);
  await fs.writeFile(filePath, buffer);

  return {
    dirPath,
    filePath,
    sizeBytes: buffer.byteLength,
    cleanup: async () => {
      await fs.rm(dirPath, { recursive: true, force: true });
    },
  };
}
