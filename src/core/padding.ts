import crypto from 'node:crypto';
import { KilitDocError } from './errors.js';
import { zeroize } from './memory.js';

/**
 * PADME minimum taban boyutu (4 KiB): 4096 bayttan küçük tüm dosyalar
 * en az 4096 bayta tamamlanarak gerçek belge boyutu tamamen gizlenir.
 */
export const PADME_MIN_FLOOR = 4096;

/**
 * PurBs PADME kriptografik boyut gizleme algoritması (Nikander et al.).
 *
 * - `originalSize <= minFloor` ise `minFloor` (varsayılan 4096 bayt) döner.
 * - Daha büyük dosyalarda logaritmik basamaklara yuvarlar (`<= ~%12` azami ek yük).
 * - Büyük dosyalar için 32-bit taşmayı önlemek üzere `BigInt` bit maskesi kullanır.
 */
export function computePadmePaddedLength(
  originalSize: number,
  minFloor: number = PADME_MIN_FLOOR,
): number {
  if (
    typeof originalSize !== 'number' ||
    !Number.isSafeInteger(originalSize) ||
    originalSize < 0
  ) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'PADME boyut hesabı için orijinal boyut negatif olmayan geçerli bir tamsayı olmalıdır.',
    );
  }

  if (
    typeof minFloor !== 'number' ||
    !Number.isSafeInteger(minFloor) ||
    minFloor < 0
  ) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      'PADME minimum taban boyutu geçersiz.',
    );
  }

  if (originalSize <= minFloor) {
    return minFloor;
  }

  const e = Math.floor(Math.log2(originalSize));
  const s = Math.floor(Math.log2(e)) + 1;
  const lastBits = e - s;

  if (lastBits <= 0) {
    return Math.max(minFloor, originalSize);
  }

  const bigLen = BigInt(originalSize);
  const bitMask = (1n << BigInt(lastBits)) - 1n;
  const paddedBig = (bigLen + bitMask) & ~bitMask;

  if (paddedBig > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new KilitDocError(
      'FILE_TOO_LARGE',
      'PADME dolgu sonrası boyut güvenli tamsayı sınırını aşıyor.',
    );
  }

  const paddedLength = Number(paddedBig);
  return paddedLength < minFloor ? minFloor : paddedLength;
}

/**
 * Düz metin tamponunu PurBs PADME hedefine kadar `crypto.randomBytes` (CSPRNG)
 * ile doldurur. Orijinal tampon değiştirilmez.
 */
export function padPayloadBytes(plaintext: Buffer | Uint8Array): Buffer {
  const originalSize = plaintext.byteLength;
  const targetLength = computePadmePaddedLength(originalSize);
  const padLength = targetLength - originalSize;

  const out = Buffer.alloc(targetLength);
  if (originalSize > 0) {
    out.set(plaintext, 0);
  }

  if (padLength > 0) {
    const randomPad = crypto.randomBytes(padLength);
    try {
      out.set(randomPad, originalSize);
    } finally {
      zeroize(randomPad);
    }
  }

  return out;
}

/**
 * PADME dolgulu tampondan kesin `originalSize` sınır doğrulamasıyla
 * orijinal veriyi bayt-bayt geri çıkarır.
 */
export function unpadPayloadBytes(
  padded: Buffer | Uint8Array,
  originalSize: number,
): Buffer {
  if (
    typeof originalSize !== 'number' ||
    !Number.isSafeInteger(originalSize) ||
    originalSize < 0
  ) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'PADME dolgu kaldırma için orijinal boyut bilgisi geçersiz.',
    );
  }

  if (padded.byteLength < originalSize) {
    throw new KilitDocError(
      'INTEGRITY_MISMATCH',
      'Dolgulu yük uzunluğu bildirilen orijinal belge boyutundan küçük.',
    );
  }

  const result = Buffer.alloc(originalSize);
  if (originalSize > 0) {
    result.set(padded.subarray(0, originalSize), 0);
  }
  return result;
}
