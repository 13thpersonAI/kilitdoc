import crypto from 'node:crypto';
import { KilitDocError } from './errors.js';
import { zeroize } from './memory.js';

export const AES_256_GCM_ALGORITHM = 'aes-256-gcm' as const;
export const AES_256_KEY_LENGTH = 32; // 256-bit
export const AES_GCM_NONCE_LENGTH = 12; // 96-bit
export const AES_GCM_AUTH_TAG_LENGTH = 16; // 128-bit
export const SHA256_HEX_LENGTH = 64;

const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;

export interface AesGcmEncryptionResult {
  readonly nonce: Buffer;
  readonly ciphertext: Buffer;
  readonly authTag: Buffer;
}

export function generateNonce(): Buffer {
  return crypto.randomBytes(AES_GCM_NONCE_LENGTH);
}

/**
 * NIST SP 800-38D uyumlu AES-256-GCM AEAD şifreleme.
 * Nonce verilmezse CSPRNG ile 12 baytlık benzersiz değer üretir; AAD zorunlu bağlanır.
 */
export function encryptAes256Gcm(
  key: Buffer | Uint8Array,
  plaintext: Buffer | Uint8Array,
  aad: Buffer | Uint8Array,
  nonce?: Buffer | Uint8Array,
): AesGcmEncryptionResult {
  if (key.byteLength !== AES_256_KEY_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `AES-256-GCM anahtarı tam olarak ${AES_256_KEY_LENGTH} bayt olmalıdır.`,
    );
  }

  const effectiveNonce = nonce ?? generateNonce();
  if (effectiveNonce.byteLength !== AES_GCM_NONCE_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `AES-256-GCM nonce değeri tam olarak ${AES_GCM_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }

  const cipher = crypto.createCipheriv(
    AES_256_GCM_ALGORITHM,
    key,
    effectiveNonce,
    { authTagLength: AES_GCM_AUTH_TAG_LENGTH },
  );
  cipher.setAAD(aad);

  const encryptedPart = cipher.update(plaintext);
  const finalPart = cipher.final();
  const ciphertext =
    finalPart.byteLength === 0
      ? encryptedPart
      : Buffer.concat([encryptedPart, finalPart]);

  const authTag = cipher.getAuthTag();
  if (authTag.byteLength !== AES_GCM_AUTH_TAG_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Üretilen GCM kimlik doğrulama etiketi beklenen 16 bayt uzunluğunda değil.',
    );
  }

  return {
    nonce: Buffer.from(effectiveNonce),
    ciphertext,
    authTag,
  };
}

/**
 * NIST SP 800-38D uyumlu AES-256-GCM AEAD çözme ve bütünlük doğrulama.
 * Doğrulama başarısız olursa kısmi düz metin tamponlarını anında sıfırlar ve AUTH_FAILED fırlatır.
 */
export function decryptAes256Gcm(
  key: Buffer | Uint8Array,
  nonce: Buffer | Uint8Array,
  ciphertext: Buffer | Uint8Array,
  authTag: Buffer | Uint8Array,
  aad: Buffer | Uint8Array,
): Buffer {
  if (key.byteLength !== AES_256_KEY_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `AES-256-GCM anahtarı tam olarak ${AES_256_KEY_LENGTH} bayt olmalıdır.`,
    );
  }
  if (nonce.byteLength !== AES_GCM_NONCE_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      `AES-256-GCM nonce değeri tam olarak ${AES_GCM_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }
  if (authTag.byteLength !== AES_GCM_AUTH_TAG_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      `AES-256-GCM doğrulama etiketi tam olarak ${AES_GCM_AUTH_TAG_LENGTH} bayt olmalıdır.`,
    );
  }

  const decipher = crypto.createDecipheriv(
    AES_256_GCM_ALGORITHM,
    key,
    nonce,
    { authTagLength: AES_GCM_AUTH_TAG_LENGTH },
  );
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  let decryptedPart: Buffer | null = null;
  let finalPart: Buffer | null = null;

  try {
    decryptedPart = decipher.update(ciphertext);
    finalPart = decipher.final();
    if (finalPart.byteLength === 0) {
      return decryptedPart;
    }
    const combined = Buffer.concat([decryptedPart, finalPart]);
    zeroize(decryptedPart, finalPart);
    return combined;
  } catch {
    zeroize(decryptedPart, finalPart);
    throw new KilitDocError(
      'AUTH_FAILED',
      'Kimlik doğrulama başarısız: anahtar hatalı veya dosya bütünlüğü bozulmuş.',
    );
  }
}

export function computeSha256(data: Buffer | Uint8Array): Buffer {
  return crypto.createHash('sha256').update(data).digest();
}

export function computeSha256Hex(data: Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/**
 * Sabit zamanlı bayt tamponu karşılaştırması (`crypto.timingSafeEqual`).
 */
export function constantTimeEqual(
  a: Buffer | Uint8Array,
  b: Buffer | Uint8Array,
): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }
  if (a.byteLength === 0) {
    return true;
  }
  return crypto.timingSafeEqual(a, b);
}

/**
 * İki 64 karakterlik SHA-256 hex özetini sabit zamanlı olarak karşılaştırır.
 */
export function constantTimeSha256HexEqual(
  hexA: string,
  hexB: string,
): boolean {
  if (
    hexA.length !== SHA256_HEX_LENGTH ||
    hexB.length !== SHA256_HEX_LENGTH ||
    !HEX_64_REGEX.test(hexA) ||
    !HEX_64_REGEX.test(hexB)
  ) {
    return false;
  }

  const bufA = Buffer.from(hexA, 'hex');
  const bufB = Buffer.from(hexB, 'hex');
  try {
    return constantTimeEqual(bufA, bufB);
  } finally {
    zeroize(bufA, bufB);
  }
}
