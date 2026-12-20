import crypto from 'node:crypto';
import {
  rfc8439DecryptChaCha20Poly1305,
  rfc8439EncryptChaCha20Poly1305,
} from './chacha20poly1305.js';
import { KilitDocError } from './errors.js';
import { ARGON2ID_SALT_LENGTH, deriveSubkeysHkdfSha512 } from './kdf.js';
import { zeroize } from './memory.js';

let nativeChaChaSupported: boolean | null = null;

function isNativeChaCha20Poly1305Supported(): boolean {
  if (nativeChaChaSupported === null) {
    nativeChaChaSupported = crypto
      .getCiphers()
      .includes(CHACHA20_POLY1305_ALGORITHM);
  }
  return nativeChaChaSupported;
}

export const AES_256_GCM_ALGORITHM = 'aes-256-gcm' as const;
export const CHACHA20_POLY1305_ALGORITHM = 'chacha20-poly1305' as const;
export const AES_256_KEY_LENGTH = 32; // 256-bit
export const AES_GCM_NONCE_LENGTH = 12; // 96-bit
export const AES_GCM_AUTH_TAG_LENGTH = 16; // 128-bit
export const CHACHA20_KEY_LENGTH = 32; // 256-bit
export const CHACHA20_NONCE_LENGTH = 12; // 96-bit
export const CHACHA20_AUTH_TAG_LENGTH = 16; // 128-bit
export const SHA256_HEX_LENGTH = 64;

const CASCADE_HKDF_INFO_AES_KEY = 'kilitdoc-v2-cascade-aes-256-gcm-key';
const CASCADE_HKDF_INFO_CHACHA_KEY = 'kilitdoc-v2-cascade-chacha20-poly1305-key';
const CASCADE_HKDF_INFO_CHACHA_NONCE =
  'kilitdoc-v2-cascade-chacha20-poly1305-nonce';

const HEX_64_REGEX = /^[0-9a-fA-F]{64}$/;

export interface AesGcmEncryptionResult {
  readonly nonce: Buffer;
  readonly ciphertext: Buffer;
  readonly authTag: Buffer;
}

export interface CascadeEncryptionResult {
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

interface CascadeDerivedMaterial {
  readonly aesKey: Buffer;
  readonly chachaKey: Buffer;
  readonly chachaNonce: Buffer;
}

function deriveCascadeMaterial(
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  primaryNonce: Buffer | Uint8Array,
): CascadeDerivedMaterial {
  if (masterKey.byteLength !== AES_256_KEY_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `Çift kaskad ana anahtarı tam olarak ${AES_256_KEY_LENGTH} bayt olmalıdır.`,
    );
  }
  if (salt.byteLength !== ARGON2ID_SALT_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `Çift kaskad tuzu tam olarak ${ARGON2ID_SALT_LENGTH} bayt olmalıdır.`,
    );
  }
  if (primaryNonce.byteLength !== AES_GCM_NONCE_LENGTH) {
    throw new KilitDocError(
      'INVALID_FORMAT',
      `Çift kaskad birincil nonce değeri tam olarak ${AES_GCM_NONCE_LENGTH} bayt olmalıdır.`,
    );
  }

  let aesKey: Buffer | null = null;
  let chachaKey: Buffer | null = null;
  let chachaNonce: Buffer | null = null;

  try {
    aesKey = deriveSubkeysHkdfSha512(
      masterKey,
      salt,
      CASCADE_HKDF_INFO_AES_KEY,
      AES_256_KEY_LENGTH,
    );
    chachaKey = deriveSubkeysHkdfSha512(
      masterKey,
      salt,
      CASCADE_HKDF_INFO_CHACHA_KEY,
      CHACHA20_KEY_LENGTH,
    );
    chachaNonce = deriveSubkeysHkdfSha512(
      masterKey,
      salt,
      CASCADE_HKDF_INFO_CHACHA_NONCE,
      CHACHA20_NONCE_LENGTH,
    );

    // Birincil nonce ile XOR ederek oturum bazında benzersiz 96-bit ChaCha20 nonce üret
    for (let i = 0; i < CHACHA20_NONCE_LENGTH; i += 1) {
      chachaNonce[i] = (chachaNonce[i] ?? 0) ^ (primaryNonce[i] ?? 0);
    }

    return { aesKey, chachaKey, chachaNonce };
  } catch (error: unknown) {
    zeroize(aesKey, chachaKey, chachaNonce);
    throw error;
  }
}

/**
 * Çift Kaskad AEAD şifreleme:
 * - HKDF-SHA-512 ile `aesKey`, `chachaKey` ve `chachaNonce` (primaryNonce XOR) ayrıştırılır.
 * - İç Katman (Katman 1): `AES-256-GCM(aesKey, primaryNonce, plaintext, aad)` -> `[innerCiphertext || innerTag(16B)]`
 * - Dış Katman (Katman 2): `ChaCha20-Poly1305(chachaKey, chachaNonce, innerBundle, aad)` -> `{ ciphertext, authTag(16B) }`
 */
export function encryptCascadeAesChaCha(
  plaintext: Buffer | Uint8Array,
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  primaryNonce: Buffer | Uint8Array,
  aad: Buffer | Uint8Array,
): CascadeEncryptionResult {
  const { aesKey, chachaKey, chachaNonce } = deriveCascadeMaterial(
    masterKey,
    salt,
    primaryNonce,
  );

  let innerCiphertext: Buffer | null = null;
  let innerTag: Buffer | null = null;
  let innerBundle: Buffer | null = null;

  try {
    const inner = encryptAes256Gcm(aesKey, plaintext, aad, primaryNonce);
    innerCiphertext = inner.ciphertext;
    innerTag = inner.authTag;

    innerBundle = Buffer.alloc(
      innerCiphertext.byteLength + AES_GCM_AUTH_TAG_LENGTH,
    );
    innerBundle.set(innerCiphertext, 0);
    innerBundle.set(innerTag, innerCiphertext.byteLength);

    let outerCiphertext: Buffer;
    let outerAuthTag: Buffer;

    if (isNativeChaCha20Poly1305Supported()) {
      const outerCipher = crypto.createCipheriv(
        CHACHA20_POLY1305_ALGORITHM,
        chachaKey,
        chachaNonce,
        { authTagLength: CHACHA20_AUTH_TAG_LENGTH },
      );
      outerCipher.setAAD(aad, { plaintextLength: innerBundle.byteLength });

      const outerPart = outerCipher.update(innerBundle);
      const outerFinal = outerCipher.final();
      outerCiphertext =
        outerFinal.byteLength === 0
          ? outerPart
          : Buffer.concat([outerPart, outerFinal]);
      outerAuthTag = outerCipher.getAuthTag();
    } else {
      const rfcRes = rfc8439EncryptChaCha20Poly1305(
        chachaKey,
        chachaNonce,
        innerBundle,
        aad,
      );
      outerCiphertext = rfcRes.ciphertext;
      outerAuthTag = rfcRes.authTag;
    }

    if (outerAuthTag.byteLength !== CHACHA20_AUTH_TAG_LENGTH) {
      throw new KilitDocError(
        'CORRUPTED_CONTAINER',
        'Üretilen ChaCha20-Poly1305 doğrulama etiketi beklenen 16 bayt uzunluğunda değil.',
      );
    }

    return {
      nonce: Buffer.from(primaryNonce),
      ciphertext: outerCiphertext,
      authTag: outerAuthTag,
    };
  } finally {
    zeroize(
      aesKey,
      chachaKey,
      chachaNonce,
      innerCiphertext,
      innerTag,
      innerBundle,
    );
  }
}

/**
 * Çift Kaskad AEAD çözme ve çift katmanlı kimlik doğrulama:
 * 1) Dış Katman `ChaCha20-Poly1305` doğrulanır ve çözülür.
 * 2) İç Katman `AES-256-GCM` doğrulanır ve çözülür.
 * Herhangi bir katman başarısızsa tüm ara tamponlar ve türetilmiş anahtarlar `zeroize` edilip `AUTH_FAILED` fırlatılır.
 */
export function decryptCascadeAesChaCha(
  ciphertext: Buffer | Uint8Array,
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  primaryNonce: Buffer | Uint8Array,
  outerAuthTag: Buffer | Uint8Array,
  aad: Buffer | Uint8Array,
): Buffer {
  if (outerAuthTag.byteLength !== CHACHA20_AUTH_TAG_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      `ChaCha20-Poly1305 doğrulama etiketi tam olarak ${CHACHA20_AUTH_TAG_LENGTH} bayt olmalıdır.`,
    );
  }
  if (ciphertext.byteLength < AES_GCM_AUTH_TAG_LENGTH) {
    throw new KilitDocError(
      'CORRUPTED_CONTAINER',
      'Çift kaskad şifreli yük uzunluğu iç doğrulama etiketini barındırmak için yetersiz.',
    );
  }

  const { aesKey, chachaKey, chachaNonce } = deriveCascadeMaterial(
    masterKey,
    salt,
    primaryNonce,
  );

  let outerPart: Buffer | null = null;
  let outerFinal: Buffer | null = null;
  let innerBundle: Buffer | null = null;

  try {
    if (isNativeChaCha20Poly1305Supported()) {
      const outerDecipher = crypto.createDecipheriv(
        CHACHA20_POLY1305_ALGORITHM,
        chachaKey,
        chachaNonce,
        { authTagLength: CHACHA20_AUTH_TAG_LENGTH },
      );
      outerDecipher.setAAD(aad, { plaintextLength: ciphertext.byteLength });
      outerDecipher.setAuthTag(outerAuthTag);

      try {
        outerPart = outerDecipher.update(ciphertext);
        outerFinal = outerDecipher.final();
        if (outerFinal.byteLength === 0) {
          innerBundle = outerPart;
          outerPart = null;
        } else {
          innerBundle = Buffer.concat([outerPart, outerFinal]);
          zeroize(outerPart, outerFinal);
          outerPart = null;
          outerFinal = null;
        }
      } catch {
        throw new KilitDocError(
          'AUTH_FAILED',
          'Kimlik doğrulama başarısız: anahtar hatalı veya dosya bütünlüğü bozulmuş.',
        );
      }
    } else {
      innerBundle = rfc8439DecryptChaCha20Poly1305(
        chachaKey,
        chachaNonce,
        ciphertext,
        outerAuthTag,
        aad,
      );
    }

    if (innerBundle.byteLength < AES_GCM_AUTH_TAG_LENGTH) {
      throw new KilitDocError(
        'AUTH_FAILED',
        'Kimlik doğrulama başarısız: iç katman doğrulama verisi bozulmuş.',
      );
    }

    const innerCipherLen = innerBundle.byteLength - AES_GCM_AUTH_TAG_LENGTH;
    const innerCiphertext = innerBundle.subarray(0, innerCipherLen);
    const innerTag = innerBundle.subarray(innerCipherLen);

    return decryptAes256Gcm(
      aesKey,
      primaryNonce,
      innerCiphertext,
      innerTag,
      aad,
    );
  } finally {
    zeroize(
      aesKey,
      chachaKey,
      chachaNonce,
      outerPart,
      outerFinal,
      innerBundle,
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
