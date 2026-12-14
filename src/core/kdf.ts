import crypto from 'node:crypto';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { KilitDocError, type KilitDocErrorCode } from './errors.js';

let nativeArgon2Supported: boolean | null = null;

function isArgon2UnsupportedError(err: unknown): boolean {
  if (typeof err !== 'object' || err === null) {
    return false;
  }
  const code = 'code' in err ? String((err as { code?: unknown }).code ?? '') : '';
  const message =
    'message' in err ? String((err as { message?: unknown }).message ?? '') : '';
  return (
    code === 'ERR_CRYPTO_ARGON2_NOT_SUPPORTED' ||
    /argon2.*not supported/i.test(message)
  );
}

async function deriveWithNobleArgon2id(
  passwordBuf: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  params: Argon2idParams,
): Promise<Buffer> {
  try {
    const derived = await argon2idAsync(passwordBuf, salt, {
      m: params.memoryKiB,
      t: params.iterations,
      p: params.parallelism,
      dkLen: params.dkLen,
      asyncTick: 10,
    });
    return Buffer.from(derived.buffer, derived.byteOffset, derived.byteLength);
  } catch {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'Argon2id anahtar türetme işlemi başarısız oldu.',
    );
  }
}

export interface Argon2idParams {
  readonly memoryKiB: number;
  readonly iterations: number;
  readonly parallelism: number;
  readonly dkLen: number;
}

export const ARGON2ID_DEFAULT_MEMORY_KIB = 65536; // 64 MiB (RFC 9106 / OWASP)
export const ARGON2ID_DEFAULT_ITERATIONS = 3;
export const ARGON2ID_DEFAULT_PARALLELISM = 1;
export const ARGON2ID_DERIVED_KEY_LENGTH = 32; // 256-bit
export const ARGON2ID_SALT_LENGTH = 16; // 128-bit

export const DEFAULT_ARGON2ID_PARAMS: Readonly<Argon2idParams> = Object.freeze({
  memoryKiB: ARGON2ID_DEFAULT_MEMORY_KIB,
  iterations: ARGON2ID_DEFAULT_ITERATIONS,
  parallelism: ARGON2ID_DEFAULT_PARALLELISM,
  dkLen: ARGON2ID_DERIVED_KEY_LENGTH,
});

/**
 * Kötü niyetli `.kdoc` başlıklarıyla aşırı RAM/CPU tüketimine (DoS) yol açabilecek
 * parametreleri engellemek için sıkı üst ve alt sınırlar.
 */
export const ARGON2ID_LIMITS = Object.freeze({
  minMemoryKiB: 32,
  maxMemoryKiB: 262144, // 256 MiB üst sınırı
  minIterations: 1,
  maxIterations: 10,
  minParallelism: 1,
  maxParallelism: 8,
  minDkLen: 16,
  maxDkLen: 64,
});

export function generateSalt(): Buffer {
  return crypto.randomBytes(ARGON2ID_SALT_LENGTH);
}

export function validateArgon2idParams(
  params: Argon2idParams,
  errorCode: KilitDocErrorCode = 'INVALID_KDF_PARAMS',
): void {
  const { memoryKiB, iterations, parallelism, dkLen } = params;

  if (
    !Number.isInteger(parallelism) ||
    parallelism < ARGON2ID_LIMITS.minParallelism ||
    parallelism > ARGON2ID_LIMITS.maxParallelism
  ) {
    throw new KilitDocError(
      errorCode,
      `Argon2id paralellik parametresi (${ARGON2ID_LIMITS.minParallelism}..${ARGON2ID_LIMITS.maxParallelism}) sınırları dışında.`,
    );
  }

  if (
    !Number.isInteger(iterations) ||
    iterations < ARGON2ID_LIMITS.minIterations ||
    iterations > ARGON2ID_LIMITS.maxIterations
  ) {
    throw new KilitDocError(
      errorCode,
      `Argon2id iterasyon parametresi (${ARGON2ID_LIMITS.minIterations}..${ARGON2ID_LIMITS.maxIterations}) sınırları dışında.`,
    );
  }

  const minRequiredMemory = Math.max(
    ARGON2ID_LIMITS.minMemoryKiB,
    8 * parallelism,
  );
  if (
    !Number.isInteger(memoryKiB) ||
    memoryKiB < minRequiredMemory ||
    memoryKiB > ARGON2ID_LIMITS.maxMemoryKiB
  ) {
    throw new KilitDocError(
      errorCode,
      `Argon2id bellek maliyeti (${minRequiredMemory}..${ARGON2ID_LIMITS.maxMemoryKiB} KiB) güvenlik sınırları dışında.`,
    );
  }

  if (
    !Number.isInteger(dkLen) ||
    dkLen < ARGON2ID_LIMITS.minDkLen ||
    dkLen > ARGON2ID_LIMITS.maxDkLen
  ) {
    throw new KilitDocError(
      errorCode,
      `Argon2id türetilen anahtar uzunluğu (${ARGON2ID_LIMITS.minDkLen}..${ARGON2ID_LIMITS.maxDkLen} bayt) sınırları dışında.`,
    );
  }
}

/**
 * Node.js v24.17.0 yerleşik asenkron `crypto.argon2('argon2id', ...)` API'si ile
 * libuv iş parçacığı havuzunda (Event Loop'u bloklamadan) 256-bit simetrik anahtar türetir.
 */
export function deriveKeyArgon2id(
  passwordBuf: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  params: Partial<Argon2idParams> = {},
): Promise<Buffer> {
  if (passwordBuf.byteLength === 0) {
    return Promise.reject(
      new KilitDocError(
        'INVALID_KDF_PARAMS',
        'Anahtar türetme için boş erişim anahtarı kabul edilemez.',
      ),
    );
  }

  if (salt.byteLength !== ARGON2ID_SALT_LENGTH) {
    return Promise.reject(
      new KilitDocError(
        'INVALID_KDF_PARAMS',
        `Argon2id tuzu tam olarak ${ARGON2ID_SALT_LENGTH} bayt (128-bit) olmalıdır.`,
      ),
    );
  }

  const effectiveParams: Argon2idParams = {
    memoryKiB: params.memoryKiB ?? DEFAULT_ARGON2ID_PARAMS.memoryKiB,
    iterations: params.iterations ?? DEFAULT_ARGON2ID_PARAMS.iterations,
    parallelism: params.parallelism ?? DEFAULT_ARGON2ID_PARAMS.parallelism,
    dkLen: params.dkLen ?? DEFAULT_ARGON2ID_PARAMS.dkLen,
  };

  try {
    validateArgon2idParams(effectiveParams, 'INVALID_KDF_PARAMS');
  } catch (err) {
    return Promise.reject(err);
  }

  if (nativeArgon2Supported === false || typeof crypto.argon2 !== 'function') {
    nativeArgon2Supported = false;
    return deriveWithNobleArgon2id(passwordBuf, salt, effectiveParams);
  }

  return new Promise<Buffer>((resolve, reject) => {
    try {
      crypto.argon2(
        'argon2id',
        {
          message: passwordBuf,
          nonce: salt,
          memory: effectiveParams.memoryKiB,
          passes: effectiveParams.iterations,
          parallelism: effectiveParams.parallelism,
          tagLength: effectiveParams.dkLen,
        },
        (error, derivedKey) => {
          if (error !== null) {
            if (isArgon2UnsupportedError(error)) {
              nativeArgon2Supported = false;
              void deriveWithNobleArgon2id(
                passwordBuf,
                salt,
                effectiveParams,
              ).then(resolve, reject);
              return;
            }
            reject(
              new KilitDocError(
                'INVALID_KDF_PARAMS',
                'Argon2id anahtar türetme işlemi başarısız oldu.',
              ),
            );
            return;
          }
          nativeArgon2Supported = true;
          resolve(derivedKey);
        },
      );
    } catch (syncError) {
      if (isArgon2UnsupportedError(syncError)) {
        nativeArgon2Supported = false;
        void deriveWithNobleArgon2id(passwordBuf, salt, effectiveParams).then(
          resolve,
          reject,
        );
        return;
      }
      reject(
        new KilitDocError(
          'INVALID_KDF_PARAMS',
          'Argon2id anahtar türetme parametreleri reddedildi.',
        ),
      );
    }
  });
}
