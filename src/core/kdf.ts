import crypto from 'node:crypto';
import { argon2idAsync } from '@noble/hashes/argon2.js';
import { KilitDocError, type KilitDocErrorCode } from './errors.js';
import { zeroize } from './memory.js';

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

export type SecurityProfile = 'standard' | 'high' | 'paranoid';

export const ARGON2ID_PROFILES: Readonly<
  Record<SecurityProfile, Readonly<Argon2idParams>>
> = Object.freeze({
  standard: Object.freeze({
    memoryKiB: 65536, // 64 MiB
    iterations: 3,
    parallelism: 1,
    dkLen: 32,
  }),
  high: Object.freeze({
    memoryKiB: 131072, // 128 MiB
    iterations: 3,
    parallelism: 1,
    dkLen: 32,
  }),
  paranoid: Object.freeze({
    memoryKiB: 262144, // 256 MiB
    iterations: 4,
    parallelism: 1,
    dkLen: 32,
  }),
});

export const DEFAULT_ARGON2ID_PARAMS: Readonly<Argon2idParams> =
  ARGON2ID_PROFILES.standard;

const KEYFILE_COMBINE_DOMAIN = Buffer.from('KILITDOC-2FA-KEYFILE-V2\0', 'ascii');
export const KEYFILE_DEFAULT_BYTE_LENGTH = 64; // 512-bit CSPRNG Keyfile
export const KEYFILE_MIN_GEN_BYTE_LENGTH = 32;
export const KEYFILE_MAX_GEN_BYTE_LENGTH = 65536;
const HKDF_SHA512_MAX_LENGTH = 255 * 64; // RFC 5869: 255 * HashLen

export function resolveSecurityProfileFromParams(
  m: number,
  t: number,
  p: number,
): SecurityProfile | 'custom' {
  if (
    m === ARGON2ID_PROFILES.standard.memoryKiB &&
    t === ARGON2ID_PROFILES.standard.iterations &&
    p === ARGON2ID_PROFILES.standard.parallelism
  ) {
    return 'standard';
  }
  if (
    m === ARGON2ID_PROFILES.high.memoryKiB &&
    t === ARGON2ID_PROFILES.high.iterations &&
    p === ARGON2ID_PROFILES.high.parallelism
  ) {
    return 'high';
  }
  if (
    m === ARGON2ID_PROFILES.paranoid.memoryKiB &&
    t === ARGON2ID_PROFILES.paranoid.iterations &&
    p === ARGON2ID_PROFILES.paranoid.parallelism
  ) {
    return 'paranoid';
  }
  return 'custom';
}

/**
 * Alan-ayrıştırılmış (domain-separated) SHA-512 birleştirme ile 2FA Keyfile bağlama:
 * `SHA-512("KILITDOC-2FA-KEYFILE-V2\0" || uint32BE(passwordBuf.len) || passwordBuf || SHA-512(keyfileBytes))`
 *
 * Dönen geçici Buffer çağıran tarafından kullanım sonrası mutlaka `zeroize` edilmelidir.
 */
export function combinePasswordWithKeyfile(
  passwordBuf: Buffer | Uint8Array,
  keyfileBytes: Buffer | Uint8Array,
): Buffer {
  if (passwordBuf.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'Anahtar birleştirme için boş erişim anahtarı kabul edilemez.',
    );
  }
  if (keyfileBytes.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'İkinci faktör anahtar dosyası (Keyfile) boş olamaz.',
    );
  }

  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(passwordBuf.byteLength, 0);
  const keyfileHash = crypto
    .createHash('sha512')
    .update(keyfileBytes)
    .digest();

  try {
    return crypto
      .createHash('sha512')
      .update(KEYFILE_COMBINE_DOMAIN)
      .update(lenBuf)
      .update(passwordBuf)
      .update(keyfileHash)
      .digest();
  } finally {
    zeroize(keyfileHash, lenBuf);
  }
}

/**
 * CSPRNG (`crypto.randomBytes`) ile yüksek entropili 2. faktör Keyfile baytları üretir.
 * Varsayılan 64 bayt = 512-bit entropi.
 */
export function generateKeyfileBytes(
  byteLength: number = KEYFILE_DEFAULT_BYTE_LENGTH,
): Buffer {
  if (
    typeof byteLength !== 'number' ||
    !Number.isInteger(byteLength) ||
    byteLength < KEYFILE_MIN_GEN_BYTE_LENGTH ||
    byteLength > KEYFILE_MAX_GEN_BYTE_LENGTH
  ) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      `Keyfile uzunluğu ${KEYFILE_MIN_GEN_BYTE_LENGTH} ile ${KEYFILE_MAX_GEN_BYTE_LENGTH} bayt arasında bir tamsayı olmalıdır.`,
    );
  }
  return crypto.randomBytes(byteLength);
}

/**
 * RFC 5869 uyumlu HKDF-SHA-512 kriptografik anahtar ayrıştırma (Key Separation).
 * Node.js yerleşik `crypto.hkdfSync` kullanır; dönen tampon çağıranca `zeroize` edilmelidir.
 */
export function deriveSubkeysHkdfSha512(
  masterKey: Buffer | Uint8Array,
  salt: Buffer | Uint8Array,
  info: string,
  length: number,
): Buffer {
  if (masterKey.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'HKDF-SHA-512 için ana anahtar boş olamaz.',
    );
  }
  if (salt.byteLength === 0) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'HKDF-SHA-512 için tuz (salt) boş olamaz.',
    );
  }
  if (typeof info !== 'string' || info.length === 0) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      'HKDF-SHA-512 bağlam etiketi (info) boş olamaz.',
    );
  }
  if (
    typeof length !== 'number' ||
    !Number.isInteger(length) ||
    length <= 0 ||
    length > HKDF_SHA512_MAX_LENGTH
  ) {
    throw new KilitDocError(
      'INVALID_KDF_PARAMS',
      `HKDF-SHA-512 çıktı uzunluğu 1..${HKDF_SHA512_MAX_LENGTH} bayt arasında olmalıdır.`,
    );
  }

  const infoBuf = Buffer.from(info, 'utf8');
  const rawArrayBuffer = crypto.hkdfSync(
    'sha512',
    masterKey,
    salt,
    infoBuf,
    length,
  );
  // Zero-copy görünüm: caller `zeroize` çağırdığında alttaki ArrayBuffer doğrudan sıfırlanır.
  return Buffer.from(rawArrayBuffer);
}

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
